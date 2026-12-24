"""Probe-flow generation for E1 (Section V-A).

For every rule: two opposite corners of each box and a random interior point;
flows immediately inside and outside every interval endpoint; flows that differ
only in the interface pair; plus uniformly random flows over the observed
ranges.  The egress interface of a probe is fixed by the routing table, because
the device chooses it from the destination address.
"""
from __future__ import annotations

import csv
import random
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Sequence

from ..boxes import DIMS
from ..boxes import boxset_contains_point
from ..model import ADDR_MAX, Policy, decode_service

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 132: "sctp"}


@dataclass
class Probe:
    probe_id: int
    kind: str                 # corner | interior | edge-in | edge-out | ifpair | disabled | random
    target_rule: str          # rule the probe was built from ('' for random)
    srcintf: str
    dstintf: str
    src: str
    dst: str
    protocol: int
    dport: int                # TCP/UDP/SCTP destination port, else 0
    icmptype: int
    icmpcode: int
    sport: int                # source port used for lookups and live traffic
    model_decision: str
    model_policy: str         # matched policy ID, '0' for implicit deny
    certain: bool             # False if an opaque rule may decide it
    deciding_exact: bool      # decided by an exactly modelled rule (or implicit deny, certain)
    features: str             # features of the deciding rule ('implicit-deny' if none)
    n_matching: int = 0       # enabled rules whose (outer) match set contains the flow: >= 2 means order-sensitive


def _ip(x: int) -> str:
    return ".".join(str((x >> s) & 255) for s in (24, 16, 8, 0))


def _flow_from(rng, box, policy: Policy):
    p = [rng.randint(lo, hi) for lo, hi in box]
    return p


def _clip(policy: Policy, p) -> Optional[List[int]]:
    U = policy.universe
    if all(lo <= x <= hi for (lo, hi), x in zip(U, p)):
        return p
    return None


def _routed(policy: Policy, p: List[int]) -> Optional[List[int]]:
    """Set the egress interface from the routing table; None if no route."""
    if not policy.routes:
        return p
    ifname = policy.route(p[3])
    if ifname is None or ifname not in policy.interfaces:
        return None
    p = list(p)
    p[1] = policy.interfaces.index(ifname)
    return p


def generate_probes(policy: Policy, n_min: int = 10_000, seed: int = 7,
                    only_interfaces: Optional[Sequence[str]] = None) -> List[Probe]:
    """Probes respect the device's routing in both directions: the egress interface is the
    route of the destination, and the ingress interface is the route of the source, because
    FortiOS drops a packet whose source is not routed back through its ingress interface
    (reverse-path check; the policy lookup answers error_unknown_source_route).  With
    only_interfaces, probes entering or leaving by any other interface are dropped, so that
    interfaces whose link is down on the device (their connected routes are absent from its
    routing table, though present in the configuration) are not tested."""
    rng = random.Random(seed)
    only = set(only_interfaces) if only_interfaces else None
    # Addresses that never occur as a real source or destination: 0.0.0.0/8, loopback,
    # multicast and reserved space (224.0.0.0/3), and the network and broadcast addresses of
    # every routed prefix.  The device does not look such flows up as ordinary traffic (the
    # FG-30G pilot returned no policy for source 10.10.0.0 and destination 0.0.0.0), and the
    # model does not represent address validity, so probes avoid them.
    special = set()
    for net, plen, _ifn in policy.routes:
        if 0 < plen < 31:
            special.add(net)
            special.add(net + (1 << (32 - plen)) - 1)

    def invalid_addr(x: int) -> bool:
        top = x >> 24
        return top == 0 or top == 127 or top >= 224 or x in special
    raw = []  # (kind, rule_id, point)
    for r in policy.rules:
        boxes = r.inner if r.inner else r.outer
        for b in boxes[:50]:   # cap per rule so one huge group does not dominate
            raw.append(("corner", r.policy_id, [lo for lo, hi in b]))
            raw.append(("corner", r.policy_id, [hi for lo, hi in b]))
            raw.append(("interior", r.policy_id, _flow_from(rng, b, policy)))
            mid = _flow_from(rng, b, policy)
            for d in range(DIMS):
                lo, hi = b[d]
                for x, kind in ((lo, "edge-in"), (hi, "edge-in"), (lo - 1, "edge-out"), (hi + 1, "edge-out")):
                    q = list(mid); q[d] = x
                    raw.append((kind, r.policy_id, q))
            # interface-pair variation
            q = list(mid); q[0] = rng.randrange(len(policy.interfaces))
            raw.append(("ifpair", r.policy_id, q))
    # observed address/interface ranges for random flows; services drawn per protocol
    lows = [min(b[d][0] for r in policy.rules for b in (r.inner or r.outer)) if policy.rules else 0 for d in range(DIMS)]
    highs = [max(b[d][1] for r in policy.rules for b in (r.inner or r.outer)) if policy.rules else 0 for d in range(DIMS)]

    # destinations: half from routed prefixes (the device can only look up routed
    # flows), half from the observed range (exercises 'no route' handling and 'all')
    routed = [(net, plen) for net, plen, ifn in policy.routes if ifn in policy.interfaces]

    all_boxes = [b for r in policy.rules for b in (r.inner or r.outer)]

    def near_rule_flow():
        # a point inside a random rule box, with one coordinate taken from another
        # rule's box half of the time: exercises overlaps and first-match order
        b = rng.choice(all_boxes)
        q = [rng.randint(lo, hi) for lo, hi in b]
        if policy.routes and policy.route(q[3]) != policy.interfaces[q[1]] and rng.random() < 0.5:
            # retry the destination inside the box's own range, routed to its egress
            dlo, dhi = b[3]
            for _ in range(20):
                x = rng.randint(dlo, dhi)
                if policy.route(x) == policy.interfaces[q[1]]:
                    q[3] = x
                    return q
        if rng.random() < 0.5:
            d = rng.randrange(DIMS)
            lo, hi = rng.choice(all_boxes)[d]
            q[d] = rng.randint(lo, hi)
        return q if policy.route(q[3]) == policy.interfaces[q[1]] else _route_consistent(q, None)

    def _route_consistent(q, box_of_dst):
        # choose a destination whose route leaves by the flow's egress interface,
        # so the routing step in add() keeps the flow where it was drawn
        if not policy.routes:
            return q
        ifn = policy.interfaces[q[1]]
        cands = []
        for net, plen, rif in policy.routes:
            if rif != ifn:
                continue
            lo, hi = net, net + (1 << (32 - plen)) - 1
            cands.append((lo, hi, plen))
        if not cands:
            return q
        lo, hi, plen = rng.choice(cands)
        x = rng.randint(lo, hi)
        if policy.route(x) == ifn:       # not taken by a longer prefix
            q[3] = x
        return q

    def random_flow():
        if all_boxes and rng.random() < 0.8:
            return near_rule_flow()
        q = [rng.randint(lows[d], highs[d]) for d in range(4)]
        if routed and rng.random() < 0.5:
            net, plen = rng.choice(routed)
            size = 1 << (32 - plen)
            q[3] = net + (rng.randrange(1, size - 1) if size > 2 else 0)
        proto = rng.choice([6, 6, 17, 1])
        port = rng.randint(1, 65535) if proto != 1 else rng.randint(0, 255) * 256 + rng.choice([0, 0, 1, 3])
        return q + [proto * 65536 + port]

    probes: List[Probe] = []
    seen = set()
    rules_by_id = policy.by_id()

    def add(kind, rid, p):
        p = _clip(policy, p)
        if p is None:
            return
        p = _routed(policy, p)
        if p is None:
            return
        if invalid_addr(p[2]) or invalid_addr(p[3]):
            return
        if policy.routes:                       # reverse-path: ingress = route of the source
            sif = policy.route(p[2])
            if sif is None or sif not in policy.interfaces:
                return
            p[0] = policy.interfaces.index(sif)
        if only is not None and (policy.interfaces[p[0]] not in only or policy.interfaces[p[1]] not in only):
            return
        key = tuple(p)
        if key in seen:
            return
        proto, q = decode_service(p[4])
        if proto not in PROTO_NAMES or (proto in (6, 17, 132) and q == 0):
            return   # the lookup needs TCP/UDP/SCTP with a port, or ICMP
        seen.add(key)
        decision, pid, certain = policy.decide(p)
        deciding = rules_by_id.get(pid) if pid else None
        # exact: the decision is certain and the deciding rule's match does not rest on an
        # opaque feature (a rule bounded only at VIP destinations is exact elsewhere)
        deciding_exact = certain and (deciding is None or set(deciding.opaque_reasons) <= {"vip-destination"})
        feats = ";".join(deciding.features) if deciding else "implicit-deny"
        n_match = sum(1 for r in policy.rules if boxset_contains_point(r.outer, p))
        probes.append(Probe(
            probe_id=len(probes), kind=kind, target_rule=rid,
            srcintf=policy.interfaces[p[0]], dstintf=policy.interfaces[p[1]],
            src=_ip(p[2]), dst=_ip(p[3]), protocol=proto,
            dport=q if proto != 1 else 0, icmptype=q // 256 if proto == 1 else 0,
            icmpcode=q % 256 if proto == 1 else 0, sport=40000 + len(probes) % 20000,   # one assigned source port per probe, 40000-59999
            model_decision=decision, model_policy=pid or "0", certain=certain,
            deciding_exact=deciding_exact, features=feats, n_matching=n_match))

    # disabled policies: the device must ignore them, so flows inside their match
    # sets must be decided by the enabled rules (or the implicit deny)
    svc_choices = [(6, 443), (6, 80), (6, 22), (17, 53), (17, 123), (1, 8 * 256)]
    for r in policy.disabled_rules:
        for b in (r.inner or [])[:20]:
            made = 0
            for _ in range(200):
                if made >= 12:
                    break
                q = _flow_from(rng, b, policy)
                proto, port = rng.choice(svc_choices)
                v = proto * 65536 + port
                if not b[4][0] <= v <= b[4][1]:
                    continue
                q[4] = v
                eg = policy.interfaces[q[1]]
                if policy.routes and policy.route(q[3]) != eg:
                    nets = [(n, l) for n, l, ifn in policy.routes if ifn == eg]
                    if not nets:
                        continue
                    n0, l0 = rng.choice(nets)
                    x = n0 + rng.randrange(1 << (32 - l0)) if l0 else rng.randint(1 << 24, 223 << 24)
                    if not b[3][0] <= x <= b[3][1] or policy.route(x) != eg:
                        continue
                    q[3] = x
                raw.append(("disabled", r.policy_id, q))
                made += 1
    for kind, rid, p in raw:
        add(kind, rid, p)
    attempts = 0
    while len(probes) < n_min and attempts < 50 * n_min:
        attempts += 1
        add("random", "", random_flow())
    if len(probes) < n_min:
        raise RuntimeError(f"only {len(probes)} distinct probes could be generated (< {n_min}); "
                           "add rules/routes or lower n_min")
    return probes


def write_probes(probes: Sequence[Probe], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(asdict(probes[0]).keys()))
        w.writeheader()
        for p in probes:
            w.writerow(asdict(p))


def read_probes(path: str) -> List[Dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))
