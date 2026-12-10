"""Synthetic FortiOS policies with known anomaly labels (Section V-B).

Two kinds of rules are generated and interleaved (order inside a group is kept):

* **Anomaly groups** -- 1 to 3 rules built to produce one anomaly type, each
  group inside its own private source /24 (10.a.b.0/24), so groups never
  interact with each other or with the background.  Their reference labels are
  computed by the exact enumeration oracle on coordinate-compressed cells, not
  by any detector under test.
* **Background rules** -- random rules inside 172.16.0.0/12 whose overlap,
  object nesting and opaque share are controlled by parameters.  They load the
  detectors (cost, agreement) but are excluded from precision and recall.

The output is a FortiOS configuration text, so every run also exercises the
parser, plus a ground-truth dictionary.
"""
from __future__ import annotations

import ipaddress
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .boxes import product
from .detect import enumerate as enum_oracle
from .model import ACCEPT, DENY, PROTO_TCP, PROTO_UDP, Policy, Rule, service_code

GROUP_TYPES = ("shadowing", "upward", "downward", "generalisation", "correlation",
               "collective_upward", "collective_shadowing", "control")


@dataclass
class GenParams:
    n_rules: int = 100
    seed: int = 42
    n_interfaces: int = 6
    group_fraction: float = 0.5      # share of rules that belong to anomaly groups
    overlap: float = 0.4             # probability a background rule is derived from an earlier one
    max_nesting: int = 2             # maximum address-group nesting depth
    opaque_share: float = 0.05       # share of background rules made opaque
    reduced: bool = False            # small universe for exhaustive enumeration


@dataclass
class _R:
    """A rule under construction: interval lists per dimension."""
    si: int
    di: int
    src: List[Tuple[int, int]]
    dst: List[Tuple[int, int]]
    svc: List[Tuple[int, int]]
    action: str
    group: Optional[int] = None
    gtype: str = "background"
    opaque: Optional[str] = None
    tag: str = ""


@dataclass
class Generated:
    config: str
    truth: Dict[str, dict]          # policy_id -> {labels, group, type, collective}
    params: GenParams
    order: List[str] = field(default_factory=list)
    stats: Dict[str, object] = field(default_factory=dict)   # measured characteristics (Section V-B)


def _ip(x: int) -> str:
    return str(ipaddress.IPv4Address(x))


def _svc_range(rng, proto=None, width_max=2000) -> Tuple[int, int]:
    proto = proto or rng.choice([PROTO_TCP, PROTO_TCP, PROTO_UDP])
    lo = rng.randint(1, 60000)
    hi = min(65535, lo + rng.randint(0, width_max))
    return service_code(proto, lo), service_code(proto, hi)


# --------------------------------------------------------------------------- groups
def _group(rng: random.Random, g: int, n_if: int) -> List[_R]:
    t = rng.choice(GROUP_TYPES)
    s0 = (10 << 24) | ((g // 256) << 16) | ((g % 256) << 8)
    S = (s0, s0 + 255)
    d0 = (100 << 24) | (64 << 16) | (rng.randint(0, 255) << 8)
    D = (d0, d0 + 255)
    V = _svc_range(rng)
    si, di = rng.randrange(n_if), rng.randrange(n_if)
    while di == si and n_if > 1:
        di = rng.randrange(n_if)
    a = rng.choice([ACCEPT, DENY])
    na = DENY if a == ACCEPT else ACCEPT
    half_lo, half_hi = (s0, s0 + 127), (s0 + 128, s0 + 255)
    sub_s = rng.choice([half_lo, half_hi, (s0 + 64, s0 + 127)])
    sub_v = (V[0], V[0] + max(0, (V[1] - V[0]) // 2))

    def R(src, act, svc=V, tag=""):
        return _R(si, di, [src], [D], [svc], act, g, t, tag=tag)

    if t == "shadowing":
        rules = [R(S, a, tag="j"), R(sub_s, na, sub_v, "k")]
    elif t == "upward":
        rules = [R(S, a, tag="j"), R(sub_s, a, sub_v, "k")]
    elif t == "downward":
        rules = [R(sub_s, a, sub_v, "k"), R(S, a, tag="j")]
    elif t == "generalisation":
        rules = [R(sub_s, a, sub_v, "j"), R(S, na, tag="k")]
    elif t == "correlation":
        rules = [R((s0, s0 + 191), a, tag="j"), R((s0 + 64, s0 + 255), na, tag="k")]
    elif t == "collective_upward":
        rules = [R(half_lo, a, tag="j1"), R(half_hi, a, tag="j2"), R(S, a, tag="k")]
    elif t == "collective_shadowing":
        rules = [R(half_lo, a, tag="j1"), R(half_hi, na, tag="j2"), R(S, a, tag="k")]
    else:
        rules = [R(S, a, tag="k")]
    return rules


# --------------------------------------------------------------------------- background
def _background(rng: random.Random, prev: List[_R], n_if: int, p: GenParams) -> _R:
    base = (172 << 24) | (16 << 16)
    if prev and rng.random() < p.overlap:
        o = rng.choice(prev)
        mode = rng.choice(["sub", "super", "shift"])
        def tweak(ivs, lo_b, hi_b):
            lo, hi = ivs[0]
            w = hi - lo + 1
            if mode == "sub" and w > 1:
                a = rng.randint(lo, hi); b = rng.randint(a, hi)
                return [(a, b)]
            if mode == "super":
                return [(max(lo_b, lo - rng.randint(0, w)), min(hi_b, hi + rng.randint(0, w)))]
            sh = rng.randint(-w // 2, w // 2)
            return [(max(lo_b, lo + sh), min(hi_b, hi + sh))]
        r = _R(o.si if rng.random() < 0.8 else rng.randrange(n_if), o.di if rng.random() < 0.8 else rng.randrange(n_if),
               tweak(o.src, base, base + (1 << 20) - 1), tweak(o.dst, 0, 2 ** 32 - 1),
               o.svc if o.svc[0][0] // 65536 == 1 else
               tweak(o.svc, o.svc[0][0] - o.svc[0][0] % 65536 + 1, o.svc[0][0] - o.svc[0][0] % 65536 + 65535),
               rng.choice([ACCEPT, DENY]))
        r.tag = "derived-" + mode
    else:
        plen = rng.choice([20, 22, 24, 26, 28, 32])
        net = base + (rng.randrange(1 << 20) >> (32 - plen) << (32 - plen))
        src = [(net, net + (1 << (32 - plen)) - 1)]
        dplen = rng.choice([16, 24, 28, 32])
        dnet = rng.randrange(1 << 32) >> (32 - dplen) << (32 - dplen)
        dst = [(dnet, dnet + (1 << (32 - dplen)) - 1)]
        svc = [_svc_range(rng)] if rng.random() < 0.9 else [(service_code(1, 0), service_code(1, 65535))]
        r = _R(rng.randrange(n_if), rng.randrange(n_if), src, dst, svc, rng.choice([ACCEPT, DENY]))
    if rng.random() < p.opaque_share:
        r.opaque = rng.choice(["fqdn", "schedule"])
    return r


# --------------------------------------------------------------------------- reference labels
def _reference(group_rules: List[Tuple[str, _R]], n_if: int) -> Dict[str, dict]:
    rules = []
    for seq, (pid, r) in enumerate(group_rules):
        B = product([[(r.si, r.si)], [(r.di, r.di)], r.src, r.dst, r.svc])
        rules.append(Rule(pid, seq, r.action, B, B))
    full = ((0, n_if - 1), (0, n_if - 1), (0, 2 ** 32 - 1), (0, 2 ** 32 - 1), (0, 2 ** 24 - 1))
    pol = enum_oracle.compress(Policy(rules, [f"port{i+1}" for i in range(n_if)], full))
    out = {}
    for rr, (pid, r) in zip(enum_oracle.detect(pol).rules, group_rules):
        out[pid] = {"labels": rr.labels, "group": r.group, "type": r.gtype, "role": r.tag,
                    "collective": bool(rr.collective)}
    return out


# --------------------------------------------------------------------------- emission
class _Emitter:
    def __init__(self, rng: random.Random, max_nesting: int):
        self.rng = rng
        self.max_nesting = max_nesting
        self.addr: List[str] = []
        self.grp: List[str] = []
        self.svc: List[str] = []
        self.svcgrp: List[str] = []
        self.n = 0

    def _name(self, p):
        self.n += 1
        return f"{p}{self.n}"

    def address(self, iv: Tuple[int, int], depth: int = 0) -> str:
        lo, hi = iv
        size = hi - lo + 1
        is_prefix = size & (size - 1) == 0 and lo % size == 0
        if is_prefix and size >= 2 and depth < self.max_nesting and self.rng.random() < 0.5:
            # split into two halves inside a group (nesting grows with depth)
            h = size // 2
            name = self._group([self.address((lo, lo + h - 1), depth + 1), self.address((lo + h, hi), depth + 1)])
            return name
        name = self._name("addr")
        if is_prefix:
            plen = 32 - (size.bit_length() - 1)
            mask = _ip((2 ** 32 - 1) ^ ((1 << (32 - plen)) - 1)) if plen < 32 else "255.255.255.255"
            self.addr.append(f'    edit "{name}"\n        set subnet {_ip(lo)} {mask}\n    next')
        else:
            self.addr.append(f'    edit "{name}"\n        set type iprange\n        set start-ip {_ip(lo)}\n'
                             f'        set end-ip {_ip(hi)}\n    next')
        return name

    def _group(self, members: List[str]) -> str:
        name = self._name("grp")
        mem = " ".join(f'"{m}"' for m in members)
        self.grp.append(f'    edit "{name}"\n        set member {mem}\n    next')
        return name

    def fqdn(self) -> str:
        name = self._name("fqdn")
        self.addr.append(f'    edit "{name}"\n        set type fqdn\n        set fqdn "host{self.n}.example.net"\n    next')
        return name

    def service(self, iv: Tuple[int, int]) -> str:
        proto, lo = divmod(iv[0], 65536)
        hi = iv[1] % 65536
        name = self._name("svc")
        if proto == 1:
            body = "        set protocol ICMP\n        unset icmptype\n"
        else:
            key = {PROTO_TCP: "tcp-portrange", PROTO_UDP: "udp-portrange"}[proto]
            rng_s = f"{lo}" if lo == hi else f"{lo}-{hi}"
            body = f"        set {key} {rng_s}\n"
        self.svc.append(f'    edit "{name}"\n{body}    next')
        if self.rng.random() < 0.2:
            g = self._name("svcgrp")
            self.svcgrp.append(f'    edit "{g}"\n        set member "{name}"\n    next')
            return g
        return name


def generate(p: GenParams) -> Generated:
    if p.reduced:
        raise ValueError("use generate_reduced() for reduced universes")
    rng = random.Random(p.seed)
    n_if = p.n_interfaces
    target_group_rules = int(round(p.n_rules * p.group_fraction))
    groups: List[List[_R]] = []
    count = 0
    g = 0
    while count < target_group_rules:
        gr = _group(rng, g, n_if)
        if count + len(gr) > target_group_rules and count > 0:
            break
        groups.append(gr)
        count += len(gr)
        g += 1
    background: List[_R] = []
    while count + len(background) < p.n_rules:
        background.append(_background(rng, background, n_if, p))
    # interleave keeping the internal order of each group
    streams = [list(gr) for gr in groups] + [[b] for b in background]
    order: List[_R] = []
    weights = [len(s) for s in streams]
    while streams:
        i = rng.choices(range(len(streams)), weights=weights)[0]
        order.append(streams[i].pop(0))
        weights[i] -= 1
        if not streams[i]:
            streams.pop(i); weights.pop(i)
    ids = rng.sample(range(1, 10 * p.n_rules + 10), len(order))
    pids = [str(x) for x in ids]

    em = _Emitter(rng, p.max_nesting)
    pol_lines = []
    uses_addrgrp = uses_svcgrp = 0
    for pid, r in zip(pids, order):
        src_names = [em.address(iv) for iv in r.src]
        src = " ".join(f'"{n}"' for n in src_names)
        dst_names = [em.address(iv) for iv in r.dst]
        uses_addrgrp += any(n.startswith("grp") for n in src_names + dst_names)
        if r.opaque == "fqdn":
            dst_names.append(em.fqdn())
        dst = " ".join(f'"{n}"' for n in dst_names)
        svc_names = [em.service(iv) for iv in r.svc]
        uses_svcgrp += any(n.startswith("svcgrp") for n in svc_names)
        svc = " ".join(f'"{n}"' for n in svc_names)
        sched = '"weekdays"' if r.opaque == "schedule" else '"always"'
        name = f"g{r.group}-{r.gtype}-{r.tag}" if r.group is not None else "bg"
        pol_lines.append(
            f'    edit {pid}\n        set name "{name[:35]}"\n        set srcintf "port{r.si + 1}"\n'
            f'        set dstintf "port{r.di + 1}"\n        set action {r.action}\n        set srcaddr {src}\n'
            f'        set dstaddr {dst}\n        set schedule {sched}\n        set service {svc}\n    next')
    ifaces = "\n".join(f'    edit "port{i + 1}"\n        set vdom "root"\n    next' for i in range(n_if))
    cfg = "\n".join([
        "#config-version=FGVM64-8.0.0-FW-build0167:opmode=0:vdom=0  (synthetic, fgverify)",
        "config system interface", ifaces, "end",
        "config firewall address", *em.addr, "end",
        "config firewall addrgrp", *em.grp, "end",
        "config firewall service custom", *em.svc, "end",
        "config firewall service group", *em.svcgrp, "end",
        "config firewall schedule recurring", '    edit "weekdays"\n        set day monday tuesday wednesday thursday friday\n    next', "end",
        "config firewall policy", *pol_lines, "end", ""])
    # reference labels for every group, computed on the group alone
    by_group: Dict[int, List[Tuple[str, _R]]] = {}
    for pid, r in zip(pids, order):
        if r.group is not None:
            by_group.setdefault(r.group, []).append((pid, r))
    truth: Dict[str, dict] = {}
    for gid, members in by_group.items():
        truth.update(_reference(members, n_if))
    stats = _gen_stats(order, uses_addrgrp, uses_svcgrp)
    return Generated(config=cfg, truth=truth, params=p, order=pids, stats=stats)


def _plen(iv: Tuple[int, int]) -> str:
    lo, hi = iv
    size = hi - lo + 1
    if size & (size - 1) == 0 and lo % size == 0:
        return str(32 - (size.bit_length() - 1))
    return "range"


def _gen_stats(order: List[_R], uses_addrgrp: int, uses_svcgrp: int) -> Dict[str, object]:
    """Measured characteristics of one generated policy, reported with the results so that
    the share of collective coverage can be related to how the policies were built."""
    import numpy as np
    n = len(order)
    lo = np.array([[r.si, r.di, r.src[0][0], r.dst[0][0], r.svc[0][0]] for r in order], dtype=np.int64)
    hi = np.array([[r.si, r.di, r.src[-1][1], r.dst[-1][1], r.svc[-1][1]] for r in order], dtype=np.int64)
    overl = 0
    for k in range(1, n):
        if np.any(np.all(lo[:k] <= hi[k], axis=1) & np.all(hi[:k] >= lo[k], axis=1)):
            overl += 1
    hist = lambda xs: {k: xs.count(k) for k in sorted(set(xs), key=lambda v: (v == "range", int(v) if v != "range" else 0))}
    bg = [r for r in order if r.group is None]
    grp = [r for r in order if r.group is not None]
    types: Dict[str, int] = {}
    for gid in sorted({r.group for r in grp}):
        t = next(r.gtype for r in grp if r.group == gid)
        types[t] = types.get(t, 0) + 1
    return {
        "rules": n, "anomaly_group_rules": len(grp), "background_rules": len(bg),
        "groups_by_type": types, "control_groups": types.get("control", 0),
        "rules_overlapping_an_earlier_rule": overl,
        "background_derived": sum(r.tag.startswith("derived") for r in bg),
        "src_prefix_lengths": hist([_plen(r.src[0]) for r in order]),
        "dst_prefix_lengths": hist([_plen(r.dst[0]) for r in order]),
        "rules_with_address_groups": uses_addrgrp, "rules_with_service_groups": uses_svcgrp,
        "opaque_rules": sum(1 for r in order if r.opaque),
    }


# --------------------------------------------------------------------------- reduced universe
def generate_reduced(seed: int, n_rules: int = 8, universe=((0, 2), (0, 2), (0, 7), (0, 7), (0, 5))) -> Policy:
    """Random exact rules inside a small universe, for exhaustive enumeration."""
    from .boxes import normalise

    rng = random.Random(seed)
    rules = []
    for k in range(n_rules):
        dims = []
        for lo, hi in universe:
            ivs = []
            for _ in range(rng.choice([1, 1, 2])):
                a, b = rng.randint(lo, hi), rng.randint(lo, hi)
                ivs.append((min(a, b), max(a, b)))
            dims.append(normalise(ivs))
        if k and rng.random() < 0.3:   # reuse or shrink an earlier rule to force containment
            prev = rules[rng.randrange(k)]
            B = list(prev.inner) if rng.random() < 0.5 else prev.inner[: max(1, len(prev.inner) // 2)]
        else:
            B = product(dims)
        rules.append(Rule(str(k + 1), k, rng.choice([ACCEPT, DENY]), B, B))
    return Policy(rules, ["port1", "port2", "port3"][: universe[0][1] + 1], universe)
