"""Resolve FortiOS objects and policies into the formal model (Section III-A to III-C).

Exactly modelled: interfaces and zones; IPv4 subnet, range and group objects at
any nesting depth; TCP/UDP/SCTP/ICMP/IP-protocol services, port ranges and
service groups; accept/deny; enabled/disabled status.

Opaque (bounded by inner/outer sets, never removed or merged): address negation;
FQDN, geography, dynamic, wildcard, MAC and interface-subnet addresses; virtual
IPs; schedules other than ``always``; user/group/device and Internet-service
matching; services restricted by source port or by destination address.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from ..boxes import Interval, box_intersect, boxes_overlap, normalise, product, subtract_many
from ..model import (ADDR_MAX, PROTO_ICMP, PROTO_SCTP, PROTO_TCP, PROTO_UDP, SERVICE_MAX,
                     Policy, Rule, full_universe, service_code)
from .config_tree import Block, parse, vdoms

FULL_ADDR: List[Interval] = [(0, ADDR_MAX)]
FULL_SERVICE: List[Interval] = [(0, SERVICE_MAX)]


# --------------------------------------------------------------------------- helpers
def ip_to_int(s: str) -> int:
    return int(ipaddress.IPv4Address(s))


def parse_prefix(tokens: List[str]) -> Tuple[int, int]:
    """'10.0.0.0 255.255.255.0' or '10.0.0.0/24' -> (network int, prefix length)."""
    if len(tokens) == 1:
        net = ipaddress.IPv4Network(tokens[0], strict=False)
    else:
        net = ipaddress.IPv4Network(f"{tokens[0]}/{tokens[1]}", strict=False)
    return int(net.network_address), net.prefixlen


def prefix_interval(net: int, plen: int) -> Interval:
    size = 1 << (32 - plen)
    return net, net + size - 1


@dataclass
class Resolved:
    """A resolved object: exact intervals, intervals that may also match, and why."""

    inner: List[Interval]
    outer: List[Interval]
    reasons: List[str] = field(default_factory=list)
    features: Set[str] = field(default_factory=set)
    depth: int = 0


class ObjectError(ValueError):
    pass


# --------------------------------------------------------------------------- resolver
class Resolver:
    def __init__(self, vdom_block: Block):
        self.blk = vdom_block
        cfg = vdom_block.configs
        self.interfaces: List[str] = [n for n, _ in cfg.get("system interface", Block()).edits]
        self.zones: Dict[str, List[str]] = {}
        for name, z in cfg.get("system zone", Block()).edits:
            self.zones[name] = list(z.get("interface", []) or [])
            for m in self.zones[name]:
                self._iface(m)
        self.addr = cfg.get("firewall address", Block()).edit_map()
        self.addrgrp = cfg.get("firewall addrgrp", Block()).edit_map()
        self.vips = set(cfg.get("firewall vip", Block()).edit_map()) | set(cfg.get("firewall vipgrp", Block()).edit_map())
        self.vip_blocks = cfg.get("firewall vip", Block()).edit_map()
        self.svc = cfg.get("firewall service custom", Block()).edit_map()
        self.svcgrp = cfg.get("firewall service group", Block()).edit_map()
        self._acache: Dict[str, Resolved] = {}
        self._scache: Dict[str, Resolved] = {}

    # ---------------------------------------------------------------- interfaces
    def _iface(self, name: str) -> int:
        if name not in self.interfaces:
            self.interfaces.append(name)
        return self.interfaces.index(name)

    def interfaces_of(self, names: List[str]) -> Tuple[List[Interval], Set[str]]:
        feats: Set[str] = set()
        idx: List[int] = []
        for n in names:
            if n == "any":
                feats.add("any-interface")
                return [(-1, -1)], feats  # placeholder: expanded once all interfaces are known
            if n in self.zones:
                feats.add("zone")
                idx.extend(self._iface(m) for m in self.zones[n])
            else:
                idx.append(self._iface(n))
        return normalise((i, i) for i in idx), feats

    # ---------------------------------------------------------------- addresses
    def address(self, name: str, stack: Tuple[str, ...] = ()) -> Resolved:
        if name in self._acache:
            return self._acache[name]
        if name in stack:
            raise ObjectError(f"address group cycle: {' -> '.join(stack + (name,))}")
        if name in self.addrgrp:
            res = self._group(name, self.addrgrp[name], self.address, stack + (name,), FULL_ADDR, "addr")
        elif name in self.addr:
            res = self._address_obj(self.addr[name])
        elif name in self.vips:
            res = Resolved([], FULL_ADDR, ["vip"], {"vip"})
        elif name == "all":
            res = Resolved(list(FULL_ADDR), list(FULL_ADDR), [], {"all"})
        elif name == "none":
            res = Resolved([], [], [], {"none"})
        else:
            raise ObjectError(f"unknown address object {name!r}")
        self._acache[name] = res
        return res

    def _address_obj(self, b: Block) -> Resolved:
        typ = b.first("type", "ipmask")
        if typ == "ipmask":
            net, plen = parse_prefix(b.get("subnet") or ["0.0.0.0", "0.0.0.0"])
            iv = [prefix_interval(net, plen)]
            return Resolved(iv, iv, [], {"subnet"})
        if typ == "iprange":
            lo, hi = ip_to_int(b.first("start-ip", "0.0.0.0")), ip_to_int(b.first("end-ip", "0.0.0.0"))
            iv = normalise([(lo, hi)])
            return Resolved(iv, iv, [], {"range"})
        reason = {"fqdn": "fqdn", "geography": "geography", "dynamic": "dynamic", "wildcard": "wildcard",
                  "wildcard-fqdn": "fqdn", "mac": "mac", "interface-subnet": "interface-subnet"}.get(typ, f"address-type:{typ}")
        return Resolved([], list(FULL_ADDR), [reason], {reason})

    # ---------------------------------------------------------------- services
    def service(self, name: str, stack: Tuple[str, ...] = ()) -> Resolved:
        if name in self._scache:
            return self._scache[name]
        if name in stack:
            raise ObjectError(f"service group cycle: {' -> '.join(stack + (name,))}")
        if name in self.svcgrp:
            res = self._group(name, self.svcgrp[name], self.service, stack + (name,), FULL_SERVICE, "svc")
        elif name in self.svc:
            res = self._service_obj(self.svc[name])
        elif name in BUILTIN_SERVICES:
            res = BUILTIN_SERVICES[name]
        else:
            raise ObjectError(f"unknown service object {name!r}")
        self._scache[name] = res
        return res

    def _service_obj(self, b: Block) -> Resolved:
        proto = (b.first("protocol", "TCP/UDP/SCTP") or "").upper()
        reasons: List[str] = []
        feats: Set[str] = set()
        inner: List[Interval] = []
        outer: List[Interval] = []
        if b.get("iprange") not in (None, ["0.0.0.0"], ["0.0.0.0-0.0.0.0"]) or b.first("fqdn"):
            reasons.append("service-destination")
        if proto in ("TCP/UDP/SCTP", "TCP/UDP/UDP-LITE/SCTP"):
            for key, p, feat in (("tcp-portrange", PROTO_TCP, "tcp"), ("udp-portrange", PROTO_UDP, "udp"),
                                 ("sctp-portrange", PROTO_SCTP, "sctp")):
                for item in b.get(key) or []:
                    feats.add(feat)
                    dst, _, src = item.partition(":")
                    lo, _, hi = dst.partition("-")
                    lo_i, hi_i = int(lo), int(hi or lo)
                    iv = (service_code(p, lo_i), service_code(p, hi_i))
                    outer.append(iv)
                    if src and src not in ("1-65535", "0-65535"):
                        if "source-port" not in reasons:
                            reasons.append("source-port")
                    else:
                        inner.append(iv)
        elif proto == "ICMP":
            feats.add("icmp")
            t = b.first("icmptype")
            c = b.first("icmpcode")
            if t is None or t == "":
                iv = (service_code(PROTO_ICMP, 0), service_code(PROTO_ICMP, 65535))
            elif c is None or c == "":
                iv = (service_code(PROTO_ICMP, int(t) * 256), service_code(PROTO_ICMP, int(t) * 256 + 255))
            else:
                iv = (service_code(PROTO_ICMP, int(t) * 256 + int(c)),) * 2
            inner.append(iv)
            outer.append(iv)
        elif proto == "IP":
            num = int(b.first("protocol-number", "0") or 0)
            feats.add("ip-protocol")
            iv = (0, SERVICE_MAX) if num == 0 else (service_code(num, 0), service_code(num, 65535))
            inner.append(iv)
            outer.append(iv)
        elif proto in ("ICMP6",):
            return Resolved([], [], [], {"icmp6"})  # IPv6 only: matches nothing in IPv4 model
        else:
            return Resolved([], list(FULL_SERVICE), [f"service-protocol:{proto}"], {"other-protocol"})
        if "service-destination" in reasons:
            inner = []
        return Resolved(normalise(inner), normalise(outer), reasons, feats)

    # ---------------------------------------------------------------- groups
    def _group(self, name, b: Block, resolve, stack, full, kind) -> Resolved:
        members = b.get("member") or []
        inner: List[Interval] = []
        outer: List[Interval] = []
        reasons: List[str] = []
        feats: Set[str] = {"group" if kind == "addr" else "service-group"}
        depth = 0
        if (b.first("exclude") or "disable") == "enable":
            reasons.append("group-exclude")
        for m in members:
            r = resolve(m, stack)
            inner.extend(r.inner)
            outer.extend(r.outer)
            feats |= r.features
            depth = max(depth, r.depth)
            for x in r.reasons:
                if x not in reasons:
                    reasons.append(x)
        depth += 1
        if depth >= 2 and kind == "addr":
            feats.add("nested-group")
        if "group-exclude" in reasons:
            return Resolved([], list(full), reasons, feats, depth)
        return Resolved(normalise(inner), normalise(outer), reasons, feats, depth)


def _builtin(proto_ranges, feats) -> Resolved:
    iv = normalise(proto_ranges)
    return Resolved(iv, iv, [], set(feats))


BUILTIN_SERVICES: Dict[str, Resolved] = {
    "ALL": _builtin([(0, SERVICE_MAX)], {"all-services"}),
    "ALL_TCP": _builtin([(service_code(PROTO_TCP, 1), service_code(PROTO_TCP, 65535))], {"tcp"}),
    "ALL_UDP": _builtin([(service_code(PROTO_UDP, 1), service_code(PROTO_UDP, 65535))], {"udp"}),
    "ALL_ICMP": _builtin([(service_code(PROTO_ICMP, 0), service_code(PROTO_ICMP, 65535))], {"icmp"}),
}

CONJUNCTIVE_FLAGS = {
    "schedule": "schedule",
    "users": "identity", "groups": "identity", "fsso-groups": "identity",
}


# --------------------------------------------------------------------------- policies
def build_policy(vdom_block: Block, vdom: str = "root") -> Policy:
    res = Resolver(vdom_block)
    pol_block = vdom_block.configs.get("firewall policy", Block())
    pending = []
    disabled, v6only = [], []
    for pid, b in pol_block.edits:
        is_disabled = (b.first("status") or "enable") == "disable"
        if is_disabled:
            disabled.append(pid)
        if b.get("srcaddr") is None and b.get("dstaddr") is None and (b.get("srcaddr6") or b.get("dstaddr6")):
            v6only.append(pid)
            continue
        try:
            item = _resolve_policy(res, pid, b)
        except ObjectError:
            if is_disabled:
                continue          # a disabled policy never affects traffic; skip it if unresolvable
            raise
        item["disabled"] = is_disabled
        pending.append(item)
    return _finish(vdom_block, res, pending, disabled, v6only, vdom)


def _resolve_policy(res: "Resolver", pid: str, b: Block) -> dict:
    if True:
        reasons: List[str] = []
        feats: Set[str] = set()
        conj = False
        # interfaces
        si, f1 = res.interfaces_of(b.get("srcintf") or [])
        di, f2 = res.interfaces_of(b.get("dstintf") or [])
        feats |= f1 | f2
        dims_inner, dims_outer = [], []
        uses_vip = False
        # a policy may also carry IPv6 addresses (FortiOS 6.4+); their matching is not modeled
        if any(x and x.lower() != "none" for key in ("srcaddr6", "dstaddr6") for x in (b.get(key) or [])):
            feats.add("ipv6")
        # addresses (union of members)
        for key, neg in (("srcaddr", "srcaddr-negate"), ("dstaddr", "dstaddr-negate")):
            inner: List[Interval] = []
            outer: List[Interval] = []
            for name in b.get(key) or []:
                r = res.address(name)
                inner += r.inner
                outer += r.outer
                feats |= r.features
                reasons += [x for x in r.reasons if x not in reasons]
                if key == "dstaddr" and "vip" in r.reasons:
                    uses_vip = True
            if (b.first(neg) or "disable") == "enable":
                reasons.append(f"{key}-negate")
                inner, outer = [], list(FULL_ADDR)
            dims_inner.append(normalise(inner))
            dims_outer.append(normalise(outer))
        # internet service replaces the destination address
        if (b.first("internet-service") or "disable") == "enable":
            reasons.append("internet-service")
            dims_inner[1], dims_outer[1] = [], list(FULL_ADDR)
        if (b.first("internet-service-src") or "disable") == "enable":
            reasons.append("internet-service-src")
            dims_inner[0], dims_outer[0] = [], list(FULL_ADDR)
        # services
        s_in: List[Interval] = []
        s_out: List[Interval] = []
        if (b.first("internet-service") or "disable") == "enable" and not b.get("service"):
            s_in, s_out = [], list(FULL_SERVICE)
        for name in b.get("service") or []:
            r = res.service(name)
            s_in += r.inner
            s_out += r.outer
            feats |= r.features
            reasons += [x for x in r.reasons if x not in reasons]
        if (b.first("service-negate") or "disable") == "enable":
            reasons.append("service-negate")
            s_in, s_out = [], list(FULL_SERVICE)
        # conditions that are ANDed with the match (inner set becomes empty)
        sched = b.first("schedule")
        if sched not in (None, "", "always"):
            reasons.append("schedule")
            conj = True
        # identity, device and ZTNA conditions are added to the match and are not flow fields
        for key in ("users", "groups", "fsso-groups", "devices", "src-vendor-mac",
                    "ztna-ems-tag", "ztna-geo-tag", "ztna-ems-tag-secondary"):
            if b.get(key):
                if "identity" not in reasons:
                    reasons.append("identity")
                conj = True
        if (b.first("ztna-status") or "disable") == "enable":
            if "identity" not in reasons:
                reasons.append("identity")
            conj = True
        if (b.first("nat") or "disable") == "enable":
            feats.add("snat")
        action = b.first("action", "deny") or "deny"
        # Rules that can match traffic addressed to a VIP after destination NAT: rules that name a
        # VIP and deny rules with match-vip enabled.  DNAT can change the egress interface, so in the
        # (pre-NAT) flow space such a rule may match a VIP flow on any egress interface (eq. (5)).
        vip_match = uses_vip or (action != "accept" and (b.first("match-vip") or "disable") == "enable")
        return dict(pid=pid, name=b.first("name", "") or "", action=action, vip_match=vip_match,
                    si=si, di=di, src=dims_inner, src_o=dims_outer, s_in=normalise(s_in),
                    s_out=normalise(s_out), reasons=reasons, conj=conj, feats=feats)


def _vip_external(vdom_block: Block, res: "Resolver") -> List[Interval]:
    """External (pre-DNAT) addresses of the VIPs; 0.0.0.0 means the address of extintf."""
    if_ip = {}
    for name, b in vdom_block.configs.get("system interface", Block()).edits:
        ip = b.get("ip")
        if ip and ip[0] not in ("0.0.0.0", "0.0.0.0/0"):
            if_ip[name] = ip_to_int(ip[0].split("/")[0])
    out: List[Interval] = []
    for name, b in res.vip_blocks.items():
        ext = b.first("extip")
        if not ext:
            continue
        lo_s, _, hi_s = ext.partition("-")
        try:
            lo = ip_to_int(lo_s)
            hi = ip_to_int(hi_s) if hi_s else lo
        except Exception:
            return list(FULL_ADDR)            # unreadable external address: everything is undecided
        if lo == 0:                           # external address = address of the external interface
            ip = if_ip.get(b.first("extintf") or "")
            if ip is None:
                return list(FULL_ADDR)
            lo = hi = ip
        out.append((lo, hi))
    return normalise(out)


def _finish(vdom_block: Block, res: "Resolver", pending, disabled, v6only, vdom) -> Policy:
    # expand 'any' now that all interfaces are known
    n_if = max(1, len(res.interfaces))
    allif = [(0, n_if - 1)]
    universe = full_universe(n_if)
    # Flows addressed to a VIP's external address are evaluated with VIP priority
    # (policies with a VIP, and deny policies with match-vip, are checked first),
    # after destination NAT.  The model leaves them undecided: they are removed
    # from every inner set, so no reported anomaly depends on them.
    vip_ext = _vip_external(vdom_block, res)
    # Central NAT and consolidated policy mode change how policies are selected or written;
    # they are not modelled, so every rule is treated as opaque (no inner set).
    settings = vdom_block.configs.get("system settings")
    global_mode = []
    if settings is not None:
        sb = settings
        if (sb.first("central-nat") or "disable") == "enable":
            global_mode.append("central-nat")
        if (sb.first("consolidated-firewall-mode") or "disable") == "enable":
            global_mode.append("consolidated-mode")
    vip_region = product([allif, allif, list(FULL_ADDR), vip_ext, list(FULL_SERVICE)]) if vip_ext else []
    rules: List[Rule] = []
    disabled_rules: List[Rule] = []
    for p in pending:
        si = allif if p["si"] == [(-1, -1)] else p["si"]
        di = allif if p["di"] == [(-1, -1)] else p["di"]
        outer = product([si, di, p["src_o"][0], p["src_o"][1], p["s_out"]])
        if p["conj"]:
            inner = []
        else:
            inner = product([si, di, p["src"][0], p["src"][1], p["s_in"]])
        inner = [x for x in (box_intersect(bx, universe) for bx in inner) if x]
        outer = [x for x in (box_intersect(bx, universe) for bx in outer) if x]
        reasons = list(p["reasons"])
        if global_mode:
            inner = []
            reasons += [m for m in global_mode if m not in reasons]
        if not reasons:
            outer = list(inner)
        if vip_region and p.get("vip_match"):
            extra = product([si, allif, p["src_o"][0], vip_ext, list(FULL_SERVICE)])
            extra = [x for x in (box_intersect(bx, universe) for bx in extra) if x]
            outer = outer + subtract_many(extra, outer)
        if vip_region and any(boxes_overlap(o, x) for o in outer for x in vip_region):
            inner = subtract_many(list(inner), vip_region)
            reasons.append("vip-destination")
        action = "accept" if p["action"] == "accept" else "deny"
        r = Rule(policy_id=p["pid"], seq=len(rules) if not p["disabled"] else -1, action=action, inner=inner,
                 outer=outer, opaque_reasons=reasons, features=sorted(p["feats"]), name=p["name"])
        (disabled_rules if p["disabled"] else rules).append(r)
    routes = _routes(vdom_block, res)
    return Policy(rules=rules, interfaces=list(res.interfaces), universe=universe, disabled=disabled,
                  skipped_ipv6=v6only, routes=routes, vdom=vdom, disabled_rules=disabled_rules,
                  vip_region=vip_region)


def _routes(vdom_block: Block, res: Resolver) -> List[Tuple[int, int, str]]:
    routes: List[Tuple[int, int, str]] = []
    for name, b in vdom_block.configs.get("system interface", Block()).edits:
        ip = b.get("ip")
        if ip and ip[0] not in ("0.0.0.0", "0.0.0.0/0"):
            net, plen = parse_prefix(ip)
            routes.append((net, plen, name))
    for _, b in vdom_block.configs.get("router static", Block()).edits:
        if (b.first("blackhole") or "disable") == "enable" or (b.first("status") or "enable") == "disable":
            continue
        dev = b.first("device")
        if not dev:
            continue
        net, plen = parse_prefix(b.get("dst") or ["0.0.0.0", "0.0.0.0"])
        routes.append((net, plen, dev))
    return routes


def load_policy(text: str, vdom: Optional[str] = None) -> Policy:
    """Parse configuration text and build the model for one VDOM."""
    root = parse(text)
    vd = vdoms(root)
    if vdom is None:
        if len(vd) != 1:
            raise ObjectError(f"configuration has several VDOMs {sorted(vd)}; choose one")
        vdom = next(iter(vd))
    if vdom not in vd:
        raise ObjectError(f"VDOM {vdom!r} not found; available: {sorted(vd)}")
    return build_policy(vd[vdom], vdom)
