"""The formal policy model of the paper (Section III).

A flow is a point ``(i, e, s, d, v)`` of the flow space F = I x I x A x A x V:

* ``i``, ``e`` -- indices of the ingress and egress interfaces of the VDOM,
* ``s``, ``d`` -- IPv4 addresses as integers in [0, 2^32 - 1],
* ``v``       -- service code ``65536 * protocol + q``, where ``q`` is the
  destination port (TCP/UDP/SCTP) or ``256 * icmp_type + icmp_code`` (ICMP).

Each rule ``r_k`` has a match set ``B_k`` (a union of boxes).  Exactly modelled
rules have ``inner == outer == B_k``.  Opaque rules carry an inner set (flows
matched for certain) and an outer set (flows that may be matched), with
``inner <= true match set <= outer`` (Proposition 1).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .boxes import Box, bbox, boxset_contains_point

ADDR_MAX = 2 ** 32 - 1
SERVICE_MAX = 2 ** 24 - 1
ACCEPT = "accept"
DENY = "deny"
PROTO_ICMP, PROTO_TCP, PROTO_UDP, PROTO_SCTP = 1, 6, 17, 132


def service_code(proto: int, q: int) -> int:
    return proto * 65536 + q


def decode_service(v: int) -> Tuple[int, int]:
    return v // 65536, v % 65536


@dataclass
class Rule:
    """One enabled IPv4 firewall policy in list order."""

    policy_id: str                    # FortiOS policy ID (edit <id>)
    seq: int                          # 0-based position in the evaluated list
    action: str                       # 'accept' or 'deny'
    inner: List[Box]                  # flows matched for certain (disjoint boxes)
    outer: List[Box]                  # flows that may be matched (disjoint boxes)
    opaque_reasons: List[str] = field(default_factory=list)
    features: List[str] = field(default_factory=list)   # e.g. 'subnet', 'range', 'nested-group', 'tcp'
    name: str = ""

    @property
    def exact(self) -> bool:
        return not self.opaque_reasons

    @property
    def boxes(self) -> List[Box]:
        """Match set B_k of an exact rule."""
        if not self.exact:
            raise ValueError(f"rule {self.policy_id} is opaque; use inner/outer")
        return self.inner

    def bbox_outer(self) -> Optional[Box]:
        return bbox(self.outer)


@dataclass
class Policy:
    """Enabled rules of one VDOM in configuration order, plus context."""

    rules: List[Rule]
    interfaces: List[str]                       # index -> interface name
    universe: Box                               # analysis universe (full space unless reduced)
    disabled: List[str] = field(default_factory=list)       # IDs of disabled policies (skipped)
    skipped_ipv6: List[str] = field(default_factory=list)   # IDs of IPv6-only policies (out of scope)
    routes: List[Tuple[int, int, str]] = field(default_factory=list)  # (network, prefixlen, interface)
    disabled_rules: List["Rule"] = field(default_factory=list)  # match sets of disabled policies (E1 probes)
    vip_region: List[Box] = field(default_factory=list)  # flows to VIP external addresses (left undecided)
    vdom: str = "root"

    def by_id(self) -> Dict[str, Rule]:
        return {r.policy_id: r for r in self.rules}

    def iface_index(self, name: str) -> int:
        return self.interfaces.index(name)

    # ----------------------------------------------------------- semantics (eq. 3)
    def decide(self, flow: Sequence[int], skip: Optional[int] = None) -> Tuple[str, Optional[str], bool]:
        """Return (decision, matched policy ID or None for implicit deny, certain).

        ``certain`` is False when an opaque rule may match the flow before the
        first certain match, so the model cannot predict the device.
        ``skip`` removes the rule with that ``seq`` (used for downward redundancy).
        """
        certain = True
        for r in self.rules:
            if skip is not None and r.seq == skip:
                continue
            if boxset_contains_point(r.inner, flow):
                return r.action, r.policy_id, certain
            if not r.exact and boxset_contains_point(r.outer, flow):
                certain = False
        return DENY, None, certain

    def route(self, dst: int) -> Optional[str]:
        """Longest-prefix match on the static/connected routes (egress interface)."""
        best = None
        for net, plen, ifname in self.routes:
            mask = (ADDR_MAX << (32 - plen)) & ADDR_MAX if plen else 0
            if dst & mask == net & mask and (best is None or plen > best[0]):
                best = (plen, ifname)
        return best[1] if best else None


def full_universe(n_interfaces: int) -> Box:
    return ((0, n_interfaces - 1), (0, n_interfaces - 1), (0, ADDR_MAX), (0, ADDR_MAX), (0, SERVICE_MAX))
