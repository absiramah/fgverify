"""Anonymise a FortiOS configuration before analysis (production policy, Section V-B).

* IPv4 addresses are remapped with a keyed, *prefix-preserving* permutation:
  two addresses that share their first p bits still share their first p bits
  after mapping, so subnets, ranges and containment survive (the analysis
  results are unchanged).  Bit i of the output is bit i of the input XOR a
  pseudo-random bit computed by HMAC-SHA256 from the key and the first i input
  bits (the construction behind Crypto-PAn, with HMAC as the PRF).
* A prefix-preserving map keeps CIDR blocks as CIDR blocks but does not keep
  arbitrary ranges contiguous, so every ``type iprange`` address is first
  rewritten as an address group of the CIDR blocks that make up the range
  (same name, same set of addresses).  Analysis results are therefore unchanged.
* Netmasks (contiguous ones) and 0.0.0.0 / 255.255.255.255 are left as they are.
* Object names, policy names, comments, descriptions, FQDNs and secrets are replaced.

Keep the key secret and outside the repository; without it the mapping cannot
be inverted, with it the same key gives the same mapping on every run.
"""
from __future__ import annotations

import hashlib
import hmac
import re

_IP = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_DROP = re.compile(r'^(\s*set (comments|comment|description|fqdn|passwd|password|psksecret|'
                   r'private-key|certificate|secret|key|alias|uuid)\s).*$', re.M)
_NAME_CTX = re.compile(r'"([^"]+)"')


def _is_mask(x: int) -> bool:
    inv = (~x) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


class PrefixPreserving:
    def __init__(self, key: bytes):
        self.key = key
        self._cache = {}

    def map_int(self, x: int) -> int:
        if x in self._cache:
            return self._cache[x]
        out = 0
        for i in range(32):
            prefix = (x >> (32 - i)) if i else 0
            msg = i.to_bytes(1, "big") + prefix.to_bytes(4, "big")
            bit = hmac.new(self.key, msg, hashlib.sha256).digest()[0] & 1
            inb = (x >> (31 - i)) & 1
            out = (out << 1) | (inb ^ bit)
        self._cache[x] = out
        return out


def ranges_to_groups(text: str) -> str:
    """Rewrite iprange address objects as groups of CIDR subnet objects."""
    import ipaddress

    out, block, in_addr, depth = [], [], False, 0
    extra_groups = []

    def flush_block(lines):
        body = "\n".join(lines)
        if "set type iprange" not in body:
            return lines
        name = re.search(r'edit\s+"?([^"\n]+)"?', lines[0]).group(1)
        st = re.search(r"set start-ip (\S+)", body)
        en = re.search(r"set end-ip (\S+)", body)
        if not (st and en):
            return lines
        nets = list(ipaddress.summarize_address_range(ipaddress.IPv4Address(st.group(1)), ipaddress.IPv4Address(en.group(1))))
        new, members = [], []
        for i, n in enumerate(nets):
            mname = f"{name}--r{i}"
            members.append(f'"{mname}"')
            new += [f'    edit "{mname}"', f"        set subnet {n.network_address} {n.netmask}", "    next"]
        extra_groups.append(f'    edit "{name}"\n        set member {" ".join(members)}\n    next')
        return new

    for line in text.splitlines():
        s = line.strip()
        if s == "config firewall address":
            in_addr, depth = True, 0
            out.append(line)
            continue
        if in_addr:
            if s.startswith("edit") and depth == 0:
                block = [line]; depth = 1
                continue
            if depth >= 1:
                block.append(line)
                if s.startswith("config "):
                    depth += 1
                elif s == "end" and depth > 1:
                    depth -= 1
                elif s == "next" and depth == 1:
                    out.extend(flush_block(block)); block = []; depth = 0
                continue
            if s == "end":
                out.append(line)
                if extra_groups:
                    out.append("config firewall addrgrp")
                    out.extend(extra_groups)
                    out.append("end")
                    extra_groups.clear()
                in_addr = False
                continue
        out.append(line)
    return "\n".join(out) + "\n"


def anonymise(text: str, key: bytes, keep_names=("all", "none", "always", "any", "root", "ALL", "ALL_TCP",
                                                  "ALL_UDP", "ALL_ICMP")) -> str:
    pp = PrefixPreserving(key)
    text = ranges_to_groups(text)

    def ip_sub(m):
        parts = [int(g) for g in m.groups()]
        if any(p > 255 for p in parts):
            return m.group(0)
        x = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        if x in (0, 0xFFFFFFFF) or _is_mask(x):
            return m.group(0)
        y = pp.map_int(x)
        return ".".join(str((y >> s) & 255) for s in (24, 16, 8, 0))

    text = _DROP.sub(lambda m: m.group(1) + '"redacted"', text)
    text = _IP.sub(ip_sub, text)

    names = {}

    def nm(m):
        s = m.group(1)
        if s in keep_names or _IP.fullmatch(s) or re.fullmatch(r"[\d.\-:/ ]+", s):
            return m.group(0)
        if s not in names:
            names[s] = "obj-" + hmac.new(key, s.encode(), hashlib.sha256).hexdigest()[:10]
        return f'"{names[s]}"'
    # interface names keep their meaning for routing but are still renamed consistently
    text = _NAME_CTX.sub(nm, text)
    return text
