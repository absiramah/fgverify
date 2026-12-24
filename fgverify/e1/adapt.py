"""Adapt a designed (hand-written) FortiOS configuration into a CLI script for the lab unit.

Used for the second and third E1 policies (an enterprise-style and a small-company
policy designed by the authors).  The script keeps the policy's objects, zones,
VLANs and rules and changes only what the lab unit needs:

* the design's internal parent interface (default ``lan``) becomes the lab port
  (default ``lan1``), which takes the design's address for that interface;
* the WAN interface, admin accounts, DHCP, DNS/NTP and global settings are left
  out, so management access to the unit is not touched;
* every identity group (LDAP, FSSO) becomes a firewall group with one local lab
  user, because the lab has no directory server.  Rules that name a group stay
  identity rules, which the model treats as opaque either way;
* a rule with no ``set action`` gets ``set action deny`` (FortiOS's default),
  so that the meaning does not depend on the state of an existing rule;
* every comment line ('#') is removed (the Scripts runner rejects them);
* the rules listed in ``drop_policies`` are deleted first.

Nothing else is changed: the rule order, objects and services are the design's.
"""
from __future__ import annotations

import re
import secrets
from typing import Iterable, List, Sequence

SKIP_SECTIONS = {
    "config system global", "config system settings", "config system admin",
    "config system dns", "config system ntp", "config system dhcp server",
    "config user ldap", "config user fsso", "config user adgrp", "config user group",
}
IFACE_KEYS = ("set srcintf", "set dstintf", "set interface", "set extintf", "set device")


def _sections(lines: List[str]):
    """Yield (header, body_lines) for each top-level 'config ... end' block."""
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("config "):
            depth, j = 0, i
            while j < len(lines):
                s = lines[j].strip()
                if s.startswith("config "):
                    depth += 1
                elif s == "end":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            yield ln.strip(), lines[i:j + 1]
            i = j + 1
        else:
            i += 1


def _edits(body: List[str]):
    """Split a section body into (name, lines) per top-level edit."""
    out, cur, name = [], None, None
    for ln in body[1:-1]:
        m = re.match(r'^    edit "?([^"]*)"?\s*$', ln)
        if m:
            cur, name = [ln], m.group(1)
            continue
        if cur is not None:
            cur.append(ln)
            if ln == "    next":
                out.append((name, cur))
                cur = None
    return out


def _swap_iface(line: str, old: str, new: str) -> str:
    s = line.strip()
    if any(s.startswith(k + " ") for k in IFACE_KEYS):
        return re.sub(rf'"{re.escape(old)}"', f'"{new}"', line)
    return line


def adapt(text: str, parent: str = "lan", lab_port: str = "lan1",
          drop_policies: Iterable[int] = (), keep_wan: str = "wan") -> str:
    lines = [ln.rstrip("\r\n") for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    secs = list(_sections(lines))
    groups = []
    for hdr, body in secs:
        if hdr == "config user group":
            groups = [n for n, _ in _edits(body)]
    out: List[str] = []
    a = out.append
    drop = sorted(set(drop_policies))
    if drop:
        a("config firewall policy")
        for pid in drop:
            a(f"    delete {pid}")
        a("end")
    if groups:
        a("config user local")
        a('    edit "fgv-lab-user"')
        a("        set type password")
        a(f"        set passwd {secrets.token_urlsafe(18)}")
        a("    next")
        a("end")
    for hdr, body in secs:
        if hdr in SKIP_SECTIONS:
            continue
        if hdr == "config system interface":
            a(hdr)
            for name, ed in _edits(body):
                if name == keep_wan:
                    continue
                if name == parent:
                    a(f'    edit "{lab_port}"')
                    for ln in ed[1:]:
                        s = ln.strip()
                        if s.startswith(("set ip ", "set allowaccess", "set alias", "set role")):
                            if s.startswith("set allowaccess"):
                                ln = ln.replace(" fabric", "")
                            a(ln)
                        elif s == "next":
                            a(ln)
                    continue
                for ln in ed:
                    a(_swap_iface(ln, parent, lab_port))
            a("end")
            continue
        if hdr == "config firewall schedule recurring":
            a(hdr)
            for name, ed in _edits(body):
                if name != "always":
                    out.extend(ed)
            a("end")
            continue
        if hdr == "config firewall policy":
            a(hdr)
            for name, ed in _edits(body):
                ed = [_swap_iface(ln, parent, lab_port) for ln in ed]
                if not any(ln.strip().startswith("set action ") for ln in ed):
                    ed.insert(len(ed) - 1, "        set action deny")
                out.extend(ed)
            a("end")
            continue
        for ln in body:
            a(_swap_iface(ln, parent, lab_port))
    if groups:
        a("config user group")
        for g in groups:
            a(f'    edit "{g}"')
            a('        set member "fgv-lab-user"')
            a("    next")
        a("end")
        # groups are referenced by policies, so they must exist before the policy section
        pol = next(i for i, ln in enumerate(out) if ln == "config firewall policy" and i > 0)
        grp_start = len(out) - (len(groups) * 3 + 2)
        block = out[grp_start:]
        out = out[:grp_start]
        out[pol:pol] = block
    return "\n".join(out) + "\n"


def parse_ids(spec: Sequence[str]) -> List[int]:
    ids: List[int] = []
    for tok in spec:
        for part in tok.split(","):
            if "-" in part:
                lo, hi = part.split("-")
                ids.extend(range(int(lo), int(hi) + 1))
            elif part:
                ids.append(int(part))
    return ids
