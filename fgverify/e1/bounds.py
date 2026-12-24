"""Check every device answer against the model's inner and outer bounds (Proposition 1).

For a flow f answered with rule r, the bounds allow r if f is in B_r+ (or B_r-) and no earlier
rule i has f in B_i-; they allow policy 0 if no inner set contains f.  Before the check, the
model rebuilt from the configuration must reproduce every recorded model prediction of the
probe file, so that the check concerns the same model that produced the probes.
"""
from __future__ import annotations

import csv
import ipaddress
from collections import Counter
from typing import Dict, List

from ..boxes import boxset_contains_point
from ..model import PROTO_ICMP, Policy, service_code


def flow_of(policy: Policy, p: Dict[str, str]):
    proto = int(p["protocol"])
    if proto in (6, 17, 132):
        q = int(p["dport"])
    elif proto == PROTO_ICMP:
        q = 256 * int(p["icmptype"]) + int(p["icmpcode"])
    else:
        q = 0
    return (policy.iface_index(p["srcintf"]), policy.iface_index(p["dstintf"]),
            int(ipaddress.ip_address(p["src"])), int(ipaddress.ip_address(p["dst"])), service_code(proto, q))


def check(policy: Policy, probes: List[Dict[str, str]], answers: Dict[int, str]) -> dict:
    mismatched_predictions = 0
    counts: Counter = Counter()
    outside = []
    for p in probes:
        f = flow_of(policy, p)
        d, pid, _ = policy.decide(f)
        if (pid or "0") != p["model_policy"] or d != p["model_decision"]:
            mismatched_predictions += 1
        k = int(p["probe_id"])
        if k not in answers:
            counts["missing"] += 1
            continue
        dev = answers[k]
        first = next((r for r in policy.rules if boxset_contains_point(r.inner, f)), None)
        lim = first.seq if first else len(policy.rules)
        allowed = {r.policy_id for r in policy.rules if r.seq <= lim and
                   (boxset_contains_point(r.outer, f) or boxset_contains_point(r.inner, f))}
        if first is None:
            allowed.add("0")
        group = "exact" if p["deciding_exact"] == "True" else "opaque"
        ok = dev in allowed
        counts[f"{group}_{'within' if ok else 'outside'}"] += 1
        if not ok:
            outside.append(dict(probe_id=k, group=group, srcintf=p["srcintf"], dstintf=p["dstintf"],
                                src=p["src"], dst=p["dst"], protocol=p["protocol"], dport=p["dport"],
                                model_policy=p["model_policy"], device_policy=dev,
                                allowed=" ".join(sorted(allowed))))
    return {"mismatched_predictions": mismatched_predictions, "counts": dict(counts), "outside": outside}


def write_outside(rows, path: str) -> None:
    cols = ["probe_id", "group", "srcintf", "dstintf", "src", "dst", "protocol", "dport",
            "model_policy", "device_policy", "allowed"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
