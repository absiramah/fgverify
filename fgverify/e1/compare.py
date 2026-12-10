"""Compare model decisions with device lookups and produce Table I (Section VI-A)."""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from typing import Dict, List

from ..model import DENY, Policy
from ..stats import clopper_pearson

FEATURE_ROWS = [  # (row label, feature key in the probe's 'features' field)
    ("IPv4 subnet objects", "subnet"),
    ("IPv4 range objects", "range"),
    ("Nested address groups", "nested-group"),
    ("TCP services, port ranges", "tcp"),
    ("UDP services, port ranges", "udp"),
    ("ICMP type/code", "icmp"),
    ("Service groups", "service-group"),
    ("Interfaces and zones", "zone"),
    ("Implicit deny", "implicit-deny"),
]


def load_answers(path: str, platform: str) -> Dict[int, str]:
    out: Dict[int, str] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec.get("platform") == platform and rec.get("policy_id") is not None:
                out[int(rec["probe_id"])] = str(rec["policy_id"])
    return out


def compare(policy: Policy, probes: List[Dict[str, str]], answers: Dict[int, str]) -> dict:
    actions = {r.policy_id: r.action for r in policy.rules}
    rows = []
    for p in probes:
        pid = int(p["probe_id"])
        if pid not in answers:
            continue
        dev_id = answers[pid]
        dev_dec = DENY if dev_id == "0" else actions.get(dev_id, "unknown-id")
        rows.append(dict(p, device_policy=dev_id, device_decision=dev_dec,
                         agree=dev_dec == p["model_decision"], id_agree=dev_id == p["model_policy"]))

    def summary(sel):
        n = len(sel)
        k = sum(r["agree"] for r in sel)
        lo, hi = clopper_pearson(k, n)
        return {"n": n, "agree": k, "rate": k / n if n else float("nan"), "ci95": [lo, hi],
                "id_agree": sum(r["id_agree"] for r in sel)}

    exact = [r for r in rows if r["deciding_exact"] == "True"]
    opaque = [r for r in rows if r["deciding_exact"] != "True"]
    per_feature = {}
    for label, key in FEATURE_ROWS:
        sel = [r for r in exact if key in r["features"].split(";")]
        per_feature[label] = summary(sel)
    per_feature["Interface-pair variations"] = summary([r for r in exact if r["kind"] == "ifpair"])
    per_feature["Disabled policies (skipped)"] = summary([r for r in exact if r["kind"] == "disabled"])
    # flows matched by two or more enabled rules: the device's choice among them tests the rule order
    per_feature["Order-sensitive (>= 2 matching rules)"] = summary(
        [r for r in exact if int(r.get("n_matching") or 0) >= 2])
    dis = [r for r in exact if not (r["agree"] and r["id_agree"])]
    se = summary(exact)
    kinds = defaultdict(int)
    for p in probes:
        kinds[p["kind"]] += 1
    return {"answered": len(rows), "missing": len(probes) - len(rows),
            "exact": se, "opaque": summary(opaque), "all": summary(rows),
            "per_feature": per_feature, "disagreements": dis, "rows": rows,
            "decision_disagreements": sum(not r["agree"] for r in exact),
            "id_disagreements": sum(not r["id_agree"] for r in exact),
            "probe_categories": dict(kinds),
            # designed probes (corners, edges, ...) are not a random sample; a binomial interval is
            # reported only for the random stratum, as a description of that sampling distribution
            "random_stratum": summary([r for r in exact if r["kind"] == "random"]),
            # acceptance criterion (Section V-A): every exactly modelled flow agrees, decision and policy ID
            "acceptance_met": (se["agree"] == se["n"] and se["id_agree"] == se["n"]) if exact else None}


def write_outputs(result: dict, prefix: str, platform: str) -> None:
    with open(f"{prefix}_{platform}_disagreements.csv", "w", newline="", encoding="utf-8") as fh:
        if result["disagreements"]:
            w = csv.DictWriter(fh, fieldnames=list(result["disagreements"][0].keys()) + ["cause"])
            w.writeheader()
            for r in result["disagreements"]:
                w.writerow(dict(r, cause=""))
    slim = {k: v for k, v in result.items() if k not in ("rows", "disagreements")}
    slim["n_disagreements"] = len(result["disagreements"])
    with open(f"{prefix}_{platform}_summary.json", "w", encoding="utf-8") as fh:
        json.dump(slim, fh, indent=2)


def table1_markdown(results: Dict[str, dict]) -> str:
    """Table V with one column per platform: 'agreed / probes' (counts first; no interval)."""
    plats = list(results)
    head = "| Feature exercised | Probes | " + " | ".join(f"{p} agreed / probes" for p in plats) + " |"
    lines = [head, "|" + "---|" * (2 + len(plats))]

    def cell(s):
        if not s["n"]:
            return "n/a"
        return f"{s['agree']} / {s['n']}"
    first = results[plats[0]]
    for label in list(first["per_feature"]):
        lines.append(f"| {label} | {first['per_feature'][label]['n']} | "
                     + " | ".join(cell(results[p]["per_feature"][label]) for p in plats) + " |")
    for key, label in (("exact", "Exactly modelled, total"), ("opaque", "Opaque (excluded)"), ("all", "All probes")):
        lines.append(f"| **{label}** | {first[key]['n']} | " + " | ".join(cell(results[p][key]) for p in plats) + " |")

    def idcell(s):
        if not s["n"]:
            return "n/a"
        return f"{s['id_agree']} / {s['n']}"
    lines.append(f"| Policy ID agreement (exact) | {first['exact']['n']} | " + " | ".join(idcell(results[p]["exact"]) for p in plats) + " |")

    def rcell(s):
        if not s or not s["n"]:
            return "n/a"
        return f"{s['agree']} / {s['n']} ({100 * s['rate']:.2f}% [{100 * s['ci95'][0]:.2f}, {100 * s['ci95'][1]:.2f}])"
    lines.append(f"| Random stratum, decision (95% Clopper-Pearson) | {(first.get('random_stratum') or {}).get('n', 0)} | "
                 + " | ".join(rcell(results[p].get("random_stratum")) for p in plats) + " |")
    lines.append("| Disagreements (decision / ID) | – | " + " | ".join(
        f"{results[p].get('decision_disagreements', 'n/a')} / {results[p].get('id_disagreements', 'n/a')}" for p in plats) + " |")
    return "\n".join(lines)
