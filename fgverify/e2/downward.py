"""Fourth review, C4/M2/M3: regenerate the E2 policies (same seeds and parameters as e2-run)
and, for each, record pooled counts, the causes of pairwise downward-redundancy misses, a pairwise
variant that treats the implicit deny as a final rule, and the agreement denominator."""
import json, sys, time
from ..generator import GenParams, generate
from ..fortios import load_policy
from ..detect import pairwise, effective
from ..detect.common import DOWNWARD, TYPES
from .runner import metrics
from ..boxes import subtract_many, sets_overlap, is_subset, bbox


def union_minus(B, others):
    R = list(B)
    for o in others:
        if not R:
            break
        R = subtract_many(R, o)
    return R


def analyse(sizes, seeds, out_path, gen_kwargs=None):
    """Fourth review: regenerate the E2 policies and record pooled counts, the causes of the
    downward redundancies that pairwise detection misses, a pairwise variant that treats the
    implicit deny as a final deny-all rule, and the rules excluded from the exact-detector agreement."""
    SIZES, SEEDS = sizes, seeds
    with open(out_path, "w") as fo:

        for n in SIZES:
            for seed in SEEDS:
                t0 = time.time()
                g = generate(GenParams(n_rules=n, seed=seed, **(gen_kwargs or {})))
                P = load_policy(g.config)
                rules = P.rules
                idx = {r.policy_id: k for k, r in enumerate(rules)}
                pw = pairwise.detect(P)
                pw_rules = [r.to_dict() for r in pw.rules]
                mt = metrics(pw_rules, g.truth)
                eff = effective.detect(P)
                eff_rules = [r.to_dict() for r in eff.rules]
                me = metrics(eff_rules, g.truth)
                compared = sum(1 for r in eff_rules if r["status"] == "exact" and not r["type_undecided"]
                               and not r["downward_undecided"])
                n_opaque = sum(1 for r in eff_rules if r["status"] != "exact")
                n_undec = sum(1 for r in eff_rules if r["status"] == "exact" and (r["type_undecided"] or r["downward_undecided"]))
                # groups
                groups = {}
                for pid, tr in g.truth.items():
                    groups.setdefault(tr["group"], []).append(idx[pid])
                pwl = {r["policy_id"]: set(r["labels"]) for r in pw_rules}
                causes = {"implicit_deny_only": 0, "later_rules_and_implicit_deny": 0, "several_later_rules": 0, "other": 0}
                fn_by_gtype = {}
                for gid, ks in groups.items():
                    ks.sort()
                    for k in ks:
                        pid = rules[k].policy_id
                        if DOWNWARD not in g.truth[pid]["labels"] or DOWNWARD in pwl[pid]:
                            continue
                        earlier = [rules[j].inner for j in ks if j < k]
                        later = [rules[j].inner for j in ks if j > k]
                        E = union_minus(rules[k].inner, earlier)
                        rest = union_minus(E, later)
                        hit = any(sets_overlap(E, L) for L in later)
                        if not hit:
                            c = "implicit_deny_only"
                        elif rest:
                            c = "later_rules_and_implicit_deny"
                        elif not rest:
                            c = "several_later_rules"
                        else:
                            c = "other"
                        causes[c] += 1
                        gt = g.truth[pid]["type"] + "/" + rules[k].action
                        fn_by_gtype[gt] = fn_by_gtype.get(gt, 0) + 1
                # support of downward by group type and whether implicit deny is needed
                dsup = {}
                for pid, tr in g.truth.items():
                    if DOWNWARD in tr["labels"]:
                        key = tr["type"] + "/" + rules[idx[pid]].action
                        dsup[key] = dsup.get(key, 0) + 1
                multi = sum(1 for tr in g.truth.values() if len(tr["labels"]) > 1)
                # pairwise with the implicit deny as a final explicit rule (deny any any)
                tp = fp = fn = 0
                for k, r in enumerate(rules):
                    pid = r.policy_id
                    lab = set(pwl[pid])
                    if r.exact and DOWNWARD not in lab and r.action == "deny" and r.inner and \
                            not any(DOWNWARD in x for x in []):
                        covered = any(l in lab for l in ("shadowing", "upward_redundancy"))
                        if not covered:
                            blocked = any(rules[j].action != r.action and sets_overlap(r.inner, rules[j].outer)
                                          for j in range(k + 1, len(rules)))
                            if not blocked:
                                lab.add(DOWNWARD)
                    if pid in g.truth:
                        th = DOWNWARD in g.truth[pid]["labels"]
                        ph = DOWNWARD in lab
                        tp += th and ph; fp += ph and not th; fn += th and not ph
                rec = {"n": n, "seed": seed, "rules": len(rules), "truth_rules": len(g.truth),
                       "pw": {t: {k2: mt[t][k2] for k2 in ("tp", "fp", "fn")} for t in TYPES},
                       "eff": {t: {k2: me[t][k2] for k2 in ("tp", "fp", "fn")} for t in TYPES},
                       "compared": compared, "opaque": n_opaque, "undecided": n_undec,
                       "down_fn_causes": causes, "down_fn_by_group": fn_by_gtype, "down_support_by_group": dsup,
                       "multi_label_truth_rules": multi,
                       "pw_implicit_deny_downward": {"tp": tp, "fp": fp, "fn": fn},
                       "pw_time": pw.__dict__.get("time"), "secs": round(time.time() - t0, 2)}
                fo.write(json.dumps(rec) + "\n"); fo.flush()
                print(n, seed, rec["secs"], causes, flush=True)

    return out_path


def summarise(path):
    rows = [json.loads(l) for l in open(path)]
    T = ("shadowing", "upward_redundancy", "downward_redundancy", "generalisation", "correlation")
    pw = {t: {k: sum(r["pw"][t][k] for r in rows) for k in ("tp", "fp", "fn")} for t in T}
    out = {"runs": len(rows), "rules": sum(r["rules"] for r in rows),
           "compared": sum(r["compared"] for r in rows), "opaque": sum(r["opaque"] for r in rows),
           "undecided": sum(r["undecided"] for r in rows), "pairwise": pw,
           "multi_label_truth_rules": sum(r["multi_label_truth_rules"] for r in rows)}
    c = {}
    for r in rows:
        for k, v in r["down_fn_causes"].items():
            c[k] = c.get(k, 0) + v
    out["downward_fn_causes"] = c
    d = {}
    for r in rows:
        for k, v in r["down_support_by_group"].items():
            d[k] = d.get(k, 0) + v
    out["downward_support_by_group"] = dict(sorted(d.items(), key=lambda x: -x[1]))
    out["pairwise_with_implicit_deny_downward"] = {k: sum(r["pw_implicit_deny_downward"][k] for r in rows) for k in ("tp", "fp", "fn")}
    return out
