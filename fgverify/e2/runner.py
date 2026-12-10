"""E2: exact (effective regions) vs pairwise vs atomic predicates (Sections V-B, VI-B).

For every size and seed the runner generates a policy, writes its FortiOS
configuration and reference labels, parses the configuration back, and runs
each detector in a fresh child process so that time and peak memory are
measured in isolation.  Everything a later table or figure needs is written to
CSV/JSON in the output folder.
"""
from __future__ import annotations

import csv
import json
import math
import multiprocessing as mp
import os
try:
    import resource          # Linux/macOS
except ImportError:          # Windows
    resource = None
import sys
import time
from dataclasses import asdict
from typing import Dict, List, Optional, Sequence

from ..detect import DETECTORS
from ..detect import enumerate as enum_oracle
from ..detect.common import DOWNWARD, SHADOWING, TYPES, UPWARD
from ..fortios import load_policy
from ..generator import GenParams, generate, generate_reduced
from ..stats import bootstrap_mean_ci, rank_biserial, wilcoxon_exact

DEFAULT_SIZES = (50, 100, 250, 500, 1000, 2500, 5000)
DEFAULT_SEEDS = tuple(range(42, 72))      # 30 seeds


def _peak_rss_mb() -> float:
    if resource is None:        # Windows: peak working set of this process
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        c = PMC(); c.cb = ctypes.sizeof(PMC)
        h = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.psapi.GetProcessMemoryInfo(h, ctypes.byref(c), c.cb)
        return c.PeakWorkingSetSize / (1024 * 1024)
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r / (1024 * 1024) if sys.platform == "darwin" else r / 1024


def _child(method: str, config_path: str, limit: int, q) -> None:
    try:
        with open(config_path, encoding="utf-8") as fh:
            policy = load_policy(fh.read())
        base = _peak_rss_mb()
        t0 = time.perf_counter()
        res = DETECTORS[method](policy, limit=limit)
        dt = time.perf_counter() - t0
        q.put({"ok": True, "time_s": dt, "peak_rss_mb": _peak_rss_mb(), "rss_before_mb": base,
               "peak_boxes": res.peak_boxes, "failed": res.failed, "phases": res.phases, "stats": res.stats,
               "rules": [r.to_dict() for r in res.rules]})
    except Exception as exc:  # report, do not hide
        q.put({"ok": False, "error": repr(exc)})


def _child_mem(method: str, config_path: str, limit: int, q) -> None:
    """Memory pass: peak of the allocations made by the detection itself (tracemalloc),
    measured after parsing, in a run that is not timed (tracing slows Python down)."""
    import gc
    import tracemalloc
    try:
        with open(config_path, encoding="utf-8") as fh:
            policy = load_policy(fh.read())
        gc.collect()
        tracemalloc.start()
        res = DETECTORS[method](policy, limit=limit)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        q.put({"ok": True, "mem_peak_mb": peak / (1024 * 1024), "failed": res.failed,
               "labels": sorted((r.policy_id, tuple(r.labels)) for r in res.rules)})
    except Exception as exc:
        q.put({"ok": False, "error": repr(exc)})


def run_memory(out_dir: str, sizes: Sequence[int] = DEFAULT_SIZES, seeds: Sequence[int] = DEFAULT_SEEDS,
               methods: Sequence[str] = ("effective", "pairwise", "atomic"), limit: int = 100_000,
               ap_limit: int = 2_000_000, timeout_s: float = 3600) -> str:
    """Second pass over the policies an e2-run saved: traced peak memory of each detection.
    Writes e2_memory.csv afresh (never appends)."""
    path = os.path.join(out_dir, "e2_memory.csv")
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["n_rules", "seed", "method", "ok", "error", "mem_peak_mb"])
        w.writeheader()
        for n in sizes:
            for seed in seeds:
                conf = os.path.join(out_dir, f"policy_n{n}_s{seed}.conf")
                if not os.path.exists(conf):
                    continue
                for m in methods:
                    lim = ap_limit if m == "atomic" else limit
                    ctx = mp.get_context("spawn")
                    q = ctx.Queue()
                    pr = ctx.Process(target=_child_mem, args=(m, conf, lim, q))
                    pr.start()
                    try:
                        r = q.get(timeout=timeout_s)
                    except Exception:
                        pr.kill(); pr.join()
                        r = {"ok": False, "error": f"timeout after {timeout_s}s"}
                    else:
                        pr.join()
                    w.writerow({"n_rules": n, "seed": seed, "method": m, "ok": r.get("ok"),
                                "error": r.get("error", "") or (r.get("failed") or ""),
                                "mem_peak_mb": r.get("mem_peak_mb")})
                    fh.flush()
                    print(f"memory n={n} seed={seed} {m}: {r.get('mem_peak_mb')}", flush=True)
    return path


def run_detector(method: str, config_path: str, limit: int, timeout_s: float) -> dict:
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    p = ctx.Process(target=_child, args=(method, config_path, limit, q))
    p.start()
    try:
        out = q.get(timeout=timeout_s)
    except Exception:
        p.kill()
        p.join()
        return {"ok": False, "error": f"timeout after {timeout_s}s"}
    p.join()
    return out


def metrics(pred_rules: List[dict], truth: Dict[str, dict]) -> Dict[str, dict]:
    pred = {r["policy_id"]: set(r["labels"]) for r in pred_rules}
    out = {}
    tot = {"tp": 0, "fp": 0, "fn": 0}
    for t in TYPES:
        tp = fp = fn = 0
        for pid, tr in truth.items():
            p_has = t in pred.get(pid, set())
            t_has = t in tr["labels"]
            tp += p_has and t_has
            fp += p_has and not t_has
            fn += t_has and not p_has
        out[t] = {"tp": tp, "fp": fp, "fn": fn,
                  "precision": tp / (tp + fp) if tp + fp else float("nan"),
                  "recall": tp / (tp + fn) if tp + fn else float("nan")}
        for k in tot:
            tot[k] += out[t][k]
    ps = [out[t]["precision"] for t in TYPES if out[t]["tp"] + out[t]["fp"]]
    rs = [out[t]["recall"] for t in TYPES if out[t]["tp"] + out[t]["fn"]]
    out["macro"] = {"precision": sum(ps) / len(ps) if ps else float("nan"),
                    "recall": sum(rs) / len(rs) if rs else float("nan")}
    out["all"] = dict(tot, precision=tot["tp"] / (tot["tp"] + tot["fp"]) if tot["tp"] + tot["fp"] else float("nan"),
                      recall=tot["tp"] / (tot["tp"] + tot["fn"]) if tot["tp"] + tot["fn"] else float("nan"))
    return out


def collective_missed(eff_rules: List[dict], pair_rules: List[dict], only: Optional[set] = None) -> int:
    pair = {r["policy_id"]: set(r["labels"]) for r in pair_rules}
    n = 0
    for r in eff_rules:
        if only is not None and r["policy_id"] not in only:
            continue
        if r.get("covered") and r.get("collective") and not (pair.get(r["policy_id"], set()) & {SHADOWING, UPWARD}):
            n += 1
    return n


def agreement(a: List[dict], b: List[dict]) -> Dict[str, int]:
    """Agreement of labels on rules both detectors decided (exact status, no undecided flags)."""
    bm = {r["policy_id"]: r for r in b}
    both = agree = 0
    for r in a:
        s = bm.get(r["policy_id"])
        if s is None or r["status"] != "exact" or s["status"] != "exact":
            continue
        if r["type_undecided"] or s["type_undecided"] or r["downward_undecided"] or s["downward_undecided"]:
            continue
        both += 1
        agree += sorted(r["labels"]) == sorted(s["labels"])
    return {"compared": both, "agree": agree}


def _median(xs):
    xs = sorted(xs)
    m = len(xs)
    return xs[m // 2] if m % 2 else (xs[m // 2 - 1] + xs[m // 2]) / 2


def _repeat(method: str, config_path: str, limit: int, timeout_s: float, repeats: int) -> dict:
    """Repeat a detector run; median time (and partition time), maximum peak memory."""
    first = run_detector(method, config_path, limit, timeout_s)
    if not first.get("ok") or first.get("failed") or repeats == 1:
        first["repeats"] = 1
        if first.get("ok") and first.get("time_s") is not None:
            first["time_rep_min"] = first["time_rep_max"] = first["time_s"]
        return first
    times = [first["time_s"]]
    parts = [(first.get("phases") or {}).get("partition_s", 0.0)]
    rss = [first.get("peak_rss_mb") or 0.0]
    base_rss = [first.get("rss_before_mb") or 0.0]
    labels0 = sorted((x["policy_id"], tuple(x["labels"])) for x in first["rules"])
    for _ in range(repeats - 1):
        r = run_detector(method, config_path, limit, timeout_s)
        if not r.get("ok") or r.get("failed"):
            first["error"] = "repetition failed: " + str(r.get("error") or r.get("failed"))
            break
        if sorted((x["policy_id"], tuple(x["labels"])) for x in r["rules"]) != labels0:
            first["error"] = "labels changed across repetitions"
        times.append(r["time_s"]); parts.append((r.get("phases") or {}).get("partition_s", 0.0))
        rss.append(r.get("peak_rss_mb") or 0.0); base_rss.append(r.get("rss_before_mb") or 0.0)
    first.update({"repeats": len(times), "time_s": _median(times), "time_rep_min": min(times),
                  "time_rep_max": max(times), "peak_rss_mb": max(rss),
                  "rss_before_mb": base_rss[rss.index(max(rss))]})
    first.setdefault("phases", {})
    if first["phases"].get("partition_s") is not None:
        first["phases"]["partition_s"] = _median(parts)
    return first


def run_grid(out_dir: str, sizes: Sequence[int] = DEFAULT_SIZES, seeds: Sequence[int] = DEFAULT_SEEDS,
             methods: Sequence[str] = ("effective", "pairwise", "atomic"), limit: int = 100_000,
             ap_limit: int = 2_000_000, timeout_s: float = 3600, gen_kwargs: Optional[dict] = None,
             repeats: int = 5) -> str:
    """Run every (size, seed, method) ``repeats`` times, each in a fresh process.
    Labels come from the first repetition (the detectors are deterministic; a change of labels
    across repetitions is recorded as an error); times are the median over repetitions and the
    peak memory the maximum."""
    os.makedirs(out_dir, exist_ok=True)
    runs_csv = os.path.join(out_dir, "e2_runs.csv")
    fields = ["n_rules", "seed", "method", "ok", "error", "failed", "repeats", "time_s", "time_rep_min", "time_rep_max",
              "prep_s", "detect_s", "peak_rss_mb",
              "rss_before_mb", "peak_boxes", "atoms", "unresolved", "precision_all", "recall_all",
              "precision_macro", "recall_macro"] + \
             [f"{m}_{t}" for t in TYPES for m in ("P", "R", "TP", "FP", "FN")]
    new_file = not os.path.exists(runs_csv)
    with open(runs_csv, "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        if new_file:
            w.writeheader()
        for n in sizes:
            for seed in seeds:
                gp = GenParams(n_rules=n, seed=seed, **(gen_kwargs or {}))
                g = generate(gp)
                base = os.path.join(out_dir, f"policy_n{n}_s{seed}")
                with open(base + ".conf", "w", encoding="utf-8") as f2:
                    f2.write(g.config)
                with open(base + "_truth.json", "w", encoding="utf-8") as f2:
                    json.dump({"params": asdict(gp), "truth": g.truth, "gen_stats": g.stats}, f2, indent=1)
                results = {}
                for m in methods:
                    lim = ap_limit if m == "atomic" else limit
                    r = _repeat(m, base + ".conf", lim, timeout_s, max(1, repeats))
                    results[m] = r
                    row = {"n_rules": n, "seed": seed, "method": m, "ok": r.get("ok"), "error": r.get("error", ""),
                           "failed": r.get("failed") or "", "repeats": r.get("repeats"), "time_s": r.get("time_s"),
                           "time_rep_min": r.get("time_rep_min"), "time_rep_max": r.get("time_rep_max"), "peak_rss_mb": r.get("peak_rss_mb"),
                           "peak_boxes": r.get("peak_boxes"), "rss_before_mb": r.get("rss_before_mb"),
                           "prep_s": (r.get("phases") or {}).get("partition_s", 0.0) if r.get("ok") else "",
                           "atoms": (r.get("stats") or {}).get("atoms", "")}
                    if r.get("ok") and r.get("time_s") is not None:
                        row["detect_s"] = r["time_s"] - (row["prep_s"] or 0.0)
                    if r.get("ok") and not r.get("failed"):
                        row["unresolved"] = sum(x["status"] == "unresolved" for x in r["rules"])
                        mt = metrics(r["rules"], g.truth)
                        row["precision_all"], row["recall_all"] = mt["all"]["precision"], mt["all"]["recall"]
                        row["precision_macro"], row["recall_macro"] = mt["macro"]["precision"], mt["macro"]["recall"]
                        for t in TYPES:
                            row[f"P_{t}"], row[f"R_{t}"] = mt[t]["precision"], mt[t]["recall"]
                            row[f"TP_{t}"], row[f"FP_{t}"], row[f"FN_{t}"] = mt[t]["tp"], mt[t]["fp"], mt[t]["fn"]
                        with open(f"{base}_{m}_labels.json", "w", encoding="utf-8") as f2:
                            json.dump(r["rules"], f2)
                    w.writerow(row)
                    fh.flush()
                # cross-detector quantities
                extra = {"n_rules": n, "seed": seed}
                if all(results.get(m, {}).get("ok") for m in ("effective", "pairwise")):
                    e, p = results["effective"]["rules"], results["pairwise"]["rules"]
                    extra["collective_missed_all"] = collective_missed(e, p)
                    extra["collective_all"] = sum(1 for r in e if r.get("covered") and r.get("collective"))
                    extra["collective_missed_injected"] = collective_missed(e, p, set(g.truth))
                if all(results.get(m, {}).get("ok") and not results[m].get("failed") for m in ("effective", "atomic")):
                    extra.update({f"eff_vs_atomic_{k}": v for k, v in agreement(results["effective"]["rules"], results["atomic"]["rules"]).items()})
                with open(os.path.join(out_dir, "e2_cross.jsonl"), "a", encoding="utf-8") as f2:
                    f2.write(json.dumps(extra) + "\n")
                print(f"n={n} seed={seed} done", flush=True)
    return runs_csv


def enum_check(n_policies: int = 500, n_rules: int = 8, seed0: int = 1000, save_dir: Optional[str] = None) -> dict:
    """Both exact detectors vs exhaustive enumeration on reduced universes (must be 100%).
    With save_dir, every reduced-domain policy is written as JSON with its enumerated labels."""
    from ..detect import atomic, effective

    total = agree_e = agree_a = 0
    bad = []
    for i in range(n_policies):
        P = generate_reduced(seed0 + i, n_rules=n_rules)
        o = enum_oracle.detect(P).labels()
        e = effective.detect(P).labels()
        a = atomic.detect(P).labels()
        if save_dir:
            os.makedirs(save_dir, exist_ok=True)
            with open(os.path.join(save_dir, f"reduced_s{seed0 + i}.json"), "w", encoding="utf-8") as fh:
                json.dump({"seed": seed0 + i, "universe": [list(iv) for iv in P.universe],
                           "rules": [{"policy_id": r.policy_id, "action": r.action,
                                      "inner": [[list(iv) for iv in bx] for bx in r.inner],
                                      "outer": [[list(iv) for iv in bx] for bx in r.outer]} for r in P.rules],
                           "labels": {k: sorted(v) for k, v in o.items()}}, fh)
        for pid in o:
            total += 1
            agree_e += o[pid] == e[pid]
            agree_a += o[pid] == a[pid]
            if o[pid] != e[pid] or o[pid] != a[pid]:
                bad.append({"seed": seed0 + i, "rule": pid, "oracle": o[pid], "effective": e[pid], "atomic": a[pid]})
    return {"policies": n_policies, "rules": total, "effective_agree": agree_e, "atomic_agree": agree_a,
            "effective_rate": agree_e / total, "atomic_rate": agree_a / total, "mismatches": bad[:50]}


def summarise(out_dir: str) -> dict:
    """Aggregate e2_runs.csv into per-size statistics and paired comparisons."""
    rows = list(csv.DictReader(open(os.path.join(out_dir, "e2_runs.csv"), encoding="utf-8")))
    def f(x):
        try:
            return float(x)
        except (TypeError, ValueError):
            return float("nan")
    out: Dict[str, dict] = {}
    sizes = sorted({int(r["n_rules"]) for r in rows})
    for m in sorted({r["method"] for r in rows}):
        out[m] = {}
        for n in sizes:
            sel = [r for r in rows if r["method"] == m and int(r["n_rules"]) == n and r["ok"] == "True" and not r["failed"]]
            ts = sorted(f(r["time_s"]) for r in sel)
            out[m][n] = {"runs": len(sel), "time_median": ts[len(ts) // 2] if ts else float("nan"),
                         "time_min": ts[0] if ts else float("nan"), "time_max": ts[-1] if ts else float("nan"),
                         "rss_max": max((f(r["peak_rss_mb"]) for r in sel), default=float("nan")),
                         "recall_mean": _mean([f(r["recall_all"]) for r in sel]),
                         "precision_mean": _mean([f(r["precision_all"]) for r in sel]),
                         "failed_runs": sum(1 for r in rows if r["method"] == m and int(r["n_rules"]) == n and (r["failed"] or r["ok"] != "True"))}
    # paired recall difference (effective - pairwise), per seed, pooled over sizes by seed means
    paired = {}
    for n in sizes:
        e = {r["seed"]: f(r["recall_all"]) for r in rows if r["method"] == "effective" and int(r["n_rules"]) == n}
        p = {r["seed"]: f(r["recall_all"]) for r in rows if r["method"] == "pairwise" and int(r["n_rules"]) == n}
        d = [e[s] - p[s] for s in sorted(e) if s in p and not math.isnan(e[s]) and not math.isnan(p[s])]
        if d:
            paired[n] = {"diffs": d, "mean": sum(d) / len(d), "ci95": bootstrap_mean_ci(d), "wilcoxon_p": wilcoxon_exact(d),
                         "rank_biserial": rank_biserial(d)}
    out["paired_recall_effective_minus_pairwise"] = paired
    with open(os.path.join(out_dir, "e2_summary.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2, default=str)
    return out


def _mean(xs):
    xs = [x for x in xs if not math.isnan(x)]
    return sum(xs) / len(xs) if xs else float("nan")
