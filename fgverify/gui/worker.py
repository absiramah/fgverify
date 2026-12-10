"""Background tasks of the graphical interface, run as separate processes so the
interface stays responsive and a task can be cancelled.

    python -m fgverify.gui.worker detect <dataset_dir> --methods effective,pairwise,atomic
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time


def clean(x):
    """JSON-safe copy: NaN/inf become None (browsers cannot parse NaN)."""
    if isinstance(x, float):
        return None if (math.isnan(x) or math.isinf(x)) else x
    if isinstance(x, dict):
        return {str(k): clean(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [clean(v) for v in x]
    return x


def detect(ds_dir: str, methods, limit: int, ap_limit: int) -> None:
    from ..detect import atomic, effective, pairwise
    from ..e2.runner import agreement, collective_missed, metrics
    from ..fortios import load_policy

    meta = json.load(open(os.path.join(ds_dir, "meta.json"), encoding="utf-8"))
    text = open(os.path.join(ds_dir, "config.conf"), encoding="utf-8", errors="replace").read()
    print(f"loading model of '{meta['name']}' ...", flush=True)
    t0 = time.perf_counter()
    P = load_policy(text, meta.get("vdom"))
    print(f"model built: {len(P.rules)} rules in {time.perf_counter() - t0:.2f} s", flush=True)
    truth_path = os.path.join(ds_dir, "truth.json")
    truth = json.load(open(truth_path, encoding="utf-8")) if os.path.exists(truth_path) else None

    out = {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "limit": limit, "ap_limit": ap_limit, "methods": {}}
    fns = {"effective": lambda: effective.detect(P, limit), "pairwise": lambda: pairwise.detect(P, limit),
           "atomic": lambda: atomic.detect(P, ap_limit)}
    for i, m in enumerate(methods, 1):
        print(f"[{i}/{len(methods)}] {m} ...", flush=True)
        t = time.perf_counter()
        r = fns[m]()
        dt = time.perf_counter() - t
        rules = [x.to_dict() for x in r.rules]
        entry = {"time_s": dt, "failed": r.failed, "peak_boxes": r.peak_boxes, "rules": rules}
        if truth and not r.failed:
            entry["metrics"] = metrics(rules, truth)
        out["methods"][m] = entry
        print(f"      done in {dt:.2f} s" + (f" - FAILED: {r.failed}" if r.failed else ""), flush=True)

    M = out["methods"]
    if "effective" in M and "atomic" in M and not M["atomic"]["failed"]:
        out["agreement_effective_atomic"] = agreement(M["effective"]["rules"], M["atomic"]["rules"])
    if "effective" in M and "pairwise" in M:
        out["collective_missed_by_pairwise"] = collective_missed(M["effective"]["rules"], M["pairwise"]["rules"])
    with open(os.path.join(ds_dir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(clean(out), fh)
    print("results saved.", flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="fgverify.gui.worker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("detect")
    p.add_argument("dataset_dir")
    p.add_argument("--methods", default="effective,pairwise,atomic")
    p.add_argument("--limit", type=int, default=100_000)
    p.add_argument("--ap-limit", type=int, default=2_000_000)
    a = ap.parse_args(argv)
    if a.cmd == "detect":
        detect(a.dataset_dir, [m for m in a.methods.split(",") if m], a.limit, a.ap_limit)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:          # message for the job log, non-zero exit
        print(f"ERROR: {type(exc).__name__}: {exc}", flush=True)
        sys.exit(1)
