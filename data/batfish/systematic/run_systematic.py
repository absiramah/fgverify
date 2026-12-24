"""Systematic comparison: Batfish filterLineReachability vs fgverify on generated
FortiOS policies (E2 generator, no opaque features). Runs both tools on this PC
so their times are comparable. Results go to results_systematic/ and are written
after every policy, so a stopped run keeps what it finished.

Run from this folder:  python run_systematic.py
Needs: the Batfish container on localhost, pybatfish, and fgverify (pip install -e).
"""
import csv
import json
import os
import sys
import time

from pybatfish.client.session import Session

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results_systematic")
os.makedirs(OUT, exist_ok=True)

try:
    from fgverify.fortios.objects import load_policy
    from fgverify.detect import effective
    HAVE_FG = True
except Exception as e:  # fgverify not importable: Batfish part still runs
    print("fgverify not available:", e)
    HAVE_FG = False

manifest = json.load(open(os.path.join(HERE, "manifest.json")))
bf = Session(host="localhost")
bf.set_network("fgverify_systematic")

tpath = os.path.join(OUT, "timings.csv")
done = set()
if os.path.exists(tpath):
    done = {r["name"] for r in csv.DictReader(open(tpath))}
new = not os.path.exists(tpath)
tf = open(tpath, "a", newline="")
w = csv.writer(tf)
if new:
    w.writerow(["name", "n_rules", "bf_init_s", "bf_flr_s", "bf_rows", "fg_parse_s", "fg_detect_s", "fg_covered"])

for m in manifest:
    name = m["name"]
    if name in done:
        print(f"== {name}: already done, skipped")
        continue
    print(f"== {name} ({m['n_rules']} rules)", flush=True)
    snap = os.path.join(HERE, "snapshots", name)
    t0 = time.perf_counter()
    bf.init_snapshot(snap, name=name, overwrite=True)
    t1 = time.perf_counter()
    df = bf.q.filterLineReachability().answer(snapshot=name).frame()
    t2 = time.perf_counter()
    df.to_csv(os.path.join(OUT, f"{name}_flr.csv"), index=False)
    bf.q.initIssues().answer(snapshot=name).frame().to_csv(os.path.join(OUT, f"{name}_init_issues.csv"), index=False)
    bf.q.fileParseStatus().answer(snapshot=name).frame().to_csv(os.path.join(OUT, f"{name}_parse_status.csv"), index=False)
    print(f"   batfish: init {t1 - t0:.1f}s, filterLineReachability {t2 - t1:.1f}s, {len(df)} rows", flush=True)

    fp = fd = ""
    cov = ""
    if HAVE_FG:
        text = open(os.path.join(HERE, "fg_configs", name + ".conf"), encoding="utf-8").read()
        a = time.perf_counter()
        P = load_policy(text)
        b = time.perf_counter()
        res = effective.detect(P)
        c = time.perf_counter()
        covered = sorted(r.policy_id for r in res.rules if r.covered)
        json.dump({"covered": covered,
                   "collective": sorted(r.policy_id for r in res.rules if r.covered and r.collective)},
                  open(os.path.join(OUT, f"{name}_fgverify.json"), "w"))
        fp, fd, cov = f"{b - a:.3f}", f"{c - b:.3f}", len(covered)
        print(f"   fgverify: parse {b - a:.2f}s, detect {c - b:.2f}s, {cov} covered", flush=True)
    w.writerow([name, m["n_rules"], f"{t1 - t0:.3f}", f"{t2 - t1:.3f}", len(df), fp, fd, cov])
    tf.flush()

tf.close()
json.dump({"python": sys.version}, open(os.path.join(OUT, "run_info.json"), "w"))
print("Done. Zip the folder results_systematic and send it.")
