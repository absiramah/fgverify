"""Scalability sweep of the three detectors on generated policies (E2 generator, seed 42).

For each size: generation, parsing, detection time (one fresh process per detector and
size, wall clock), tracemalloc peak of the detection, peak boxes per region, unresolved
and undecided rules, exact / opaque rules, collectively covered rules.  A detector that
exceeds its time budget at one size is not run at larger sizes.
"""
import csv, json, multiprocessing as mp, os, sys, time, tracemalloc
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from fgverify.generator import GenParams, generate
from fgverify.fortios.objects import load_policy

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "scal")
SIZES = [50, 100, 500, 1000, 5000, 10000, 20000, 50000]
BUDGET = {"effective": 1800, "pairwise": 1800, "atomic": 900}


def _run(method, path, q):
    from fgverify.fortios.objects import load_policy
    from fgverify.detect import effective, pairwise, atomic
    P = load_policy(open(path).read())
    det = {"effective": effective.detect, "pairwise": pairwise.detect, "atomic": atomic.detect}[method]
    tracemalloc.start()
    t0 = time.perf_counter()
    r = det(P)
    dt = time.perf_counter() - t0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rules = r.rules
    q.put(dict(method=method, seconds=dt, peak_mb=peak / 2**20, peak_boxes=r.peak_boxes,
               failed=r.failed, atoms=r.stats.get("atoms") if r.stats else None,
               unresolved=sum(x.status == "unresolved" for x in rules),
               exact=sum(x.status == "exact" for x in rules), opaque=sum(x.status == "opaque" for x in rules),
               undecided=sum(bool(x.type_undecided or x.downward_undecided) for x in rules),
               collective=sum(bool(x.collective) for x in rules)))


def main():
    os.makedirs(OUT, exist_ok=True)
    rows = []
    alive = dict(BUDGET)
    for n in SIZES:
        t0 = time.perf_counter()
        g = generate(GenParams(n_rules=n, seed=42))
        gen_s = time.perf_counter() - t0
        path = os.path.join(OUT, f"policy_n{n}.conf")
        open(path, "w").write(g.config)
        t0 = time.perf_counter(); P = load_policy(g.config); parse_s = time.perf_counter() - t0
        for m in list(alive):
            q = mp.Queue()
            p = mp.Process(target=_run, args=(m, path, q)); p.start(); p.join(alive[m])
            if p.is_alive():
                p.terminate(); p.join()
                rows.append(dict(n=n, method=m, status=f"timeout>{alive[m]}s", parse_s=parse_s, rules=len(P.rules)))
                del alive[m]
            else:
                d = q.get(); d.update(n=n, status="ok", parse_s=parse_s, rules=len(P.rules)); rows.append(d)
            print(json.dumps(rows[-1]), flush=True)
            with open(os.path.join(OUT, "scal.csv"), "w", newline="") as f:
                keys = sorted({k for r in rows for k in r})
                w = csv.DictWriter(f, keys); w.writeheader(); w.writerows(rows)


if __name__ == "__main__":
    main()
