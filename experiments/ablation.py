"""Ablation of the bounded model against robust ground truth (exhaustive interpretations).

Ground truth for every rule that is exact in the policy: the labels that hold under
every admissible interpretation of the opaque rules (point-wise evaluation of (4),
fgverify.detect.interpret).  Variants:

  full          the detector as published
  no-bounds-in  opaque rules modeled as exact with their inner set (unsupported feature dropped)
  no-bounds-out opaque rules modeled as exact with their outer set (feature assumed to match)
  no-propag     uncertain parts ignored when typing covered rules and in the downward scan
  no-collective full detector, but rules covered by no single earlier rule get no label
  pairwise      containment tests of [2]-[4] with the same bounds
"""
import copy, json, os, random, sys, time
from collections import Counter
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import numpy as np
from fgverify.detect import interpret as I, effective as E, pairwise as PW
from fgverify.detect.common import SHADOWING, UPWARD, DOWNWARD
from fgverify.model import Rule, DENY

TYPES = (SHADOWING, UPWARD, DOWNWARD)


def truth(pol):
    axes = [np.arange(lo, hi + 1) for lo, hi in pol.universe]
    grid = np.stack(np.meshgrid(*axes, indexing="ij"), -1).reshape(-1, 5)
    rules = pol.rules; n = len(rules)
    IN = np.array([I._mask(r.inner, grid) for r in rules]); OUT = np.array([I._mask(r.outer, grid) for r in rules])
    deny = np.array([r.action == DENY for r in rules])
    opq = [k for k, r in enumerate(rules) if not r.exact]
    U = [OUT[k] & ~IN[k] for k in opq]
    cov_all = np.ones(n, bool); types = [set() for _ in range(n)]; rem_all = np.ones(n, bool)
    for ch in I._interpretations(U, random.Random(0), 12, 64):
        M = IN.copy()
        for k, pts in zip(opq, ch):
            M[k, pts] = True
        for k in range(n):
            if rules[k].exact:
                c, t, rem = I._labels_under(M, deny, k)
                cov_all[k] &= c; rem_all[k] &= rem
                if c: types[k].add(t)
    out = {}
    for k, r in enumerate(rules):
        if not r.exact:
            continue
        R = set()
        if cov_all[k] and len(types[k]) == 1:
            R.add(next(iter(types[k])))
        elif not cov_all[k] and rem_all[k]:
            R.add(DOWNWARD)
        out[r.policy_id] = R
    return out


def as_exact(pol, use_outer):
    p = copy.copy(pol)
    p.rules = [r if r.exact else Rule(r.policy_id, r.seq, r.action, list(r.outer if use_outer else r.inner),
                                      list(r.outer if use_outer else r.inner)) for r in pol.rules]
    return p


def no_propag(pol):
    real_tags, real_dc = E._overlapping_tags, E.downward_check
    from fgverify.boxes import BoxIndex
    orig_init = BoxIndex.__init__; cnt = {"n": 0}
    def init(self, *a, **k):
        orig_init(self, *a, **k); cnt["n"] += 1; self._unc = cnt["n"] in (3, 4)   # 'unc' and 'unres' indexes
    def tags(index, boxes):
        return [] if getattr(index, "_unc", False) else real_tags(index, boxes)
    def dc(policy, k, Eb, limit, lo, hi, valid):
        p2 = copy.copy(policy)
        p2.rules = [r if r.exact else Rule(r.policy_id, r.seq, r.action, r.inner, r.inner, r.opaque_reasons) for r in policy.rules]
        return real_dc(p2, k, Eb, limit, lo, hi, valid)
    BoxIndex.__init__, E._overlapping_tags, E.downward_check = init, tags, dc
    try:
        return E.detect(pol)
    finally:
        BoxIndex.__init__, E._overlapping_tags, E.downward_check = orig_init, real_tags, real_dc


def no_collective(pol):
    r = E.detect(pol)
    for x in r.rules:
        if x.collective:
            x.labels = [l for l in x.labels if l not in (SHADOWING, UPWARD)]
    return r


VARIANTS = {
    "full": lambda p: E.detect(p),
    "no-bounds-in": lambda p: E.detect(as_exact(p, False)),
    "no-bounds-out": lambda p: E.detect(as_exact(p, True)),
    "no-propag": no_propag,
    "no-collective": no_collective,
    "pairwise": lambda p: PW.detect(p),
}


def main(n=1000, seed=41):
    rng = random.Random(seed)
    stats = {v: Counter() for v in VARIANTS}
    times = Counter()
    for i in range(n):
        while True:
            pol = I.random_policy(rng, n_rules=rng.randint(4, 9), p_opaque=0.35, seed_tag=f"p{i}")
            if any(not r.exact for r in pol.rules) and I.uncertain_points(pol) <= 12:
                break
        T = truth(pol)
        for v, f in VARIANTS.items():
            t0 = time.perf_counter(); res = f(pol); times[v] += time.perf_counter() - t0
            by = {x.policy_id: x for x in res.rules}
            st = stats[v]
            for pid, R in T.items():
                x = by[pid]
                L = {l for l in x.labels if l in TYPES}
                und = bool(getattr(x, "type_undecided", False) or getattr(x, "downward_undecided", False)) or x.status == "unresolved"
                st["rules"] += 1
                st["robust"] += len(R)
                st["correct"] += len(L & R)
                st["wrong"] += len(L - R)
                st["missed"] += len(R - L) if not und else 0
                st["undecided"] += und
            # labels placed on rules that are opaque in the real policy carry no guarantee
            st["labels_on_opaque"] += sum(1 for r in pol.rules if not r.exact
                                         for l in by[r.policy_id].labels if l in TYPES)
    rows = []
    for v, st in stats.items():
        p = st["correct"] / (st["correct"] + st["wrong"]) if st["correct"] + st["wrong"] else float("nan")
        r = st["correct"] / st["robust"] if st["robust"] else float("nan")
        rows.append(dict(variant=v, rules=st["rules"], robust=st["robust"], correct=st["correct"], wrong=st["wrong"],
                         missed=st["missed"], undecided=st["undecided"], labels_on_opaque=st["labels_on_opaque"],
                         precision=round(p, 4), recall=round(r, 4), ms_per_policy=round(1000 * times[v] / n, 3)))
    json.dump(rows, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "ablation.json"), "w"), indent=1)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
