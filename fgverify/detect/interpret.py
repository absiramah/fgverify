"""Interpretation oracle for policies with opaque rules (Section IV, Theorem 1).

An *admissible interpretation* gives every opaque rule r_j a match set M_j with
B_j^- <= M_j <= B_j^+; exact rules have M_k = B_k.  On a small universe this
module enumerates admissible interpretations (all of them when the uncertain
parts are small, otherwise the two extremes plus random ones), evaluates the
first-match semantics (4) point by point under each, and checks the effective-
region detector against the robust labels, i.e. the labels that hold under
every admissible interpretation:

* soundness   -- every reported label holds under every interpretation;
* no silent miss -- every robust label is reported or the rule is explicitly
  marked undecided or unresolved;
* exactness of the covered test, collective coverage and the pairwise
  relations between exact rules.

The checks are independent of the box algebra: they use point sets only.
"""
from __future__ import annotations

import itertools
import random
from dataclasses import dataclass, field
from typing import Dict, List

import numpy as np

from ..boxes import make_disjoint
from ..model import ACCEPT, DENY, Policy, Rule
from .common import DOWNWARD, SHADOWING, UNRESOLVED, UPWARD
from . import effective


def _mask(boxes, grid):
    m = np.zeros(len(grid), dtype=bool)
    for b in boxes:
        t = np.ones(len(grid), dtype=bool)
        for d, (lo, hi) in enumerate(b):
            t &= (grid[:, d] >= lo) & (grid[:, d] <= hi)
        m |= t
    return m


def _semantics(M: np.ndarray, deny: np.ndarray):
    """Owner of every point (n = implicit deny) and decision without each rule."""
    n, P = M.shape
    owner = np.full(P, n, dtype=np.int64)
    for k in range(n - 1, -1, -1):
        owner[M[k]] = k
    return owner


def _labels_under(M, deny, k):
    """Labels of exact rule k under one interpretation: (covered, type, removable)."""
    n, P = M.shape
    owner = _semantics(M, deny)
    Ek = M[k] & (owner == k)
    acts = np.append(deny, True)
    if not Ek.any():
        own = np.unique(owner[M[k]])
        same = all(acts[j] == deny[k] for j in own)
        return True, (UPWARD if same else SHADOWING), True
    pts = np.nonzero(Ek)[0]
    nxt = np.full(len(pts), n, dtype=np.int64)
    for j in range(n - 1, k, -1):
        nxt[M[j, pts]] = j
    removable = all(acts[j] == deny[k] for j in np.unique(nxt))
    return False, None, removable


@dataclass
class CheckStats:
    policies: int = 0
    interpretations: int = 0
    exact_rules: int = 0
    unresolved: int = 0
    violations: List[str] = field(default_factory=list)
    undecided_type_robust: int = 0      # robust type existed but reported undecided (conservative)
    undecided_down_robust: int = 0      # removable under every interpretation, reported undecided
    reported: Dict[str, int] = field(default_factory=dict)


def _interpretations(U: List[np.ndarray], rng: random.Random, exhaustive_bits: int, samples: int):
    """Yield, per interpretation, the chosen uncertain points of every opaque rule."""
    sizes = [int(u.sum()) for u in U]
    idx = [np.nonzero(u)[0] for u in U]
    total = sum(sizes)
    if total <= exhaustive_bits:
        flat = [(r, p) for r, ix in enumerate(idx) for p in ix]
        for bits in itertools.product((0, 1), repeat=total):
            ch = [[] for _ in U]
            for (r, p), b in zip(flat, bits):
                if b:
                    ch[r].append(p)
            yield ch
        return
    yield [[] for _ in U]                       # all inner
    yield [list(ix) for ix in idx]              # all outer
    for _ in range(samples):
        yield [[p for p in ix if rng.random() < 0.5] for ix in idx]


def check_policy(policy: Policy, stats: CheckStats, rng: random.Random, limit: int = effective.DEFAULT_LIMIT,
                 exhaustive_bits: int = 12, samples: int = 64) -> None:
    U0 = policy.universe
    axes = [np.arange(lo, hi + 1) for lo, hi in U0]
    grid = np.stack(np.meshgrid(*axes, indexing="ij"), axis=-1).reshape(-1, 5)
    rules = policy.rules
    n = len(rules)
    IN = np.array([_mask(r.inner, grid) for r in rules])
    OUT = np.array([_mask(r.outer, grid) for r in rules])
    deny = np.array([r.action == DENY for r in rules])
    opq = [k for k, r in enumerate(rules) if not r.exact]
    U = [OUT[k] & ~IN[k] for k in opq]

    det = effective.detect(policy, limit=limit).rules
    stats.policies += 1

    # robust labels: AND over interpretations
    cov_all = np.ones(n, bool); cov_any = np.zeros(n, bool)
    types = [set() for _ in range(n)]
    rem_all = np.ones(n, bool); rem_allinner = np.zeros(n, bool)
    unreach_all = np.ones(n, bool)
    first = True
    for ch in _interpretations(U, rng, exhaustive_bits, samples):
        M = IN.copy()
        for k, pts in zip(opq, ch):
            M[k, pts] = True
        stats.interpretations += 1
        owner = _semantics(M, deny)
        for k in range(n):
            if not rules[k].exact:
                unreach_all[k] &= not (M[k] & (owner == k)).any()
                continue
            c, t, rem = _labels_under(M, deny, k)
            cov_all[k] &= c; cov_any[k] |= c
            if c:
                types[k].add(t)
            rem_all[k] &= rem
            if first:
                rem_allinner[k] = rem
        first = False

    def bad(msg):
        stats.violations.append(f"{policy.vdom}: {msg}")

    for k, (r, d) in enumerate(zip(rules, det)):
        for lab in d.labels:
            stats.reported[lab] = stats.reported.get(lab, 0) + 1
        if not r.exact:
            if d.labels:
                bad(f"opaque rule {r.policy_id} labelled {d.labels}")
            if d.opaque_unreachable and not unreach_all[k]:
                bad(f"opaque rule {r.policy_id} reported unreachable but matched under some interpretation")
            continue
        if d.status == UNRESOLVED:
            stats.unresolved += 1
            if d.labels or d.covered is not None:
                bad(f"unresolved rule {r.policy_id} carries labels {d.labels}")
            continue
        stats.exact_rules += 1
        # covered test is exact: covered under every interpretation <=> reported covered
        if bool(d.covered) != bool(cov_all[k]):
            bad(f"rule {r.policy_id}: covered reported {d.covered}, robust {cov_all[k]}")
        robust_type = next(iter(types[k])) if cov_all[k] and len(types[k]) == 1 else None
        for t in (SHADOWING, UPWARD):
            if t in d.labels and robust_type != t:
                bad(f"rule {r.policy_id}: {t} reported, types under interpretations {types[k]}")
        if robust_type and robust_type not in d.labels:
            if d.type_undecided:
                stats.undecided_type_robust += 1
            else:
                bad(f"rule {r.policy_id}: robust {robust_type} neither reported nor marked undecided")
        if d.covered:
            single = any(IN[j][IN[k]].all() for j in range(k))
            if bool(d.collective) == single:
                bad(f"rule {r.policy_id}: collective {d.collective}, single earlier inner set {single}")
        else:
            if DOWNWARD in d.labels and not rem_all[k]:
                bad(f"rule {r.policy_id}: downward reported, but removal changes a decision under some interpretation")
            if rem_all[k] and DOWNWARD not in d.labels:
                if d.downward_undecided:
                    stats.undecided_down_robust += 1
                else:
                    bad(f"rule {r.policy_id}: removable under every interpretation, not reported or undecided")
            if not d.downward_undecided and (DOWNWARD in d.labels) != bool(rem_allinner[k]):
                bad(f"rule {r.policy_id}: downward {DOWNWARD in d.labels} differs from the all-inner interpretation")
        # generalisation / correlation between exact rules
        gen, corr = [], []
        for j in range(k):
            if not rules[j].exact or rules[j].action == r.action or not (IN[j] & IN[k]).any():
                continue
            jin = not (IN[j] & ~IN[k]).any(); kin = not (IN[k] & ~IN[j]).any()
            if jin and not kin:
                gen.append(rules[j].policy_id)
            elif not jin and not kin:
                corr.append(rules[j].policy_id)
        if sorted(gen) != sorted(d.generalises) or sorted(corr) != sorted(d.correlates):
            bad(f"rule {r.policy_id}: pairwise relations differ")


# ------------------------------------------------------------------ random small policies
DIMS = ((0, 1), (0, 1), (0, 5), (0, 5), (0, 3))


def _rand_box(rng: random.Random):
    b = []
    for lo, hi in DIMS:
        a = rng.randint(lo, hi); c = rng.randint(lo, hi)
        if rng.random() < 0.25:
            a, c = lo, hi
        b.append((min(a, c), max(a, c)))
    return tuple(b)


def _sub_box(rng: random.Random, box):
    b = []
    for lo, hi in box:
        a = rng.randint(lo, hi); c = rng.randint(lo, hi)
        b.append((min(a, c), max(a, c)))
    return tuple(b)


def random_policy(rng: random.Random, n_rules: int = 8, p_opaque: float = 0.3, seed_tag: str = "") -> Policy:
    rules: List[Rule] = []
    prev = []
    for k in range(n_rules):
        if prev and rng.random() < 0.4:      # derive from an earlier box to create overlap and coverage
            base = rng.choice(prev)
            boxes = [_sub_box(rng, base) if rng.random() < 0.5 else base]
            if rng.random() < 0.4:
                boxes.append(_rand_box(rng))
        else:
            boxes = [_rand_box(rng) for _ in range(rng.choice((1, 1, 2)))]
        outer = make_disjoint(boxes)
        act = rng.choice((ACCEPT, DENY))
        if rng.random() < p_opaque:
            mode = rng.random()
            if mode < 0.3:
                inner = []                                   # e.g. a schedule: nothing certain
            else:
                inner = make_disjoint([_sub_box(rng, b) for b in outer if rng.random() < 0.8])
            rules.append(Rule(str(k + 1), k, act, inner, outer, opaque_reasons=["test"]))
        else:
            rules.append(Rule(str(k + 1), k, act, outer, outer))
        prev.extend(boxes)
    return Policy(rules, ["i0", "i1"], DIMS, vdom=seed_tag)


def uncertain_points(pol: Policy) -> int:
    axes = [np.arange(lo, hi + 1) for lo, hi in pol.universe]
    grid = np.stack(np.meshgrid(*axes, indexing="ij"), axis=-1).reshape(-1, 5)
    return sum(int((_mask(r.outer, grid) & ~_mask(r.inner, grid)).sum()) for r in pol.rules if not r.exact)


def run(n_policies: int = 2000, seed: int = 7, limit: int = effective.DEFAULT_LIMIT,
        small_limit_every: int = 5, exhaustive_only: bool = False, exhaustive_bits: int = 12) -> CheckStats:
    """Check ``n_policies`` random policies; every ``small_limit_every``-th one runs with a
    box limit of 3 so that unresolved rules occur (Lemma 1).  With ``exhaustive_only``,
    policies are redrawn until every admissible interpretation can be enumerated."""
    rng = random.Random(seed)
    st = CheckStats()
    for i in range(n_policies):
        while True:
            pol = random_policy(rng, n_rules=rng.randint(4, 9), p_opaque=0.35, seed_tag=f"p{i}")
            if not exhaustive_only or (any(not r.exact for r in pol.rules) and uncertain_points(pol) <= exhaustive_bits):
                break
        lim = 3 if small_limit_every and i % small_limit_every == 0 else limit
        check_policy(pol, st, rng, limit=lim, exhaustive_bits=exhaustive_bits)
    return st
