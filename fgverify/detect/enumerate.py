"""Brute-force reference on a reduced universe (Section V-B, correctness check).

Every flow of the universe is enumerated, the first-match decision is computed
point by point, and each rule is labelled directly from the definitions.  Only
exact rules are supported (the definitions are those of Section IV-A).
"""
from __future__ import annotations

import itertools
from typing import List

import numpy as np

from ..boxes import box_volume
from ..model import DENY, Policy
from .common import (DOWNWARD, EXACT, SHADOWING, UPWARD, DetectionResult, RuleResult, finalise)

MAX_POINTS = 2_000_000


def membership(policy: Policy) -> np.ndarray:
    U = policy.universe
    if box_volume(U) > MAX_POINTS:
        raise ValueError(f"universe has {box_volume(U)} flows; enumeration is limited to {MAX_POINTS}")
    axes = [np.arange(lo, hi + 1) for lo, hi in U]
    grid = np.stack(np.meshgrid(*axes, indexing="ij"), axis=-1).reshape(-1, 5)
    M = np.zeros((len(policy.rules), len(grid)), dtype=bool)
    for k, r in enumerate(policy.rules):
        if not r.exact:
            raise ValueError("enumeration supports exact rules only")
        for b in r.inner:
            m = np.ones(len(grid), dtype=bool)
            for d, (lo, hi) in enumerate(b):
                m &= (grid[:, d] >= lo) & (grid[:, d] <= hi)
            M[k] |= m
    return M


def detect(policy: Policy) -> DetectionResult:
    rules = policy.rules
    n = len(rules)
    M = membership(policy)
    P = M.shape[1]
    owner = np.full(P, -1, dtype=np.int64)
    for k in range(n):
        free = (owner == -1) & M[k]
        owner[free] = k
    acts = np.array([r.action == DENY for r in rules] + [True])  # index n = implicit deny
    results: List[RuleResult] = []
    for k, r in enumerate(rules):
        res = RuleResult(policy_id=r.policy_id, seq=k, status=EXACT)
        Bk = M[k]
        Ek = Bk & (owner == k)
        res.covered = not Ek.any()
        if res.covered:
            earlier = owner[Bk]
            same = all(acts[j] == (r.action == DENY) for j in np.unique(earlier))
            res.labels.append(UPWARD if same else SHADOWING)
            res.collective = not any((Bk <= M[j]).all() for j in range(k))
        else:
            # decision without r_k on E_k: first later rule, else implicit deny
            pts = np.nonzero(Ek)[0]
            nxt = np.full(len(pts), n, dtype=np.int64)
            for j in range(n - 1, k, -1):
                nxt[M[j, pts]] = j
            if all(acts[j] == (r.action == DENY) for j in np.unique(nxt)):
                res.labels.append(DOWNWARD)
        for j in range(k):
            if rules[j].action == r.action:
                continue
            Bj = M[j]
            if not (Bj & Bk).any():
                continue
            j_in_k = not (Bj & ~Bk).any()
            k_in_j = not (Bk & ~Bj).any()
            if j_in_k and not k_in_j:
                res.generalises.append(rules[j].policy_id)
            elif not j_in_k and not k_in_j:
                res.correlates.append(rules[j].policy_id)
        results.append(finalise(res))
    return DetectionResult(method="enumeration", rules=results)


def compress(policy: Policy) -> Policy:
    """Return an equivalent policy over coordinate-compressed dimensions.

    Each dimension is cut at every interval boundary that occurs in the rules, so
    every elementary cell is either inside or outside each box.  Set relations
    (and therefore all labels) are unchanged, while the number of flows to
    enumerate drops to the number of cells.  Used as the exact oracle for small
    groups of rules inside the full 2^32 x 2^32 x 2^24 space.
    """
    from ..model import Rule

    U = policy.universe
    cuts = []
    for d in range(5):
        pts = {U[d][0], U[d][1] + 1}
        for r in policy.rules:
            for b in r.inner:
                lo, hi = b[d]
                pts.add(max(lo, U[d][0]))
                pts.add(min(hi + 1, U[d][1] + 1))
        cuts.append(sorted(pts))

    def idx(d, x):
        import bisect
        return bisect.bisect_right(cuts[d], x) - 1

    new_rules = []
    for r in policy.rules:
        boxes = []
        for b in r.inner:
            nb = tuple((idx(d, b[d][0]), idx(d, b[d][1] + 1) - 1) for d in range(5))
            if all(lo <= hi for lo, hi in nb):
                boxes.append(nb)
        new_rules.append(Rule(r.policy_id, r.seq, r.action, boxes, boxes))
    nu = tuple((0, len(c) - 2) for c in cuts)
    return Policy(new_rules, policy.interfaces, nu)
