"""Pairwise baseline (Section V-B, following Al-Shaer et al.).

* shadowing / upward redundancy: a *single* earlier rule contains B_k
  (the first such rule decides: same action -> upward redundancy, else shadowing);
* downward redundancy: a *single* later rule r_j contains B_k with the same
  action, and no rule between them has the opposite action and overlaps B_k;
* generalisation / correlation: shared pairwise definitions.

By Proposition 2 the first test is sound but misses collectively covered rules.
"""
from __future__ import annotations

from typing import List

import numpy as np

from ..boxes import bbox, bbox_array, is_subset, sets_overlap
from ..model import Policy
from .common import (DOWNWARD, EXACT, OPAQUE, SHADOWING, UPWARD, DetectionResult, RuleResult,
                     finalise, pairwise_relations)


def detect(policy: Policy, limit: int = 100_000) -> DetectionResult:
    rules = policy.rules
    pair = pairwise_relations(policy)
    ilo, ihi, ivalid = bbox_array([bbox(r.inner) for r in rules])
    olo, ohi, ovalid = bbox_array([bbox(r.outer) for r in rules])
    results: List[RuleResult] = []
    n = len(rules)
    for k, r in enumerate(rules):
        res = RuleResult(policy_id=r.policy_id, seq=k, status=EXACT if r.exact else OPAQUE)
        if not r.exact:
            res.note = "opaque: " + ",".join(r.opaque_reasons)
            results.append(finalise(res))
            continue
        B = r.inner
        bb = bbox(B)
        if bb is None:  # empty match set: vacuously covered by the empty union
            res.covered = True
            res.labels.append(UPWARD)
            results.append(finalise(res))
            continue
        blo = np.array([iv[0] for iv in bb]); bhi = np.array([iv[1] for iv in bb])
        # containing rule must have a bounding box that contains bb
        cont = ivalid & np.all(ilo <= blo, axis=1) & np.all(ihi >= bhi, axis=1)
        container = None
        for j in np.nonzero(cont[:k])[0].tolist():
            if is_subset(B, rules[j].inner):
                container = j
                break
        if container is not None:
            res.covered = True
            res.collective = False
            res.labels.append(UPWARD if rules[container].action == r.action else SHADOWING)
        else:
            res.covered = False
            overl = ovalid & np.all(olo <= bhi, axis=1) & np.all(ohi >= blo, axis=1)
            for j in np.nonzero(cont[k + 1:])[0].tolist():
                j += k + 1
                rj = rules[j]
                if rj.action != r.action or not is_subset(B, rj.inner):
                    continue
                blocked = False
                for i in np.nonzero(overl[k + 1:j])[0].tolist():
                    ri = rules[i + k + 1]
                    if ri.action != r.action and sets_overlap(B, ri.outer):
                        blocked = True
                        break
                if not blocked:
                    res.labels.append(DOWNWARD)
                    break
        res.generalises = pair[k]["gen"]
        res.correlates = pair[k]["corr"]
        results.append(finalise(res))
    return DetectionResult(method="pairwise", rules=results)
