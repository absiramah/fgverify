"""Exact detection by effective regions (Section IV-B).

E_k = B_k \\ (B_1 U ... U B_{k-1}) is computed incrementally in rule order.
Opaque earlier rules contribute only their *inner* sets to the coverage, so a
reported unreachable rule is unreachable on the device (Proposition 1).  A rule
whose computation exceeds ``limit`` boxes is marked *unresolved*; nothing is
guessed about it.
"""
from __future__ import annotations

from typing import List, Optional

import numpy as np

from ..boxes import (BoxIndex, BoxLimitExceeded, bbox, bbox_array, boxes_overlap, is_subset,
                     sets_overlap, subtract_many)
from ..model import DENY, Policy
from .common import (DOWNWARD, EXACT, OPAQUE, SHADOWING, UNRESOLVED, UPWARD, DetectionResult,
                     RuleResult, finalise, pairwise_relations)

DEFAULT_LIMIT = 100_000


def _overlapping_tags(index: BoxIndex, boxes) -> List[int]:
    bb = bbox(boxes)
    if bb is None:
        return []
    tags = set()
    for i in index.query(bb):
        if index.tags[i] in tags:
            continue
        b = index.boxes[i]
        if any(boxes_overlap(b, x) for x in boxes):
            tags.add(index.tags[i])
    return sorted(tags)


def downward_check(policy: Policy, k: int, E, limit: int, outer_lo, outer_hi, outer_valid) -> Optional[bool]:
    """Is r_k downward-redundant?  True / False / None (undecided).

    Only flows in E_k change decision when r_k is removed; they must receive a_k
    from the later rules followed by the implicit deny.
    """
    rules = policy.rules
    rk = rules[k]
    R = list(E)
    bb = bbox(R)
    blo = np.array([iv[0] for iv in bb]); bhi = np.array([iv[1] for iv in bb])
    n = len(rules)
    cand = np.nonzero(outer_valid[k + 1:] & np.all(outer_lo[k + 1:] <= bhi, axis=1)
                      & np.all(outer_hi[k + 1:] >= blo, axis=1))[0] + k + 1
    try:
        for j in cand.tolist():
            rj = rules[j]
            if rj.exact:
                if sets_overlap(R, rj.inner):
                    if rj.action != rk.action:
                        return False
                    R = subtract_many(R, rj.inner, limit)
            else:
                if sets_overlap(R, rj.outer):
                    if rj.action != rk.action:
                        return False if sets_overlap(R, rj.inner) else None
                    R = subtract_many(R, rj.inner, limit)
            if not R:
                return True
    except BoxLimitExceeded:
        return None
    return rk.action == DENY


def detect(policy: Policy, limit: int = DEFAULT_LIMIT) -> DetectionResult:
    rules = policy.rules
    cov = BoxIndex()          # inner boxes of processed rules (tag = seq)
    eff = BoxIndex()          # effective-region boxes (tag = owner seq)
    unc = BoxIndex()          # uncertain parts (outer \\ inner) of opaque rules
    unres = BoxIndex()        # match sets of unresolved rules
    pair = pairwise_relations(policy)
    olo, ohi, ovalid = bbox_array([bbox(r.outer) for r in rules])
    peak = 0
    results: List[RuleResult] = []

    for k, r in enumerate(rules):
        res = RuleResult(policy_id=r.policy_id, seq=k, status=EXACT if r.exact else OPAQUE)
        if r.exact:
            B = r.inner
            bb = bbox(B)
            cutters = [cov.boxes[i] for i in cov.query(bb)] if bb else []
            try:
                E = subtract_many(list(B), cutters, limit)
            except BoxLimitExceeded as exc:
                res.status = UNRESOLVED
                res.note = f"effective region exceeded {limit} boxes ({exc.args[0]})"
                for b in B:
                    cov.add(b, k)
                    unres.add(b, k)
                results.append(finalise(res))
                continue
            peak = max(peak, len(E))
            res.effective_boxes = len(E)
            res.covered = not E
            if res.covered:
                if _overlapping_tags(unc, B) or _overlapping_tags(unres, B):
                    res.type_undecided = True
                else:
                    owners = _overlapping_tags(eff, B)
                    actions = {rules[j].action for j in owners}
                    res.labels.append(UPWARD if actions <= {r.action} else SHADOWING)
                single = False
                for j in _overlapping_tags(cov, B):
                    if is_subset(B, rules[j].inner):
                        single = True
                        break
                res.collective = not single
            else:
                d = downward_check(policy, k, E, limit, olo, ohi, ovalid)
                if d is None:
                    res.downward_undecided = True
                elif d:
                    res.labels.append(DOWNWARD)
            for b in E:
                eff.add(b, k)
            for b in B:
                cov.add(b, k)
            res.generalises = pair[k]["gen"]
            res.correlates = pair[k]["corr"]
        else:
            bb_o = bbox(r.outer)
            try:
                cut_o = [cov.boxes[i] for i in cov.query(bb_o)] if bb_o else []
                res.opaque_unreachable = bool(r.outer) and not subtract_many(list(r.outer), cut_o, limit)
            except BoxLimitExceeded:
                pass
            try:
                bb_i = bbox(r.inner)
                cut_i = [cov.boxes[i] for i in cov.query(bb_i)] if bb_i else []
                Ein = subtract_many(list(r.inner), cut_i, limit)
                for b in Ein:
                    eff.add(b, k)
                for b in subtract_many(list(r.outer), r.inner, limit):
                    unc.add(b, k)
            except BoxLimitExceeded:
                for b in r.outer:
                    unc.add(b, k)
            for b in r.inner:
                cov.add(b, k)
            res.note = "opaque: " + ",".join(r.opaque_reasons)
        if "ipv6" in getattr(r, "features", []):
            # the IPv6 part of a mixed policy is not modeled: report, but do not recommend removal
            res.note = (res.note + "; " if res.note else "") + "carries IPv6 addresses: removal not recommended"
        results.append(finalise(res))
    return DetectionResult(method="effective", rules=results, peak_boxes=peak)
