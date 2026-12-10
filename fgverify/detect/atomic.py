"""Atomic-predicate baseline (Section IV-D, after Yang & Lam).

The flow space is split into the smallest set of disjoint classes ("atoms") such
that every predicate (each rule's inner set and, for opaque rules, its outer set)
is a union of atoms.  All labels are then decided on sets of atom indices.  The
partition is global: if it grows beyond ``limit`` boxes the whole run fails,
which is the cost difference the paper measures against effective regions.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from ..boxes import (BoxLimitExceeded, bbox, boxes_overlap, intersect_sets, subtract_many)
from ..model import DENY, Policy
from .common import (DOWNWARD, EXACT, OPAQUE, SHADOWING, UPWARD, DetectionResult, RuleResult,
                     finalise)


class _Atom:
    __slots__ = ("boxes", "bb", "members")

    def __init__(self, boxes, members):
        self.boxes = boxes
        self.bb = bbox(boxes)
        self.members: Set[int] = members


def build_atoms(policy: Policy, limit: int) -> Tuple[List[_Atom], List[int], List[int], int]:
    rules = policy.rules
    preds: List[List] = []
    pin: List[int] = []
    pout: List[int] = []
    for r in rules:
        pin.append(len(preds)); preds.append(r.inner)
        if r.exact:
            pout.append(pin[-1])
        else:
            pout.append(len(preds)); preds.append(r.outer)
    atoms = [_Atom([policy.universe], set())]
    peak = 1
    for pid, P in enumerate(preds):
        if not P:
            continue
        pbb = bbox(P)
        nxt: List[_Atom] = []
        for a in atoms:
            if not boxes_overlap(a.bb, pbb):
                nxt.append(a)
                continue
            X = intersect_sets(a.boxes, P)
            if not X:
                nxt.append(a)
                continue
            Y = subtract_many(list(a.boxes), P, limit)
            nxt.append(_Atom(X, a.members | {pid}))
            if Y:
                nxt.append(_Atom(Y, a.members))
        atoms = nxt
        total = sum(len(a.boxes) for a in atoms)
        peak = max(peak, total)
        if total > limit:
            raise BoxLimitExceeded(total)
    return atoms, pin, pout, peak


def detect(policy: Policy, limit: int = 1_000_000) -> DetectionResult:
    import time as _time
    rules = policy.rules
    n = len(rules)
    t0 = _time.perf_counter()
    try:
        atoms, pin, pout, peak = build_atoms(policy, limit)
    except BoxLimitExceeded as exc:
        return DetectionResult(method="atomic", rules=[], peak_boxes=int(exc.args[0]),
                               failed=f"atom partition exceeded {limit} boxes",
                               phases={"partition_s": _time.perf_counter() - t0})
    t_part = _time.perf_counter() - t0
    # per atom: rules that match it for certain / possibly (opaque outer only)
    certain: List[List[int]] = []
    possible: List[List[int]] = []
    pin_inv = {p: s for s, p in enumerate(pin)}
    pout_inv = {p: s for s, p in enumerate(pout) if not rules[s].exact}
    for a in atoms:
        c = sorted(pin_inv[p] for p in a.members if p in pin_inv)
        cs = set(c)
        po = sorted(s for p, s in ((p, pout_inv[p]) for p in a.members if p in pout_inv) if s not in cs)
        certain.append(c)
        possible.append(po)
    atoms_of: Dict[int, Set[int]] = {k: set() for k in range(n)}
    for ai, c in enumerate(certain):
        for s in c:
            atoms_of[s].add(ai)

    results: List[RuleResult] = []
    for k, r in enumerate(rules):
        res = RuleResult(policy_id=r.policy_id, seq=k, status=EXACT if r.exact else OPAQUE)
        if not r.exact:
            res.note = "opaque: " + ",".join(r.opaque_reasons)
            results.append(finalise(res))
            continue
        Ak = atoms_of[k]
        eff_atoms = [ai for ai in Ak if not any(s < k for s in certain[ai])]
        res.covered = not eff_atoms
        if res.covered:
            if any(any(s < k for s in possible[ai]) for ai in Ak):
                res.type_undecided = True
            else:
                acts = {rules[min(s for s in certain[ai] if s < k)].action for ai in Ak}
                res.labels.append(UPWARD if acts <= {r.action} else SHADOWING)
            res.collective = not any(Ak <= atoms_of[j] for j in range(k))
        else:
            d = _downward(rules, k, eff_atoms, certain, possible)
            if d is None:
                res.downward_undecided = True
            elif d:
                res.labels.append(DOWNWARD)
        # pairwise relations on atom-index sets (independent of the box-level computation)
        for j in range(k):
            rj = rules[j]
            if not rj.exact or rj.action == r.action:
                continue
            Aj = atoms_of[j]
            if not (Aj & Ak):
                continue
            if Aj < Ak:
                res.generalises.append(rj.policy_id)
            elif not Aj <= Ak and not Ak <= Aj:
                res.correlates.append(rj.policy_id)
        results.append(finalise(res))
    return DetectionResult(method="atomic", rules=results, peak_boxes=peak,
                           phases={"partition_s": t_part, "labelling_s": _time.perf_counter() - t0 - t_part},
                           stats={"atoms": len(atoms), "predicates": len(pin) + len(pout)})


def _downward(rules, k, eff_atoms, certain, possible) -> Optional[bool]:
    """Same decision procedure as the effective-region detector, per atom.

    The outcome is the event with the smallest later-rule index: a certain match
    with the other action (False), a possible match with the other action
    (None), or reaching the implicit deny with a_k == accept (False).
    """
    a_k = rules[k].action
    best = None  # (j, outcome)
    for ai in eff_atoms:
        later = sorted([(s, True) for s in certain[ai] if s > k] + [(s, False) for s in possible[ai] if s > k])
        event = None
        for s, is_certain in later:
            if rules[s].action != a_k:
                event = (s, False if is_certain else None)
                break
            if is_certain:
                break  # same action decides this atom
        else:
            if a_k != DENY:
                event = (len(rules), False)
        if event is not None:
            if best is None or event[0] < best[0] or (event[0] == best[0] and event[1] is False):
                best = event
    if best is None:
        return True
    return best[1]
