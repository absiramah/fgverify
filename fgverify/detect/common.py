"""Result types and pairwise relations shared by all detectors (Section IV-A)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence

import numpy as np

from ..boxes import Box, bbox, bbox_array, is_subset, sets_overlap
from ..model import Policy, Rule

SHADOWING = "shadowing"
UPWARD = "upward_redundancy"
DOWNWARD = "downward_redundancy"
GENERALISATION = "generalisation"
CORRELATION = "correlation"
TYPES = (SHADOWING, UPWARD, DOWNWARD, GENERALISATION, CORRELATION)

# status of a rule's own analysis
EXACT, OPAQUE, UNRESOLVED = "exact", "opaque", "unresolved"


@dataclass
class RuleResult:
    policy_id: str
    seq: int
    status: str                                  # exact | opaque | unresolved
    labels: List[str] = field(default_factory=list)
    covered: Optional[bool] = None               # E_k empty? (None = not decided)
    collective: Optional[bool] = None            # covered, but by no single earlier rule
    type_undecided: bool = False                 # covered, but shadowing vs upward cannot be decided
    downward_undecided: bool = False
    generalises: List[str] = field(default_factory=list)   # earlier rules j with B_j < B_k, a_j != a_k
    correlates: List[str] = field(default_factory=list)    # earlier rules j partially overlapping, a_j != a_k
    opaque_unreachable: bool = False             # opaque rule whose outer set is certainly covered
    effective_boxes: Optional[int] = None        # |E_k| in boxes (effective-region detector)
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DetectionResult:
    method: str
    rules: List[RuleResult]
    peak_boxes: int = 0
    failed: Optional[str] = None                 # whole-run failure (e.g. atomic predicates over limit)
    phases: Dict[str, float] = field(default_factory=dict)   # e.g. {'partition_s': ..} for atomic predicates
    stats: Dict[str, int] = field(default_factory=dict)      # e.g. {'atoms': ..}

    def by_id(self) -> Dict[str, RuleResult]:
        return {r.policy_id: r for r in self.rules}

    def labels(self) -> Dict[str, List[str]]:
        return {r.policy_id: sorted(r.labels) for r in self.rules}


def pairwise_relations(policy: Policy, limit: Optional[int] = None) -> Dict[int, Dict[str, List[str]]]:
    """Generalisation and correlation for every exact rule against earlier exact rules.

    These two anomalies are pairwise by definition, so every detector shares this
    computation.  A vectorised bounding-box test prunes pairs that cannot overlap.
    """
    rules = policy.rules
    bbs = [bbox(r.inner) if r.exact else None for r in rules]
    lo, hi, valid = bbox_array(bbs)
    out: Dict[int, Dict[str, List[str]]] = {}
    for k, rk in enumerate(rules):
        out[k] = {"gen": [], "corr": []}
        if not rk.exact or bbs[k] is None or k == 0:
            continue
        klo, khi = lo[k], hi[k]
        m = valid[:k] & np.all(lo[:k] <= khi, axis=1) & np.all(hi[:k] >= klo, axis=1)
        for j in np.nonzero(m)[0].tolist():
            rj = rules[j]
            if rj.action == rk.action:
                continue
            if not sets_overlap(rj.inner, rk.inner):
                continue
            j_in_k = is_subset(rj.inner, rk.inner, limit)
            k_in_j = is_subset(rk.inner, rj.inner, limit)
            if j_in_k and not k_in_j:
                out[k]["gen"].append(rj.policy_id)
            elif not j_in_k and not k_in_j:
                out[k]["corr"].append(rj.policy_id)
    return out


def finalise(res: RuleResult) -> RuleResult:
    """Derive the label list from the fields."""
    labels = [x for x in res.labels if x not in (GENERALISATION, CORRELATION)]
    if res.generalises:
        labels.append(GENERALISATION)
    if res.correlates:
        labels.append(CORRELATION)
    res.labels = sorted(set(labels))
    return res
