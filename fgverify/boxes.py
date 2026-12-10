"""Integer intervals and five-dimensional boxes.

A *box* is a tuple of five closed integer intervals ``((lo, hi), ...)`` over the
dimensions (ingress interface, egress interface, source address, destination
address, service).  A *box set* is a list of boxes.  Functions that say so
require or return pairwise-disjoint boxes.

All operations are exact: no sampling, no floating point.
"""
from __future__ import annotations

from typing import Iterable, List, Optional, Sequence, Tuple

import numpy as np

Interval = Tuple[int, int]
Box = Tuple[Interval, Interval, Interval, Interval, Interval]
DIMS = 5
DIM_NAMES = ("ingress", "egress", "src", "dst", "service")


class BoxLimitExceeded(RuntimeError):
    """Raised when an operation would hold more boxes than the configured limit."""


# --------------------------------------------------------------------------- intervals
def normalise(intervals: Iterable[Interval]) -> List[Interval]:
    """Sort and merge overlapping or adjacent closed intervals."""
    out: List[Interval] = []
    for lo, hi in sorted(intervals):
        if lo > hi:
            continue
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return out


def interval_set_size(intervals: Sequence[Interval]) -> int:
    return sum(hi - lo + 1 for lo, hi in intervals)


# --------------------------------------------------------------------------- boxes
def product(dims: Sequence[Sequence[Interval]]) -> List[Box]:
    """Cartesian product of five interval lists -> disjoint boxes (if each list is disjoint)."""
    boxes: List[tuple] = [()]
    for ivs in dims:
        boxes = [b + (iv,) for b in boxes for iv in ivs]
    return [tuple(b) for b in boxes]  # type: ignore[return-value]


def box_intersect(a: Box, b: Box) -> Optional[Box]:
    out = []
    for (alo, ahi), (blo, bhi) in zip(a, b):
        lo, hi = max(alo, blo), min(ahi, bhi)
        if lo > hi:
            return None
        out.append((lo, hi))
    return tuple(out)  # type: ignore[return-value]


def boxes_overlap(a: Box, b: Box) -> bool:
    for (alo, ahi), (blo, bhi) in zip(a, b):
        if alo > bhi or blo > ahi:
            return False
    return True


def box_subtract(a: Box, b: Box) -> List[Box]:
    """Return ``a \\ b`` as at most ``2*DIMS`` disjoint boxes."""
    if not boxes_overlap(a, b):
        return [a]
    pieces: List[Box] = []
    cur = list(a)
    for d in range(DIMS):
        alo, ahi = cur[d]
        blo, bhi = b[d]
        if alo < blo:
            p = list(cur)
            p[d] = (alo, blo - 1)
            pieces.append(tuple(p))  # type: ignore[arg-type]
        if ahi > bhi:
            p = list(cur)
            p[d] = (bhi + 1, ahi)
            pieces.append(tuple(p))  # type: ignore[arg-type]
        cur[d] = (max(alo, blo), min(ahi, bhi))
    return pieces


def box_volume(b: Box) -> int:
    v = 1
    for lo, hi in b:
        v *= hi - lo + 1
    return v


def box_contains_point(b: Box, p: Sequence[int]) -> bool:
    return all(lo <= x <= hi for (lo, hi), x in zip(b, p))


def boxset_contains_point(bs: Sequence[Box], p: Sequence[int]) -> bool:
    return any(box_contains_point(b, p) for b in bs)


def bbox(bs: Sequence[Box]) -> Optional[Box]:
    if not bs:
        return None
    return tuple((min(b[d][0] for b in bs), max(b[d][1] for b in bs)) for d in range(DIMS))  # type: ignore[return-value]


def subtract_many(pieces: List[Box], cutters: Iterable[Box], limit: Optional[int] = None) -> List[Box]:
    """``pieces \\ union(cutters)``.  Pieces stay disjoint if they start disjoint.

    Raises :class:`BoxLimitExceeded` if the number of pieces exceeds ``limit``.
    """
    for c in cutters:
        if not pieces:
            break
        nxt: List[Box] = []
        for p in pieces:
            if boxes_overlap(p, c):
                nxt.extend(box_subtract(p, c))
            else:
                nxt.append(p)
        pieces = nxt
        if limit is not None and len(pieces) > limit:
            raise BoxLimitExceeded(len(pieces))
    return pieces


def intersect_sets(a: Sequence[Box], b: Sequence[Box]) -> List[Box]:
    """Intersection of two box sets (disjoint if both inputs are disjoint)."""
    out: List[Box] = []
    for x in a:
        for y in b:
            z = box_intersect(x, y)
            if z is not None:
                out.append(z)
    return out


def sets_overlap(a: Sequence[Box], b: Sequence[Box]) -> bool:
    return any(boxes_overlap(x, y) for x in a for y in b)


def is_subset(a: Sequence[Box], b: Sequence[Box], limit: Optional[int] = None) -> bool:
    """True iff every point of ``a`` lies in ``b``."""
    return not subtract_many(list(a), b, limit)


def volume(bs: Sequence[Box]) -> int:
    """Number of points in a *disjoint* box set."""
    return sum(box_volume(b) for b in bs)


def make_disjoint(bs: Sequence[Box], limit: Optional[int] = None) -> List[Box]:
    """Rewrite any box list as a disjoint box list with the same union."""
    out: List[Box] = []
    for b in bs:
        new = subtract_many([b], out, limit)
        out.extend(new)
        if limit is not None and len(out) > limit:
            raise BoxLimitExceeded(len(out))
    return out


# --------------------------------------------------------------------------- index
class BoxIndex:
    """Growable array of boxes with a vectorised overlap query (numpy)."""

    def __init__(self) -> None:
        self._lo = np.zeros((64, DIMS), dtype=np.int64)
        self._hi = np.zeros((64, DIMS), dtype=np.int64)
        self.boxes: List[Box] = []
        self.tags: List[int] = []

    def __len__(self) -> int:
        return len(self.boxes)

    def add(self, b: Box, tag: int = -1) -> None:
        n = len(self.boxes)
        if n == len(self._lo):
            self._lo = np.vstack([self._lo, np.zeros_like(self._lo)])
            self._hi = np.vstack([self._hi, np.zeros_like(self._hi)])
        self._lo[n] = [iv[0] for iv in b]
        self._hi[n] = [iv[1] for iv in b]
        self.boxes.append(b)
        self.tags.append(tag)

    def query(self, q: Box) -> List[int]:
        n = len(self.boxes)
        if n == 0:
            return []
        qlo = np.array([iv[0] for iv in q], dtype=np.int64)
        qhi = np.array([iv[1] for iv in q], dtype=np.int64)
        m = np.all(self._lo[:n] <= qhi, axis=1) & np.all(self._hi[:n] >= qlo, axis=1)
        return np.nonzero(m)[0].tolist()


def bbox_array(bbs: Sequence[Optional[Box]]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Arrays of lower/upper corners for a list of bounding boxes (None -> empty)."""
    n = len(bbs)
    lo = np.zeros((n, DIMS), dtype=np.int64)
    hi = np.full((n, DIMS), -1, dtype=np.int64)
    valid = np.zeros(n, dtype=bool)
    for i, b in enumerate(bbs):
        if b is not None:
            lo[i] = [iv[0] for iv in b]
            hi[i] = [iv[1] for iv in b]
            valid[i] = True
    return lo, hi, valid
