"""Statistics used in the paper: exact binomial interval, exact Wilcoxon, bootstrap."""
from __future__ import annotations

import math
import random
from typing import Optional, Sequence, Tuple

from scipy import stats as _st


def clopper_pearson(k: int, n: int, level: float = 0.95) -> Tuple[float, float]:
    """Exact (Clopper-Pearson) two-sided interval for a binomial proportion."""
    if n == 0:
        return float("nan"), float("nan")
    a = 1 - level
    lo = 0.0 if k == 0 else float(_st.beta.ppf(a / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(_st.beta.ppf(1 - a / 2, k + 1, n - k))
    return lo, hi


def wilcoxon_exact(diffs: Sequence[float]) -> Optional[float]:
    """Exact two-sided Wilcoxon signed-rank p-value; None if all differences are zero."""
    d = [x for x in diffs if x != 0]
    if not d:
        return None
    if len(set(abs(x) for x in d)) < len(d):
        # ties: the exact distribution assumes none; fall back to the normal approximation
        return float(_st.wilcoxon(d, method="approx").pvalue)
    return float(_st.wilcoxon(d, method="exact").pvalue)


def bootstrap_mean_ci(diffs: Sequence[float], level: float = 0.95, n_boot: int = 10_000,
                      seed: int = 12345) -> Tuple[float, float]:
    """Percentile bootstrap interval for the mean of paired differences."""
    if not diffs:
        return float("nan"), float("nan")
    rng = random.Random(seed)
    n = len(diffs)
    means = sorted(sum(rng.choice(diffs) for _ in range(n)) / n for _ in range(n_boot))
    a = (1 - level) / 2
    return means[int(math.floor(a * n_boot))], means[int(math.ceil((1 - a) * n_boot)) - 1]


def ratio(a: int, b: int) -> float:
    return a / b if b else float("nan")


def rank_biserial(diffs: Sequence[float]) -> Optional[float]:
    """Matched-pairs rank-biserial correlation (effect size of the signed-rank test):
    (W+ - W-) / (W+ + W-) over the non-zero differences, in [-1, 1]."""
    d = [x for x in diffs if x != 0]
    if not d:
        return None
    r = _st.rankdata([abs(x) for x in d])
    wp = sum(ri for ri, x in zip(r, d) if x > 0)
    wm = sum(ri for ri, x in zip(r, d) if x < 0)
    return float((wp - wm) / (wp + wm))
