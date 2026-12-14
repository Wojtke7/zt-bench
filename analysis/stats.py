from __future__ import annotations

import math

import numpy as np
from scipy import stats
from statsmodels.stats.multitest import multipletests

SEED = 1


def bootstrap_ci(values: list[float], level: float = 0.95) -> tuple[float, float]:
    """Percentile bootstrap of the mean; one value per round, so whole rounds are resampled."""
    if len(values) < 2:
        return (math.nan, math.nan)
    ci = stats.bootstrap(
        (np.asarray(values),),
        np.mean,
        confidence_level=level,
        n_resamples=5000,
        method="percentile",
        rng=np.random.default_rng(SEED),
    ).confidence_interval
    return (float(ci.low), float(ci.high))


def wilcoxon_signed_rank(differences: list[float]) -> float:
    if not any(differences):
        return 1.0
    return float(stats.wilcoxon(differences).pvalue)


def holm(p_values: list[float]) -> list[float]:
    if not p_values:
        return []
    return [float(p) for p in multipletests(p_values, method="holm")[1]]


def cliffs_delta(a: list[float], b: list[float]) -> float:
    """P(a > b) - P(a < b)"""
    if not a or not b:
        return math.nan
    return float(np.sign(np.subtract.outer(a, b)).mean())


def aa_threshold(values: list[float], reps: int = 2000) -> float:
    """95th percentile of |mean(half A) - mean(half B)| over random splits of one configuration's runs."""
    if len(values) < 4:
        return math.nan
    rng = np.random.default_rng(SEED)
    half = len(values) // 2
    splits = [rng.permutation(values) for _ in range(reps)]
    differences = [abs(s[:half].mean() - s[half : 2 * half].mean()) for s in splits]
    return float(np.quantile(differences, 0.95))


def equivalent(ci90: tuple[float, float], margin: float) -> bool:
    """The 90% interval lies inside (-margin, margin); same decision as TOST at 5%."""
    low, high = ci90
    if math.isnan(low) or math.isnan(high) or not margin > 0:
        return False
    return bool(-margin < low and high < margin)
