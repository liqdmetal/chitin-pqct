"""Mutation campaign for `pqct/shvzk_empirical_stats.py` (the empirical SHVZK statistics on byte-string and integer samples).

The module bins two byte-string sample sets by a byte prefix or a SHA-256 digest
prefix and publishes bin counts, an exact-sample TV, a chi-square distance,
collision probabilities and plug-in min-entropy figures, and separately compares
two integer samples by count, mean, population variance, distinct support and
exact TV. This campaign asks whether a wrong bin, statistic, bound, default or
gate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_shvzk_empirical_stats.py          # human report, exit 0 = measurable
    python tools/mutate_shvzk_empirical_stats.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    campaign as _campaign,
    campaign_exit,
    discover_slice as _discover_slice,
)

TARGET = "pqct/shvzk_empirical_stats.py"

FALLBACK_SLICE_SHVZK_EMPIRICAL_STATS = (
    "tests/test_shvzk_empirical_stats.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_SHVZK_EMPIRICAL_STATS


MUTANTS = (
    ('empty_sample_set_accepted',
     '    if not normalized:',
     '    if normalized is None:',
     'an empty sample set is no longer refused by _check_samples'),
    ('digest_left_sample_named_right',
     '    """Compare random digest buckets, reducing serialization-prefix bias."""\n    left_values = _check_samples(left, "left")\n    right_values = _check_samples(right, "right")',
     '    """Compare random digest buckets, reducing serialization-prefix bias."""\n    left_values = _check_samples(left, "right")\n    right_values = _check_samples(right, "right")',
     'an empty left sample set in the digest comparison is reported as the right set'),
    ('prefix_right_sample_named_left',
     '    right_values = _check_samples(right, "right")\n    left_hist = _counter(left_values, prefix_bytes)',
     '    right_values = _check_samples(right, "left")\n    left_hist = _counter(left_values, prefix_bytes)',
     'an empty right sample set in the prefix comparison is reported as the left set'),
    ('prefix_zero_rejected',
     '    if prefix_bytes < 0:',
     '    if prefix_bytes <= 0:',
     'a zero-byte prefix, a valid single bin, is refused'),
    ('prefix_negative_accepted',
     '    if prefix_bytes < 0:',
     '    if prefix_bytes < -1:',
     'a prefix of -1 bytes is accepted and silently drops the last byte'),
    ('coarsen_keeps_suffix',
     '    return value[:prefix_bytes]',
     '    return value[len(value) - prefix_bytes:]',
     'samples are binned by their trailing bytes instead of their leading bytes'),
    ('digest_zero_accepted',
     '    if digest_bytes <= 0 or digest_bytes > 32:',
     '    if digest_bytes < 0 or digest_bytes > 32:',
     'a zero-byte digest is accepted and puts every sample in one bucket'),
    ('digest_32_rejected',
     '    if digest_bytes <= 0 or digest_bytes > 32:',
     '    if digest_bytes <= 0 or digest_bytes >= 32:',
     'the full 32-byte SHA-256 digest is refused'),
    ('digest_33_accepted',
     '    if digest_bytes <= 0 or digest_bytes > 32:',
     '    if digest_bytes <= 0 or digest_bytes > 33:',
     'a 33-byte digest width is accepted though SHA-256 has 32 bytes'),
    ('digest_keeps_tail',
     '    return sha256(value).digest()[:digest_bytes]',
     '    return sha256(value).digest()[-digest_bytes:]',
     'buckets use the last digest bytes instead of the first'),
    ('counter_digest_ignores_width',
     '    return Counter(_digest_coarsen(value, digest_bytes) for value in values)',
     '    return Counter(_digest_coarsen(value, 2) for value in values)',
     'the digest histogram always uses two-byte buckets whatever width is asked for'),
    ('digest_default_one',
     '    digest_bytes: int = 2,',
     '    digest_bytes: int = 1,',
     'the default digest width is one byte instead of two'),
    ('digest_bins_intersection',
     '    right_hist = _counter_digest(right_values, digest_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))',
     '    right_hist = _counter_digest(right_values, digest_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) & set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))',
     'the digest bin count counts only buckets both sides share'),
    ('digest_pooled_is_max',
     '    right_hist = _counter_digest(right_values, digest_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)',
     '    right_hist = _counter_digest(right_values, digest_bytes)\n    pooled_hist = left_hist | right_hist\n    exact_left = Counter(left_values)',
     'the digest pooled histogram takes the larger count per bucket instead of the sum'),
    ('digest_exact_tv_on_buckets',
     '    right_hist = _counter_digest(right_values, digest_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )',
     '    right_hist = _counter_digest(right_values, digest_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(left_hist, right_hist),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )',
     'the digest exact-histogram TV is computed on the coarse buckets instead of the exact samples'),
    ('digest_chi_square_unsquared',
     '    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n@dataclass(frozen=True)',
     '    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 1\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n@dataclass(frozen=True)',
     'the digest chi-square sums signed differences instead of squared ones'),
    ('digest_collision_left_from_right',
     '        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n@dataclass(frozen=True)',
     '        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(right_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n@dataclass(frozen=True)',
     "the digest left collision probability is the right side's"),
    ('digest_min_entropy_right_from_left',
     '        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n@dataclass(frozen=True)',
     '        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n    )\n\n\n@dataclass(frozen=True)',
     "the digest right min-entropy bound is the left side's"),
    ('prefix_default_three',
     '    prefix_bytes: int = 2,',
     '    prefix_bytes: int = 3,',
     'the default prefix width is three bytes instead of two'),
    ('counter_ignores_prefix',
     '    return Counter(_coarsen(value, prefix_bytes) for value in values)',
     '    return Counter(_coarsen(value, 2) for value in values)',
     'the prefix histogram always uses two-byte prefixes whatever width is asked for'),
    ('prefix_left_distinct_counts_samples',
     '    right_hist = _counter(right_values, prefix_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),',
     '    right_hist = _counter(right_values, prefix_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_values),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),',
     'the prefix left distinct count is the number of left samples'),
    ('prefix_chi_floor_two',
     '    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n__all__ = [',
     '    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(2, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n__all__ = [',
     'a prefix bin holding one sample in total has its chi-square term halved'),
    ('prefix_collision_right_from_left',
     '        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n__all__ = [',
     '        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(left_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n__all__ = [',
     "the prefix right collision probability is the left side's"),
    ('prefix_pooled_collision_from_left',
     '            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n__all__ = [',
     '            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(left_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )\n\n\n__all__ = [',
     "the prefix pooled collision probability is the left side's"),
    ('prefix_exact_tv_left_vs_left',
     '    right_hist = _counter(right_values, prefix_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_right),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )',
     '    right_hist = _counter(right_values, prefix_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),\n        bins=len(set(left_hist) | set(right_hist)),\n        left_distinct=len(left_hist),\n        right_distinct=len(right_hist),\n        pooled_distinct=len(pooled_hist),\n        exact_histogram_tv=_tv(exact_left, exact_left),\n        chi_square_distance=sum(\n            (Decimal(left_hist[key]) - Decimal(right_hist[key])) ** 2\n            / Decimal(max(1, left_hist[key] + right_hist[key]))\n            for key in set(left_hist) | set(right_hist)\n        ),\n        collision_probability_left=_collision_probability(left_hist),\n        collision_probability_right=_collision_probability(right_hist),\n        pooled_collision_probability=_collision_probability(pooled_hist),\n        left_min_entropy_lower_bound=_min_entropy_lower_bound(left_hist),\n        right_min_entropy_lower_bound=_min_entropy_lower_bound(right_hist),\n    )',
     'the prefix exact-histogram TV compares the left samples with themselves'),
    ('marginal_gate_needs_both_empty',
     '    if not left or not right:',
     '    if not left and not right:',
     'one empty marginal sample set slips past the gate and fails later with another message'),
    ('marginal_left_stats_from_right',
     '    left_mean, left_variance = _int_stats(left)',
     '    left_mean, left_variance = _int_stats(right)',
     "the left mean and variance are the right sample's"),
    ('marginal_distinct_intersection',
     '        distinct_values=len(set(left_hist) | set(right_hist)),',
     '        distinct_values=len(set(left_hist) & set(right_hist)),',
     'distinct_values counts only values both samples share'),
    ('marginal_tv_left_vs_left',
     '        exact_tv=_tv(left_hist, right_hist),',
     '        exact_tv=_tv(left_hist, left_hist),',
     'the marginal TV compares the left sample with itself'),
    ('variance_sample_divisor',
     '    variance = sum((Decimal(v) - mean) ** 2 for v in values) / Decimal(count)',
     '    variance = sum((Decimal(v) - mean) ** 2 for v in values) / Decimal(count - 1)',
     'the variance uses the n-1 sample divisor instead of the population divisor'),
    ('tv_gate_needs_both_empty',
     '    if n_left <= 0 or n_right <= 0:',
     '    if n_left <= 0 and n_right <= 0:',
     'a TV against one empty histogram divides by zero instead of raising the named error'),
    ('tv_floored_at_one',
     '    return min(',
     '    return max(',
     'the cap becomes a floor, so every TV below 1 is published as 1'),
    ('tv_cap_raised',
     '        Decimal(1),',
     '        Decimal(2),',
     'the TV cap moves to 2, so a sum that rounds above 1 is published unclamped'),
    ('tv_no_abs',
     '            abs(Decimal(left[key]) / n_left - Decimal(right[key]) / n_right) / 2',
     '            (Decimal(left[key]) / n_left - Decimal(right[key]) / n_right) / 2',
     'the TV sums signed differences, which cancel to zero'),
    ('tv_half_dropped',
     '            abs(Decimal(left[key]) / n_left - Decimal(right[key]) / n_right) / 2',
     '            abs(Decimal(left[key]) / n_left - Decimal(right[key]) / n_right) / 1',
     'the TV is the L1 distance, twice the total variation'),
    ('tv_left_keys_only',
     '    keys = set(left) | set(right)',
     '    keys = set(left)',
     'the TV ignores values that only the right histogram holds'),
    ('collision_single_sample_divides',
     '    if total < 2:',
     '    if total < 1:',
     'a histogram of one sample divides zero by zero instead of reporting 0'),
    ('collision_pair_returns_zero',
     '    if total < 2:',
     '    if total < 3:',
     'a histogram of two samples reports collision probability 0 even when they collide'),
    ('collision_with_replacement',
     '    numerator = sum(value * (value - 1) for value in counter.values())',
     '    numerator = sum(value * value for value in counter.values())',
     'the collision numerator counts pairs with replacement'),
    ('min_entropy_uses_min',
     '    maximum = max(counter.values())',
     '    maximum = min(counter.values())',
     'the min-entropy bound uses the rarest bin instead of the most frequent'),
    ('min_entropy_natural_log',
     '    return -(Decimal(maximum) / Decimal(total)).ln() / Decimal(2).ln()',
     '    return -(Decimal(maximum) / Decimal(total)).ln() / Decimal(1).exp().ln()',
     'the min-entropy bound is in nats, not bits'),
    ('prefix_default_one',
     '    prefix_bytes: int = 2,',
     '    prefix_bytes: int = 1,',
     'the default prefix width is one byte instead of two'),
    ('digest_default_three',
     '    digest_bytes: int = 2,',
     '    digest_bytes: int = 3,',
     'the default digest width is three bytes instead of two'),
    ('prefix_samples_right_from_left',
     '    right_hist = _counter(right_values, prefix_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(right_values),',
     '    right_hist = _counter(right_values, prefix_bytes)\n    pooled_hist = left_hist + right_hist\n    exact_left = Counter(left_values)\n    exact_right = Counter(right_values)\n    return CollisionAwareStats(\n        samples_left=len(left_values),\n        samples_right=len(left_values),',
     'the prefix comparison publishes the left sample count as the right one'),
    ('check_samples_keeps_iterable',
     '    normalized = tuple(values)',
     '    normalized = values',
     'a generator of samples is no longer copied, so the binned histogram drains it and the call then fails'),
)

def campaign(target: str = TARGET, mutants=MUTANTS, slice_files=None) -> dict:
    """Run `mutants` against `target` through the engine's own campaign()."""
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)
    return _campaign(target=target, mutants=mutants, slice_files=slice_files)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--target", default=TARGET)
    args = parser.parse_args(argv)

    report = campaign(target=args.target)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"mutation campaign: {report['target']}")
        print(f"  slice ({len(report['slice'])} files): "
              + ", ".join(Path(p).name for p in report["slice"]))
        print(f"  control (unmutated copy passes): {report['control_passed']}")
        for row in report["results"]:
            print(f"  {row['outcome']:<14} {row['mutant']:<44} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}  "
              f"not measured {report['not_measured']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
