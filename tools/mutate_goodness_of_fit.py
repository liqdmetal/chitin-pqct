"""Mutation campaign for `pqct/goodness_of_fit.py` (the pure-stdlib chi-square goodness-of-fit test).

The module computes chi-square p-values from the regularized upper
incomplete gamma function, by a power series below x = a + 1 and a Lentz
continued fraction above it, and runs a Pearson goodness-of-fit test that
merges low-expected bins upward. This campaign asks whether a wrong gate,
seam, merge, statistic or degrees-of-freedom count is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_goodness_of_fit.py          # human report, exit 0 = measurable
    python tools/mutate_goodness_of_fit.py --json   # machine report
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

TARGET = "pqct/goodness_of_fit.py"

FALLBACK_SLICE_GOODNESS_OF_FIT = (
    "tests/test_goodness_of_fit.py",
    "tests/test_gamma_convergence_is_not_a_partial_sum.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_GOODNESS_OF_FIT


MUTANTS = (
    ("itmax_back_to_500",
     "_ITMAX = 100000\n",
     "_ITMAX = 500\n",
     "both expansions give up after 500 iterations, so large degrees of freedom raise instead of answering"),
    ("eps_loosened",
     "_EPS = 1e-14\n",
     "_EPS = 1e-7\n",
     "both expansions stop at a relative tolerance of 1e-7, publishing p-values accurate only to about seven digits"),
    ("tiny_raised",
     "_TINY = 1e-290\n",
     "_TINY = 1e-3\n",
     "the continued fraction starts its Lentz recursion from c=1e3 instead of an effectively infinite value and floors d and c at 1e-3, biasing the upper tail"),
    ("series_negative_x_gate_removed",
     "    if x < 0:\n"
     '        raise GoodnessOfFitError("x must be nonnegative")\n'
     "    if x == 0:\n"
     "        return 0.0",
     "    if False:\n"
     '        raise GoodnessOfFitError("x must be nonnegative")\n'
     "    if x == 0:\n"
     "        return 0.0",
     "the series accepts a negative x and fails with a math domain error instead of naming the input"),
    ("series_prefactor_lgamma_sign",
     "    log_prefactor = -x + a * log(x) - lgamma(a)\n"
     "    term = 1.0 / a",
     "    log_prefactor = -x + a * log(x) + lgamma(a)\n"
     "    term = 1.0 / a",
     "the series multiplies by Gamma(a) instead of dividing by it"),
    ("series_denominator_start_shifted",
     "    n = a\n",
     "    n = a + 1.0\n",
     "every later series term is divided by one more than it should be"),
    ("series_nonconvergence_returns_partial",
     "        raise GoodnessOfFitError(\n"
     '            "gamma series did not converge',
     "        GoodnessOfFitError(\n"
     '            "gamma series did not converge',
     "an unconverged series publishes its partial sum instead of raising"),
    ("cf_an_sign",
     "        an = -i * (i - a)\n",
     "        an = -i * (i + a)\n",
     "the continued-fraction numerators use i+a instead of i-a"),
    ("q_a_gate_admits_zero",
     "    if a <= 0:\n",
     "    if a < 0:\n",
     "a=0 is not refused as a non-positive shape and fails later in lgamma or 1/a under a different error"),
    ("q_branch_seam_inclusive",
     "    if x < a + 1.0:\n",
     "    if x <= a + 1.0:\n",
     "the point x=a+1 is routed to the series instead of the continued fraction"),
    ("q_series_not_complemented",
     "        return 1.0 - _gammainc_series(a, x)\n",
     "        return _gammainc_series(a, x)\n",
     "below the seam Q returns P instead of 1-P"),
    ("p_statistic_gate_removed",
     "    if statistic < 0:\n"
     '        raise GoodnessOfFitError("statistic must be nonnegative")',
     "    if False:\n"
     '        raise GoodnessOfFitError("statistic must be nonnegative")',
     "a negative statistic is refused only by the gamma function, under a message that does not name the statistic"),
    ("p_df_not_halved",
     "    return regularized_gamma_q(degrees_of_freedom / 2.0, statistic / 2.0)",
     "    return regularized_gamma_q(degrees_of_freedom, statistic / 2.0)",
     "the p-value uses shape k instead of k/2"),
    ("p_statistic_not_halved",
     "    return regularized_gamma_q(degrees_of_freedom / 2.0, statistic / 2.0)",
     "    return regularized_gamma_q(degrees_of_freedom / 2.0, statistic)",
     "the p-value evaluates Q at the statistic instead of half of it"),
    ("gof_total_gate_admits_zero",
     "    if total <= 0:\n",
     "    if total < 0:\n",
     "an all-zero observation is not refused by name and fails later under another message"),
    ("gof_sum_tolerance_inclusive",
     '    if abs(prob_total - 1) > Decimal("1e-9"):\n',
     '    if abs(prob_total - 1) >= Decimal("1e-9"):\n',
     "probabilities summing to exactly 1+1e-9 are refused although within tolerance"),
    ("gof_missing_direction_reversed",
     "    missing = set(observed_counts) - set(expected_probabilities)\n",
     "    missing = set(expected_probabilities) - set(observed_counts)\n",
     "support values never observed are refused and unclaimed observed values are accepted"),
    ("gof_support_descending",
     "    support = sorted(expected_probabilities)\n",
     "    support = sorted(expected_probabilities, reverse=True)\n",
     "low-expected bins are merged from the top of the support downward, changing which bins merge"),
    ("gof_unobserved_default_one",
     "    observed = [observed_counts.get(value, 0) for value in support]\n",
     "    observed = [observed_counts.get(value, 1) for value in support]\n",
     "a support value never observed is counted as observed once"),
    ("gof_expected_not_scaled_by_total",
     "    expected = [float(expected_probabilities[value]) * total for value in support]\n",
     "    expected = [float(expected_probabilities[value]) * len(support) for value in support]\n",
     "expected counts are scaled by the number of bins instead of the sample size"),
    ("gof_flush_threshold_strict",
     "        if pending_expected >= min_expected:\n",
     "        if pending_expected > min_expected:\n",
     "a bin whose expected count equals min_expected exactly is merged instead of kept"),
    ("gof_flush_keeps_pending_observed",
     "            pending_observed = 0.0\n"
     "            pending_expected = 0.0\n"
     "        else:",
     "            pending_observed = pending_observed\n"
     "            pending_expected = 0.0\n"
     "        else:",
     "observed counts of a flushed bin are carried into the next bin"),
    ("gof_low_bin_not_counted",
     "        else:\n"
     "            merged_count += 1\n"
     "    if pending_expected > 0:",
     "        else:\n"
     "            merged_count += 0\n"
     "    if pending_expected > 0:",
     "low-expected bins absorbed forward are not counted as merged"),
    ("gof_tail_check_admits_zero",
     "    if pending_expected > 0:\n",
     "    if pending_expected >= 0:\n",
     "a remainder with zero expected count after the last bin is still merged and counted as a merged bin"),
    ("gof_tail_observed_dropped",
     "            merged_observed[-1] += pending_observed\n",
     "            merged_observed[-1] += 0.0\n",
     "observations in trailing low-expected bins are discarded instead of merged into the last bin"),
    ("gof_tail_merge_not_counted",
     "            merged_expected[-1] += pending_expected\n"
     "            merged_count += 1\n",
     "            merged_expected[-1] += pending_expected\n"
     "            merged_count += 0\n",
     "the trailing merge is not counted in merged_low_expected_bins"),
    ("gof_min_bins_three",
     "    if len(merged_expected) < 2:\n",
     "    if len(merged_expected) < 3:\n",
     "two usable bins are refused although one degree of freedom is valid"),
    ("gof_statistic_divides_by_observed",
     "        (obs - exp_count) ** 2 / exp_count\n",
     "        (obs - exp_count) ** 2 / max(obs, 1.0)\n",
     "the statistic divides by the observed count floored at 1 instead of the expected count (Neyman instead of Pearson)"),
    ("gof_dof_not_reduced",
     "    degrees_of_freedom = len(merged_expected) - 1\n",
     "    degrees_of_freedom = len(merged_expected)\n",
     "degrees of freedom are the bin count instead of bins minus one"),
    ("gof_bins_used_from_support",
     "        bins_used=len(merged_expected),\n",
     "        bins_used=len(support),\n",
     "bins_used publishes the pre-merge support size"),
    ("gof_total_samples_from_bins",
     "        total_samples=total,\n",
     "        total_samples=len(observed_counts),\n",
     "total_samples publishes the number of observed values instead of the sample count"),
    ("gof_expected_truncated_to_int",
     "    expected = [float(expected_probabilities[value]) * total for value in support]\n",
     "    expected = [int(float(expected_probabilities[value]) * total) for value in support]\n",
     "expected counts are truncated to whole numbers"),
    ("gof_default_min_expected_four",
     "    min_expected: float = 5.0,\n",
     "    min_expected: float = 4.0,\n",
     "by default a bin with expected count in [4, 5) stands alone instead of being merged"),
    ("gof_tail_check_on_observed",
     "    if pending_expected > 0:\n",
     "    if pending_observed > 0:\n",
     "a trailing low-expected remainder with no observations is dropped instead of merged into the last bin"),
    ("gof_tail_merges_into_first_bin",
     "            merged_observed[-1] += pending_observed\n"
     "            merged_expected[-1] += pending_expected\n",
     "            merged_observed[0] += pending_observed\n"
     "            merged_expected[0] += pending_expected\n",
     "the trailing low-expected remainder is merged into the first bin instead of the adjacent last bin"),
    ("gof_merge_decided_by_observed",
     "        if pending_expected >= min_expected:\n",
     "        if pending_observed >= min_expected:\n",
     "bins are closed when their observed count, not their expected count, reaches min_expected"),
    ("gof_p_value_uses_bin_count",
     "    p_value = chi_square_p_value(statistic, degrees_of_freedom)\n",
     "    p_value = chi_square_p_value(statistic, len(merged_expected))\n",
     "the p-value is computed with the bin count as degrees of freedom while the published degrees of freedom stay bins minus one"),
    ("q_seam_shifted_down",
     "    if x < a + 1.0:\n",
     "    if x < a:\n",
     "points with a <= x < a+1 are routed to the continued fraction instead of the series"),
    ("series_zero_x_shortcut_removed",
     "    if x == 0:\n"
     "        return 0.0\n",
     "    if False:\n"
     "        return 0.0\n",
     "the series helper evaluates log(0) at x=0 and fails with a math domain error instead of returning 0"),
    ("gof_p_value_constant_one",
     "        p_value=p_value,\n",
     "        p_value=1.0,\n",
     "every goodness-of-fit result publishes p=1, a constant pass"),
    ("gof_loop_zip_swapped",
     "    for obs, exp_count in zip(observed, expected):\n",
     "    for obs, exp_count in zip(expected, observed):\n",
     "observed and expected counts are swapped in the merge loop"),
    ("gof_statistic_on_unmerged_bins",
     "        for obs, exp_count in zip(merged_observed, merged_expected)\n",
     "        for obs, exp_count in zip(observed, expected)\n",
     "the statistic is summed over the unmerged support bins instead of the merged bins"),
    ("gof_dof_from_support",
     "    degrees_of_freedom = len(merged_expected) - 1\n",
     "    degrees_of_freedom = len(support) - 1\n",
     "degrees of freedom are counted from the support before merging instead of from the merged bins"),
    ("gof_min_expected_gate_admits_zero",
     "    if min_expected <= 0:\n",
     "    if min_expected < 0:\n",
     "min_expected=0 is accepted instead of refused"),
    ("q_zero_returns_zero",
     "        return 1.0\n"
     "    if x < a + 1.0",
     "        return 0.0\n"
     "    if x < a + 1.0",
     "Q(a,0) returns 0 instead of 1"),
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
