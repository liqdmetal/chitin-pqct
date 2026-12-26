"""Mutation campaign for `pqct/statistical_distance.py` (Decimal total-variation upper bounds for a truncated discrete Gaussian).

The module gives Decimal total-variation upper bounds for a discrete Gaussian
truncated to [-tail, tail]: the retained mass, a geometric bound on the omitted
mass, and the TV ratio U/(Z_T+U). It also gives a union bound over coordinates,
an inverse-CDF grid quantisation bound support/2^bits, and a conditioned bound
2*base/acceptance, guarded by input gates; the last three are capped at 1. This campaign
asks whether a wrong term, cap, gate or bound is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_statistical_distance.py          # human report, exit 0 = measurable
    python tools/mutate_statistical_distance.py --json   # machine report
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

TARGET = "pqct/statistical_distance.py"

FALLBACK_SLICE_STATISTICAL_DISTANCE = (
    "tests/test_statistical_distance.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_STATISTICAL_DISTANCE


MUTANTS = (
    # _validate_profile
    ("sigma_gate_admits_zero",
     "    if sigma <= 0:",
     "    if sigma < 0:",
     "a zero sigma is no longer refused by name and fails later in Decimal division"),
    ("sigma_gate_at_one",
     "    if sigma <= 0:",
     "    if sigma < 1:",
     "a sigma strictly between zero and one is refused as nonpositive"),
    ("tail_gate_rejects_zero",
     "    if tail < 0:",
     "    if tail <= 0:",
     "a tail of zero, a valid one-point support, is refused as negative"),
    ("tail_gate_admits_minus_one",
     "    if tail < 0:",
     "    if tail < -1:",
     "a tail of -1 is accepted and gives an empty support instead of a refusal"),
    # _weight
    ("weight_drops_factor_two",
     "    return (-(Decimal(value * value) / (Decimal(2) * sigma * sigma))).exp()",
     "    return (-(Decimal(value * value) / (sigma * sigma))).exp()",
     "the Gaussian weight uses exp(-x^2/sigma^2) instead of exp(-x^2/(2 sigma^2))"),
    ("weight_sigma_not_squared",
     "    return (-(Decimal(value * value) / (Decimal(2) * sigma * sigma))).exp()",
     "    return (-(Decimal(value * value) / (Decimal(2) * sigma))).exp()",
     "the Gaussian weight divides by 2 sigma instead of 2 sigma^2"),
    ("weight_positive_exponent",
     "    return (-(Decimal(value * value) / (Decimal(2) * sigma * sigma))).exp()",
     "    return ((Decimal(value * value) / (Decimal(2) * sigma * sigma))).exp()",
     "the Gaussian weight grows with |x| instead of decaying"),
    ("weight_value_not_squared",
     "    return (-(Decimal(value * value) / (Decimal(2) * sigma * sigma))).exp()",
     "    return (-(Decimal(value) / (Decimal(2) * sigma * sigma))).exp()",
     "the Gaussian weight uses x instead of x^2, so negative points weigh more than one"),
    # finite_normalizer
    ("normalizer_misses_left_end",
     "range(-tail, tail + 1)",
     "range(-tail + 1, tail + 1)",
     "the finite normalizer leaves out the point -tail"),
    ("normalizer_skips_validation",
     '    """Return the unnormalised mass on ``[-tail, tail]``."""\n    _validate_profile(sigma, tail)',
     '    """Return the unnormalised mass on ``[-tail, tail]``."""\n    pass',
     "the finite normalizer no longer refuses a bad profile by name: a negative tail or sigma is computed with, and a zero sigma fails in Decimal division"),
    ("normalizer_starts_at_one",
     "tail + 1)), Decimal(0))",
     "tail + 1)), Decimal(1))",
     "the finite normalizer adds one spurious unit of mass"),
    # omitted_unnormalized_mass_upper_bound
    ("omitted_skips_validation",
     "    _validate_profile(sigma, tail)\n    first = tail + 1",
     "    pass\n    first = tail + 1",
     "the omitted-mass bound no longer refuses a bad profile by name: a negative tail or sigma is computed with, and a zero sigma fails in Decimal division"),
    ("omitted_first_is_tail",
     "    first = tail + 1",
     "    first = tail",
     "the omitted-mass bound starts at the last retained point, counting it as omitted"),
    ("ratio_numerator_drops_one",
     "Decimal(2 * first + 1)",
     "Decimal(2 * first)",
     "the geometric ratio uses exp(-2t/(2 sigma^2)) instead of exp(-(2t+1)/(2 sigma^2))"),
    ("ratio_drops_factor_two",
     "    log_ratio = -(Decimal(2 * first + 1) / (Decimal(2) * sigma * sigma))",
     "    log_ratio = -(Decimal(2 * first + 1) / (sigma * sigma))",
     "the geometric ratio divides by sigma^2 instead of 2 sigma^2"),
    ("ratio_positive_exponent",
     "    log_ratio = -(Decimal(2 * first + 1)",
     "    log_ratio = (Decimal(2 * first + 1)",
     "the geometric ratio exceeds one, so the bound turns negative"),
    ("omitted_one_sided",
     "    return (Decimal(2) * first_weight) / _one_minus_ratio(log_ratio)",
     "    return (first_weight) / _one_minus_ratio(log_ratio)",
     "the omitted-mass bound counts only the positive tail"),
    ("omitted_denominator_plus",
     "    return (Decimal(2) * first_weight) / _one_minus_ratio(log_ratio)",
     "    return (Decimal(2) * first_weight) / (Decimal(1) + log_ratio.exp())",
     "the omitted-mass bound divides by 1 + ratio instead of the geometric 1 - ratio"),
    # truncation_tv_upper_bound
    ("tv_denominator_retained_only",
     "omitted / (retained + omitted)",
     "omitted / retained",
     "the truncation TV is U/Z_T instead of U/(Z_T+U)"),
    ("tv_numerator_swapped",
     "omitted / (retained + omitted)",
     "retained / (retained + omitted)",
     "the truncation TV returns the retained share Z_T/(Z_T+U) instead of U/(Z_T+U)"),
    ("tv_omitted_doubled",
     "    return omitted / (retained + omitted)",
     "    return (2 * omitted) / (retained + omitted)",
     "the truncation TV doubles U in its numerator, over-reporting and passing one for a wide truncation"),
    # product_tv_union_bound
    ("union_lower_gate_removed",
     "        if value < 0 or value > 1:",
     "        if value > 1:",
     "a negative component bound is accepted and lowers the total"),
    ("union_upper_gate_removed",
     "        if value < 0 or value > 1:",
     "        if value < 0:",
     "a component bound above one is accepted"),
    ("union_rejects_zero",
     "        if value < 0 or value > 1:",
     "        if value <= 0 or value > 1:",
     "a component bound of exactly zero is refused"),
    ("union_rejects_one",
     "        if value < 0 or value > 1:",
     "        if value < 0 or value >= 1:",
     "a component bound of exactly one is refused"),
    ("union_takes_max",
     "        total += value",
     "        total = max(total, value)",
     "the union bound returns the largest component instead of the sum"),
    ("union_cap_removed",
     "    return min(Decimal(1), total)",
     "    return total",
     "the union bound can exceed one"),
    # gaussian_product_tv_upper_bound
    ("count_gate_admits_minus_one",
     "    if coordinate_count < 0:",
     "    if coordinate_count < -1:",
     "a coordinate count of -1 is accepted and returns zero"),
    ("count_gate_rejects_zero",
     "    if coordinate_count < 0:",
     "    if coordinate_count <= 0:",
     "a coordinate count of zero is refused instead of returning zero"),
    ("product_drops_one_coordinate",
     "for _ in range(coordinate_count)",
     "for _ in range(coordinate_count - 1)",
     "the product bound sums one coordinate fewer than asked"),
    # inverse_cdf_grid_tv_upper_bound
    ("grid_default_bits_128",
     "uniform_bits: int = 256",
     "uniform_bits: int = 128",
     "the default grid has 2^128 cells instead of 2^256"),
    ("grid_support_gate_admits_zero",
     "    if support_size <= 0 or uniform_bits <= 0:",
     "    if support_size < 0 or uniform_bits <= 0:",
     "a support size of zero is accepted and returns zero"),
    ("grid_bits_gate_admits_zero",
     "    if support_size <= 0 or uniform_bits <= 0:",
     "    if support_size <= 0 or uniform_bits < 0:",
     "zero uniform bits are accepted and the bound becomes one"),
    ("grid_bits_gate_rejects_one",
     "    if support_size <= 0 or uniform_bits <= 0:",
     "    if support_size <= 0 or uniform_bits <= 1:",
     "a one-bit grid, the smallest valid one, is refused"),
    ("grid_bits_read_as_bytes",
     "Decimal(1 << uniform_bits)",
     "Decimal(1 << (uniform_bits // 8))",
     "the grid size reads uniform_bits as a byte count, so 2^256 cells become 2^32"),
    ("grid_shift_off_by_one",
     "Decimal(1 << uniform_bits)",
     "Decimal(1 << (uniform_bits - 1))",
     "the grid has 2^(bits-1) cells, doubling the bound"),
    ("grid_cap_removed",
     "    return min(Decimal(1), Decimal(support_size) / Decimal(1 << uniform_bits))",
     "    return max(Decimal(0), Decimal(support_size) / Decimal(1 << uniform_bits))",
     "the grid bound can exceed one"),
    # conditioned_tv_upper_bound
    ("cond_base_lower_gate_removed",
     "    if base_tv < 0 or base_tv > 1:",
     "    if base_tv > 1:",
     "a negative base TV is accepted"),
    ("cond_base_rejects_zero",
     "    if base_tv < 0 or base_tv > 1:",
     "    if base_tv <= 0 or base_tv > 1:",
     "a base TV of exactly zero is refused"),
    ("cond_base_upper_gate_removed",
     "    if base_tv < 0 or base_tv > 1:",
     "    if base_tv < 0:",
     "a base TV above one is accepted"),
    ("cond_acceptance_admits_zero",
     "    if acceptance_lower_bound <= 0 or acceptance_lower_bound > 1:",
     "    if acceptance_lower_bound < 0 or acceptance_lower_bound > 1:",
     "a zero acceptance bound is not refused by name and fails in Decimal division"),
    ("cond_acceptance_upper_gate_removed",
     "    if acceptance_lower_bound <= 0 or acceptance_lower_bound > 1:",
     "    if acceptance_lower_bound <= 0:",
     "an acceptance bound above one is accepted"),
    ("cond_acceptance_rejects_one",
     "    if acceptance_lower_bound <= 0 or acceptance_lower_bound > 1:",
     "    if acceptance_lower_bound <= 0 or acceptance_lower_bound >= 1:",
     "an acceptance bound of exactly one, certain acceptance, is refused"),
    ("cond_factor_two_dropped",
     "(Decimal(2) * base_tv) / acceptance_lower_bound",
     "(base_tv) / acceptance_lower_bound",
     "the conditioned bound is base/acceptance instead of 2*base/acceptance"),
    ("cond_cap_removed",
     "    return min(Decimal(1), (Decimal(2) * base_tv) / acceptance_lower_bound)",
     "    return max(Decimal(0), (Decimal(2) * base_tv) / acceptance_lower_bound)",
     "the conditioned bound can exceed one"),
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
