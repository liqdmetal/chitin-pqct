"""Mutation campaign for `pqct/rejection_sampling.py` (the rejection-sampling reference mechanics).

The module holds the distribution-independent acceptance equation of
Lyubashevsky-style rejection sampling: the log acceptance ratio, the
probability, one explicit uniform decision, and the candidate step that
returns a response or nothing. This campaign asks whether a wrong term in
the ratio, a silent gate, or a decision at the wrong boundary is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_rejection_sampling.py          # human report, exit 0 = measurable
    python tools/mutate_rejection_sampling.py --json   # machine report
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

TARGET = "pqct/rejection_sampling.py"

FALLBACK_SLICE_REJECTION_SAMPLING = (
    "tests/test_rejection_sampling.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_REJECTION_SAMPLING


MUTANTS = (
    ("norm_takes_a_bool",
     "        if not isinstance(value, int) or isinstance(value, bool):",
     "        if not isinstance(value, int):",
     "a bool is accepted as a norm coordinate"),
    ("norm_is_not_squared",
     "        result += value * value",
     "        result += abs(value)",
     "the squared norm is a sum of absolute values"),
    ("ratio_dimension_mismatch_allowed",
     "    if len(response) != len(shift) or not response:",
     "    if not response:",
     "a response and shift of different lengths are compared"),
    ("ratio_empty_allowed",
     "    if len(response) != len(shift) or not response:",
     "    if len(response) != len(shift):",
     "an empty response has a ratio"),
    ("sigma_nonfinite_allowed",
     "    if not math.isfinite(sigma) or sigma <= 0:",
     "    if sigma <= 0:",
     "an infinite or NaN sigma is accepted"),
    ("sigma_zero_allowed",
     "    if not math.isfinite(sigma) or sigma <= 0:",
     "    if not math.isfinite(sigma) or sigma < 0:",
     "a zero sigma reaches the division"),
    ("majorant_below_one_allowed",
     "    if not math.isfinite(majorant) or majorant < 1:",
     "    if not math.isfinite(majorant) or majorant <= 0:",
     "a majorant below one is accepted"),
    ("majorant_nonfinite_allowed",
     "    if not math.isfinite(majorant) or majorant < 1:",
     "    if majorant < 1:",
     "an infinite or NaN majorant is accepted"),
    ("residual_adds_the_shift",
     "    residual = tuple(a - b for a, b in zip(response, shift))",
     "    residual = tuple(a + b for a, b in zip(response, shift))",
     "the residual is response + shift"),
    ("ratio_numerator_reversed",
     "    return (squared_norm(residual) - squared_norm(response)) / (2.0 * sigma * sigma) - math.log(majorant)",
     "    return (squared_norm(response) - squared_norm(residual)) / (2.0 * sigma * sigma) - math.log(majorant)",
     "the ratio has the wrong sign"),
    ("ratio_denominator_not_doubled",
     "    return (squared_norm(residual) - squared_norm(response)) / (2.0 * sigma * sigma) - math.log(majorant)",
     "    return (squared_norm(residual) - squared_norm(response)) / (1.0 * sigma * sigma) - math.log(majorant)",
     "the ratio divides by sigma^2, not 2*sigma^2"),
    ("ratio_denominator_not_squared",
     "    return (squared_norm(residual) - squared_norm(response)) / (2.0 * sigma * sigma) - math.log(majorant)",
     "    return (squared_norm(residual) - squared_norm(response)) / (2.0 * sigma * 1.0) - math.log(majorant)",
     "the ratio divides by 2*sigma"),
    ("ratio_drops_the_majorant",
     "    return (squared_norm(residual) - squared_norm(response)) / (2.0 * sigma * sigma) - math.log(majorant)",
     "    return (squared_norm(residual) - squared_norm(response)) / (2.0 * sigma * sigma) - math.log(1.0)",
     "the ratio does not subtract log(M)"),
    ("probability_above_one_allowed",
     "    if log_probability > 1e-12:",
     "    if False:",
     "a majorant too small for the response gives a probability above one"),
    ("uniform_one_allowed",
     "    if not math.isfinite(uniform_value) or not 0 <= uniform_value < 1:",
     "    if not math.isfinite(uniform_value) or not 0 <= uniform_value <= 1:",
     "a uniform decision of exactly one is accepted"),
    ("uniform_negative_allowed",
     "    if not math.isfinite(uniform_value) or not 0 <= uniform_value < 1:",
     "    if not math.isfinite(uniform_value) or not uniform_value < 1:",
     "a negative uniform decision is accepted"),
    ("decision_boundary_inclusive",
     "    return uniform_value < acceptance_probability(response, shift, sigma, majorant)",
     "    return uniform_value <= acceptance_probability(response, shift, sigma, majorant)",
     "a uniform value equal to the probability accepts"),
    ("candidate_dimension_mismatch_allowed",
     "    if len(mask) != len(shift) or not mask:",
     "    if not mask:",
     "a mask and shift of different lengths are combined"),
    ("candidate_empty_allowed",
     "    if len(mask) != len(shift) or not mask:",
     "    if len(mask) != len(shift):",
     "an empty mask is a candidate"),
    ("candidate_response_subtracts",
     "    response = tuple(a + b for a, b in zip(mask, shift))",
     "    response = tuple(a - b for a, b in zip(mask, shift))",
     "the response is mask - shift"),
    ("candidate_always_accepts",
     "    if not accepts(response, shift, sigma, majorant, uniform_value):",
     "    if False:",
     "a rejected candidate is returned"),
    ("sample_records_the_mask_as_shift",
     "    return RejectionSample(response, tuple(shift), probability)",
     "    return RejectionSample(response, tuple(mask), probability)",
     "the sample records the mask under the name shift"),
    ("sample_probability_fixed",
     "    return RejectionSample(response, tuple(shift), probability)",
     "    return RejectionSample(response, tuple(shift), 1.0)",
     "the sample records probability one"),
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
