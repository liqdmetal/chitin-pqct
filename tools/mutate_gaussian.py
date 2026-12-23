"""Mutation campaign for `pqct/gaussian.py` (finite-support reference Gaussian).

The sampler feeds calibration, statistical-distance and rejection-stage figures.
Its tests pin normalization, reproducibility and the profile guards; this
campaign asks what the slice defends about weights, inverse-CDF sampling,
stream construction, omitted-tail bound and rejection acceptance.

RUN:
    python tools/mutate_gaussian.py          # human report, exit 0 = measurable
    python tools/mutate_gaussian.py --json   # machine report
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

TARGET = "pqct/gaussian.py"

FALLBACK_SLICE_GAUSSIAN = (
    "tests/test_gaussian.py",
    "tests/test_gaussian_figures_do_not_depend_on_the_caller.py",
    "tests/test_published_figures_do_not_depend_on_the_caller.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_GAUSSIAN


MUTANTS = (
    (
        "sigma_bool_accepted",
        "if type(sigma) is bool or not isinstance(sigma, (int, Decimal)):",
        "if not isinstance(sigma, (int, Decimal)):",
        "a bool sigma is accepted as 1/0 instead of refused by type",
    ),
    (
        "sigma_infinite_not_refused",
        "if isinstance(sigma, Decimal) and not sigma.is_finite():",
        "if isinstance(sigma, Decimal) and sigma.is_nan():",
        "an infinite sigma becomes the uniform law while still named D_sigma",
    ),
    (
        "nan_sigma_bypasses_finiteness",
        "if isinstance(sigma, Decimal) and not sigma.is_finite():",
        "if isinstance(sigma, Decimal) and sigma.is_infinite():",
        "NaN reaches the ordering comparison and raises InvalidOperation",
    ),
    (
        "sigma_zero_accepted",
        "if sigma <= 0:",
        "if sigma < 0:",
        "a zero sigma passes the guard and divides by zero later",
    ),
    (
        "tail_bool_accepted",
        "if type(self.tail) is not int:",
        "if not isinstance(self.tail, int):",
        "True/False tail is read as support tail 1/0",
    ),
    (
        "tail_negative_accepted",
        "if self.tail < 0:",
        "if self.tail < -1:",
        "tail -1 passes the guard and produces an empty support",
    ),
    (
        "weights_denominator_missing_factor_two",
        "denominator = Decimal(2) * self.sigma * self.sigma",
        "denominator = self.sigma * self.sigma",
        "the Gaussian exponent loses its 2, silently changing sigma by sqrt(2)",
    ),
    (
        "weights_exponent_sign_flipped",
        "return tuple((-(Decimal(x * x) / denominator)).exp()",
        "return tuple(((Decimal(x * x) / denominator)).exp()",
        "weights grow away from zero instead of decaying, so total_weight is wrong",
    ),
    (
        "omitted_tail_bound_drops_factor_two",
        "            return Decimal(2) * (\n                Decimal(\"0.5\") * (-(z * z) / Decimal(2)).exp())",
        "            return Decimal(1) * (\n                Decimal(\"0.5\") * (-(z * z) / Decimal(2)).exp())",
        "the two-sided omitted-tail bound is halved",
    ),
    (
        "uniform_256_uses_max_denominator",
        'Decimal(int.from_bytes(raw, "big")) / Decimal(1 << 256)',
        'Decimal(int.from_bytes(raw, "big")) / Decimal((1 << 256) - 1)',
        "the all-ones draw maps to exactly 1.0 instead of staying below one",
    ),
    (
        "uniform_256_accepts_long_raw",
        "if len(raw) != 32:",
        "if len(raw) < 32:",
        "a source returning more than 32 bytes is accepted and truncated by int",
    ),
    (
        "shake_source_counter_not_advanced",
        "        counter += 1\n",
        "        counter += 0\n",
        "every shake_source call returns the same block, making the stream periodic",
    ),
    (
        "shake_source_drops_seed",
        'result = shake_256(seed + counter.to_bytes(8, "big")).digest(count)',
        'result = shake_256(counter.to_bytes(8, "big")).digest(count)',
        "every seed produces the same stream",
    ),
    (
        "empirical_histogram_accepts_zero_samples",
        "if samples <= 0:",
        "if samples < 0:",
        "zero samples returns an all-zero histogram instead of refusing",
    ),
    (
        "rejection_acceptance_ignores_majorant",
        "return min(1.0, exp((residual - observed) / (2 * sigma * sigma)) / majorant)",
        "return min(1.0, exp((residual - observed) / (2 * sigma * sigma)))",
        "the majorant divisor is dropped, inflating every acceptance probability",
    ),
    (
        "rejection_acceptance_sign_swapped",
        "residual = sum((a - b) ** 2 for a, b in zip(response, shift))\n    observed = sum(a * a for a in response)\n    return min(1.0, exp((residual - observed) / (2 * sigma * sigma)) / majorant)",
        "residual = sum((a - b) ** 2 for a, b in zip(response, shift))\n    observed = sum(a * a for a in response)\n    return min(1.0, exp((observed - residual) / (2 * sigma * sigma)) / majorant)",
        "the exponent sign is flipped, so responses far from the shift look likelier",
    ),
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
            print(f"  {row['outcome']:<14} {row['mutant']:<42} {row['claim']}")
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
