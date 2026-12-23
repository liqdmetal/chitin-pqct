"""Mutation campaign for `pqct/zeta_grinding.py` (the zeta grinding simulation).

The module samples statement-bound zeta challenges, probes each for a reduced
peak or a cheap zero divisor, and reports a grinding bound only when the report
is internally consistent. Its refusals are reached only by a report no honest
simulation produces, so an honest run cannot show a refusal is there. This
campaign asks what the slice defends.

Every mutant keeps the file's line count, because
`docs/CONSTANT_TIME_BOUNDARY.md` cites its line numbers.

RUN:
    python tools/mutate_zeta_grinding.py          # human report, exit 0 = measurable
    python tools/mutate_zeta_grinding.py --json   # machine report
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

TARGET = "pqct/zeta_grinding.py"

FALLBACK_SLICE_ZETA_GRINDING = (
    "tests/test_zeta_grinding.py",
    "tests/test_nonadaptive_zeta.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_ZETA_GRINDING


MUTANTS = (
    ("weight_zero_allowed",
     "    if not (0 < weight <= n):",
     "    if not (0 <= weight <= n):",
     "a challenge of weight zero, the zero ring element, is sampled"),
    ("sampler_ignores_the_seed",
     'b"CHITIN-ZETA-GRIND|" + seed).digest(4 * n)',
     'b"CHITIN-ZETA-GRIND|").digest(4 * n)',
     "every statement derives the same zeta, so grinding has one attempt however many it runs"),
    ("sampler_domain_dropped",
     'hashlib.shake_256(b"CHITIN-ZETA-GRIND|" + seed)',
     "hashlib.shake_256(seed)",
     "the sampler hashes the bare seed with no domain separation"),
    ("sampler_sign_constant",
     "        coefficients[position] = peak if (word >> 16) & 1 else -peak",
     "        coefficients[position] = peak if True else -peak",
     "every coefficient is +peak, so the challenge space loses its signs"),
    ("sampler_overwrites_positions",
     "        if coefficients[position] != 0:\n"
     "            continue",
     "        if False:\n"
     "            continue",
     "a repeated position counts as placed, so the weight falls below nominal"),
    ("peak_is_the_smallest",
     "    return max(abs(c) for c in coefficients)",
     "    return min(abs(c) for c in coefficients)",
     "the effective peak of a sparse challenge reads as zero"),
    ("peak_is_signed",
     "    return max(abs(c) for c in coefficients)",
     "    return max(c for c in coefficients)",
     "a challenge of all -peak reads as peak zero"),
    ("weight_counts_everything",
     "    return sum(1 for c in coefficients if c != 0)",
     "    return sum(1 for c in coefficients)",
     "the weight is always the ring degree"),
    ("probe_product_is_cyclic",
     "                    out[k - n] = (out[k - n] - ai * bj) % q",
     "                    out[k - n] = (out[k - n] + ai * bj) % q",
     "the probe multiplies in the wrong ring"),
    ("probe_never_finds",
     "        if all(v == 0 for v in negacyclic_mul(coefficients, d)):\n"
     "            return True",
     "        if all(v == 0 for v in negacyclic_mul(coefficients, d)):\n"
     "            return False",
     "a zero divisor is never reported"),
    ("probe_always_finds",
     "            return True\n"
     "    return False\n",
     "            return True\n"
     "    return True\n",
     "every zeta is reported as a zero divisor"),
    ("probe_skips_pairs",
     "        candidates.append(tuple(pair))",
     "        pass  # mutant: pairs dropped",
     "the probe tries unit vectors only, which never annihilate a non-zero zeta"),
    ("negative_divisors_unnamed",
     "        if self.zero_divisors_found < 0:",
     "        if False:",
     "a negative divisor count is not refused by name"),
    ("negative_nominal_peak_unnamed",
     "        if self.nominal_peak < 0:",
     "        if False:",
     "a negative nominal peak is not refused by name"),
    ("peak_above_nominal_accepted",
     "        if self.minimum_peak_seen > self.nominal_peak:",
     "        if False:",
     "a minimum peak above the nominal is not a contradiction"),
    ("weight_above_nominal_accepted",
     "        if self.minimum_weight_seen > self.nominal_weight:",
     "        if False:",
     "a minimum weight above the nominal is not a contradiction"),
    ("flag_contradiction_accepted",
     "        if self.peak_ever_below_nominal != (\n",
     "        if False and self.peak_ever_below_nominal != (\n",
     "a peak flag that disagrees with the peaks is believed"),
    ("favourable_zeta_still_bounded",
     "        if self.peak_ever_below_nominal or self.zero_divisors_found:",
     "        if False:",
     "a run that found a favourable zeta still reports a bound"),
    ("divisors_alone_not_favourable",
     "        if self.peak_ever_below_nominal or self.zero_divisors_found:",
     "        if self.peak_ever_below_nominal:",
     "a run that found zero divisors still reports a bound"),
    ("zero_attempts_bounded",
     "        if self.attempts == 0:",
     "        if False:",
     "a report of no attempts reaches log2(0)"),
    ("negative_attempts_unnamed",
     "        if self.attempts < 0:",
     "        if False:",
     "negative attempts are not refused by name"),
    ("bound_sign_flipped",
     "        return -math.log2(self.attempts)",
     "        return math.log2(self.attempts)",
     "the bound is a positive log-probability"),
    ("simulate_accepts_zero_attempts",
     "    if attempts <= 0:\n"
     "        raise GrindingError",
     "    if attempts < 0:\n"
     "        raise GrindingError",
     "a simulation of nothing returns a report"),
    ("simulate_same_seed_each_attempt",
     'sample_challenge(index.to_bytes(8, "big"), n, weight, peak)',
     'sample_challenge((0).to_bytes(8, "big"), n, weight, peak)',
     "every attempt samples the same zeta"),
    ("simulate_keeps_the_largest_peak",
     "        minimum_peak = min(minimum_peak, current_peak)",
     "        minimum_peak = max(minimum_peak, current_peak)",
     "a reduced peak is never recorded"),
    ("simulate_keeps_the_largest_weight",
     "        minimum_weight = min(minimum_weight, current_weight)",
     "        minimum_weight = max(minimum_weight, current_weight)",
     "a thin challenge is never recorded"),
    ("simulate_probe_never_runs",
     "        if zero_divisor_probe and is_zero_divisor_cheap(zeta, n):",
     "        if False and is_zero_divisor_cheap(zeta, n):",
     "zero divisors are never counted"),
    ("simulate_flag_always_false",
     "        peak_ever_below_nominal=minimum_peak < peak,",
     "        peak_ever_below_nominal=False,",
     "the simulation never raises the peak flag"),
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
