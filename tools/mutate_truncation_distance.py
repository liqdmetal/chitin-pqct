"""Mutation campaign for `pqct/truncation_distance.py` (the finite-support Gaussian's distance from D_sigma).

The module computes the statistical distance between a truncated discrete
Gaussian and the infinite one as the omitted mass fraction, an erfc
closed-form upper bound on it, how the distance composes over a transcript's
coordinates and profiles, and the smallest tail meeting a target. This
campaign asks whether a wrong term, cap, comparison or search is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_truncation_distance.py          # human report, exit 0 = measurable
    python tools/mutate_truncation_distance.py --json   # machine report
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

TARGET = "pqct/truncation_distance.py"

FALLBACK_SLICE_TRUNCATION_DISTANCE = (
    "tests/test_truncation_distance.py",
    "tests/test_shvzk_bound.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_TRUNCATION_DISTANCE


MUTANTS = (
    ("rho_drops_factor_two",
     "    return math.exp(-(value * value) / (2.0 * sigma * sigma))",
     "    return math.exp(-(value * value) / (sigma * sigma))",
     "the Gaussian weight uses sigma^2 instead of 2*sigma^2, so every distance is that of a narrower law"),
    ("exact_sigma_gate_removed",
     "    tail = profile.tail\n"
     "    if not 0 < sigma < math.inf:",
     "    tail = profile.tail\n"
     "    if False:",
     "a negative sigma is accepted and a distance is reported for it, and a zero sigma raises ZeroDivisionError instead of DistanceError"),
    ("inside_sum_misses_one_end",
     "    inside = sum(_rho(x, sigma) for x in range(-tail, tail + 1))",
     "    inside = sum(_rho(x, sigma) for x in range(-tail, tail))",
     "the in-support mass omits the endpoint +T, so the reference total is too small"),
    ("outside_not_doubled",
     "    outside = 2.0 * sum(",
     "    outside = 1.0 * sum(",
     "the omitted mass counts only one of the two tails"),
    ("extra_terms_ignored",
     "        _rho(x, sigma) for x in range(tail + 1, tail + 1 + extra_terms)",
     "        _rho(x, sigma) for x in range(tail + 1, tail + 4001)",
     "the caller's extra_terms is ignored and 4000 terms are always summed"),
    ("extra_terms_default_forty",
     "                               extra_terms: int | None = None) -> float:",
     "                               extra_terms: int | None = 40) -> float:",
     "the default reference sum stops 40 terms past T, which cuts off most of the tail for a wide sigma"),
    ("exact_divides_by_inside",
     "    return outside / total",
     "    return outside / inside",
     "the distance is tail/S_T instead of tail/S_inf"),
    ("closed_tail_gate_removed",
     "    if tail < 0:",
     "    if False:",
     "a negative tail is accepted and yields a bound above 1"),
    ("closed_form_drops_sqrt2",
     "    return math.erfc(tail / (sigma * math.sqrt(2.0)))",
     "    return math.erfc(tail / sigma)",
     "the bound is erfc(T/sigma), not erfc(T/(sigma*sqrt 2)), which for T > 0 is smaller and can undershoot the exact distance"),
    ("sigmas_of_tail_inverted",
     "    return tail / sigma\n",
     "    return sigma / tail\n",
     "sigmas_of_tail returns sigma/T instead of T/sigma"),
    ("profile_sigmas_inverted",
     "        return self.tail / self.sigma",
     "        return self.sigma / self.tail",
     "the profile's sigmas property is sigma/T"),
    ("composed_exact_uncapped",
     "        return min(1.0, self.coordinates * self.exact_per_coordinate)",
     "        return self.coordinates * self.exact_per_coordinate",
     "the composed exact distance can exceed 1"),
    ("composed_exact_uses_bound",
     "        return min(1.0, self.coordinates * self.exact_per_coordinate)",
     "        return min(1.0, self.coordinates * self.bound_per_coordinate)",
     "the composed exact distance is built from the per-coordinate bound"),
    ("composed_bound_ignores_coordinates",
     "        return min(1.0, self.coordinates * self.bound_per_coordinate)",
     "        return min(1.0, self.bound_per_coordinate)",
     "the composed bound is the per-coordinate bound, not multiplied by the coordinate count"),
    ("bound_sound_direction_flipped",
     "        return self.bound_per_coordinate >= self.exact_per_coordinate",
     "        return self.bound_per_coordinate <= self.exact_per_coordinate",
     "a bound above the exact value is reported unsound and one below it sound"),
    ("bound_sound_regains_tolerance",
     "        return self.bound_per_coordinate >= self.exact_per_coordinate",
     "        return self.bound_per_coordinate >= self.exact_per_coordinate * 0.999999",
     "a bound up to one part per million below the exact value is reported sound again"),
    ("log2_composed_natural_log",
     "        value = self.composed_bound\n"
     '        return math.log2(value) if value > 0 else float("-inf")',
     "        value = self.composed_bound\n"
     '        return math.log(value) if value > 0 else float("-inf")',
     "log2_composed_bound returns a natural log"),
    ("total_exact_sums_bounds",
     "        return min(1.0, sum(p.composed_exact for p in self.profiles))",
     "        return min(1.0, sum(p.composed_bound for p in self.profiles))",
     "the transcript's exact total is the sum of composed bounds"),
    ("total_bound_uncapped",
     "        return min(1.0, sum(p.composed_bound for p in self.profiles))",
     "        return sum(p.composed_bound for p in self.profiles)",
     "the transcript's total bound can exceed 1"),
    ("total_bound_max_not_sum",
     "        return min(1.0, sum(p.composed_bound for p in self.profiles))",
     "        return min(1.0, max(p.composed_bound for p in self.profiles))",
     "the transcript's total bound is the largest profile bound, not the sum"),
    ("meets_target_strict",
     "        return self.total_bound <= self.target",
     "        return self.total_bound < self.target",
     "a total bound exactly equal to the target is reported as missing it"),
    ("log2_total_zero_guard_admits_zero",
     "        value = self.total_bound\n"
     '        return math.log2(value) if value > 0 else float("-inf")',
     "        value = self.total_bound\n"
     '        return math.log2(value) if value >= 0 else float("-inf")',
     "log2_total_bound raises ValueError on a zero total instead of returning -inf"),
    ("summary_sigmas_unrounded",
     '                    "sigmas": round(p.sigmas, 3),',
     '                    "sigmas": p.sigmas,',
     "the summary publishes the unrounded sigmas figure"),
    ("summary_exact_is_bound",
     '                    "exact_per_coord": p.exact_per_coordinate,',
     '                    "exact_per_coord": p.bound_per_coordinate,',
     "the summary's exact_per_coord line carries the bound"),
    ("summary_composed_is_exact",
     '                    "composed_bound": p.composed_bound,',
     '                    "composed_bound": p.composed_exact,',
     "the summary's composed_bound line carries the composed exact distance"),
    ("summary_bound_sound_always_true",
     '                    "bound_sound": p.bound_is_sound,',
     '                    "bound_sound": True,',
     "the summary reports every bound sound"),
    ("transcript_default_target_moved",
     "def transcript_distance(profiles, target: float = 2.0 ** -100",
     "def transcript_distance(profiles, target: float = 2.0 ** -99",
     "the default transcript target is 2^-99"),
    ("transcript_empty_gate_removed",
     "    if not items:",
     "    if False:",
     "an empty profile list yields a transcript with zero distance instead of an error"),
    ("transcript_coordinates_not_passed",
     "        profile_distance(name, profile, coordinates)",
     "        profile_distance(name, profile, 1)",
     "every profile in a transcript is composed over one coordinate"),
    ("profile_distance_short_reference_sum",
     "        exact_per_coordinate=exact_statistical_distance(profile, extra_terms),",
     "        exact_per_coordinate=exact_statistical_distance(profile, 40),",
     "profile_distance carries the reference sum only 40 terms past T"),
    ("required_default_target_moved",
     "                             target: float = 2.0 ** -100) -> int:",
     "                             target: float = 2.0 ** -99) -> int:",
     "the default target of required_tail_for_target is 2^-99"),
    ("required_sigma_gate_admits_zero",
     "    if not 0 < sigma < math.inf:\n"
     '        raise DistanceError("sigma must be positive and finite")\n'
     "    if coordinates <= 0:",
     "    if not 0 <= sigma < math.inf:\n"
     '        raise DistanceError("sigma must be positive and finite")\n'
     "    if coordinates <= 0:",
     "a zero sigma is not refused first, so a call with zero sigma and zero coordinates names the coordinates"),
    ("required_coordinates_gate_admits_zero",
     "    if coordinates <= 0:",
     "    if coordinates < 0:",
     "zero coordinates reach the division and raise ZeroDivisionError instead of DistanceError"),
    ("required_target_gate_admits_zero",
     "    if not 0 < target < 1:",
     "    if not 0 <= target < 1:",
     "a zero target is accepted and a tail is returned for it"),
    ("required_target_gate_admits_one",
     "    if not 0 < target < 1:",
     "    if not 0 < target <= 1:",
     "a target of 1 is accepted and a tail is returned for it (tail 0 for a single coordinate)"),
    ("required_target_not_split",
     "    per_coordinate = target / coordinates",
     "    per_coordinate = target",
     "the target is not divided across the coordinates, so the tail is too small for many coordinates"),
    ("required_search_cap_inclusive",
     "    if low > 10 ** 7:",
     "    if low >= 10 ** 7:",
     "a required tail of exactly 10^7 is refused"),
    ("required_expand_on_equality",
     "    while closed_form_bound(sigma, high) > per_coordinate:",
     "    while closed_form_bound(sigma, high) >= per_coordinate:",
     "the range keeps growing while the bound equals the per-coordinate target, so a target that underflows to zero per coordinate is refused"),
    ("required_bisect_strict",
     "        if closed_form_bound(sigma, middle) <= per_coordinate:",
     "        if closed_form_bound(sigma, middle) < per_coordinate:",
     "a tail whose bound equals the target exactly is not accepted, so one more is returned"),
    ("required_bisect_overshoots",
     "            high = middle\n",
     "            high = middle - 1\n",
     "the bisection drops the candidate that met the target and can return a tail that misses it"),
    ("bound_sound_strict",
     "        return self.bound_per_coordinate >= self.exact_per_coordinate",
     "        return self.bound_per_coordinate > self.exact_per_coordinate",
     "a bound exactly equal to the exact value, including a bound and exact value that are both zero, is reported unsound"),
    ("total_exact_uncapped",
     "        return min(1.0, sum(p.composed_exact for p in self.profiles))",
     "        return sum(p.composed_exact for p in self.profiles)",
     "the transcript's exact total can exceed 1"),
    ("meets_target_uses_exact",
     "        return self.total_bound <= self.target",
     "        return self.total_exact <= self.target",
     "the target verdict reads the exact total instead of the certified bound, so a transcript whose bound misses the target but whose exact total meets it is reported as meeting it"),
    ("transcript_target_ignored",
     "    return TranscriptDistance(profiles=items, target=target)",
     "    return TranscriptDistance(profiles=items, target=2.0 ** -100)",
     "transcript_distance ignores the caller's target and always uses 2^-100"),
    ("transcript_single_profile_refused",
     "    if not items:",
     "    if len(items) < 2:",
     'a transcript of a single profile is refused with "no profiles supplied"'),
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
