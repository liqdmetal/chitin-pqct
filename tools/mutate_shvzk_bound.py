"""Mutation campaign for `pqct/shvzk_bound.py` (the SHVZK statistical-distance bound).

The module bounds the SHVZK statistical distance of Gao's Section 8 profile
in log2: per response coordinate it adds Lemma 6's 2^-100 to the truncation
term, sums over the coordinates of each response family, and solves for the
tail that meets a target. This campaign asks whether a wrong term, count,
default or published line is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_shvzk_bound.py          # human report, exit 0 = measurable
    python tools/mutate_shvzk_bound.py --json   # machine report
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

TARGET = "pqct/shvzk_bound.py"

FALLBACK_SLICE_SHVZK_BOUND = (
    "tests/test_shvzk_bound.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_SHVZK_BOUND


MUTANTS = (
    ("lemma6_constant_moved",
     "LEMMA6_LOG2_DISTANCE = -100.0   # Gao Lemma 6, stated constant",
     "LEMMA6_LOG2_DISTANCE = -99.0   # Gao Lemma 6, stated constant",
     "the cited Lemma 6 distance is 2^-99 instead of 2^-100"),
    ("truncation_sigma_and_tail_swapped",
     "        value = closed_form_bound(self.sigma, self.tail)",
     "        value = closed_form_bound(self.tail, self.sigma)",
     "the truncation distance is computed with sigma and tail exchanged"),
    ("truncation_zero_guard_admits_zero",
     "        return math.log2(value) if value > 0 else -1e9",
     "        return math.log2(value) if value >= 0 else -1e9",
     "a truncation distance that underflows to zero raises instead of reporting -1e9"),
    ("truncation_natural_log",
     "        return math.log2(value) if value > 0 else -1e9",
     "        return math.log(value) if value > 0 else -1e9",
     "the per-coordinate truncation figure is a natural log, not log2"),
    ("lemma6_term_dropped",
     "        a = 2.0 ** LEMMA6_LOG2_DISTANCE",
     "        a = 0.0",
     "the per-coordinate bound omits the Lemma 6 term"),
    ("truncation_term_dropped",
     "        b = 2.0 ** self.truncation_log2_per_coord",
     "        b = 0.0",
     "the per-coordinate bound omits the truncation term"),
    ("per_coord_max_not_sum",
     "        return math.log2(a + b)",
     "        return math.log2(max(a, b))",
     "the per-coordinate bound is the larger term, not the sum"),
    ("family_divides_by_coordinates",
     "        return self.per_coord_log2 + math.log2(self.coordinates)",
     "        return self.per_coord_log2 - math.log2(self.coordinates)",
     "the family bound divides by the coordinate count instead of multiplying"),
    ("commitment_default_nonzero",
     "    commitment_distance_log2: float = -1e9   # exactly zero: data-processing",
     "    commitment_distance_log2: float = 0.0   # exactly zero: data-processing",
     "the published commitment distance is 2^0 = 1 instead of effectively zero"),
    ("total_coordinates_counts_families",
     "        return sum(f.coordinates for f in self.families)",
     "        return len(self.families)",
     "the total coordinate count is the number of families"),
    ("total_is_max_family",
     "        return math.log2(sum(2.0 ** f.family_log2 for f in self.families))",
     "        return math.log2(max(2.0 ** f.family_log2 for f in self.families))",
     "the total bound is the largest family, not the sum over families"),
    ("total_forgets_coordinates",
     "        return math.log2(sum(2.0 ** f.family_log2 for f in self.families))",
     "        return math.log2(sum(2.0 ** f.per_coord_log2 for f in self.families))",
     "the total bound sums one coordinate per family"),
    ("lemma6_floor_ignores_coordinates",
     "        return LEMMA6_LOG2_DISTANCE + math.log2(self.total_coordinates)",
     "        return LEMMA6_LOG2_DISTANCE + math.log2(len(self.families))",
     "the Lemma 6 floor composes over families instead of coordinates"),
    ("dominates_boundary_inclusive",
     "        return self.total_log2 > self.lemma6_only_log2 + 1.0",
     "        return self.total_log2 >= self.lemma6_only_log2 + 1.0",
     "truncation is said to dominate when the total sits exactly one bit above the floor"),
    ("dominates_direction_flipped",
     "        return self.total_log2 > self.lemma6_only_log2 + 1.0",
     "        return self.total_log2 < self.lemma6_only_log2 + 1.0",
     "truncation is said to dominate exactly when it does not"),
    ("summary_coordinates_is_total",
     '                    "coordinates": f.coordinates,',
     '                    "coordinates": self.total_coordinates,',
     "each family line publishes the total coordinate count"),
    ("summary_sigma_is_tail",
     '                    "sigma": f.sigma,',
     '                    "sigma": f.tail,',
     "each family line publishes the tail as sigma"),
    ("summary_family_is_per_coord",
     '                    "family_log2": round(f.family_log2, 1),',
     '                    "family_log2": round(f.per_coord_log2, 1),',
     "each family line publishes the per-coordinate bound as the family bound"),
    ("summary_total_is_floor",
     '            "total_log2_distance": round(self.total_log2, 1),',
     '            "total_log2_distance": round(self.lemma6_only_log2, 1),',
     "the summary publishes the Lemma 6 floor as the total distance"),
    ("summary_dominates_negated",
     '            "truncation_dominates": self.truncation_dominates,',
     '            "truncation_dominates": not self.truncation_dominates,',
     "the summary publishes the negation of truncation_dominates"),
    ("shipped_tail_hardcoded",
     "    return int(ZK_TAIL_SIGMAS)",
     "    return 13",
     "the shipped tail no longer follows ZK_TAIL_SIGMAS"),
    ("default_tail_test_inverted",
     "    if tail_multiplier is None:",
     "    if tail_multiplier is not None:",
     "an explicit tail is replaced by the shipped tail and the default crashes"),
    ("default_tail_is_old_toy",
     "        tail_multiplier = float(shipped_tail_sigmas())",
     "        tail_multiplier = 6.0",
     "the default tail is the old 6-sigma toy value, not the shipped tail"),
    ("profile_s_is_one",
     "    S, k, d, m = 2, 64, 64, 60",
     "    S, k, d, m = 1, 64, 64, 60",
     "the paper profile uses S=1, halving the g family"),
    ("phi_moved",
     "    phi = 15.0",
     "    phi = 16.0",
     "sigma is 16*T instead of 15*T"),
    ("t2_dimension_moved",
     "    t2 = 1 * 56 * 8 * math.sqrt(3 * m * d)     # B*w*p*sqrt(3md) for z",
     "    t2 = 1 * 56 * 8 * math.sqrt(2 * m * d)     # B*w*p*sqrt(3md) for z",
     "the z shift bound uses sqrt(2md) instead of sqrt(3md)"),
    ("z_g_sigma_uses_t1",
     '        ResponseFamily("z_g (D2)", m * d,     phi * t2, int(tail_multiplier * phi * t2)),',
     '        ResponseFamily("z_g (D2)", m * d,     phi * t1, int(tail_multiplier * phi * t2)),',
     "the z_g family uses the g shift bound for sigma"),
    ("required_default_target_moved",
     "def required_tail_multiplier_for(target_log2: float = -100.0,",
     "def required_tail_multiplier_for(target_log2: float = -99.0,",
     "the default target is 2^-99 instead of 2^-100"),
    ("required_per_coord_adds_coords",
     "    per_coord = target_log2 - math.log2(total_coords)",
     "    per_coord = target_log2 + math.log2(total_coords)",
     "the per-coordinate target is multiplied by the coordinate count instead of divided"),
    ("bisection_upper_bound_low",
     "    lo, hi = 1.0, 40.0",
     "    lo, hi = 1.0, 10.0",
     "the bisection cannot exceed 10 sigma and returns 10 for the -100 target"),
    ("bisection_too_few_steps",
     "    for _ in range(200):",
     "    for _ in range(8):",
     "the bisection stops after 8 halvings and is far from converged"),
    ("bisection_direction_flipped",
     "        if math.erfc(mid / math.sqrt(2)) > target:",
     "        if math.erfc(mid / math.sqrt(2)) < target:",
     "the bisection moves the wrong way and returns the upper limit"),
    ("assessment_default_hardcoded",
     "    default = paper_profile_bound(float(shipped))",
     "    default = paper_profile_bound(13.0)",
     "the shipped-tail block no longer follows ZK_TAIL_SIGMAS"),
    ("assessment_old_toy_moved",
     "    old_toy = paper_profile_bound(6.0)",
     "    old_toy = paper_profile_bound(7.0)",
     "the old-toy block is computed at 7 sigma while labelled 6 sigma"),
    ("assessment_needed_target_moved",
     "    needed = required_tail_multiplier_for(-100.0, default.total_coordinates)",
     "    needed = required_tail_multiplier_for(-99.0, default.total_coordinates)",
     "the required tail is solved for 2^-99 instead of 2^-100"),
    ("assessment_tightened_uses_rounded",
     "    tightened = paper_profile_bound(needed)",
     "    tightened = paper_profile_bound(round(needed, 1))",
     "the required-tail block is computed at the tail rounded to 0.1 sigma"),
    ("assessment_old_toy_is_default",
     '        "with_old_toy_tail_6sigma": old_toy.summary(),',
     '        "with_old_toy_tail_6sigma": default.summary(),',
     "the old-toy block publishes the shipped-tail summary"),
    ("finding_total_is_floor",
     '            f"the SHVZK bound is 2^{default.total_log2:.0f} (Lemma-6 floor "',
     '            f"the SHVZK bound is 2^{default.lemma6_only_log2:.0f} (Lemma-6 floor "',
     "the finding quotes the Lemma 6 floor as the shipped bound"),
    ("truncation_sentinel_is_zero",
     "        return math.log2(value) if value > 0 else -1e9",
     "        return math.log2(value) if value > 0 else 0.0",
     "an underflowed truncation distance is reported as 2^0 = 1 instead of the -1e9 sentinel"),
    ("dominance_margin_two",
     "        return self.total_log2 > self.lemma6_only_log2 + 1.0",
     "        return self.total_log2 > self.lemma6_only_log2 + 2.0",
     "truncation is said to dominate only more than two bits above the floor"),
    ("dominates_always_true",
     "        return self.total_log2 > self.lemma6_only_log2 + 1.0",
     "        return True",
     "truncation is always said to dominate"),
    ("summary_total_rounded_to_integer",
     '            "total_log2_distance": round(self.total_log2, 1),',
     '            "total_log2_distance": round(self.total_log2, 0),',
     "the summary rounds the total to a whole bit instead of a tenth"),
    ("required_default_coords_moved",
     "                                 total_coords: int = 15872) -> float:",
     "                                 total_coords: int = 16384) -> float:",
     "the default coordinate count is 16384 instead of 15872"),
    ("bisection_erfc_without_sqrt2",
     "        if math.erfc(mid / math.sqrt(2)) > target:",
     "        if math.erfc(mid) > target:",
     "the solver uses erfc(t) instead of erfc(t/sqrt2), so it solves in units of sigma*sqrt2"),
    ("assessment_shipped_label_hardcoded",
     '            "tail_multiplier_sigmas": shipped,',
     '            "tail_multiplier_sigmas": 13,',
     "the shipped-tail block labels its tail 13 whatever ZK_TAIL_SIGMAS is"),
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
