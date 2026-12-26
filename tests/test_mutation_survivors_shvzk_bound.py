"""Tests that close the survivors of the `pqct/shvzk_bound.py` campaign.

The tests that name the module check its arithmetic against itself: the
family bound against the module's own per-coordinate figure, the Lemma 6
floor against the module's own constant, so moving the constant or taking
the larger term instead of the sum changes both sides alike. The paper
profile is only checked through wide bands (a total above -20 at six sigma,
a required tail between 12.0 and 12.6, a total below -85), which stay true
when phi, a shift bound, a family's sigma or the solver's step count moves.
`paper_profile_bound` is always called with an explicit tail, so the
shipped default is never exercised; the dominance boundary and the
underflow sentinel are never reached; and of the published dictionaries
only the commitment line and a few prose phrases of `finding` and `status`
are read, so every family line, the totals, and the numeric blocks of
`assessment` can carry any value.

Every figure here is checked against a pinned constant, a closed form written
in the test or a second implementation (the paper profile, the summary, the
tail solver), at arguments where each term of the bound shows. The
truncation closed form, which lives in `truncation_distance` and not in the
module under test, is replaced by exact powers of two where the arithmetic
of the composition is under test, so the expected values are exact. The
expected `finding` text copies the module's prose. Until 2026-12-25 that
prose quoted a "12.25-sigma" figure no solver returns; it now quotes the
tail `truncation_distance.required_tail_for_target` computes, recomputed
here, and `CodeFindingsFixed` pins the four code findings fixed that day.
"""

import dataclasses
import math
import unittest
from unittest import mock

from pqct import protocol1_sampling, truncation_distance
from pqct.shvzk_bound import (
    LEMMA6_LOG2_DISTANCE,
    ResponseFamily,
    SHVZKBound,
    SHVZKError,
    assessment,
    paper_profile_bound,
    required_tail_multiplier_for,
    shipped_tail_sigmas,
)

ARGUMENT = (
    "Delta(Honest|acc, Sim|acc) <= sum over response coords of "
    "(Lemma6 2^-100 + truncation); commitments add 0 by "
    "data-processing (deterministic function of responses)"
)
COMMITMENT = "0 (data-processing inequality)"

# Gao Section 8 profile, written out: S=2, k=d=64, m=60, phi=15, p=8, w=56, B=1.
G_COORDS = 2 * 64 * 64          # 8192
Z_COORDS = 60 * 64              # 3840
T1 = 8 * math.sqrt(3584)        # p*sqrt(w*k)
T2 = 448 * math.sqrt(11520)     # B*w*p*sqrt(3*m*d)
PHI = 15.0


def truncation_fixed_at(value):
    return mock.patch.object(truncation_distance, "closed_form_bound",
                             lambda sigma, tail: value)


def expected_profile(mult):
    return SHVZKBound((
        ResponseFamily("g (D1)", G_COORDS, PHI * T1, int(mult * PHI * T1)),
        ResponseFamily("z_g (D2)", Z_COORDS, PHI * T2, int(mult * PHI * T2)),
        ResponseFamily("z_b (D2)", Z_COORDS, PHI * T2, int(mult * PHI * T2)),
    ))


def reference_summary(mult):
    """A second implementation of the bound and its summary."""
    rows, fam_logs = [], []
    for name, coords, sigma in (("g (D1)", G_COORDS, PHI * T1),
                                ("z_g (D2)", Z_COORDS, PHI * T2),
                                ("z_b (D2)", Z_COORDS, PHI * T2)):
        tail = int(mult * PHI * (T1 if name.startswith("g") else T2))
        e = math.erfc(tail / (sigma * math.sqrt(2.0)))
        trunc = math.log2(e) if e > 0 else -1e9
        fam = math.log2(2.0 ** -100 + 2.0 ** trunc) + math.log2(coords)
        fam_logs.append(fam)
        rows.append({"name": name, "coordinates": coords, "sigma": sigma,
                     "tail": tail, "truncation_log2_per_coord": round(trunc, 1),
                     "family_log2": round(fam, 1)})
    total = math.log2(sum(2.0 ** f for f in fam_logs))
    floor = -100.0 + math.log2(15872)
    return {
        "argument": ARGUMENT,
        "families": rows,
        "total_coordinates": 15872,
        "total_log2_distance": round(total, 1),
        "lemma6_only_log2": round(floor, 1),
        "truncation_dominates": total > floor + 1.0,
        "commitment_contribution": COMMITMENT,
    }, total, floor


def reference_tail(target_log2, coords):
    """Own bisection on a wider bracket: erfc(t/sqrt2) = 2^target / coords."""
    goal = 2.0 ** (target_log2 - math.log2(coords))
    lo, hi = 0.0, 64.0
    for _ in range(300):
        mid = (lo + hi) / 2
        if math.erfc(mid / math.sqrt(2.0)) > goal:
            lo = mid
        else:
            hi = mid
    return hi


class Constants(unittest.TestCase):
    def test_the_lemma6_constant_is_minus_100(self):
        self.assertEqual(LEMMA6_LOG2_DISTANCE, -100.0)


class Truncation(unittest.TestCase):
    def test_the_truncation_figure_is_log2_erfc_tail_over_sigma_root2(self):
        fam = ResponseFamily("f", 1, 10.0, 20)
        self.assertAlmostEqual(fam.truncation_log2_per_coord,
                               math.log2(math.erfc(math.sqrt(2.0))), places=12)

    def test_an_underflowed_truncation_reports_the_sentinel(self):
        self.assertEqual(math.erfc(100 / math.sqrt(2.0)), 0.0)
        self.assertEqual(ResponseFamily("f", 1, 1.0, 100).truncation_log2_per_coord, -1e9)


class Composition(unittest.TestCase):
    def test_per_coordinate_bound_is_the_sum_of_both_terms(self):
        with truncation_fixed_at(2.0 ** -100):
            fam = ResponseFamily("f", 4, 3.0, 7)
            self.assertEqual(fam.truncation_log2_per_coord, -100.0)
            self.assertEqual(fam.per_coord_log2, -99.0)
            self.assertEqual(fam.family_log2, -97.0)

    def test_the_bound_sums_families_and_sits_on_the_dominance_boundary(self):
        """4 + 12 coords at 2^-99 each: total 2^-95; floor 2^-96; -95 > -95 is False."""
        with truncation_fixed_at(2.0 ** -100):
            bound = SHVZKBound((ResponseFamily("a", 4, 3.0, 7),
                                ResponseFamily("b", 12, 5.0, 11)))
            self.assertEqual(bound.total_coordinates, 16)
            self.assertEqual(bound.total_log2, -95.0)
            self.assertEqual(bound.lemma6_only_log2, -96.0)
            self.assertIs(bound.truncation_dominates, False)
            self.assertEqual(bound.summary(), {
                "argument": ARGUMENT,
                "families": [
                    {"name": "a", "coordinates": 4, "sigma": 3.0, "tail": 7,
                     "truncation_log2_per_coord": -100.0, "family_log2": -97.0},
                    {"name": "b", "coordinates": 12, "sigma": 5.0, "tail": 11,
                     "truncation_log2_per_coord": -100.0, "family_log2": -95.4},
                ],
                "total_coordinates": 16,
                "total_log2_distance": -95.0,
                "lemma6_only_log2": -96.0,
                "truncation_dominates": False,
                "commitment_contribution": COMMITMENT,
            })

    def test_truncation_dominates_two_bits_above_the_floor(self):
        """Per coord 2^-100 + 2^-98 = 5 * 2^-100: total log2(5) - 96 = -93.68."""
        with truncation_fixed_at(2.0 ** -98):
            bound = SHVZKBound((ResponseFamily("a", 4, 3.0, 7),
                                ResponseFamily("b", 12, 5.0, 11)))
            self.assertAlmostEqual(bound.total_log2, math.log2(5) - 96, places=12)
            self.assertIs(bound.truncation_dominates, True)
            summary = bound.summary()
            # log2(5) - 96 = -93.678..., published to a tenth of a bit.
            self.assertEqual(summary["total_log2_distance"], -93.7)
            self.assertEqual(summary["lemma6_only_log2"], -96.0)
            self.assertEqual(summary["truncation_dominates"], True)

    def test_truncation_dominates_one_and_a_half_bits_above_the_floor(self):
        """Per coord 2^-100 + 2^-99 = 3 * 2^-100: total log2(3) - 96, between
        one and two bits above the floor, so the one-bit margin says dominated."""
        with truncation_fixed_at(2.0 ** -99):
            bound = SHVZKBound((ResponseFamily("a", 4, 3.0, 7),
                                ResponseFamily("b", 12, 5.0, 11)))
            self.assertAlmostEqual(bound.total_log2, math.log2(3) - 96, places=12)
            self.assertEqual(bound.lemma6_only_log2, -96.0)
            self.assertIs(bound.truncation_dominates, True)


class ShippedTail(unittest.TestCase):
    def test_the_shipped_tail_is_13(self):
        self.assertEqual(shipped_tail_sigmas(), 13)

    def test_the_shipped_tail_follows_the_sampler(self):
        with mock.patch.object(protocol1_sampling, "ZK_TAIL_SIGMAS", 9):
            self.assertEqual(shipped_tail_sigmas(), 9)
            self.assertEqual(paper_profile_bound(), expected_profile(9.0))


class PaperProfile(unittest.TestCase):
    def test_the_profile_at_a_non_default_tail(self):
        bound = paper_profile_bound(10.0)
        self.assertEqual(bound, expected_profile(10.0))
        self.assertEqual([f.coordinates for f in bound.families], [8192, 3840, 3840])
        self.assertAlmostEqual(bound.families[0].sigma, 120 * math.sqrt(3584), places=6)
        self.assertAlmostEqual(bound.families[1].sigma, 6720 * math.sqrt(11520), places=4)

    def test_the_default_profile_is_the_shipped_tail(self):
        self.assertEqual(paper_profile_bound(), expected_profile(13.0))


class RequiredTail(unittest.TestCase):
    def test_the_default_solves_minus_100_over_15872_coordinates(self):
        got = required_tail_multiplier_for()
        self.assertAlmostEqual(got, reference_tail(-100.0, 15872), places=9)
        self.assertGreater(got, 12.34)
        self.assertLess(got, 12.36)

    def test_a_non_default_target_and_count(self):
        self.assertAlmostEqual(required_tail_multiplier_for(-90.0, 1024),
                               reference_tail(-90.0, 1024), places=9)


class Assessment(unittest.TestCase):
    def check(self, shipped):
        report = assessment()
        report.pop("status")
        shipped_summary, total, floor = reference_summary(float(shipped))
        toy_summary, toy_total, _ = reference_summary(6.0)
        needed = reference_tail(-100.0, 15872)
        tight_summary, tight_total, _ = reference_summary(needed)
        solver = max(truncation_distance.required_tail_for_target(s, 15872) / s
                     for s in (PHI * T1, PHI * T2))
        covers = "covers" if shipped >= solver else "falls short of"
        finding = (
            f"At the shipped {shipped}-sigma sampler tail (ZK_TAIL_SIGMAS) "
            f"the SHVZK bound is 2^{total:.0f} (Lemma-6 floor "
            f"2^{floor:.0f}). The OLD 6-sigma toy default "
            f"gave a truncation-dominated 2^{toy_total:.0f} instead "
            f"of that floor. Raising the tail to ~{needed:.2f} sigma reaches "
            f"2^{tight_total:.0f}; truncation_distance's own solver "
            f"(required_tail_for_target, the same 2^-100 over the same "
            f"15872 coordinates) puts it at {solver:.2f} sigma, and the "
            f"shipped {shipped} sigma {covers} it. SHVZK and the truncation "
            f"item are the SAME parameter."
        )
        self.assertEqual(report, {
            "with_shipped_tail": {"tail_multiplier_sigmas": shipped, **shipped_summary},
            "with_old_toy_tail_6sigma": toy_summary,
            "with_required_tail": {"tail_multiplier_sigmas": round(needed, 2),
                                   **tight_summary},
            "finding": finding,
        })

    def test_the_report_at_the_shipped_tail(self):
        self.check(13)

    def test_the_report_follows_a_different_sampler_tail(self):
        with mock.patch.object(protocol1_sampling, "ZK_TAIL_SIGMAS", 9):
            self.check(9)


class CodeFindingsFixed(unittest.TestCase):
    """The four ROADMAP code findings on this module, fixed 2026-12-25.

    Each test here failed on 1417fc8: the docstring put the 12.35-sigma
    figure on a per-coordinate target, the finding quoted a 12.25-sigma
    figure that no solver returns, `SHVZKError` was never raised (a tail of 0
    reported a total of 2^13.95), and `commitment_distance_log2` was a field
    nothing read.
    """

    def test_the_per_coordinate_and_all_coordinate_tails(self):
        """2^-100 per coordinate needs ~11.54 sigma; 12.35 sigma gives 2^-114
        per coordinate, which is 2^-100 over all 15872 coordinates."""
        self.assertAlmostEqual(required_tail_multiplier_for(-100.0, 1), 11.544, places=3)
        self.assertAlmostEqual(math.log2(math.erfc(12.35 / math.sqrt(2.0))), -114.0, places=1)
        self.assertAlmostEqual(required_tail_multiplier_for(-100.0, 15872), 12.348, places=3)

    def test_the_docstring_states_those_tails(self):
        doc = " ".join(paper_profile_bound.__doc__.split())
        self.assertNotIn("per coordinate needs ~12.35", doc)
        self.assertIn("2^-100 per coordinate needs ~11.54 sigma", doc)
        self.assertIn("~12.35 sigma is the tail for 2^-100 over all 15872 coordinates", doc)

    def test_the_finding_quotes_the_truncation_solver_not_12_25(self):
        finding = assessment()["finding"]
        self.assertNotIn("12.25", finding)
        bound = paper_profile_bound(13.0)
        solver = max(
            truncation_distance.required_tail_for_target(f.sigma, 15872) / f.sigma
            for f in bound.families)
        self.assertLess(abs(solver - required_tail_multiplier_for()), 0.01)
        self.assertIn(f"puts it at {solver:.2f} sigma", finding)
        self.assertIn("the shipped 13 sigma covers it", finding)

    def test_the_finding_says_when_the_shipped_tail_falls_short(self):
        with mock.patch.object(protocol1_sampling, "ZK_TAIL_SIGMAS", 9):
            self.assertIn("the shipped 9 sigma falls short of it", assessment()["finding"])

    def test_shvzk_error_is_a_value_error(self):
        self.assertTrue(issubclass(SHVZKError, ValueError))

    def test_a_tail_of_zero_is_refused(self):
        with self.assertRaises(SHVZKError):
            ResponseFamily("f", 1, 1000.0, 0)

    def test_bad_family_fields_are_refused(self):
        for args in (("f", 1, 10.0, -1), ("f", 1, 10.0, 1.5), ("f", 1, 10.0, True),
                     ("f", 0, 10.0, 5), ("f", -4, 10.0, 5), ("f", 2.0, 10.0, 5),
                     ("f", 1, 0.0, 5), ("f", 1, -3.0, 5),
                     ("f", 1, math.nan, 5), ("f", 1, math.inf, 5)):
            with self.subTest(args=args), self.assertRaises(SHVZKError):
                ResponseFamily(*args)

    def test_the_smallest_valid_family_is_accepted(self):
        fam = ResponseFamily("f", 1, 1.0, 1)
        self.assertAlmostEqual(fam.truncation_log2_per_coord,
                               math.log2(math.erfc(1 / math.sqrt(2.0))), places=12)

    def test_an_empty_bound_is_refused(self):
        with self.assertRaises(SHVZKError):
            SHVZKBound(())

    def test_a_bad_tail_multiplier_is_refused(self):
        for mult in (0.0, -1.0, math.nan, math.inf, 1e-9):
            with self.subTest(mult=mult), self.assertRaises(SHVZKError):
                paper_profile_bound(mult)

    def test_the_unread_commitment_field_is_gone(self):
        self.assertEqual([f.name for f in dataclasses.fields(SHVZKBound)], ["families"])


if __name__ == "__main__":
    unittest.main()
