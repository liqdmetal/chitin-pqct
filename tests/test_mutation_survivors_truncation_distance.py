"""Tests that close the survivors of the `pqct/truncation_distance.py` campaign.

The tests that name the module check the exact distance against a brute-force
half-L1 sum that shares its truncation of the reference series, and only at
sigma of 8 or less, where any reach of a few hundred terms is already exact,
so neither `extra_terms`, its default, nor the reach `profile_distance` uses
is ever seen. Refusals are caught as any `DistanceError`, never by message:
the sigma refusal of `exact_statistical_distance` is never reached, and the
order of the solver's refusals is never looked at. `sigmas_of_tail` is only
called to be refused, and the `sigmas` property is never read. The one sum of
two profiles is compared to fifteen absolute places where one profile's term
sits ten orders of magnitude below the other, so taking the larger term, or
dropping the cap at one, passes. The summary dictionary, `log2_composed_bound`,
`log2_total_bound` at zero, `total_exact` (and its cap at one),
`composed_exact`, the soundness tolerance and its equality edge, the equality
edge of `meets_target`, and the default target of `transcript_distance` are
never read. Every transcript there either meets its target on both the exact
total and the bound or misses it on both, so nothing shows which of the two
`meets_target` reads; and `transcript_distance` is only ever given 2^-100 as
its target, so a function that dropped the caller's target would pass.
`required_tail_for_target` is checked for meeting its target and being
minimal by one, never at an exact tie, at a per-coordinate target that
underflows, or at the edge of its search-range gate.

Here the exact distance is compared with a second implementation that sums
the reference series far enough for the sigma in use; `ProfileDistance` and
`TranscriptDistance` are built directly from powers of two so the composed
figures and the whole summary are exact; every refusal is read by message;
and the tail solver is compared with a linear scan written in this file.
"""

import itertools
import math
import types
import unittest
from decimal import Decimal

from pqct.protocol1_sampling import FiniteDiscreteGaussian
from pqct.truncation_distance import (
    DistanceError,
    ProfileDistance,
    TranscriptDistance,
    closed_form_bound,
    exact_statistical_distance,
    profile_distance,
    required_tail_for_target,
    sigmas_of_tail,
    transcript_distance,
)

SIGMA_MSG = "sigma must be positive"


def reference_sd(sigma, tail, reach):
    """tail / S_inf with S_inf = 1 + 2*sum_{x>=1} rho, written independently."""
    rho = lambda x: math.exp(-x * x / (2.0 * sigma ** 2))
    near = 1.0 + 2.0 * math.fsum(rho(x) for x in range(1, tail + 1))
    far = 2.0 * math.fsum(rho(x) for x in range(tail + 1, tail + 1 + reach))
    return far / (near + far)


def scan_tail(sigma, coordinates, target):
    """Smallest T with erfc(T/(sigma*sqrt2)) <= target/coordinates, by scan."""
    share = target / coordinates
    for t in itertools.count():
        if math.erfc(t / (sigma * 2.0 ** 0.5)) <= share:
            return t


def pd(name, sigma, tail, coordinates, exact, bound):
    return ProfileDistance(name=name, sigma=sigma, tail=tail,
                           coordinates=coordinates,
                           exact_per_coordinate=exact,
                           bound_per_coordinate=bound)


class ExactDistance(unittest.TestCase):
    def assertRel(self, got, want, rel=1e-12):
        self.assertLessEqual(abs(got - want), rel * abs(want), (got, want))

    def test_matches_a_second_implementation_where_every_term_shows(self):
        for sigma, tail in ((1, 1), (3, 4), (2, 0), (5, 3)):
            with self.subTest(sigma=sigma, tail=tail):
                got = exact_statistical_distance(
                    FiniteDiscreteGaussian(Decimal(sigma), tail))
                self.assertRel(got, reference_sd(float(sigma), tail, 4000))

    def test_sigma_one_tail_one_by_hand(self):
        # 2*sum_{x>=2} e^{-x^2/2} over 1 + 2*sum_{x>=1} e^{-x^2/2}.
        far = 2 * sum(math.exp(-x * x / 2) for x in range(2, 40))
        total = 1 + 2 * sum(math.exp(-x * x / 2) for x in range(1, 40))
        self.assertRel(exact_statistical_distance(
            FiniteDiscreteGaussian(Decimal(1), 1)), far / total)

    def test_default_reach_covers_a_wide_sigma(self):
        # sigma 100, tail 0: 40 terms reach 0.4 sigma, 4000 reach 40 sigma.
        got = exact_statistical_distance(FiniteDiscreteGaussian(Decimal(100), 0))
        self.assertRel(got, reference_sd(100.0, 0, 6000), rel=1e-9)

    def test_extra_terms_is_honoured(self):
        sigma, tail = 1000.0, 2
        got = exact_statistical_distance(
            FiniteDiscreteGaussian(Decimal(1000), tail), extra_terms=3)
        rho = lambda x: math.exp(-x * x / (2 * sigma * sigma))
        far = 2 * (rho(3) + rho(4) + rho(5))
        near = sum(rho(x) for x in range(-2, 3))
        self.assertRel(got, far / (near + far))

    def test_sigma_refused_by_message(self):
        for sigma in (0, -2):
            with self.subTest(sigma=sigma):
                with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
                    exact_statistical_distance(
                        types.SimpleNamespace(sigma=sigma, tail=2))


class ClosedForm(unittest.TestCase):
    def test_value_written_out(self):
        self.assertAlmostEqual(closed_form_bound(3.0, 4),
                               math.erfc(4 / (3 * 2 ** 0.5)), places=15)
        self.assertAlmostEqual(closed_form_bound(1.0, 1), 0.31731050786291415,
                               places=14)
        self.assertEqual(closed_form_bound(1.0, 0), 1.0)

    def test_negative_tail_refused_by_message(self):
        with self.assertRaisesRegex(DistanceError, "tail must be non-negative"):
            closed_form_bound(1.0, -1)
        with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
            closed_form_bound(0.0, 4)

    def test_sigmas_of_tail(self):
        self.assertEqual(sigmas_of_tail(4.0, 10), 2.5)
        self.assertEqual(sigmas_of_tail(2.0, 0), 0.0)
        with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
            sigmas_of_tail(0.0, 4)


class Profile(unittest.TestCase):
    def test_composed_figures_are_exact(self):
        p = pd("a", 3.0, 10, 4, 2.0 ** -10, 2.0 ** -9)
        self.assertEqual(p.composed_exact, 2.0 ** -8)
        self.assertEqual(p.composed_bound, 2.0 ** -7)
        self.assertEqual(p.log2_composed_bound(), -7.0)
        self.assertEqual(p.sigmas, 10 / 3)

    def test_composed_figures_cap_at_one(self):
        p = pd("a", 1.0, 1, 10 ** 6, 0.5, 0.25)
        self.assertEqual(p.composed_exact, 1.0)
        self.assertEqual(p.composed_bound, 1.0)
        self.assertEqual(p.log2_composed_bound(), 0.0)

    def test_soundness_has_no_tolerance(self):
        self.assertTrue(pd("a", 1.0, 1, 1, 0.5, 0.75).bound_is_sound)
        self.assertFalse(pd("a", 1.0, 1, 1, 0.75, 0.5).bound_is_sound)
        # within one part per million below the exact value is still below
        # it (the 1e-6 slack was removed 2026-12-25)
        self.assertFalse(pd("a", 1.0, 1, 1, 1.0, 0.9999995).bound_is_sound)
        self.assertFalse(pd("a", 1.0, 1, 1, 1.0, 0.999998).bound_is_sound)
        # the edge itself: a bound equal to the exact value is sound
        self.assertTrue(pd("a", 1.0, 1, 1, 1.0, 1.0).bound_is_sound)
        # a bound and exact value that both underflow to zero are sound
        self.assertTrue(pd("a", 1.0, 40, 1, 0.0, 0.0).bound_is_sound)

    def test_profile_distance_fields(self):
        p = profile_distance("w", FiniteDiscreteGaussian(Decimal(50), 10), 7)
        self.assertEqual((p.name, p.sigma, p.tail, p.coordinates),
                         ("w", 50.0, 10, 7))
        want = reference_sd(50.0, 10, 4000)
        self.assertLessEqual(abs(p.exact_per_coordinate - want), 1e-12 * want)
        self.assertAlmostEqual(p.bound_per_coordinate,
                               math.erfc(10 / (50 * 2 ** 0.5)), places=15)


class Transcript(unittest.TestCase):
    def report(self, target=2.0 ** -6):
        return TranscriptDistance(profiles=(
            pd("a", 3.0, 10, 4, 2.0 ** -10, 2.0 ** -9),
            pd("b", 2.0, 7, 8, 2.0 ** -11, 2.0 ** -12),
        ), target=target)

    def test_totals(self):
        r = self.report()
        self.assertEqual(r.total_exact, 2.0 ** -7)
        self.assertEqual(r.total_bound, 5 * 2.0 ** -9)
        self.assertAlmostEqual(r.log2_total_bound, math.log2(5 / 512), places=14)
        self.assertTrue(r.meets_target)

    def test_summary_whole(self):
        self.assertEqual(self.report().summary(), {
            "profiles": [
                {"name": "a", "sigma": 3.0, "tail": 10, "sigmas": 3.333,
                 "coordinates": 4, "exact_per_coord": 2.0 ** -10,
                 "bound_per_coord": 2.0 ** -9, "composed_bound": 2.0 ** -7,
                 "bound_sound": True},
                {"name": "b", "sigma": 2.0, "tail": 7, "sigmas": 3.5,
                 "coordinates": 8, "exact_per_coord": 2.0 ** -11,
                 "bound_per_coord": 2.0 ** -12, "composed_bound": 2.0 ** -9,
                 "bound_sound": False},
            ],
            "total_exact": 2.0 ** -7,
            "total_bound": 5 * 2.0 ** -9,
            "log2_total_bound": math.log2(5 / 512),
            "target": 2.0 ** -6,
            "meets_target": True,
        })

    def test_target_tie_is_met(self):
        r = self.report(target=5 * 2.0 ** -9)
        self.assertTrue(r.meets_target)
        self.assertFalse(self.report(target=2.0 ** -8).meets_target)
        # between the exact total (4 * 2^-9) and the bound (5 * 2^-9): the
        # verdict follows the bound, so it is missed
        self.assertFalse(self.report(target=9 * 2.0 ** -10).meets_target)

    def test_total_bound_caps_at_one(self):
        r = TranscriptDistance(profiles=(pd("a", 1.0, 1, 1, 0.75, 0.75),
                                         pd("b", 1.0, 1, 1, 0.75, 0.75)),
                               target=0.5)
        self.assertEqual(r.total_bound, 1.0)
        self.assertEqual(r.total_exact, 1.0)

    def test_zero_total_logs_minus_infinity(self):
        r = TranscriptDistance(profiles=(pd("a", 1.0, 1, 3, 0.0, 0.0),),
                               target=0.5)
        self.assertEqual(r.log2_total_bound, float("-inf"))
        self.assertEqual(r.profiles[0].log2_composed_bound(), float("-inf"))

    def test_transcript_distance_passes_coordinates_and_default_target(self):
        g = FiniteDiscreteGaussian(Decimal(2), 3)
        r = transcript_distance((("t", g, 64), ("u", g, 5)))
        self.assertEqual([p.coordinates for p in r.profiles], [64, 5])
        self.assertEqual(r.target, 2.0 ** -100)
        self.assertAlmostEqual(r.total_bound, min(1.0, 69 * math.erfc(1.5 / 2 ** 0.5)),
                               places=15)

    def test_transcript_distance_keeps_the_callers_target(self):
        g = FiniteDiscreteGaussian(Decimal(2), 3)
        r = transcript_distance((("t", g, 1),), target=0.25)
        self.assertEqual(r.target, 0.25)
        # erfc(1.5/sqrt2) ~ 0.134 is under 0.25 but far above 2^-100
        self.assertTrue(r.meets_target)

    def test_a_single_profile_is_a_transcript(self):
        g = FiniteDiscreteGaussian(Decimal(2), 3)
        r = transcript_distance((("t", g, 3),))
        self.assertEqual([p.name for p in r.profiles], ["t"])
        self.assertEqual(r.profiles[0].coordinates, 3)

    def test_empty_refused_by_message(self):
        with self.assertRaisesRegex(DistanceError, "no profiles supplied"):
            transcript_distance(())


class RequiredTail(unittest.TestCase):
    def test_matches_a_linear_scan(self):
        for sigma, coordinates, target in ((1.0, 1, 2.0 ** -100),
                                           (2.0, 10 ** 6, 2.0 ** -100),
                                           (3.0, 7, 1e-5), (0.5, 3, 0.2),
                                           (8.0, 512, 2.0 ** -40)):
            with self.subTest(sigma=sigma, coordinates=coordinates):
                self.assertEqual(
                    required_tail_for_target(sigma, coordinates, target),
                    scan_tail(sigma, coordinates, target))

    def test_hand_values(self):
        # erfc(11/sqrt2) ~ 2^-91.1, erfc(12/sqrt2) ~ 2^-107.8 and
        # erfc(13/sqrt2) ~ 2^-125.9
        self.assertEqual(required_tail_for_target(1.0, 1), 12)
        self.assertEqual(required_tail_for_target(1.0, 1, 2.0 ** -99), 12)
        self.assertEqual(required_tail_for_target(1.0, 2 ** 10, 2.0 ** -100), 13)

    def test_default_target(self):
        self.assertEqual(required_tail_for_target(4.0, 3),
                         scan_tail(4.0, 3, 2.0 ** -100))
        # at sigma 20, 2^-99 and 2^-100 need different tails
        got = required_tail_for_target(20.0, 1)
        self.assertEqual(got, scan_tail(20.0, 1, 2.0 ** -100))
        self.assertNotEqual(got, scan_tail(20.0, 1, 2.0 ** -99))

    def test_exact_tie_is_accepted(self):
        target = math.erfc(5 / 2 ** 0.5)
        self.assertEqual(required_tail_for_target(1.0, 1, target), 5)

    def test_underflowing_share_is_solved(self):
        # 5e-324 / 2 rounds to 0.0, so the answer is where erfc underflows.
        self.assertEqual(required_tail_for_target(1.0, 2, 5e-324),
                         scan_tail(1.0, 2, 5e-324))

    def test_search_range_edge(self):
        # ceil(sigma)*32 = 5e6 doubles to exactly 1e7, which is still allowed.
        sigma = 156250.0
        t = required_tail_for_target(sigma, 1, 1e-300)
        self.assertLessEqual(math.erfc(t / (sigma * 2 ** 0.5)), 1e-300)
        self.assertGreater(math.erfc((t - 1) / (sigma * 2 ** 0.5)), 1e-300)
        # the gate reads the answer: 7413158 is under 1e7 although the
        # search bound passed it on the way
        self.assertEqual(required_tail_for_target(2e5, 1, 1e-300), 7413158)
        with self.assertRaisesRegex(DistanceError, "sane search range"):
            required_tail_for_target(3e5, 1, 1e-300)

    def test_refusals_by_message(self):
        with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
            required_tail_for_target(0.0, 0)
        with self.assertRaisesRegex(DistanceError, "coordinates must be positive"):
            required_tail_for_target(2.0, 0)
        for target in (0.0, 1.0):
            with self.subTest(target=target):
                with self.assertRaisesRegex(DistanceError, r"target must lie in \(0,1\)"):
                    required_tail_for_target(2.0, 10, target)


if __name__ == "__main__":
    unittest.main()
