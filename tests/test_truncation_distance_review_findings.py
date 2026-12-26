"""The five code findings the adversarial review recorded against `truncation_distance`.

Each was measured on the module as it stood at 1417fc8 and is pinned here:

1. The module docstring said c ~ 11.5 standard deviations buys 2^-100, but
   erfc(11.5/sqrt 2) is 2^-99.26; about 11.55 is needed. The docstring's own
   rule of thumb is read back and checked against erfc.
2. `required_tail_for_target(2e5, 1, 1e-300)` refused with "required tail
   exceeds a sane search range" because the gate tested the doubled search
   bound, not the answer. The minimal tail is 7413158, under the 10^7 limit,
   so it must be returned; a tail of exactly 10^7 is still allowed and one
   past it is still refused.
3. The reference sum stopped a fixed 4000 terms past the tail whatever sigma
   was, so the "exact" distance came out low for wide sigma (sigma 3000, tail
   100: 0.96774 against 0.97328), and `profile_distance` gave callers no way
   to lengthen it. The default reach now scales with sigma and
   `profile_distance` takes `extra_terms`.
4. A NaN sigma returned nan instead of being refused (and the "degenerate
   weight sum" gate, which could never fire, is gone). An infinite sigma is
   refused the same way.
5. `bound_is_sound` accepted a bound up to one part per million below the
   exact value although its docstring says the bound must never sit below it.
"""

import math
import re
import types
import unittest
from decimal import Decimal

import pqct.truncation_distance as td
from pqct.protocol1_sampling import FiniteDiscreteGaussian
from pqct.truncation_distance import (
    DistanceError,
    ProfileDistance,
    closed_form_bound,
    exact_statistical_distance,
    profile_distance,
    required_tail_for_target,
    sigmas_of_tail,
)

SIGMA_MSG = "sigma must be positive"


def long_reference_sd(sigma, tail, reach):
    rho = lambda x: math.exp(-x * x / (2.0 * sigma ** 2))
    near = 1.0 + 2.0 * math.fsum(rho(x) for x in range(1, tail + 1))
    far = 2.0 * math.fsum(rho(x) for x in range(tail + 1, tail + 1 + reach))
    return far / (near + far)


class DocstringRuleOfThumb(unittest.TestCase):
    def test_the_stated_sigma_count_buys_two_to_the_minus_100(self):
        doc = td.__doc__
        found = re.search(r"c [~=] ([0-9.]+) buys 2\^-100", doc)
        self.assertIsNotNone(found, "the docstring no longer states the rule")
        c = float(found.group(1))
        self.assertLessEqual(math.erfc(c / math.sqrt(2.0)), 2.0 ** -100, c)

    def test_eleven_and_a_half_is_named_as_short(self):
        # 11.5 sigma is the figure the docstring used to promise; it buys
        # only 2^-99.26, and the docstring now says so.
        self.assertAlmostEqual(math.log2(math.erfc(11.5 / math.sqrt(2.0))),
                               -99.26, places=2)
        self.assertIn("2^-99.26", td.__doc__)


class SearchRangeGateReadsTheAnswer(unittest.TestCase):
    def test_answer_under_the_limit_is_returned(self):
        t = required_tail_for_target(2e5, 1, 1e-300)
        self.assertEqual(t, 7413158)
        share = 1e-300
        self.assertLessEqual(closed_form_bound(2e5, t), share)
        self.assertGreater(closed_form_bound(2e5, t - 1), share)

    def test_answer_of_exactly_the_limit_is_returned(self):
        sigma = 5e5
        target = closed_form_bound(sigma, 10 ** 7)
        self.assertGreater(closed_form_bound(sigma, 10 ** 7 - 1), target)
        self.assertEqual(required_tail_for_target(sigma, 1, target), 10 ** 7)

    def test_answer_past_the_limit_is_refused(self):
        # minimal tail ~ 37.07 sigma ~ 1.1e7, just past the limit, and inside
        # one doubling of the search bound
        with self.assertRaisesRegex(DistanceError, "sane search range"):
            required_tail_for_target(296750.0, 1, 1e-300)
        # a sigma whose first search bound already exceeds the limit
        with self.assertRaisesRegex(DistanceError, "sane search range"):
            required_tail_for_target(1e6, 1)


class ReferenceSumReach(unittest.TestCase):
    def test_wide_sigma_default_reach_is_exact(self):
        got = exact_statistical_distance(
            FiniteDiscreteGaussian(Decimal(3000), 100))
        want = long_reference_sd(3000.0, 100, 60000)
        self.assertAlmostEqual(want, 0.97328, places=5)
        self.assertLessEqual(abs(got - want), 1e-12 * want, (got, want))

    def test_profile_distance_default_reach_is_exact_for_wide_sigma(self):
        p = profile_distance("w", FiniteDiscreteGaussian(Decimal(3000), 100), 1)
        want = long_reference_sd(3000.0, 100, 60000)
        self.assertLessEqual(abs(p.exact_per_coordinate - want), 1e-12 * want)

    def test_profile_distance_passes_extra_terms(self):
        g = FiniteDiscreteGaussian(Decimal(1000), 2)
        p = profile_distance("w", g, 1, extra_terms=3)
        self.assertEqual(p.exact_per_coordinate,
                         exact_statistical_distance(g, extra_terms=3))
        self.assertLessEqual(abs(p.exact_per_coordinate
                                 - long_reference_sd(1000.0, 2, 3)),
                             1e-12 * p.exact_per_coordinate)


class NonFiniteSigmaRefused(unittest.TestCase):
    def test_every_entry_point_refuses_nan_and_infinite_sigma(self):
        for sigma in (float("nan"), float("inf")):
            with self.subTest(sigma=sigma):
                with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
                    exact_statistical_distance(
                        types.SimpleNamespace(sigma=sigma, tail=2))
                with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
                    closed_form_bound(sigma, 4)
                with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
                    sigmas_of_tail(sigma, 4)
                with self.assertRaisesRegex(DistanceError, SIGMA_MSG):
                    required_tail_for_target(sigma, 1)


class SoundnessHasNoSlack(unittest.TestCase):
    def pd(self, exact, bound):
        return ProfileDistance(name="a", sigma=1.0, tail=1, coordinates=1,
                               exact_per_coordinate=exact,
                               bound_per_coordinate=bound)

    def test_a_bound_below_the_exact_value_is_unsound(self):
        self.assertFalse(self.pd(1.0, 0.9999995).bound_is_sound)
        self.assertFalse(self.pd(1.0, 0.999999).bound_is_sound)
        self.assertFalse(self.pd(1.0, 1.0 - 2.0 ** -52).bound_is_sound)

    def test_equal_and_above_are_sound(self):
        self.assertTrue(self.pd(1.0, 1.0).bound_is_sound)
        self.assertTrue(self.pd(0.0, 0.0).bound_is_sound)
        self.assertTrue(self.pd(0.5, 0.75).bound_is_sound)

    def test_real_profiles_stay_sound_without_slack(self):
        for sigma, tail in ((1, 1), (2, 8), (8, 40), (100, 0), (3000, 100),
                            (3000, 36000)):
            with self.subTest(sigma=sigma, tail=tail):
                p = profile_distance(
                    "p", FiniteDiscreteGaussian(Decimal(sigma), tail), 1)
                self.assertTrue(p.bound_is_sound)


if __name__ == "__main__":
    unittest.main()
