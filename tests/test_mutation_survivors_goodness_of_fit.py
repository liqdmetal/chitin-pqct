"""Tests that close the survivors of the `pqct/goodness_of_fit.py` campaign.

The tests that name the module read the chi-square p-value against a short
reference table and a large-degrees-of-freedom oracle, which pins the gamma
arithmetic, but nothing there evaluates the point x = a + 1 where the series
and the continued fraction meet, so routing that point to the other branch
goes unnoticed. Their input refusals are caught by exception type alone, never
by message, so a gate that is removed or moved by one, after which a later gate
or the math library raises instead, goes unnoticed; the series and
continued-fraction helpers are never called directly, so their own refusals
are invisible. The goodness-of-fit entry point is checked for which side of a
significance level its p-value lands on and for the sample total. The
statistic, the degrees of freedom, the bins used and the merged-bin count are
never compared with a value; the default `min_expected` is never relied on
where it matters; no probability sum sits on the tolerance; no bin sits
exactly on the merge threshold; no expected count is fractional; no support
value is left unobserved; no case has bins whose grouping depends on the
direction of merging; and no trailing low-expected bin carries observations
or is left without any.

Here small-degrees-of-freedom p-values are compared with closed forms written
in this file (Q(1, x) = e^-x, Q(1/2, x) = erfc(sqrt x), the recurrence
Q(a+1, x) = Q(a, x) + x^a e^-x / Gamma(a+1), and Q(a, x) ~ a E1(x) for a tiny
shape a), the large-degrees-of-freedom value with the central limit
approximation; every refusal is read by its message; and each goodness-of-fit
case states its merged bins, statistic, degrees of freedom and merged-bin
count, worked out by hand.
"""

import math
import re
import unittest
from decimal import Decimal
from pathlib import Path

from pqct import goodness_of_fit as G
from pqct.goodness_of_fit import (
    ChiSquareResult,
    GoodnessOfFitError,
    chi_square_goodness_of_fit,
    chi_square_p_value,
    regularized_gamma_q,
)

REL = 1e-12


def q_closed(a, x):
    """Q(a, x) for a in {1/2, 1, 3/2, 2, 5/2, 3}, from erfc and the recurrence."""
    if a * 2 != int(a * 2) or a <= 0:
        raise ValueError(a)
    if int(a * 2) % 2 == 1:
        value, start = math.erfc(math.sqrt(x)), 0.5
    else:
        value, start = math.exp(-x), 1.0
    k = start
    while k < a:
        value += x ** k * math.exp(-x) / math.gamma(k + 1)
        k += 1.0
    return value


def e1(x):
    """Exponential integral E1(x) = -gamma - ln x - sum (-x)^k / (k k!), for x near 1."""
    total, term = 0.0, 1.0
    for k in range(1, 80):
        term *= -x / k
        total += term / k
    return -0.5772156649015329 - math.log(x) - total


def chi2_sf(statistic, df):
    return q_closed(df / 2.0, statistic / 2.0)


class ClosedForms(unittest.TestCase):
    def test_the_oracle_itself(self):
        self.assertAlmostEqual(q_closed(1.0, 2.0), math.exp(-2.0), places=15)
        self.assertAlmostEqual(q_closed(2.0, 1.0), 2.0 * math.exp(-1.0), places=15)
        self.assertAlmostEqual(q_closed(3.0, 1.0), 2.5 * math.exp(-1.0), places=15)
        self.assertAlmostEqual(e1(1.0), 0.21938393439552026, places=15)

    def test_q_on_both_sides_of_the_seam(self):
        # (a, x) pairs with x < a+1 go through the series, x >= a+1 through the
        # continued fraction; a = 1/2 and 3/2 make lgamma(a) nonzero.
        points = [
            (0.5, 0.2), (0.5, 1.4), (0.5, 3.0), (0.5, 10.0),
            (1.0, 0.7), (1.0, 1.9), (1.0, 5.0), (1.0, 30.0),
            (1.5, 0.3), (1.5, 2.4), (1.5, 7.0),
            (2.5, 1.0), (2.5, 3.4), (2.5, 4.0), (2.5, 12.0),
            (3.0, 2.0), (3.0, 3.9), (3.0, 4.1), (3.0, 9.0),
        ]
        for a, x in points:
            with self.subTest(a=a, x=x):
                self.assertTrue(math.isclose(regularized_gamma_q(a, x), q_closed(a, x),
                                             rel_tol=REL), (regularized_gamma_q(a, x), q_closed(a, x)))

    def test_helpers_directly(self):
        for a, x in ((0.5, 0.2), (1.5, 2.4), (3.0, 3.9)):
            self.assertTrue(math.isclose(G._gammainc_series(a, x), 1.0 - q_closed(a, x),
                                         rel_tol=REL))
        for a, x in ((0.5, 3.0), (1.5, 7.0), (3.0, 9.0)):
            self.assertTrue(math.isclose(G._gammaincc_cf(a, x), q_closed(a, x), rel_tol=REL))

    def test_chi_square_p_value_is_q_at_half_arguments(self):
        for statistic, df in ((0.4, 1), (2.8, 1), (6.0, 1), (0.5, 2), (3.0, 2),
                              (10.0, 2), (1.0, 3), (7.0, 3), (14.0, 3), (5.0, 5), (20.0, 6)):
            with self.subTest(statistic=statistic, df=df):
                self.assertTrue(math.isclose(chi_square_p_value(statistic, df),
                                             chi2_sf(statistic, df), rel_tol=REL))

    def test_zero_argument_is_one(self):
        self.assertEqual(regularized_gamma_q(2.0, 0.0), 1.0)
        self.assertEqual(chi_square_p_value(0.0, 3), 1.0)
        # P(a, 0) = 0; the series helper must say so instead of taking log(0).
        self.assertEqual(G._gammainc_series(1.0, 0.0), 0.0)

    def test_the_seam_point_belongs_to_the_continued_fraction(self):
        # For a tiny shape a, Q(a, x) = a * E1(x) * (1 + O(a)), so at a = 1e-12
        # the oracle below is good to about 1e-12. Q itself is about 2e-13 there,
        # so forming 1 - P would lose about 1% to cancellation; shapes below 1/2
        # no longer do that below the seam (they take _gammaincc_small_shape),
        # and the continued fraction keeps full precision: x = a + 1 and
        # x = a + 1.5 must both take the continued fraction.
        a = 1e-12
        for x in (a + 1.0, a + 1.5, a + 4.0):
            with self.subTest(x=x):
                expected = a * e1(x)
                self.assertTrue(math.isclose(regularized_gamma_q(a, x), expected, rel_tol=1e-9),
                                (regularized_gamma_q(a, x), expected))


class LargeDegrees(unittest.TestCase):
    def test_large_df_still_answers_at_the_mean(self):
        # Central limit oracle: P(X >= k) -> 1/2 for chi-square(k); the
        # median is about k - 2/3 and the density at the mean 1/sqrt(4 pi k),
        # so the deviation is about (1/3)/sqrt(pi k), 1.3e-4 at k = 2e6.
        value = chi_square_p_value(2_000_000, 2_000_000)
        self.assertLess(abs(value - 0.5 + (1.0 / 3.0) / math.sqrt(math.pi * 2e6)), 1e-5)

    def test_unconverged_series_raises_by_name(self):
        with self.assertRaisesRegex(GoodnessOfFitError,
                                    r"^gamma series did not converge in 100000 iterations "
                                    r"\(a=400000000\.0, x=400000000\.0\): refusing to publish a partial sum$"):
            chi_square_p_value(800_000_000, 800_000_000)

    def test_unconverged_fraction_raises_by_name(self):
        with self.assertRaisesRegex(GoodnessOfFitError,
                                    r"^gamma continued fraction did not converge in 100000 iterations"):
            regularized_gamma_q(1e14, 1e14 + 2.0)


class Refusals(unittest.TestCase):
    def test_helper_refusals(self):
        with self.assertRaisesRegex(GoodnessOfFitError, r"^x must be nonnegative$"):
            G._gammainc_series(1.0, -1.0)
        with self.assertRaisesRegex(GoodnessOfFitError, r"^x must be nonnegative$"):
            G._gammaincc_cf(1.0, -1.0)

    def test_q_refusals(self):
        for a in (0.0, -1.0):
            with self.assertRaisesRegex(GoodnessOfFitError, r"^a must be positive$"):
                regularized_gamma_q(a, 1.0)
        with self.assertRaisesRegex(GoodnessOfFitError, r"^x must be nonnegative$"):
            regularized_gamma_q(1.0, -0.5)

    def test_p_value_refusals(self):
        for df in (0, -2):
            with self.assertRaisesRegex(GoodnessOfFitError, r"^degrees_of_freedom must be positive$"):
                chi_square_p_value(1.0, df)
        with self.assertRaisesRegex(GoodnessOfFitError, r"^statistic must be nonnegative$"):
            chi_square_p_value(-1.0, 2)

    def test_gof_refusals(self):
        half = {1: Decimal("0.5"), 2: Decimal("0.5")}
        with self.assertRaisesRegex(GoodnessOfFitError, r"^min_expected must be positive$"):
            chi_square_goodness_of_fit({1: 10, 2: 10}, half, min_expected=0.0)
        with self.assertRaisesRegex(GoodnessOfFitError, r"^observed_counts must have positive total$"):
            chi_square_goodness_of_fit({1: 0}, half)
        with self.assertRaisesRegex(GoodnessOfFitError,
                                    r"^expected_probabilities must sum to 1, got 1\.000000002$"):
            chi_square_goodness_of_fit({1: 10, 2: 10},
                                       {1: Decimal("0.5"), 2: Decimal("0.500000002")})
        with self.assertRaisesRegex(GoodnessOfFitError,
                                    r"^expected_probabilities must sum to 1, got 0\.9999999$"):
            chi_square_goodness_of_fit({1: 10, 2: 10},
                                       {1: Decimal("0.5"), 2: Decimal("0.4999999")})
        with self.assertRaisesRegex(GoodnessOfFitError,
                                    r"^expected_probabilities missing support values: \[7, 99\]$"):
            chi_square_goodness_of_fit({1: 10, 2: 10, 99: 1, 7: 1}, half)
        with self.assertRaisesRegex(GoodnessOfFitError, r"^fewer than 2 usable bins"):
            chi_square_goodness_of_fit({1: 100}, {1: Decimal("1")})

    def test_a_sum_exactly_at_the_tolerance_is_accepted(self):
        result = chi_square_goodness_of_fit(
            {0: 10, 1: 10}, {0: Decimal("0.5"), 1: Decimal("0.500000001")})
        self.assertEqual(result.bins_used, 2)


class GoodnessOfFitByHand(unittest.TestCase):
    def check(self, result, *, statistic, df, bins, total, merged):
        self.assertIsInstance(result, ChiSquareResult)
        self.assertEqual((result.degrees_of_freedom, result.bins_used,
                          result.total_samples, result.merged_low_expected_bins),
                         (df, bins, total, merged))
        self.assertTrue(math.isclose(result.statistic, statistic, rel_tol=REL),
                        (result.statistic, statistic))
        self.assertTrue(math.isclose(result.p_value, chi2_sf(statistic, df), rel_tol=REL),
                        (result.p_value, chi2_sf(statistic, df)))

    def test_forward_merging_from_the_bottom_of_the_support(self):
        # Expected 3,3,3,30,61 at N=100, min_expected=5: bins {0,1}, {2,3}, {4}.
        # Merged expected 6, 33, 61; merged observed 3, 34, 63.
        probs = {0: Decimal("0.03"), 1: Decimal("0.03"), 2: Decimal("0.03"),
                 3: Decimal("0.30"), 4: Decimal("0.61")}
        observed = {0: 1, 1: 2, 2: 6, 3: 28, 4: 63}
        result = chi_square_goodness_of_fit(observed, probs, min_expected=5.0)
        self.check(result, statistic=9 / 6 + 1 / 33 + 4 / 61, df=2, bins=3, total=100, merged=2)

    def test_trailing_low_bins_merge_into_the_last_bin_by_default(self):
        # Expected 50,47,2,1 at N=100, default min_expected (5): bins {0}, {1,2,3}.
        # Merged expected 50, 50; merged observed 55, 45. The trailing pair is
        # counted once per low bin, like a leading one: 4 bins to 2 report 2.
        probs = {0: Decimal("0.5"), 1: Decimal("0.47"), 2: Decimal("0.02"), 3: Decimal("0.01")}
        observed = {0: 55, 1: 40, 2: 3, 3: 2}
        result = chi_square_goodness_of_fit(observed, probs)
        self.check(result, statistic=25 / 50 + 25 / 50, df=1, bins=2, total=100, merged=2)

    def test_a_bin_exactly_at_the_threshold_stands_alone_even_unobserved(self):
        # Expected 5 and 15 exactly (N=20); value 0 is never observed.
        probs = {0: Decimal("0.25"), 1: Decimal("0.75")}
        result = chi_square_goodness_of_fit({1: 20}, probs)
        self.check(result, statistic=25 / 5 + 25 / 15, df=1, bins=2, total=20, merged=0)

    def test_default_threshold_fractional_expectations_and_an_unobserved_tail(self):
        # Expected 4.5, 25, 17.5, 3 at N=50, default min_expected (5). Value 0
        # (4.5) is below 5 and joins value 1: bin {0,1}, expected 29.5, observed
        # 30. Value 2 stands alone: expected 17.5. Value 3 (3.0) is never
        # observed and trails, so it merges into the last bin: expected 20.5,
        # observed 20. Merged-bin count: value 0 and value 3.
        probs = {0: Decimal("0.09"), 1: Decimal("0.5"), 2: Decimal("0.35"), 3: Decimal("0.06")}
        observed = {0: 6, 1: 24, 2: 20}
        result = chi_square_goodness_of_fit(observed, probs)
        self.check(result, statistic=0.25 / 29.5 + 0.25 / 20.5, df=1, bins=2, total=50, merged=2)


class FindingsClosed(unittest.TestCase):
    """The four code findings of the campaign, each pinned by its measured case."""

    def test_an_observation_the_law_forbids_rejects_wherever_it_sits(self):
        # Before the fix: 50, 50 and one impossible sample gave p = 0.92, the
        # value merged into a neighbour (leading, middle) or left out (trailing).
        for probs, observed in (
            ({0: Decimal("0.5"), 1: Decimal("0.5"), 2: Decimal(0)}, {0: 50, 1: 50, 2: 1}),
            ({0: Decimal("0.5"), 1: Decimal(0), 2: Decimal("0.5")}, {0: 50, 1: 1, 2: 50}),
            ({0: Decimal(0), 1: Decimal("0.5"), 2: Decimal("0.5")}, {0: 1, 1: 50, 2: 50}),
        ):
            with self.subTest(probs=probs):
                result = chi_square_goodness_of_fit(observed, probs)
                self.assertEqual(result.p_value, 0.0)
                self.assertEqual(result.statistic, math.inf)
                self.assertEqual((result.total_samples, result.bins_used), (101, 2))

    def test_a_forbidden_value_left_unobserved_changes_nothing(self):
        probs = {0: Decimal("0.5"), 1: Decimal(0), 2: Decimal("0.5")}
        result = chi_square_goodness_of_fit({0: 50, 2: 50}, probs)
        self.assertEqual((result.statistic, result.p_value, result.bins_used), (0.0, 1.0, 2))

    def test_merged_bin_count_is_support_minus_bins_used_at_either_end(self):
        # Before the fix: 5 bins to 3 reported 2 (leading), 4 bins to 2 reported 3 (trailing).
        cases = (
            ({0: Decimal("0.03"), 1: Decimal("0.03"), 2: Decimal("0.03"),
              3: Decimal("0.30"), 4: Decimal("0.61")}, {0: 1, 1: 2, 2: 6, 3: 28, 4: 63}),
            ({0: Decimal("0.5"), 1: Decimal("0.47"), 2: Decimal("0.02"), 3: Decimal("0.01")},
             {0: 55, 1: 40, 2: 3, 3: 2}),
            ({0: Decimal("0.02"), 1: Decimal("0.48"), 2: Decimal("0.48"), 3: Decimal("0.02")},
             {0: 2, 1: 48, 2: 48, 3: 2}),
        )
        for probs, observed in cases:
            with self.subTest(probs=probs):
                result = chi_square_goodness_of_fit(observed, probs)
                self.assertEqual(result.merged_low_expected_bins, len(probs) - result.bins_used)

    def test_docstrings_name_only_oracles_that_exist(self):
        # Before the fix both docstrings said the p-value was validated against
        # scipy.stats.chi2.sf in a test file that never imports scipy.
        root = Path(__file__).resolve().parents[1]
        for doc in (G.__doc__, chi_square_p_value.__doc__):
            self.assertNotIn("scipy.stats", doc)
            named = re.findall(r"tests/\w+\.py", doc)
            self.assertTrue(named, doc)
            for path in named:
                text = (root / path).read_text(encoding="utf-8")
                self.assertNotRegex(text, r"(?m)^\s*(import|from) scipy")
        self.assertIn("tests/test_mutation_survivors_goodness_of_fit.py", chi_square_p_value.__doc__)

    def test_a_tiny_shape_below_the_seam_keeps_full_precision(self):
        # Q(a, x) = a E1(x) (1 + O(a)): good to about 1e-12 at a = 1e-12. Before
        # the fix the series route formed 1 - P and was off by 0.7% at x = 0.5.
        a = 1e-12
        for x in (1e-10, 0.01, 0.5, 0.99):
            with self.subTest(x=x):
                self.assertTrue(math.isclose(regularized_gamma_q(a, x), a * e1(x), rel_tol=1e-9),
                                (regularized_gamma_q(a, x), a * e1(x)))

    def test_small_shapes_agree_with_the_other_routes(self):
        # Where the continued fraction converges it is an independent route.
        for a in (1e-3, 0.1, 0.3, 0.49):
            for x in (0.1, 0.5, 1.0):
                with self.subTest(a=a, x=x):
                    self.assertTrue(math.isclose(regularized_gamma_q(a, x), G._gammaincc_cf(a, x),
                                                 rel_tol=1e-12))
        # Where Q is near 1, 1 - P has no cancellation to lose.
        for a, x in ((0.3, 1e-10), (0.49, 1e-6), (0.1, 1e-30)):
            with self.subTest(a=a, x=x):
                self.assertTrue(math.isclose(regularized_gamma_q(a, x),
                                             1.0 - G._gammainc_series(a, x), rel_tol=1e-14))
        # Just below a = 1/2 the value meets erfc(sqrt x).
        for x in (1e-6, 0.3, 1.2):
            with self.subTest(x=x):
                self.assertTrue(math.isclose(regularized_gamma_q(0.5 - 1e-10, x),
                                             math.erfc(math.sqrt(x)), rel_tol=1e-8))

    def test_the_seam_point_of_a_huge_shape_is_the_continued_fraction(self):
        # At a = 4e8 the series needs more than the iteration budget and the
        # continued fraction does not. The median is about a - 1/3 and the density
        # there 1/sqrt(2 pi a), so Q(a, a + 1) is about 1/2 - (4/3)/sqrt(2 pi a).
        a = 4e8
        value = regularized_gamma_q(a, a + 1.0)
        self.assertLess(abs(value - 0.5 + (4.0 / 3.0) / math.sqrt(2 * math.pi * a)), 5e-6)


if __name__ == "__main__":
    unittest.main()
