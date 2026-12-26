"""Tests that close the survivors of the `pqct/statistical_distance.py` campaign.

The tests that name the module check the truncation figures only by sign and
by lying strictly between zero and one, so the Gaussian weight (even one that
grows with |x|), the finite normalizer, the omitted-mass bound and the TV
ratio could each take a wrong term without notice. The product bound is
checked by an inequality against the module's own per-coordinate figure,
which a sum that drops a coordinate, or a maximum in place of the sum, still
satisfies. Apart from that inequality the union bound is called only on one
refused value and on an empty list of coordinates, so its sum and its cap
are never compared with a value. The grid bound is read at one point and
never through its default, the conditioned bound at one interior point. No
gate is read by its message: the only refusals checked are a component above
one and a zero acceptance bound, by exception type alone, so the sigma and
tail gates, the lower gates, the coordinate-count gate and the grid gates
could move or vanish. No boundary value is accepted in them except a
coordinate count of zero: not a zero tail, a sigma below one, a one-bit
grid, a component or base of exactly zero or one, nor a certain acceptance;
and no cap is ever reached.

Here every figure is compared with a closed form evaluated in floating point
in this file, or with an exact Decimal that follows from hand arithmetic, at
a profile (sigma 1.5, tail 2) where each weight, the two-sidedness of the
omitted mass and its geometric denominator all show. Every gate is tripped
just past its boundary and read by its message, and each boundary value is
shown to be accepted.
"""

import math
import unittest
from decimal import Decimal

from pqct import statistical_distance as S
from pqct.statistical_distance import (
    StatisticalDistanceError,
    conditioned_tv_upper_bound,
    finite_normalizer,
    gaussian_product_tv_upper_bound,
    inverse_cdf_grid_tv_upper_bound,
    omitted_unnormalized_mass_upper_bound,
    product_tv_union_bound,
    truncation_tv_upper_bound,
)

SIGMA = Decimal("1.5")
TAIL = 2


def weight(sigma, x):
    return math.exp(-(x * x) / (2.0 * sigma * sigma))


def normalizer(sigma, tail):
    return sum(weight(sigma, x) for x in range(-tail, tail + 1))


def omitted(sigma, tail):
    t = tail + 1
    return 2.0 * weight(sigma, t) / (1.0 - math.exp(-(2 * t + 1) / (2.0 * sigma * sigma)))


def tv(sigma, tail):
    u = omitted(sigma, tail)
    return min(1.0, u / (normalizer(sigma, tail) + u))


class Close(unittest.TestCase):
    def assertClose(self, got, want, rel=1e-12):
        self.assertIsInstance(got, Decimal)
        self.assertLessEqual(abs(float(got) - want), rel * abs(want), (got, want))


class ProfileGate(unittest.TestCase):
    def test_every_entry_point_refuses_a_nonpositive_sigma_by_name(self):
        for call in (finite_normalizer, omitted_unnormalized_mass_upper_bound,
                     truncation_tv_upper_bound):
            for sigma in (Decimal(0), Decimal("-1")):
                with self.subTest(call=call.__name__, sigma=sigma):
                    with self.assertRaisesRegex(
                        StatisticalDistanceError, "^sigma must be positive$"
                    ):
                        call(sigma, 3)

    def test_every_entry_point_refuses_tail_minus_one_by_name(self):
        for call in (finite_normalizer, omitted_unnormalized_mass_upper_bound,
                     truncation_tv_upper_bound):
            with self.subTest(call=call.__name__):
                with self.assertRaisesRegex(
                    StatisticalDistanceError, "^tail must be nonnegative$"
                ):
                    call(Decimal(1), -1)
        with self.assertRaisesRegex(
            StatisticalDistanceError, "^tail must be nonnegative$"
        ):
            gaussian_product_tv_upper_bound(Decimal(1), -1, 2)


class TruncationFigures(Close):
    def test_normalizer_by_closed_form(self):
        # 1 + 2 exp(-1/4.5) + 2 exp(-4/4.5)
        self.assertClose(finite_normalizer(SIGMA, TAIL), normalizer(1.5, 2))
        self.assertClose(finite_normalizer(SIGMA, TAIL), 3.4236993868, rel=1e-9)
        self.assertClose(finite_normalizer(Decimal(3), 5), normalizer(3.0, 5))

    def test_a_zero_tail_keeps_one_point_of_mass_one(self):
        self.assertEqual(finite_normalizer(SIGMA, 0), Decimal(1))

    def test_omitted_mass_by_closed_form(self):
        # 2 exp(-9/4.5) / (1 - exp(-7/4.5))
        self.assertClose(omitted_unnormalized_mass_upper_bound(SIGMA, TAIL), omitted(1.5, 2))
        self.assertClose(omitted_unnormalized_mass_upper_bound(SIGMA, 0), omitted(1.5, 0))
        self.assertClose(omitted_unnormalized_mass_upper_bound(Decimal(3), 5), omitted(3.0, 5))

    def test_truncation_tv_by_closed_form(self):
        self.assertClose(truncation_tv_upper_bound(SIGMA, TAIL), tv(1.5, 2))
        self.assertClose(truncation_tv_upper_bound(Decimal(3), 5), tv(3.0, 5))

    def test_a_sigma_below_one_is_accepted(self):
        # sigma 0.5, tail 1: Z_T = 1 + 2 exp(-2), U = 2 exp(-8) / (1 - exp(-10)).
        small = Decimal("0.5")
        self.assertClose(finite_normalizer(small, 1), normalizer(0.5, 1))
        self.assertClose(omitted_unnormalized_mass_upper_bound(small, 1), omitted(0.5, 1))
        self.assertClose(truncation_tv_upper_bound(small, 1), tv(0.5, 1))

    def test_a_wide_truncation_reports_above_one_half(self):
        # sigma 10, tail 0: U is about 134, so U/(1+U) is about 0.993.
        got = truncation_tv_upper_bound(Decimal(10), 0)
        self.assertClose(got, tv(10.0, 0))
        self.assertGreater(got, Decimal("0.99"))


class UnionBound(unittest.TestCase):
    def test_sum_of_components(self):
        self.assertEqual(
            product_tv_union_bound([Decimal("0.1"), Decimal("0.2"), Decimal("0.05")]),
            Decimal("0.35"),
        )
        self.assertEqual(product_tv_union_bound([]), Decimal(0))

    def test_cap_at_one(self):
        self.assertEqual(product_tv_union_bound([Decimal("0.6"), Decimal("0.7")]), Decimal(1))

    def test_boundary_components_are_accepted(self):
        self.assertEqual(product_tv_union_bound([Decimal(0)]), Decimal(0))
        self.assertEqual(product_tv_union_bound([Decimal(1)]), Decimal(1))

    def test_out_of_range_components_are_refused_by_name(self):
        for bad in (Decimal("-0.01"), Decimal("1.01")):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                    StatisticalDistanceError,
                    r"^component TV bounds must be in \[0, 1\]$",
                ):
                    product_tv_union_bound([Decimal("0.2"), bad])


class ProductBound(Close):
    def test_three_coordinates_sum_three_figures(self):
        got = gaussian_product_tv_upper_bound(SIGMA, TAIL, 3)
        self.assertClose(got, 3.0 * tv(1.5, 2))
        self.assertClose(gaussian_product_tv_upper_bound(SIGMA, TAIL, 1), tv(1.5, 2))

    def test_zero_coordinates_give_zero(self):
        self.assertEqual(gaussian_product_tv_upper_bound(SIGMA, TAIL, 0), Decimal(0))

    def test_a_negative_count_is_refused_by_name(self):
        with self.assertRaisesRegex(
            StatisticalDistanceError, "^coordinate count must be nonnegative$"
        ):
            gaussian_product_tv_upper_bound(SIGMA, TAIL, -1)


class GridBound(Close):
    def test_values_by_hand(self):
        self.assertEqual(inverse_cdf_grid_tv_upper_bound(3, 2), Decimal("0.75"))
        self.assertEqual(inverse_cdf_grid_tv_upper_bound(1, 3), Decimal("0.125"))
        self.assertEqual(inverse_cdf_grid_tv_upper_bound(1, 1), Decimal("0.5"))
        self.assertEqual(inverse_cdf_grid_tv_upper_bound(4, 2), Decimal(1))
        self.assertEqual(inverse_cdf_grid_tv_upper_bound(5, 2), Decimal(1))

    def test_default_is_256_bits(self):
        # 2^200 / 2^256 = 2^-56, exactly representable as a float.
        self.assertClose(inverse_cdf_grid_tv_upper_bound(1 << 200), 2.0 ** -56)

    def test_nonpositive_inputs_are_refused_by_name(self):
        for support, bits in ((0, 8), (-1, 8), (3, 0), (3, -2), (0, 0)):
            with self.subTest(support=support, bits=bits):
                with self.assertRaisesRegex(
                    StatisticalDistanceError,
                    "^support size and uniform bits must be positive$",
                ):
                    inverse_cdf_grid_tv_upper_bound(support, bits)


class ConditionedBound(unittest.TestCase):
    def test_values_by_hand(self):
        self.assertEqual(
            conditioned_tv_upper_bound(Decimal("0.01"), Decimal("0.25")), Decimal("0.08")
        )
        self.assertEqual(conditioned_tv_upper_bound(Decimal("0.1"), Decimal(1)), Decimal("0.2"))
        self.assertEqual(conditioned_tv_upper_bound(Decimal(0), Decimal("0.5")), Decimal(0))

    def test_cap_at_one(self):
        self.assertEqual(conditioned_tv_upper_bound(Decimal("0.4"), Decimal("0.5")), Decimal(1))
        self.assertEqual(conditioned_tv_upper_bound(Decimal(1), Decimal(1)), Decimal(1))

    def test_base_out_of_range_is_refused_by_name(self):
        for bad in (Decimal("-0.01"), Decimal("1.01"), Decimal("1.5")):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                    StatisticalDistanceError, r"^base TV must be in \[0, 1\]$"
                ):
                    conditioned_tv_upper_bound(bad, Decimal("0.5"))

    def test_acceptance_out_of_range_is_refused_by_name(self):
        for bad in (Decimal(0), Decimal("-0.5"), Decimal("1.01"), Decimal("1.5")):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(
                    StatisticalDistanceError,
                    r"^acceptance lower bound must be in \(0, 1\]$",
                ):
                    conditioned_tv_upper_bound(Decimal("0.1"), bad)


class CodeFindingsFixed(unittest.TestCase):
    """The five code findings recorded with the campaign, closed 2026-12-25."""

    def test_a_large_sigma_gives_a_finite_omitted_mass(self):
        # Before: 1e41 raised DivisionByZero at prec 80, because the geometric
        # ratio rounded to 1 and 1 - ratio was 0. For tail 0 the bound is
        # 2 exp(-1/(2 s^2)) / (1 - exp(-3/(2 s^2))), which is 4 s^2 / 3 to
        # within a relative 1/s^2.
        for sigma in (Decimal("1e30"), Decimal("1e40"), Decimal("1e41"),
                      Decimal("1e60"), Decimal("1e300")):
            with self.subTest(sigma=sigma):
                got = omitted_unnormalized_mass_upper_bound(sigma, 0)
                want = Decimal(4) * sigma * sigma / Decimal(3)
                self.assertTrue(got.is_finite())
                self.assertLess(abs(got / want - 1), Decimal("1e-20"), got)
                tv_bound = truncation_tv_upper_bound(sigma, 0)
                self.assertLessEqual(tv_bound, Decimal(1))
                self.assertGreater(tv_bound, Decimal("0.99"))
                self.assertLessEqual(gaussian_product_tv_upper_bound(sigma, 0, 3),
                                     Decimal(1))

    def test_the_result_does_not_depend_on_the_callers_precision(self):
        # Before: the module took its digits from whatever context the caller
        # had, 80 only because another module sets it at import, so a caller at
        # 28 got different digits and raised from sigma about 1e15.
        import threading
        from decimal import Context, localcontext

        calls = (
            lambda: finite_normalizer(Decimal(3), 5),
            lambda: omitted_unnormalized_mass_upper_bound(Decimal(3), 5),
            lambda: truncation_tv_upper_bound(Decimal(3), 5),
            lambda: gaussian_product_tv_upper_bound(Decimal(3), 5, 7),
            lambda: omitted_unnormalized_mass_upper_bound(Decimal("1e20"), 0),
            lambda: inverse_cdf_grid_tv_upper_bound(3),
            lambda: conditioned_tv_upper_bound(Decimal("0.1"), Decimal("0.7")),
        )

        def run_all():
            return [call() for call in calls]

        with localcontext(Context(prec=120)):
            wide = run_all()
        with localcontext(Context(prec=28)):
            narrow = run_all()
        threaded = []
        worker = threading.Thread(target=lambda: threaded.extend(run_all()))
        worker.start()
        worker.join()
        self.assertEqual(narrow, wide)
        self.assertEqual(threaded, wide)

    def test_zero_coordinates_still_refuse_a_bad_profile(self):
        # Before: a count of zero never evaluated the generator, so these
        # returned 0 instead of naming the bad input.
        with self.assertRaisesRegex(StatisticalDistanceError, "^sigma must be positive$"):
            gaussian_product_tv_upper_bound(Decimal(0), TAIL, 0)
        with self.assertRaisesRegex(StatisticalDistanceError, "^tail must be nonnegative$"):
            gaussian_product_tv_upper_bound(SIGMA, -1, 0)
        with self.assertRaisesRegex(StatisticalDistanceError, "^sigma must be finite$"):
            gaussian_product_tv_upper_bound(Decimal("NaN"), TAIL, 0)

    def test_non_finite_inputs_are_refused_by_name(self):
        # Before: NaN raised decimal.InvalidOperation at the comparison, and
        # an infinite sigma passed the gate and raised DivisionByZero.
        for bad in (Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"),
                    Decimal("-Infinity")):
            for call in (finite_normalizer, omitted_unnormalized_mass_upper_bound,
                         truncation_tv_upper_bound):
                with self.subTest(call=call.__name__, sigma=bad):
                    with self.assertRaisesRegex(
                        StatisticalDistanceError, "^sigma must be finite$"
                    ):
                        call(bad, 3)
            with self.subTest(union=bad):
                with self.assertRaisesRegex(
                    StatisticalDistanceError, r"^component TV bounds must be in \[0, 1\]$"
                ):
                    product_tv_union_bound([Decimal("0.1"), bad])
            with self.subTest(base=bad):
                with self.assertRaisesRegex(
                    StatisticalDistanceError, r"^base TV must be in \[0, 1\]$"
                ):
                    conditioned_tv_upper_bound(bad, Decimal("0.5"))
            with self.subTest(acceptance=bad):
                with self.assertRaisesRegex(
                    StatisticalDistanceError,
                    r"^acceptance lower bound must be in \(0, 1\]$",
                ):
                    conditioned_tv_upper_bound(Decimal("0.1"), bad)

    def test_the_truncation_tv_is_the_bare_ratio_and_never_above_one(self):
        # The old min(1, ...) cap could never bind: Z_T >= 1 and U > 0, so
        # U/(Z_T+U) < 1 and a correctly rounded quotient is at most 1. It was
        # removed; this pins that the figure is the bare ratio even where it
        # rounds to 1.
        from decimal import Context, localcontext

        for sigma, tail in ((SIGMA, TAIL), (Decimal(10), 0), (Decimal("1e45"), 0),
                            (Decimal("0.01"), 0)):
            with self.subTest(sigma=sigma, tail=tail):
                with localcontext(Context(prec=80)):
                    retained = finite_normalizer(sigma, tail)
                    omitted_mass = omitted_unnormalized_mass_upper_bound(sigma, tail)
                    want = omitted_mass / (retained + omitted_mass)
                got = truncation_tv_upper_bound(sigma, tail)
                self.assertEqual(got, want)
                self.assertLessEqual(got, Decimal(1))
                self.assertGreaterEqual(got, Decimal(0))


class Exports(unittest.TestCase):
    def test_public_names(self):
        self.assertEqual(S.__all__, [
            "StatisticalDistanceError",
            "conditioned_tv_upper_bound",
            "finite_normalizer",
            "gaussian_product_tv_upper_bound",
            "inverse_cdf_grid_tv_upper_bound",
            "omitted_unnormalized_mass_upper_bound",
            "product_tv_union_bound",
            "truncation_tv_upper_bound",
        ])
        self.assertTrue(issubclass(StatisticalDistanceError, ValueError))


if __name__ == "__main__":
    unittest.main()
