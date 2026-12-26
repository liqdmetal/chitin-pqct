"""Tests that close the survivors of the `pqct/paper_bounds.py` campaign.

The tests that name the module evaluate `gamma_bin`, `relation_rbin_bound`,
`relation_rbin_prime_bound` and `gamma_le` mostly at all-ones arguments, where
k^2 equals k^3, w^2 equals w^3, m*d equals its square root, and phi2, phi3 and
omega_l1 are 1, so a dropped factor or a lowered exponent changes nothing they
read; the remaining checks on these functions are ratio bands and orderings.
The completeness errors are checked only at phi1 = phi2 = 1, so a formula that
uses phi1 twice looks the same. The Theorem 1 precondition is tried only far
from its boundary (the toy fixture fails it by a factor above three, the paper
profile passes it widely), so comparing q instead of q/2, or >= instead of >,
goes unseen. `gamma_bin_reduced` is only called with S = 2,
phi1 = phi2 = 15, B = 1 and m = 60 (at Gao's profile and at p = 4, w = 20),
where B_Bin is the larger term and its phi2^2*B^2*m^2*(S+1) part is under a
millionth of the first part under the root, below every tolerance used, so
B_Amor never reaches the result and the S + 1 factor changes nothing they
read. `eq2_rhs` is not called by any of
them; the reproduction test reaches it through
`tools/reproduce_paper_binding.py`, and that test file's own text never names
this module. No refusal message is read: the gates are checked with bare
`assertRaises`, and k = 0, phi2 = 0 for `gamma_bin` and the R'_bin bound,
phi3 = 0, S = 0 for the reduced bound, a non-positive q for `eq2_rhs`, and
delta = 1 are never tried. No float is ever passed for phi.

Here every value is compared with a closed form written in this file, at
arguments other than one (apart from the S = 1 case), chosen so each factor
and exponent shows; the
reduced bound is checked on one side where B_Bin dominates and one where
B_Amor does; the precondition is checked on both sides of an exact boundary;
every gated argument is set to zero and to a negative value (delta to 1 and to
0.5), and each refusal is matched against its own message.
"""

import math
import re
import threading
import unittest
from decimal import Context, Decimal, localcontext

from pqct.paper_bounds import (
    PaperBoundsError,
    completeness_error_protocol1,
    completeness_error_protocol5,
    eq2_rhs,
    gamma_bin,
    gamma_bin_reduced,
    gamma_le,
    kappa_for_s,
    mu_phi,
    protocol1_q_precondition_holds,
    relation_rbin_bound,
    relation_rbin_prime_bound,
)

REL = 1e-12


def mu_exponent(phi):
    """Lemma 6 exponent 1/(2 phi) + 1/(2 phi^2), in floats."""
    return 1.0 / (2.0 * phi) + 1.0 / (2.0 * phi * phi)


def ref_gamma_bin(p, d, w, k, phi1, phi2, B, m):
    inner = 32 * d * p ** 2 * k ** 3 * phi1 ** 4 + 3 * phi2 ** 2 * B ** 2 * m ** 2
    return 4 * p ** 2 * math.sqrt(d ** 3 * w ** 3 * inner)


def ref_b_bin(p, d, w, k, S, phi1, phi2, B, m):
    inner = p ** 2 * k ** 3 * S ** 3 * phi1 ** 4 + phi2 ** 2 * B ** 2 * m ** 2 * (S + 1)
    return 4 * p ** 2 * math.sqrt(d ** 3 * w ** 3 * inner)


def ref_b_amor(p, d, w, k, S, phi1, phi2, B, m):
    kap = S * (S - 1) // 2
    wp_sum = sum((w * p) ** i for i in range(S))
    return (2 ** (kap + 1) * S * B * p ** kap * float(w) ** (kap - 1) * m * d * d
            * phi2 * math.sqrt(m * d * (S + 1)) * wp_sum)


class Close(unittest.TestCase):
    def close(self, got, want):
        self.assertTrue(math.isclose(float(got), want, rel_tol=REL),
                        "%r != %r" % (float(got), want))

    def refuses(self, message, fn, *args):
        with self.assertRaisesRegex(PaperBoundsError, "^%s$" % re.escape(message)):
            fn(*args)

    def refuses_each_zero(self, message, fn, args, positions):
        for i in positions:
            for bad in (0, -1):
                a = list(args)
                a[i] = bad if not isinstance(a[i], Decimal) else Decimal(bad)
                with self.subTest(position=i, value=bad):
                    self.refuses(message, fn, *a)


class MuPhi(Close):
    def test_mu_at_three_is_exp_of_two_ninths(self):
        # 1/6 + 1/18 = 4/18 = 2/9
        self.close(mu_phi(Decimal(3)), math.exp(2.0 / 9.0))

    def test_mu_at_a_half_is_e_cubed(self):
        # 1/(2*0.5) + 1/(2*0.25) = 1 + 2 = 3
        self.close(mu_phi(Decimal("0.5")), math.exp(3.0))

    def test_mu_coerces_a_float(self):
        self.close(mu_phi(0.5), math.exp(3.0))

    def test_mu_refuses_zero_and_negative_by_message(self):
        self.refuses("phi must be positive", mu_phi, Decimal(0))
        self.refuses("phi must be positive", mu_phi, Decimal(-2))


class Kappa(Close):
    def test_kappa_is_s_choose_two(self):
        got = [kappa_for_s(s) for s in range(1, 7)]
        self.assertEqual(got, [0, 1, 3, 6, 10, 15])
        for value in got:
            self.assertIs(type(value), int)

    def test_kappa_refuses_s_below_one(self):
        self.refuses("S must be >= 1", kappa_for_s, 0)
        self.refuses("S must be >= 1", kappa_for_s, -3)


class Precondition(Close):
    # 16 * (3 * 2.5)^2 * 5 * 7 * 11 = 16 * 56.25 * 385 = 346500, so q/2 meets it at q = 693000.
    ARGS = dict(w=3, phi1=Decimal("2.5"), p=5, k=7, d=11)

    def test_boundary_is_strict(self):
        self.assertFalse(protocol1_q_precondition_holds(q=693000, **self.ARGS))
        self.assertTrue(protocol1_q_precondition_holds(q=693001, **self.ARGS))
        self.assertFalse(protocol1_q_precondition_holds(q=692999, **self.ARGS))

    def test_refuses_each_nonpositive_integer(self):
        args = (693001, 3, Decimal("2.5"), 5, 7, 11)
        self.refuses_each_zero("q,w,p,k,d must be positive",
                               protocol1_q_precondition_holds, args, (0, 1, 3, 4, 5))

    def test_refuses_nonpositive_phi1(self):
        for bad in (Decimal(0), Decimal(-1)):
            self.refuses("phi1 must be positive",
                         protocol1_q_precondition_holds, 693001, 3, bad, 5, 7, 11)


class GammaBin(Close):
    ARGS = (2, 3, 5, 7, Decimal("1.5"), Decimal("2.5"), 11, 13)

    def test_value_where_both_inner_terms_show(self):
        want = ref_gamma_bin(2, 3, 5, 7, 1.5, 2.5, 11, 13)
        self.close(gamma_bin(*self.ARGS), want)

    def test_refuses_each_nonpositive_integer(self):
        self.refuses_each_zero("p,d,w,k,B,m must be positive", gamma_bin, self.ARGS,
                               (0, 1, 2, 3, 6, 7))

    def test_refuses_each_nonpositive_phi(self):
        self.refuses_each_zero("phi1 and phi2 must be positive", gamma_bin, self.ARGS, (4, 5))


class Relations(Close):
    def test_rbin_is_b_root_md(self):
        self.close(relation_rbin_bound(3, 5, 7), 3 * math.sqrt(35))

    def test_rbin_prime_formula(self):
        want = 8 * 6 * 25 * 49 * 1.5 * 11 * math.sqrt(18)
        self.close(relation_rbin_prime_bound(2, 3, 5, 7, Decimal("1.5"), 11), want)

    def test_rbin_refuses_each_nonpositive(self):
        self.refuses_each_zero("B,m,d must be positive", relation_rbin_bound, (3, 5, 7), (0, 1, 2))

    def test_rbin_prime_refuses_each_nonpositive(self):
        args = (2, 3, 5, 7, Decimal("1.5"), 11)
        self.refuses_each_zero("m,d,w,p,B must be positive", relation_rbin_prime_bound,
                               args, (0, 1, 2, 3, 5))
        self.refuses_each_zero("phi2 must be positive", relation_rbin_prime_bound, args, (4,))


class Completeness(Close):
    def test_protocol1(self):
        want = 1.0 - math.exp(-(mu_exponent(2.0) + mu_exponent(3.0)))
        self.close(completeness_error_protocol1(Decimal(2), Decimal(3)), want)

    def test_protocol5(self):
        want = 1.0 - math.exp(-(mu_exponent(2.0) + mu_exponent(3.0) + mu_exponent(5.0)))
        self.close(completeness_error_protocol5(Decimal(2), Decimal(3), Decimal(5)), want)


class GammaBinReduced(Close):
    # Both at S = 2 (Theorem 1 is stated for S <= 2): B_Bin dominates on the
    # first, B_Amor on the second (larger B*m, small k).
    BIN_SIDE = (3, 2, 5, 10, 2, 1.5, 2.5, 3, 7)
    AMOR_SIDE = (2, 3, 5, 1, 2, 1.5, 2.5, 11, 13)

    @staticmethod
    def call(args):
        p, d, w, k, S, phi1, phi2, B, m = args
        return gamma_bin_reduced(p, d, w, k, S, Decimal(str(phi1)), Decimal(str(phi2)), B, m)

    def test_bin_side_is_b_bin(self):
        bb, ba = ref_b_bin(*self.BIN_SIDE), ref_b_amor(*self.BIN_SIDE)
        self.assertGreater(bb, ba)
        self.close(self.call(self.BIN_SIDE), bb)

    def test_amor_side_is_b_amor(self):
        bb, ba = ref_b_bin(*self.AMOR_SIDE), ref_b_amor(*self.AMOR_SIDE)
        self.assertGreater(ba, bb)
        self.close(self.call(self.AMOR_SIDE), ba)

    def test_s_one(self):
        args = (3, 2, 5, 10, 1, 1.5, 2.5, 3, 7)
        want = max(ref_b_bin(*args), ref_b_amor(*args))
        self.close(self.call(args), want)

    def test_refuses_each_nonpositive(self):
        args = (3, 2, 5, 10, 2, Decimal("1.5"), Decimal("2.5"), 3, 7)
        self.refuses_each_zero("p,d,w,k,S,B,m must be positive", gamma_bin_reduced,
                               args, (0, 1, 2, 3, 4, 7, 8))
        self.refuses_each_zero("phi1 and phi2 must be positive", gamma_bin_reduced,
                               args, (5, 6))

    def test_refuses_s_above_two(self):
        # FINDING 2026-12-25: S <= 2 was stated and checked nowhere; at S = 3
        # and all-ones arguments the reduced bound returned 288.
        for S in (3, 4):
            with self.subTest(S=S):
                self.refuses("Theorem 1 is stated for S <= 2", gamma_bin_reduced,
                             1, 1, 1, 1, S, Decimal(1), Decimal(1), 1, 1)


class Eq2(Close):
    def test_power_branch(self):
        want = 2.0 ** (2.0 * math.sqrt(2 * 3 * 40 * math.log2(1.01)))
        self.close(eq2_rhs(2, 3, 2 ** 40, Decimal("1.01")), want)

    def test_q_branch(self):
        # 2*sqrt(64*64*log2(97)*log2(1.0045)) is about 26, far above log2(97).
        self.assertEqual(eq2_rhs(64, 64, 97, Decimal("1.0045")), Decimal(97))

    def test_refuses_each_nonpositive_and_delta_at_most_one(self):
        msg = "n,d,q must be positive and delta > 1"
        self.refuses_each_zero(msg, eq2_rhs, (2, 3, 2 ** 40, Decimal("1.01")), (0, 1, 2))
        self.refuses(msg, eq2_rhs, 2, 3, 2 ** 40, Decimal(1))
        self.refuses(msg, eq2_rhs, 2, 3, 2 ** 40, Decimal("0.5"))

    def test_delta_is_not_rounded_through_a_float(self):
        # FINDING 2026-12-25: two deltas that differ in the twentieth decimal
        # place gave the same value, because delta was converted to float.
        low = eq2_rhs(2, 3, 2 ** 40, Decimal("1.01"))
        high = eq2_rhs(2, 3, 2 ** 40, Decimal("1.01") + Decimal("1e-20"))
        self.assertGreater(high, low)

    def test_numeric_string_delta_is_coerced_like_phi(self):
        # FINDING 2026-12-25: a string delta reached a raw TypeError, because
        # delta was compared with 1 before it was converted.
        self.assertEqual(eq2_rhs(2, 3, 2 ** 40, "1.01"),
                         eq2_rhs(2, 3, 2 ** 40, Decimal("1.01")))

    def test_non_numeric_delta_is_refused_by_message(self):
        for bad in ("abc", None, "NaN", "Infinity"):
            with self.subTest(delta=bad):
                self.refuses("delta must be a finite number", eq2_rhs, 2, 3, 2 ** 40, bad)


class GammaLE(Close):
    ARGS = (Decimal("1.5"), 2, 3, 5, 7, 11, 13, 4)

    def test_value(self):
        want = 4 * 1.5 * 6 * 5 * 7 * 11 * math.sqrt(13 * 13 + 4 + 1)
        self.close(gamma_le(*self.ARGS), want)

    def test_s_one_is_accepted(self):
        want = 4 * 1.5 * 6 * 5 * 7 * 11 * math.sqrt(13 * 13 + 1 + 1)
        self.close(gamma_le(Decimal("1.5"), 2, 3, 5, 7, 11, 13, 1), want)

    MSG = "m,d,B,w,p must be positive, omega_l1 >= 0 and S >= 1"

    def test_refuses_each_nonpositive(self):
        self.refuses_each_zero(self.MSG, gamma_le, self.ARGS, (1, 2, 3, 4, 5, 7))
        self.refuses_each_zero("phi3 must be positive", gamma_le, self.ARGS, (0,))

    def test_omega_zero_is_defined(self):
        # FINDING 2026-12-25: omega_l1 = 0 was refused although the formula
        # 4*phi3*m*d*B*w*p*sqrt(0 + S + 1) is defined there.
        want = 4 * 1.5 * 6 * 5 * 7 * 11 * math.sqrt(0 + 4 + 1)
        self.close(gamma_le(Decimal("1.5"), 2, 3, 5, 7, 11, 0, 4), want)

    def test_refuses_negative_omega(self):
        self.refuses(self.MSG, gamma_le, Decimal("1.5"), 2, 3, 5, 7, 11, -1, 4)


class CallerContext(unittest.TestCase):
    """FINDING 2026-12-25: the figures depended on the caller's Decimal
    context (importing `pqct` sets precision 80 in the importing thread only,
    and mu_phi(3) differed under precision 28). Every Decimal figure must be
    the same whatever context the caller holds, and in a worker thread."""

    CALLS = (
        (mu_phi, (Decimal(3),)),
        (completeness_error_protocol1, (Decimal(2), Decimal(3))),
        (completeness_error_protocol5, (Decimal(2), Decimal(3), Decimal(5))),
        (gamma_bin, (2, 3, 5, 7, Decimal("1.5"), Decimal("2.5"), 11, 13)),
        (gamma_bin_reduced, (3, 2, 5, 10, 2, Decimal("1.5"), Decimal("2.5"), 3, 7)),
        (relation_rbin_bound, (3, 5, 7)),
        (relation_rbin_prime_bound, (2, 3, 5, 7, Decimal("1.5"), 11)),
        (eq2_rhs, (2, 3, 2 ** 40, Decimal("1.01"))),
        (gamma_le, (Decimal("1.5"), 2, 3, 5, 7, 11, 13, 4)),
    )

    def figures(self):
        return [fn(*args) for fn, args in self.CALLS]

    def test_same_figures_at_any_caller_precision(self):
        with localcontext(Context(prec=80)):
            want = self.figures()
        for prec in (10, 28, 120):
            with self.subTest(prec=prec), localcontext(Context(prec=prec)):
                self.assertEqual(self.figures(), want)

    def test_mu_three_at_precision_28_is_the_80_digit_figure(self):
        with localcontext(Context(prec=80)):
            want = mu_phi(Decimal(3))
        with localcontext(Context(prec=28)):
            self.assertEqual(mu_phi(Decimal(3)), want)
        self.assertEqual(len(want.as_tuple().digits), 80)

    def test_same_figures_in_a_worker_thread(self):
        with localcontext(Context(prec=80)):
            want = self.figures()
        got = []
        worker = threading.Thread(target=lambda: got.append(self.figures()))
        worker.start()
        worker.join()
        self.assertEqual(got, [want])

    def test_the_caller_context_is_left_as_it_was(self):
        with localcontext(Context(prec=28)) as ctx:
            self.figures()
            self.assertEqual(ctx.prec, 28)


if __name__ == "__main__":
    unittest.main()
