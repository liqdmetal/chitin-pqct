"""Tests that close the survivors of the `pqct/parameter_validation.py` campaign.

The tests that name the module check the binding bounds only by sign and
direction (gamma_bin above zero, above or below q; gamma_LE growing with the
account count), the Theorem 1 precondition only on profiles far from its
boundary, and the estimates only as "present, positive bits", so a
binding bound or precondition evaluated with arguments exchanged, a beta
rounded down instead of up, or an estimate requested with the wrong rank, degree or modulus all
pass. `_to_sis_beta` is never called directly, and its refusal of a zero
bound was reachable through the validators only by a float dimension whose
square underflows to zero; the integer gate added with the code-finding fixes
now refuses that dimension first, so the refusal is pinned directly. Every refusal is
checked with a bare assertRaises, so a gate that stopped firing and let the
paper-bound module refuse in its own words instead, or a refusal that lost
its reason, goes unnoticed; the modulus gate at q = 2 and q = 3, the 1-bit
width, and the Protocol 5 gate (other than a zero account count) are never
probed. No profile has q equal to 2^k, where coverage holds with no room to
spare, or a q one below 2^k, where the policy module's witness falls back to
(0, q). The coverage note is read through substrings, so the order of the
colliding pair and the stated modulus size can change; the carried witness is
only checked to collide, not to be the policy module's pair. No case has a
failing precondition together with a real estimate, and no Protocol 5 case
reaches the refused-estimate branch, so nothing reads the bound such a record
carries.

Here every binding bound is compared with its closed form evaluated exactly
in integers, every beta with an integer ceiling square root, every estimate
with a direct call to the estimator at that beta, every note it reads whole, and every
refusal by its own message. The expected note text copies the module's prose;
the test pins that text, it does not vouch for it.
"""

import math
import unittest
from decimal import Decimal, localcontext

from pqct.lattice_estimate import estimate_sis_hardness
from pqct.parameter_validation import (
    ParameterValidationError,
    _to_sis_beta,
    validate_protocol1_parameters,
    validate_protocol5_parameters,
)

PAPER_Q = 2**49 - 2**18 + 2**9 + 1

COVER_TAIL = "so every amount at this width is a distinct element of Z_q"
FAIL_TAIL = (
    "are distinct as integers and equal mod q. That is not a rejection "
    "(the paper profile is legitimately in this case); it means "
    "conservation must be checked over Z and an amount must never be read "
    "as one element without naming its representative")
PRE_FAIL = ("q/2 <= 16*(w*phi1)^2*p*k*d -- Theorem 1 precondition FAILS; "
            "soundness theorem does not apply to these parameters")
DIM_MSG = r"^all dimensions positive and q>2 required$"
P5_MSG = r"^invalid Protocol 5 dimensions$"
WIDTH_MSG = r"^amount bit width must be within 1\.\.64$"


def ceil_sqrt(n):
    r = math.isqrt(n)
    return r if r * r == n else r + 1


def gamma_bin_squared(p, d, w, k, phi1, phi2, B, m):
    """gamma_bin^2 = 16 p^4 d^3 w^3 (32 d p^2 k^3 phi1^4 + 3 phi2^2 B^2 m^2), integers."""
    return 16 * p**4 * d**3 * w**3 * (32 * d * p**2 * k**3 * phi1**4
                                       + 3 * phi2**2 * B**2 * m**2)


def gamma_le_squared(phi3, m, d, B, w, p, omega, s):
    """gamma_LE^2 = 16 phi3^2 (m d B w p)^2 (omega^2 + s + 1), integers."""
    return 16 * phi3**2 * (m * d * B * w * p) ** 2 * (omega**2 + s + 1)


def decimal_sqrt(n):
    with localcontext() as ctx:
        ctx.prec = 120
        return Decimal(n).sqrt()


def p1(**over):
    kw = dict(q=PAPER_Q, n=29, d=64, w=56, p=8, k=64,
              phi1=Decimal(4), phi2=Decimal(11), B=1, m=60)
    kw.update(over)
    return validate_protocol1_parameters(**kw)


def p5(**over):
    kw = dict(q=PAPER_Q, n=29, d=64, w=56, p=8, phi3=Decimal(11), B=1, m=60,
              omega_l1=2, account_count=5)
    kw.update(over)
    return validate_protocol5_parameters(**kw)


# Toy boundary profile: rhs = 16*(2*1)^2*1*3*2 = 384, so q = 768 sits on q/2 = rhs.
def toy(q, **over):
    kw = dict(q=q, n=1, d=2, w=2, p=1, k=3, phi1=Decimal(1), phi2=Decimal(2),
              B=1, m=1)
    kw.update(over)
    return validate_protocol1_parameters(**kw)


class SisBetaConversion(unittest.TestCase):
    def test_a_fractional_bound_rounds_up(self):
        self.assertEqual(_to_sis_beta(Decimal("2.5")), 3)
        self.assertEqual(_to_sis_beta(Decimal("7")), 7)
        self.assertEqual(_to_sis_beta(Decimal("7.0001")), 8)

    def test_a_bound_at_or_below_one_is_beta_one(self):
        self.assertEqual(_to_sis_beta(Decimal("0.5")), 1)
        self.assertEqual(_to_sis_beta(Decimal("1")), 1)

    def test_zero_and_negative_bounds_are_refused(self):
        for g in (Decimal(0), Decimal(-3)):
            with self.assertRaisesRegex(ParameterValidationError,
                                        r"^binding bound must be positive$"):
                _to_sis_beta(g)


class Protocol1PaperProfile(unittest.TestCase):
    def setUp(self):
        self.v = p1()

    def test_gamma_bin_matches_the_closed_form(self):
        sq = gamma_bin_squared(8, 64, 56, 64, 4, 11, 1, 60)
        exact = decimal_sqrt(sq)
        self.assertLess(abs(self.v.gamma_bin_required - exact) / exact,
                        Decimal("1e-25"))

    def test_the_hardness_is_the_estimate_at_the_ceiling_beta(self):
        beta = ceil_sqrt(gamma_bin_squared(8, 64, 56, 64, 4, 11, 1, 60))
        self.assertEqual(beta, 162905934621408)
        self.assertEqual(self.v.hardness, estimate_sis_hardness(
            n=29, d=64, q=PAPER_Q, beta_bound=beta))

    def test_the_whole_record(self):
        v = self.v
        self.assertTrue(v.q_precondition_holds)
        self.assertFalse(v.modulus_covers_amounts)
        self.assertFalse(v.amount_is_single_ring_element)
        self.assertEqual(v.collision_witness, (1, PAPER_Q + 1))
        self.assertEqual(
            v.note,
            "precondition OK; modulus coverage FAILS: 2^64 > q (49 bits), so "
            "an amount is NOT a single ring element here -- 1 and "
            f"{PAPER_Q + 1} " + FAIL_TAIL)

    def test_width_48_covers_the_paper_modulus(self):
        v = p1(k=48)
        self.assertTrue(v.modulus_covers_amounts)
        self.assertTrue(v.amount_is_single_ring_element)
        self.assertIsNone(v.collision_witness)
        self.assertEqual(v.note, "precondition OK; modulus coverage: 2^48 <= q "
                                 "(49 bits), " + COVER_TAIL)


class Protocol1Precondition(unittest.TestCase):
    def test_boundary_q_fails_and_one_above_holds(self):
        self.assertFalse(toy(768).q_precondition_holds)
        self.assertTrue(toy(769).q_precondition_holds)

    def test_refused_estimate_record_on_the_boundary(self):
        sq = gamma_bin_squared(1, 2, 2, 3, 1, 2, 1, 1)
        beta = ceil_sqrt(sq)
        self.assertEqual(beta, 1335)
        exact = decimal_sqrt(sq)
        for q, pre in ((768, PRE_FAIL), (769, "precondition OK")):
            v = toy(q)
            self.assertLess(abs(v.gamma_bin_required - exact) / exact,
                            Decimal("1e-25"))
            self.assertIsNone(v.hardness)
            self.assertTrue(v.modulus_covers_amounts)
            self.assertTrue(v.amount_is_single_ring_element)
            self.assertIsNone(v.collision_witness)
            self.assertEqual(
                v.note,
                f"{pre}; modulus coverage: 2^3 <= q (10 bits), {COVER_TAIL}; "
                f"hardness: beta_bound ({beta}) >= q ({q}): instance trivially "
                "easy, no hardness estimate is meaningful")

    def test_a_modulus_of_exactly_two_to_the_k_covers(self):
        v = toy(8)
        self.assertTrue(v.modulus_covers_amounts)
        self.assertTrue(v.amount_is_single_ring_element)
        self.assertIsNone(v.collision_witness)
        self.assertEqual(
            v.note,
            f"{PRE_FAIL}; modulus coverage: 2^3 <= q (4 bits), {COVER_TAIL}; "
            "hardness: beta_bound (1335) >= q (8): instance trivially easy, "
            "no hardness estimate is meaningful")

    def test_one_below_two_to_the_k_carries_the_zero_based_witness(self):
        # 1 + 7 = 8 does not fit in 3 bits, so the pair is (0, 7), not (1, 8).
        v = toy(7)
        self.assertFalse(v.modulus_covers_amounts)
        self.assertFalse(v.amount_is_single_ring_element)
        self.assertEqual(v.collision_witness, (0, 7))
        self.assertEqual(
            v.note,
            f"{PRE_FAIL}; modulus coverage FAILS: 2^3 > q (3 bits), so an "
            "amount is NOT a single ring element here -- 0 and 7 " + FAIL_TAIL
            + "; hardness: beta_bound (1335) >= q (7): instance trivially "
            "easy, no hardness estimate is meaningful")

    def test_failed_precondition_with_a_real_estimate(self):
        """Theorem 1 fails yet beta < q, so an estimate exists beside the failure."""
        v = validate_protocol1_parameters(
            q=30000001, n=2000, d=1, w=1, p=1, k=1,
            phi1=Decimal(1000), phi2=Decimal(1), B=1, m=1)
        beta = ceil_sqrt(gamma_bin_squared(1, 1, 1, 1, 1000, 1, 1, 1))
        self.assertEqual(beta, 22627417)
        self.assertFalse(v.q_precondition_holds)
        self.assertEqual(v.hardness, estimate_sis_hardness(
            n=2000, d=1, q=30000001, beta_bound=beta))
        self.assertTrue(v.modulus_covers_amounts)
        self.assertIsNone(v.collision_witness)
        self.assertEqual(v.note, f"{PRE_FAIL}; modulus coverage: 2^1 <= q "
                                 f"(25 bits), {COVER_TAIL}")


class Protocol1Gates(unittest.TestCase):
    def test_each_zero_dimension_is_refused_by_the_dimension_gate(self):
        for name in ("n", "d", "w", "p", "k", "B", "m"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ParameterValidationError, DIM_MSG):
                    p1(**{name: 0})

    def test_q_two_refused_and_q_three_accepted(self):
        with self.assertRaisesRegex(ParameterValidationError, DIM_MSG):
            toy(2, k=1)
        v = validate_protocol1_parameters(q=3, n=1, d=1, w=1, p=1, k=1,
                                          phi1=Decimal(1), phi2=Decimal(1),
                                          B=1, m=1)
        self.assertFalse(v.q_precondition_holds)
        self.assertTrue(v.modulus_covers_amounts)

    def test_paper_bound_refusals_keep_their_reason(self):
        with self.assertRaisesRegex(ParameterValidationError,
                                    r"^phi1 must be positive$"):
            p1(phi1=Decimal(0))
        with self.assertRaisesRegex(ParameterValidationError,
                                    r"^phi1 and phi2 must be positive$"):
            p1(phi2=Decimal(0))

    def test_width_one_and_sixty_four_accepted_sixty_five_refused(self):
        self.assertTrue(toy(769, k=1).modulus_covers_amounts)
        self.assertFalse(p1(k=64).modulus_covers_amounts)
        with self.assertRaisesRegex(ParameterValidationError, WIDTH_MSG):
            p1(k=65)


class Protocol5(unittest.TestCase):
    def test_gamma_le_and_hardness(self):
        sq = gamma_le_squared(11, 60, 64, 1, 56, 8, 2, 5)
        exact = decimal_sqrt(sq)
        v = p5()
        self.assertLess(abs(v.gamma_le_required - exact) / exact,
                        Decimal("1e-25"))
        beta = ceil_sqrt(sq)
        self.assertEqual(beta, 239365699)
        self.assertEqual(v.hardness, estimate_sis_hardness(
            n=29, d=64, q=PAPER_Q, beta_bound=beta))
        self.assertEqual(v.note, "binding-bound hardness estimated")

    def test_a_refused_estimate_carries_the_bound_and_the_reason(self):
        v = p5(q=1000)
        exact = decimal_sqrt(gamma_le_squared(11, 60, 64, 1, 56, 8, 2, 5))
        self.assertLess(abs(v.gamma_le_required - exact) / exact,
                        Decimal("1e-25"))
        self.assertIsNone(v.hardness)
        self.assertEqual(v.note, "hardness: beta_bound (239365699) >= q (1000): "
                                 "instance trivially easy, no hardness "
                                 "estimate is meaningful")

    def test_each_zero_dimension_is_refused_by_the_gate(self):
        for name in ("n", "d", "w", "p", "B", "m", "omega_l1"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ParameterValidationError, P5_MSG):
                    p5(**{name: 0})
        with self.assertRaisesRegex(ParameterValidationError, P5_MSG):
            p5(account_count=0)
        with self.assertRaisesRegex(ParameterValidationError, P5_MSG):
            p5(q=2)

    def test_one_account_and_q_three_accepted(self):
        sq = gamma_le_squared(11, 60, 64, 1, 56, 8, 2, 1)
        exact = decimal_sqrt(sq)
        v = p5(account_count=1)
        self.assertLess(abs(v.gamma_le_required - exact) / exact,
                        Decimal("1e-25"))
        self.assertIsNone(p5(q=3).hardness)

    def test_paper_bound_refusal_keeps_its_reason(self):
        with self.assertRaisesRegex(ParameterValidationError,
                                    r"^phi3 must be positive$"):
            p5(phi3=Decimal(0))


INT_MSG = r"^dimensions, bit width and modulus must be integers$"


class CodeFindingsClosed(unittest.TestCase):
    """The four code findings of the adversarial review, pinned after the fix."""

    def assertRefused(self, call, pattern):
        # Caught as ValueError so a raw RangePolicyError (also a ValueError)
        # FAILS the test with its own message instead of erroring past it.
        with self.assertRaises(ValueError) as caught:
            call()
        self.assertIsInstance(caught.exception, ParameterValidationError,
                              f"escaped raw: {caught.exception!r}")
        self.assertRegex(str(caught.exception), pattern)

    def test_a_non_integer_width_is_a_validation_error(self):
        # Before: k = 3.0 and k = True escaped as a raw RangePolicyError
        # 'bit width must be an integer' from the coverage predicate.
        for k in (3.0, True):
            with self.subTest(k=k):
                self.assertRefused(lambda: toy(769, k=k), INT_MSG)

    def test_a_non_integer_modulus_is_a_validation_error(self):
        # Before: q = 769.0 escaped as a raw RangePolicyError
        # 'modulus must be an integer greater than two'.
        for q in (769.0, Decimal(769)):
            with self.subTest(q=q):
                self.assertRefused(lambda: toy(q), INT_MSG)

    def test_each_protocol1_float_dimension_is_refused_as_a_dimension(self):
        for name in ("n", "d", "w", "p", "B", "m"):
            with self.subTest(name=name):
                self.assertRefused(lambda: toy(769, **{name: 1.0}), INT_MSG)

    def test_an_underflowing_float_dimension_is_refused_as_a_dimension(self):
        # Before: p = 1e-200 passed the gate, p*p underflowed gamma_bin to
        # zero, and the refusal read 'binding bound must be positive'.
        self.assertRefused(lambda: toy(769, p=1e-200), INT_MSG)

    def test_each_protocol5_non_integer_dimension_is_refused_by_the_gate(self):
        for name, value in (("n", 29.0), ("d", 64.0), ("w", 56.0),
                            ("p", 1e-200), ("B", True), ("m", 60.0),
                            ("omega_l1", 2.0), ("account_count", 5.0),
                            ("q", float(PAPER_Q))):
            with self.subTest(name=name):
                self.assertRefused(lambda: p5(**{name: value}), P5_MSG)

    def test_the_single_ring_element_field_equals_coverage(self):
        # The field is the SAME fact as modulus_covers_amounts, not its
        # negation, on both construction paths (estimate and refusal).
        for v in (p1(), p1(k=48), toy(7), toy(8)):
            with self.subTest(note=v.note[:40]):
                self.assertIs(v.amount_is_single_ring_element,
                              v.modulus_covers_amounts)

    def test_the_ceiling_alone_reaches_beta_one(self):
        # No floor is needed: the ceiling of any positive bound is >= 1.
        for g in (Decimal("1e-60"), Decimal("0.999"), Decimal("1")):
            with self.subTest(g=g):
                self.assertEqual(_to_sis_beta(g), 1)


if __name__ == "__main__":
    unittest.main()
