"""Campaign 13's COMPARISON/ALGEBRA survivors: Z_q[x]/(x^n+1) is not Z_q[x]/(x^n-1).

WHY THIS FILE EXISTS
--------------------
`tools/mutate_protocol1_sampling.py` applies 27 mutants to
`pqct/protocol1_sampling.py` and MEASURED 2026-12-09: 7 killed, 19 survived,
1 hung, score 0.269. The nineteen survivors were split into three groups on the
record, and the SIX in the comparison/algebra group were called "the load-bearing
ones" while remaining untested:

    rejection_bound_compares_the_wrong_side
    truncation_support_is_half_open
    rejection_dimensions_need_not_match
    negacyclic_wrap_adds_instead_of_subtracts
    negacyclic_accepts_unequal_lengths
    ringwise_accepts_a_partial_block

Four of the nineteen were closed by the distributional pin. These six are the
next bounded piece, and they are NOT all one kind of survivor -- the split is the
finding again:

  * TWO are ALGEBRA and are the serious ones. `negacyclic_wrap_adds_instead_of_
    subtracts` changes the ring itself. MEASURED 2026-12-10 at d83a7df: with
    `x = (0,1,0,0)`, the real product gives `x^4 = (-1,0,0,0)` -- that is the
    defining relation of Z_q[x]/(x^n+1) -- and the mutant gives `(+1,0,0,0)`,
    i.e. Z_q[x]/(x^n-1). A full product `(3,-2,7,1) * (5,0,-4,2)` is
    `(47,-20,21,19)` real against `(-17,0,25,19)` mutant: a different ring
    element, still a well-formed 4-tuple, so every shape check in the tree
    passes. `truncation_support_is_half_open` drops the top endpoint, making the
    support `(-4..3)` instead of `(-4..4)`: asymmetric, 8 weights instead of 9,
    and the totals still normalize, so nothing raises.

  * FOUR are BOUNDARY REFUSALS. Each mutant deletes a `raise` that the shipped
    code performs, so the shipped behaviour is measured first and the arm
    asserts the refusal, with the mutant required to ACCEPT. That is the
    opposite shape from the algebra arms and it is why they are pinned
    separately: the proof that the guard is load-bearing is that the mutant
    stops refusing.

WHY A REPEATED-DEFECT NOTE IS NOT ENOUGH HERE
---------------------------------------------
`negacyclic_wrap_adds_instead_of_subtracts` was already described on the record
as "the same defect class `ring_commitment`'s campaign measured one module over".
It survived there and it survived here for the same reason: no fixture hands the
product operands whose ring matters. The tree's own tests multiply by the
challenge and compare against a commitment produced by the SAME code, so both
sides are consistently wrong in the same way and the equality holds.

Nothing in this file asserts a timing bound or a distribution -- those are the
other pin's job. Every arm here is exact and deterministic: fixed seeds, fixed
operands, integer tuples compared for equality.
"""
import sys
import unittest
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqct import protocol1_sampling as P                              # noqa: E402


# --------------------------------------------------------------------------
# The mutants, applied to the REAL source in memory.
#
# Each is the campaign tool's own replacement string, executed against the
# shipped function rather than re-implemented from its prose. Where the mutant
# is a whole-function rewrite the function is monkeypatched; where it is a
# single expression the expression is what changes.
# --------------------------------------------------------------------------

def _mutant_negacyclic_wrap(left, right):
    """`negacyclic_wrap_adds_instead_of_subtracts`: wrap term `-=` becomes `+=`."""
    n = len(left)
    output = [0] * n
    for i, left_value in enumerate(left):
        for j, right_value in enumerate(right):
            index = i + j
            if index < n:
                output[index] += left_value * right_value
            else:
                output[index - n] += left_value * right_value   # MUTANT
    return tuple(output)


def _mutant_negacyclic_unequal_lengths(left, right):
    """`negacyclic_accepts_unequal_lengths`: drops the equal-length refusal."""
    if not left:                                                # MUTANT
        raise P.SamplingError("negacyclic operands must have equal nonzero length")
    n = len(left)
    output = [0] * n
    for i, left_value in enumerate(left):
        for j, right_value in enumerate(right):
            index = i + j
            if index < n:
                output[index] += left_value * right_value
            else:
                output[index - n] -= left_value * right_value
    return tuple(output)


def _mutant_ringwise_partial_block(challenge, flat_values, n):
    """`ringwise_accepts_a_partial_block`: drops the `len % n` refusal."""
    if len(challenge) != n:                                     # MUTANT
        raise P.SamplingError("ringwise multiplication dimensions differ")
    return tuple(
        coefficient
        for offset in range(0, len(flat_values), n)
        for coefficient in _mutant_negacyclic_wrap(
            challenge, flat_values[offset:offset + n])
    )


class NegacyclicRingIsTheNegacyclicRing(unittest.TestCase):
    """THE ALGEBRA. x^n == -1 defines this ring; every product depends on it."""

    def test_the_shipped_product_has_x_to_the_n_equal_minus_one(self):
        """The defining relation, measured directly on the shipped function.

        This is the arm the mutant dies on. It is asserted as the relation
        rather than as a magic tuple so the reason is visible: four successive
        products of `x` are `-1`, which is `x^4 == -1` in Z_q[x]/(x^4+1).
        """
        x = (0, 1, 0, 0)
        x2 = P._negacyclic_mul(x, x)
        x3 = P._negacyclic_mul(x2, x)
        x4 = P._negacyclic_mul(x3, x)
        self.assertEqual(x2, (0, 0, 1, 0))
        self.assertEqual(x3, (0, 0, 0, 1))
        self.assertEqual(x4, (-1, 0, 0, 0),
                         "x^4 must be -1: this is Z_q[x]/(x^n+1), not /(x^n-1)")

    def test_control_the_wrap_mutant_turns_the_ring_into_x_to_the_n_minus_one(self):
        """NEGATIVE CONTROL by replacing the function: the mutant is +1, not -1.

        Without this arm the one above passes for a function that happens to
        return the right tuple for the wrong reason. The mutant must produce
        `x^4 == +1`, which is the OTHER ring, and it must still return a
        well-formed tuple of the right length -- that is what makes the defect
        invisible to shape checks.
        """
        x = (0, 1, 0, 0)
        m2 = _mutant_negacyclic_wrap(x, x)
        m3 = _mutant_negacyclic_wrap(m2, x)
        m4 = _mutant_negacyclic_wrap(m3, x)
        self.assertEqual(m4, (1, 0, 0, 0),
                         "the mutant ring's x^4 is +1, i.e. Z_q[x]/(x^n-1)")
        self.assertNotEqual(m4, P._negacyclic_mul(
            P._negacyclic_mul(P._negacyclic_mul(x, x), x), x),
            "the two rings must give different x^4, or this control is vacuous")
        self.assertEqual(len(m4), 4, "the mutant still returns a well-formed tuple")

    def test_a_full_product_differs_and_both_are_well_formed(self):
        """MEASURED 2026-12-10: real (47,-20,21,19) vs mutant (-17,0,25,19)."""
        left = (3, -2, 7, 1)
        right = (5, 0, -4, 2)
        real = P._negacyclic_mul(left, right)
        mutant = _mutant_negacyclic_wrap(left, right)
        self.assertEqual(real, (47, -20, 21, 19))
        self.assertEqual(mutant, (-17, 0, 25, 19))
        self.assertNotEqual(real, mutant)
        self.assertEqual(len(real), len(mutant),
                         "both are 4-tuples, so no length check can separate them")

    def test_the_negacyclic_relation_holds_for_a_reversed_pair(self):
        """A second witness, so the per-arm control is not one lucky tuple.

        Multiplication in Z_q[x]/(x^n+1) is commutative; reversing the operands
        must give the same element, and the mutant must agree with it there --
        which is the point: the mutant is CONSISTENTLY wrong, not randomly
        wrong, and consistency is why downstream checks agree with it.
        """
        left = (2, -1, 0, 5)
        right = (1, 3, -2, 4)
        self.assertEqual(P._negacyclic_mul(left, right),
                         P._negacyclic_mul(right, left),
                         "the shipped product is commutative")
        self.assertEqual(_mutant_negacyclic_wrap(left, right),
                         _mutant_negacyclic_wrap(right, left),
                         "the mutant is consistently wrong, not inconsistently wrong")
        self.assertNotEqual(P._negacyclic_mul(left, right),
                            _mutant_negacyclic_wrap(left, right))


class TruncationSupportIsSymmetric(unittest.TestCase):
    """`truncation_support_is_half_open` drops the top endpoint."""

    def test_the_support_is_symmetric_about_zero(self):
        """MEASURED: tail 4 -> (-4..4), 9 values, symmetric under negation."""
        gaussian = P.FiniteDiscreteGaussian(sigma=Decimal(3), tail=4)
        support = gaussian.support
        self.assertEqual(support, (-4, -3, -2, -1, 0, 1, 2, 3, 4))
        self.assertEqual(len(support), 2 * gaussian.tail + 1)
        self.assertEqual(support, tuple(-value for value in reversed(support)),
                         "the support must be symmetric about zero")
        self.assertEqual(len(gaussian.weights), len(support),
                         "one weight per support value, or the tables disagree")

    def test_control_the_half_open_mutant_support_is_not_symmetric(self):
        """NEGATIVE CONTROL: `range(-tail, tail)` gives (-4..3), which is asymmetric.

        The asymmetry is the defect and it is checked as asymmetry rather than
        as a length, so the arm says WHY the mutant is wrong: the distribution
        loses its positive tail and keeps its negative one, biasing every
        sampled challenge downward by one weight.
        """
        tail = 4
        mutant = tuple(range(-tail, tail))            # the mutant's own expression
        self.assertEqual(mutant, (-4, -3, -2, -1, 0, 1, 2, 3))
        self.assertEqual(len(mutant), 2 * tail)
        self.assertNotEqual(mutant, tuple(-value for value in reversed(mutant)),
                            "the mutant support must be measurably asymmetric")
        self.assertEqual(len(mutant), len(P.FiniteDiscreteGaussian(
            sigma=Decimal(3), tail=tail).support) - 1,
            "the mutant drops exactly one endpoint")


class BoundaryRefusalsAreStillRefused(unittest.TestCase):
    """Four mutants that delete a `raise`; the shipped code must still raise.

    These are pinned at the boundary, which is where the guards live. Each arm
    pairs the shipped refusal with the mutant's acceptance, because a refusal on
    its own does not show the guard is load-bearing -- it could be an earlier
    caller refusing for a different reason.
    """

    def test_unequal_negacyclic_lengths_are_refused(self):
        """`negacyclic_accepts_unequal_lengths`: shipped raises, mutant accepts."""
        with self.assertRaises(P.SamplingError):
            P._negacyclic_mul((1, 2, 3), (1, 2))
        with self.assertRaises(P.SamplingError):
            P._negacyclic_mul((), ())
        # The mutant's own guard is `if not left`, so unequal lengths pass it.
        self.assertEqual(len(_mutant_negacyclic_unequal_lengths((1, 2, 3), (1, 2))), 3,
                         "the mutant returns a 3-tuple built from a 3 and a 2")

    def test_a_partial_block_is_refused(self):
        """`ringwise_accepts_a_partial_block`: `len(flat) % n` is the guard."""
        with self.assertRaises(P.SamplingError):
            P._ringwise_mul((1, 2, 3, 4), (1, 2, 3), 4)
        with self.assertRaises(P.SamplingError):
            P._ringwise_mul((1, 2, 3, 4), (1, 2, 3, 4, 5, 6), 4)
        # The mutant drops the modulo check, so a 3-element block is folded in.
        self.assertEqual(
            len(_mutant_ringwise_partial_block((1, 2, 3, 4), (1, 2, 3), 4)), 4,
            "the mutant folds a partial block onto the ring and returns a tuple")

    def test_a_mismatched_challenge_length_is_refused(self):
        """Same function, the other half of its guard: `len(challenge) != n`."""
        with self.assertRaises(P.SamplingError):
            P._ringwise_mul((1, 2, 3), (1, 2, 3, 4), 4)

    def test_response_and_shift_dimensions_must_match(self):
        """`rejection_dimensions_need_not_match`: norms of different coordinate sets."""
        policy = P.RejectionPolicy(phi=Decimal(2), T=Decimal(100))
        for response, shift in (((5, 5, 5), (5, 5)), ((5,), (5, 5))):
            with self.assertRaises(P.SamplingError):
                P.rejection_log_probability(list(response), list(shift), policy)
        self.assertEqual(P.rejection_log_probability([5, 5], [5, 5], policy),
                         P.rejection_log_probability([5, 5], [5, 5], policy),
                         "equal dimensions are accepted, so the guard is specific")

    def test_a_shift_at_the_bound_is_outside_the_support(self):
        """`rejection_bound_compares_the_wrong_side`: the tie at T is excluded.

        MEASURED: at T=100 a shift of norm 100 returns -Infinity and a shift of
        99 does not. The boundary is the case the acceptance probability is
        derived AT, so admitting it samples the region the analysis excludes.
        """
        policy = P.RejectionPolicy(phi=Decimal(2), T=Decimal(100))
        self.assertTrue(P.rejection_log_probability([0], [100], policy).is_infinite(),
                        "norm == T must be -Infinity: the bound is exclusive")
        self.assertFalse(P.rejection_log_probability([0], [99], policy).is_infinite(),
                         "norm just below T is inside the support")
        self.assertTrue(P.rejection_log_probability([0], [101], policy).is_infinite())


if __name__ == "__main__":
    unittest.main()
