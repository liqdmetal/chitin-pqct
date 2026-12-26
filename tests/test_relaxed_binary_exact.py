"""The relaxed-binary check decides by VALUE, not by the degree of the ring.

MEASURED 2026-11-28. `check_relaxed_binary` documented its identity

    B * (y - B) == 0        (B = y*b, b a bit)

as an `iff`. It is only necessary, and the toy parameters make the gap huge:

  * `ToyParameters.__post_init__` requires `q % (2*n) == 1`, so `x^n + 1`
    SPLITS completely over Z_q. R_q is then a product of n FIELDS.
  * In a product of n fields the equation `B*(y-B) = 0` has `2**n` solutions --
    one per component choosing 0 or y -- of which only TWO are relaxed bits.
    Measured at n=8, q=12289, y a unit: **256 accepted, 2 are bits**. The other
    254 are idempotents `e` (`e*e == e`, hence `y^2*(e - e^2) = 0`) whose
    coefficient vectors are not 0, not y, and not bits.
  * In an integral domain the same identity has exactly 2 solutions, which is
    why the over-claim survived. But q = 3 mod 8 with n a power of two does
    not make R_q one: at q = 3 brute force finds 2 solutions for n = 2 and 4
    for n = 4 and n = 8, where x^n + 1 is not irreducible mod 3 -- still far
    from the 2**n of the ring this repo ships.

The fix keeps the identity's role as a necessary condition and answers the
actual question -- "is this a relaxed BIT?" -- by comparing to the only two
values a constant bit can relax to. `pqct.ring_units` is added because the
identity's equivalence DOES hold for a unit y, so the honest case was never
accepted by luck; deciding by value removes the dependence on that.

EVERY guard below carries its control in the same file: an arm that would pass
on a check that simply returned False for everything (the value-0 and value-y
bits), and an arm proving the identity itself still holds for the forgeries --
so the guards are failing on the DECISION, not on arithmetic that broke.
"""

import itertools
import unittest

from pqct.ring_commitment import EncodingError, RingElement, ToyParameters
from pqct.ring_units import inverse, is_unit
from pqct.three_transcript_extraction import (
    RelaxedWitness,
    check_relaxed_binary,
    extract_from_three_transcripts,
)


def _roots(params):
    """The n distinct roots of x^n + 1 in Z_q, in order.

    Exists because q = 1 mod 2n is FORCED by ToyParameters, so a primitive
    2n-th root of unity generates them as its odd powers. Returns roots and
    also asserts the split, so this helper cannot silently describe a
    different ring.
    """
    q, n = params.q, params.n

    def order_(value):
        order, current = 1, value % q
        while current != 1:
            current = current * value % q
            order += 1
        return order

    generator = next(value for value in range(2, q) if order_(value) == 2 * n)
    roots = [pow(generator, 2 * j + 1, q) for j in range(n)]
    if len(set(roots)) != n:
        raise AssertionError("x^n+1 did not split into n distinct roots")
    return roots


def _evaluate(coeffs, point, q):
    value = 0
    for coefficient in reversed(coeffs):
        value = (value * point + coefficient) % q
    return value


def _from_components(params, components):
    """The unique ring element with these values at the roots (Lagrange)."""
    q, n = params.q, params.n
    roots = _roots(params)
    out = [0] * n
    for j in range(n):
        if components[j] == 0:
            continue
        numerator, denominator = [1], 1
        for k in range(n):
            if k == j:
                continue
            widened = [0] * (len(numerator) + 1)
            for index, coefficient in enumerate(numerator):
                widened[index] = (widened[index] - roots[k] * coefficient) % q
                widened[index + 1] = (widened[index + 1] + coefficient) % q
            numerator = widened
            denominator = denominator * (roots[j] - roots[k]) % q
        scale = components[j] * pow(denominator, q - 2, q) % q
        for index, coefficient in enumerate(numerator):
            out[index] = (out[index] + coefficient * scale) % q
    element = RingElement.from_coeffs(out, params)
    if [_evaluate(element.coeffs, root, q) for root in roots] != list(
            components):
        raise AssertionError("Lagrange construction did not round-trip")
    return element


class RingUnitsTests(unittest.TestCase):
    """The exact predicate the identity would have needed."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.one = RingElement.from_coeffs(
            (1,) + (0,) * (self.params.n - 1), self.params)
        self.zero = RingElement.zero(self.params)

    def test_one_and_x_are_units(self):
        self.assertTrue(is_unit(self.one))
        self.assertEqual(inverse(self.one), self.one)
        x = RingElement.from_coeffs((0, 1) + (0,) * (self.params.n - 2),
                                    self.params)
        self.assertTrue(is_unit(x))
        # x^-1 = -x^(n-1) because x^n = -1 in this ring.
        self.assertEqual(inverse(x).mul(x), self.one)
        expected = RingElement.from_coeffs(
            (0,) * (self.params.n - 1) + (-1 % self.params.q,), self.params)
        self.assertEqual(inverse(x), expected)

    def test_zero_is_not_a_unit_and_inversion_refuses(self):
        """CONTROL-side: the predicate must say NO, not merely fail to say yes."""
        self.assertFalse(is_unit(self.zero))
        with self.assertRaises(EncodingError):
            inverse(self.zero)

    def test_constant_two_is_a_unit_because_q_is_odd(self):
        two = RingElement.from_coeffs((2,) + (0,) * (self.params.n - 1),
                                      self.params)
        self.assertTrue(is_unit(two))
        self.assertEqual(inverse(two).mul(two), self.one)

    def test_a_smaller_degree_inverse_is_padded_not_rejected(self):
        """Own error, pinned: `inverse` first returned a SHORT coefficient list.

        RingElement demands exactly n coefficients and `from_coeffs` does not
        pad, so the first build raised "wrong coefficient count" on the one
        element every caller passes. A unit whose inverse has degree < n-1 is
        the normal case, not an edge case.
        """
        x = RingElement.from_coeffs((0, 1) + (0,) * (self.params.n - 2),
                                    self.params)
        result = inverse(x)
        self.assertEqual(len(result.coeffs), self.params.n)


class RelaxedBinaryIsNecessaryNotSufficientTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.n, self.q = self.params.n, self.params.q
        self.zero = RingElement.zero(self.params)
        # A unit relaxation whose values at the roots are all nonzero, so the
        # 2^n-solution structure is visible. Measured unit, not assumed.
        self.y = RingElement.from_coeffs((3,) * self.n, self.params)
        self.assertTrue(is_unit(self.y), "fixture relaxation must be a unit")

    def _witness(self, relaxed_bit, relaxation=None):
        return RelaxedWitness(
            row=0, column=0, pair=(0, 1),
            relaxation=self.y if relaxation is None else relaxation,
            relaxed_bit=relaxed_bit, relaxed_mask=self.zero)

    def test_identity_accepts_2_to_the_n_values_and_only_two_are_bits(self):
        """GUARD. Measured 256 accepted, 2 real bits, 254 idempotent forgeries."""
        roots = _roots(self.params)
        y_components = [_evaluate(self.y.coeffs, root, self.q) for root in roots]
        self.assertTrue(all(y_components), "y must be nonzero at every root")

        identity_holds = exact_bits = 0
        for choices in itertools.product((0, 1), repeat=self.n):
            candidate = _from_components(
                self.params, [choices[j] * y_components[j]
                              for j in range(self.n)])
            if candidate.mul(self.y.sub(candidate)) == self.zero:
                identity_holds += 1
            if check_relaxed_binary(self._witness(candidate)):
                exact_bits += 1
        self.assertEqual(identity_holds, 2 ** self.n)   # 256
        self.assertEqual(exact_bits, 2)                  # only 0 and y

    def test_an_idempotent_non_bit_is_accepted_by_the_identity_and_refused(self):
        """GUARD. The single sharpest case, stated as a consequence."""
        e = _from_components(self.params, [1] + [0] * (self.n - 1))
        self.assertEqual(e.mul(e), e, "fixture must be idempotent")
        self.assertFalse(all(c in (0, 1) for c in e.coeffs),
                         "fixture must NOT be a coefficient bit")
        forged = self.y.mul(e)
        # The identity itself is satisfied -- that is the whole problem.
        self.assertEqual(forged.mul(self.y.sub(forged)), self.zero)
        self.assertNotEqual(forged, self.zero)
        self.assertNotEqual(forged, self.y)
        # The decision refuses it.
        self.assertFalse(check_relaxed_binary(self._witness(forged)))

    def test_every_proper_idempotent_is_refused_not_just_the_first(self):
        """GUARD over the whole family: n-1 nontrivial splits at n=8."""
        refused, total = 0, 0
        for size in range(1, self.n):
            for positions in itertools.combinations(range(self.n), size):
                components = [0] * self.n
                for position in positions:
                    components[position] = 1
                e = _from_components(self.params, components)
                self.assertEqual(e.mul(e), e)
                total += 1
                if not check_relaxed_binary(self._witness(self.y.mul(e))):
                    refused += 1
        self.assertEqual(refused, total)
        self.assertEqual(total, 2 ** self.n - 2)   # 254 at n=8

    def test_the_two_real_bits_are_still_accepted(self):
        """CONTROL. A check returning False for everything fails this arm."""
        self.assertTrue(check_relaxed_binary(self._witness(self.zero)))
        self.assertTrue(check_relaxed_binary(self._witness(self.y)))

    def test_a_scaled_bit_that_is_neither_0_nor_y_is_refused(self):
        """CONTROL-side for a non-idempotent: 2y is not a relaxed bit."""
        twice = self.y.scalar_mul(2)
        self.assertFalse(check_relaxed_binary(self._witness(twice)))
        # ...and the identity also refuses it, so this arm is not the guard.
        self.assertNotEqual(twice.mul(self.y.sub(twice)), self.zero)


class HonestExtractionStaysAcceptedTests(unittest.TestCase):
    """CONTROL. The strengthened check must not break the honest path."""

    def test_honest_transcripts_still_extract_and_accept(self):
        import pqct.special_soundness as soundness

        fixture = soundness.toy_fixture()
        challenges = soundness.three_challenges(fixture)
        proofs = soundness.honest_transcripts(fixture, challenges)
        result = extract_from_three_transcripts(challenges, proofs, 0, 0)
        self.assertTrue(result.accepted)
        self.assertEqual(result.binary_ok, (True, True, True))
        self.assertTrue(result.cross_consistent)
        self.assertTrue(result.pairwise_bits_agree)
        # And each honest relaxation is a unit, which is WHY the old identity
        # happened to agree for the honest case.
        for witness in result.witnesses:
            self.assertTrue(is_unit(witness.relaxation))

    def test_the_zero_relaxation_vacuity_is_still_visible(self):
        """Pinned, not repaired: y = 0 makes the extracted bit 0 and the check
        accepts it. That is why distinctness of challenges is enforced upstream
        and is documented here so the property is never assumed away."""
        params = ToyParameters(n=8, q=12289, k=1)
        zero = RingElement.zero(params)
        vacuous = RelaxedWitness(
            row=0, column=0, pair=(0, 1),
            relaxation=zero, relaxed_bit=zero, relaxed_mask=zero)
        self.assertTrue(check_relaxed_binary(vacuous))


if __name__ == "__main__":
    unittest.main()
