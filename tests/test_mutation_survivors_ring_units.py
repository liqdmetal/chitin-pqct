"""Tests that close the survivors of `tools/mutate_ring_units.py`.

The tests that name the module only ever invert a constant or x. Their Euclid
runs are so short that a product which does not accumulate, or a quotient that
forgets the divisor's leading coefficient, changes no inverse they look at.
A composite q is refused in them on a constant that divides q, and any
exception counts as the refusal: with the primality gate gone the integer
inverse raises on that constant instead, so the gate and its trial division
could be wrong unseen. No refusal message is read, and no unit decision they
make depends on the top coefficient. The second Bezout cofactor, the helpers'
own refusals and their reduction of out-of-range input are not visible through
`is_unit` or `inverse` at all.

Here composite moduli are refused on the element 1, by message; inverses are
checked on dense elements with a product written out in this file; and the
helpers are called directly where the public functions cannot show them.
"""

import itertools
import unittest

from pqct import ring_units as U
from pqct.ring_commitment import EncodingError, RingElement, ToyParameters
from pqct.ring_units import inverse, is_unit

P2 = ToyParameters(n=2, q=5, k=1)
P4 = ToyParameters(n=4, q=17, k=1)
P8 = ToyParameters(n=8, q=12289, k=1)
# The four roots of x^4 + 1 mod 17: 2^4 = 16 = -1, and the odd powers of 2.
ROOTS4 = (2, 8, 15, 9)


def el(params, *coeffs):
    return RingElement.from_coeffs(coeffs + (0,) * (params.n - len(coeffs)), params)


def product(a, b, q):
    """Plain polynomial product, low coefficient first, not trimmed."""
    out = [0] * (len(a) + len(b) - 1) if a and b else []
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] += x * y
    return [c % q for c in out]


def reduced_product(a, b, params):
    """Product of two ring elements modulo x^n + 1, written out here."""
    out = [0] * params.n
    for i, c in enumerate(product(a, b, params.q)):
        out[i % params.n] += c if i < params.n else -c
    return tuple(c % params.q for c in out)


def bezout_sum(s, a, t, b, q):
    """s*a + t*b with leading zeros removed."""
    rows = itertools.zip_longest(product(s, a, q), product(t, b, q), fillvalue=0)
    out = [(x + y) % q for x, y in rows]
    while out and out[-1] == 0:
        out.pop()
    return out


def from_roots(roots, scale=1):
    """scale * product of (x - r), as an element of the n=4 ring."""
    poly = [scale]
    for root in roots:
        poly = product(poly, [-root, 1], P4.q)
    return el(P4, *poly)


class PrimeGate(unittest.TestCase):
    def test_primality_matches_a_list_written_by_hand(self):
        primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
                  59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113)
        self.assertEqual(tuple(v for v in range(-3, 127) if U._is_prime(v)), primes)

    def test_both_entry_points_name_a_composite_q(self):
        # The element is 1, which the algebra alone would happily invert.
        for q in (9, 25, 33, 49, 65, 121):
            one = el(ToyParameters(n=4, q=q, k=1), 1)
            for call in (is_unit, inverse):
                with self.subTest(q=q, call=call.__name__):
                    with self.assertRaisesRegex(
                        EncodingError, r"^q=%d is not prime: " % q
                    ):
                        call(one)


class IntegerInverse(unittest.TestCase):
    def test_every_residue_mod_17_by_hand(self):
        self.assertEqual(
            [U._mod_inverse(v, 17) for v in range(1, 17)],
            [1, 9, 6, 13, 7, 3, 5, 15, 2, 12, 14, 10, 4, 11, 8, 16],
        )

    def test_a_residue_with_no_inverse_is_refused_with_its_gcd(self):
        with self.assertRaisesRegex(
            EncodingError, r"^no inverse of 6 mod 9: gcd is 3$"
        ):
            U._mod_inverse(6, 9)

    def test_a_residue_outside_the_range_is_reduced_first(self):
        # -1 = 16 and 16 * 16 = 256 = 15 * 17 + 1; 35 = 2 * 17 + 1.
        self.assertEqual(U._mod_inverse(-1, 17), 16)
        self.assertEqual(U._mod_inverse(35, 17), 1)
        # 15 = 6 mod 9, and the refusal names the reduced residue.
        with self.assertRaisesRegex(
            EncodingError, r"^no inverse of 6 mod 9: gcd is 3$"
        ):
            U._mod_inverse(15, 9)


class PolynomialAlgebra(unittest.TestCase):
    def test_trimming_reduces_mod_q_and_drops_only_top_zeros(self):
        # 17 and -34 are 0 mod 17; the inner zero stays.
        self.assertEqual(U._trim([3, 0, 2, 17, -34], 17), [3, 0, 2])
        self.assertEqual(U._trim([0, 17], 17), [])

    def test_a_division_written_by_hand(self):
        # (3x + 2)(4x^2 + 5) + 7 = 12x^3 + 8x^2 + 15x + 17, and 17 = 0.
        self.assertEqual(U._divmod([17, 15, 8, 12], [5, 0, 4], 17), ([2, 3], [7]))

    def test_division_by_the_zero_polynomial_is_refused(self):
        for zero in ([], [0, 17]):
            with self.assertRaisesRegex(
                EncodingError, "^polynomial division by zero$"
            ):
                U._divmod([1, 2], zero, 17)

    def test_the_gcd_is_monic_and_both_cofactors_satisfy_bezout(self):
        # a = 3(x-1)(x-2)(x-5) and b = 5(x-2)(x-7)^2 share only x - 2.
        a, b = [3], [5]
        for root in (1, 2, 5):
            a = product(a, [-root, 1], 17)
        for root in (2, 7, 7):
            b = product(b, [-root, 1], 17)
        gcd, s, t = U._extended_gcd(a, b, 17)
        self.assertEqual(gcd, [15, 1])
        self.assertEqual(bezout_sum(s, a, t, b, 17), [15, 1])

    def test_the_gcd_of_two_zeros_is_zero(self):
        # Any cofactors satisfy s*0 + t*0 = 0, so only the gcd is pinned.
        gcd, _s, _t = U._extended_gcd([], [0, 17], 17)
        self.assertEqual(gcd, [])


class UnitDecision(unittest.TestCase):
    def test_units_are_the_elements_with_no_root_in_common_with_the_modulus(self):
        # x^2 + 1 = (x - 2)(x - 3) mod 5: all 25 elements.
        for a, b in itertools.product(range(5), repeat=2):
            expected = all((a + b * root) % 5 for root in (2, 3))
            with self.subTest(a=a, b=b):
                self.assertIs(is_unit(el(P2, a, b)), expected)

    def test_each_number_of_shared_roots_is_refused_with_its_degree(self):
        for size in (1, 2, 3):
            for roots in itertools.combinations(ROOTS4, size):
                element = from_roots(roots, scale=3)
                with self.subTest(roots=roots):
                    self.assertIs(is_unit(element), False)
                    with self.assertRaisesRegex(
                        EncodingError,
                        r"^element is not a unit: gcd with x\^n\+1 has degree %d$" % size,
                    ):
                        inverse(element)

    def test_zero_shares_the_whole_modulus(self):
        self.assertIs(is_unit(el(P8)), False)
        with self.assertRaisesRegex(EncodingError, "has degree 8$"):
            inverse(el(P8))


class Inverses(unittest.TestCase):
    def test_inverses_written_by_hand(self):
        # (1+x)(1-x) = 1 - x^2 = 2 in the n=2 ring, and 1/2 = 3 mod 5.
        self.assertEqual(inverse(el(P2, 1, 1)), el(P2, 3, -3))
        # (1+x)(1 - x + x^2 - x^3) = 1 - x^4 = 2 in the n=4 ring; 1/2 = 9.
        self.assertEqual(inverse(el(P4, 1, 1)), el(P4, 9, -9, 9, -9))
        # (3x^2)(-6x^2) = -18x^4 = 18 = 1 in the n=4 ring.
        self.assertEqual(inverse(el(P4, 0, 0, 3)), el(P4, 0, 0, -6))
        self.assertEqual(inverse(el(P4, 3)), el(P4, 6))

    def test_dense_elements_times_their_inverse_are_one(self):
        cases = [
            (P4, (1, 2, 3, 4)),
            (P4, (5, 0, 11, 7)),
            (P8, (3, 1, 4, 1, 5, 9, 2, 6)),
            (P8, (12288, 7, 0, 0, 6144, 1, 0, 10)),
        ]
        for params, coeffs in cases:
            with self.subTest(coeffs=coeffs):
                result = inverse(el(params, *coeffs))
                self.assertEqual(result.params, params)
                self.assertEqual(
                    reduced_product(coeffs, result.coeffs, params),
                    (1,) + (0,) * (params.n - 1),
                )


if __name__ == "__main__":
    unittest.main()
