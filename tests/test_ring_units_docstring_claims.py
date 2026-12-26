"""The three docstring claims of `pqct/ring_units.py` that were measured false.

Recorded 2026-12-24 by the mutation review and closed 2026-12-25:

  1. The module docstring said that in a "field-shaped ring (q = 3 mod 8,
     x^n+1 irreducible)" the relaxed-binary identity B*(y-B)=0 has exactly 2
     solutions. q = 3 mod 8 does not make x^n+1 irreducible: for n >= 4 it
     splits into two factors of degree n/2. Brute force at q = 3 counts 2
     solutions for n = 2 but 4 for n = 4 and n = 8.
  2. `is_unit`'s docstring said it never raises for a well-formed element. It
     raises `EncodingError` for a composite q (q = 9) through the primality
     gate.
  3. The module docstring said q is assumed prime. It is not assumed: the gate
     checks it and refuses a composite q.

The arithmetic here is a small negacyclic product written out in the test, not
the module's, so the counts do not lean on the code under review. The text
arms pin the corrected wording so the false claims cannot come back.
"""

import itertools
import unittest

import pqct.ring_units as ring_units
from pqct.ring_commitment import EncodingError, RingElement, ToyParameters


def _negacyclic_mul(a, b, q):
    n = len(a)
    out = [0] * n
    for i, x in enumerate(a):
        if not x:
            continue
        for j, y in enumerate(b):
            k = i + j
            if k < n:
                out[k] = (out[k] + x * y) % q
            else:
                out[k - n] = (out[k - n] - x * y) % q
    return out


def _count_relaxed_binary_solutions(n, q):
    """|{B : B*(y-B) = 0}| for the unit y = 1, by enumerating all of R_q."""
    one = [1] + [0] * (n - 1)
    count = 0
    for b in itertools.product(range(q), repeat=n):
        diff = [(one[i] - b[i]) % q for i in range(n)]
        if not any(_negacyclic_mul(list(b), diff, q)):
            count += 1
    return count


def _has_root_free_factorisation(n, q):
    """True iff x^n+1 has a monic factor of degree d with 0 < d < n mod q.

    Brute force over every monic polynomial of degree <= n/2; toy sizes only.
    """
    modulus = [1] + [0] * (n - 1) + [1]
    for degree in range(1, n // 2 + 1):
        for low in itertools.product(range(q), repeat=degree):
            divisor = list(low) + [1]
            rem = list(modulus)
            for shift in range(len(rem) - len(divisor), -1, -1):
                factor = rem[shift + degree]
                if factor:
                    for i, value in enumerate(divisor):
                        rem[shift + i] = (rem[shift + i] - factor * value) % q
            if not any(rem[:degree]):
                return True
    return False


class FieldShapedClaim(unittest.TestCase):
    def test_counts_measured_by_brute_force(self):
        self.assertEqual(_count_relaxed_binary_solutions(2, 3), 2)
        self.assertEqual(_count_relaxed_binary_solutions(4, 3), 4)
        self.assertEqual(_count_relaxed_binary_solutions(8, 3), 4)

    def test_q_3_mod_8_is_irreducible_only_at_n_2(self):
        self.assertFalse(_has_root_free_factorisation(2, 3))
        self.assertTrue(_has_root_free_factorisation(4, 3))
        self.assertTrue(_has_root_free_factorisation(8, 3))
        self.assertTrue(_has_root_free_factorisation(4, 11))

    def test_module_docstring_does_not_claim_irreducibility_from_q_mod_8(self):
        doc = " ".join(ring_units.__doc__.split())
        self.assertNotIn("q = 3 mod 8, x^n+1 irreducible", doc)
        self.assertIn("exactly 2 only at n = 2", doc)
        self.assertIn("4 for n = 4 and n = 8", doc)


class PrimalityGateClaims(unittest.TestCase):
    def test_is_unit_raises_for_composite_q(self):
        params = ToyParameters(n=4, q=9)
        element = RingElement((1, 0, 0, 0), params)
        with self.assertRaises(EncodingError):
            ring_units.is_unit(element)

    def test_is_unit_docstring_names_the_raise(self):
        doc = " ".join(ring_units.is_unit.__doc__.split())
        self.assertNotIn("never raises", doc)
        self.assertIn("raises `EncodingError`", doc)

    def test_module_docstring_does_not_say_q_is_assumed_prime(self):
        doc = " ".join(ring_units.__doc__.split())
        self.assertNotIn("assumed prime", doc)
        self.assertIn("checked, not assumed", doc)


if __name__ == "__main__":
    unittest.main()
