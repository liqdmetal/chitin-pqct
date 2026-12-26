"""The independent oracle refuses inputs it cannot compute, and its modulus is one.

Four defects in `pqct/independent_oracle.py`, found by the adversarial review of
its mutation campaign and fixed 2026-12-25:

1. `exhaustive_scalar_relations(width, modulus)` drew coefficients from
   -(m//2)..m//2, which is m + 1 values for an even m, so modulus 4 and modulus
   5 enumerated the same range and returned the same vectors. The range is now
   the m centred representatives -(m//2)..(m-1)//2, so every modulus gives a
   range of exactly m values and 4 and 5 differ.
2. `matrix_commit` with empty randomness and zero-length G_r rows passed both
   column gates and then failed with IndexError on `randomness[0]`.
3. `add` had no empty-vector check: two empty vectors summed to ().
4. q was never checked: q = 0 raised ZeroDivisionError and a negative q
   returned coefficients outside [0, q).

Each test below failed on the code before the fix.
"""

import itertools
import unittest

from pqct.independent_oracle import (
    add,
    exhaustive_scalar_relations,
    matrix_commit,
    negacyclic_mul,
)


class ModulusSetsExactlyMValuesTests(unittest.TestCase):
    def test_moduli_four_and_five_differ(self):
        self.assertNotEqual(sorted(exhaustive_scalar_relations(2, 4)),
                            sorted(exhaustive_scalar_relations(2, 5)))

    def test_even_modulus_by_hand(self):
        # a + 2b = 0 with a, b in -2..1 (the four centred residues mod 4).
        self.assertEqual(sorted(exhaustive_scalar_relations(2, 4)), [(-2, 1), (0, 0)])

    def test_odd_modulus_by_hand(self):
        # Odd moduli keep their range: a + 2b = 0 with a, b in -2..2.
        self.assertEqual(sorted(exhaustive_scalar_relations(2, 5)), [(-2, 1), (0, 0), (2, -1)])

    def test_matches_brute_force_over_centred_residues(self):
        for width, modulus in ((3, 4), (4, 6), (3, 7), (2, 8)):
            low, high = -(modulus // 2), (modulus - 1) // 2
            expected = sorted(
                v for v in itertools.product(range(low, high + 1), repeat=width)
                if sum(c * 2 ** i for i, c in enumerate(v)) == 0
            )
            with self.subTest(width=width, modulus=modulus):
                self.assertEqual(sorted(exhaustive_scalar_relations(width, modulus)), expected)

    def test_sum_is_exact_not_reduced_by_the_modulus(self):
        # (1, 1, 1) has weighted sum 7: a multiple of modulus 7, not zero.
        self.assertNotIn((1, 1, 1), exhaustive_scalar_relations(3, 7))


class EmptyRandomnessTests(unittest.TestCase):
    def test_empty_randomness_with_zero_length_rows_refused(self):
        gr = ((), ())
        gm = (((1, 0),), ((0, 1),))
        with self.assertRaisesRegex(ValueError, r"^randomness vector is empty$"):
            matrix_commit(gr, gm, (), ((1, 1),), 17)


class AddEmptyVectorTests(unittest.TestCase):
    def test_two_empty_vectors_refused(self):
        with self.assertRaisesRegex(ValueError, r"^vector dimensions must match$"):
            add((), (), 17)


class ModulusQCheckedTests(unittest.TestCase):
    def test_mul_refuses_q_below_two(self):
        for q in (0, 1, -1, -17):
            with self.subTest(q=q):
                with self.assertRaisesRegex(ValueError, r"^modulus q must be at least 2$"):
                    negacyclic_mul((1, 2), (3, 4), q)

    def test_add_refuses_q_below_two(self):
        for q in (0, 1, -1, -17):
            with self.subTest(q=q):
                with self.assertRaisesRegex(ValueError, r"^modulus q must be at least 2$"):
                    add((1, 2), (3, 4), q)

    def test_commit_refuses_q_below_two(self):
        for q in (0, -17):
            with self.subTest(q=q):
                with self.assertRaisesRegex(ValueError, r"^modulus q must be at least 2$"):
                    matrix_commit((((1, 0),),), (((0, 1),),), ((1, 1),), ((1, 1),), q)

    def test_q_two_is_accepted(self):
        self.assertEqual(add((1, 1), (1, 0), 2), (0, 1))
        self.assertEqual(negacyclic_mul((1, 1), (1, 1), 2), (0, 0))


if __name__ == "__main__":
    unittest.main()
