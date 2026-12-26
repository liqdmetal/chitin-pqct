"""Tests that close the survivors of the `pqct/independent_oracle.py` campaign.

The tests that name the module (`test_independent_oracle.py` and
`test_ring_commitment_reference.py`) compare the oracle with the ring path
(`RingElement.mul`, `HMCKey.commit`) on small, valid inputs. That catches a
wrong product or commitment, but none of them reaches a refusal: empty or
mismatched polynomials, mismatched vectors in `add`, empty matrices and row or
column mismatches in `matrix_commit`, and out-of-range width or modulus in
`exhaustive_scalar_relations` are never passed, so every gate, its boundary
and its message can change unseen. The relation enumeration is only checked
for containing the zero vector and for every row it returns having a zero
weighted sum, so rows that go missing because the coefficient range was
narrowed at either end are not noticed.

Here each product, sum and commitment is compared with numbers worked out by
hand and with a second implementation written in this file (full polynomial
product, then reduction by x^n + 1), at arguments where every term, the wrap
at degree n and the reduction modulo q all show. Each refusal is tripped and
its exact message checked; the column check is also tripped by a short second
row while the first row is the right length. The relation enumeration is
compared whole, as a sorted list so its order does not matter, with lists
written out by hand and with a brute-force enumeration written here.
"""

import itertools
import unittest

from pqct.independent_oracle import (
    add,
    exhaustive_scalar_relations,
    matrix_commit,
    negacyclic_mul,
)


def reference_mul(a, b, q):
    """Full product, then fold degree n + k onto k with a minus sign."""
    n = len(a)
    full = [0] * (2 * n - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            full[i + j] += x * y
    low = full[:n]
    for k, c in enumerate(full[n:]):
        low[k] -= c
    return tuple(c % q for c in low)


def reference_commit(gr, gm, r, m, q):
    rows = []
    for gr_row, gm_row in zip(gr, gm):
        acc = [0] * len(r[0])
        for coeff, value in list(zip(gr_row, r)) + list(zip(gm_row, m)):
            acc = [(x + y) % q for x, y in zip(acc, reference_mul(coeff, value, q))]
        rows.append(tuple(acc))
    return tuple(rows)


class NegacyclicMulTests(unittest.TestCase):
    def test_product_by_hand_small_q(self):
        # Full product 5, 16, 34, 60, 61, 52, 32; folded: -56, -36, 2, 60.
        self.assertEqual(negacyclic_mul((1, 2, 3, 4), (5, 6, 7, 8), 97), (41, 61, 2, 60))

    def test_product_by_hand_large_q(self):
        q = 1_000_000
        self.assertEqual(negacyclic_mul((1, 2, 3, 4), (5, 6, 7, 8), q),
                         (q - 56, q - 36, 2, 60))

    def test_wrap_at_degree_n_and_plain_shift(self):
        # (x)(x^3) = x^4 = -1: the term of degree exactly n wraps with a minus sign.
        self.assertEqual(negacyclic_mul((0, 1, 0, 0), (0, 0, 0, 1), 17), (16, 0, 0, 0))
        self.assertEqual(negacyclic_mul((2, 0, 0, 0), (0, 0, 3, 0), 17), (0, 0, 6, 0))

    def test_matches_second_implementation(self):
        q = 12289
        cases = [
            ((3,), (5,), 7),
            ((1, -2, 7), (4, 0, -9), 31),
            ((100, 2, 3, 4, 5, 6, 7, 8), (8, -7, 6, 5, 4, 3, 2, 1), q),
        ]
        for a, b, mod in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(negacyclic_mul(a, b, mod), reference_mul(a, b, mod))

    def test_empty_polynomials_refused(self):
        with self.assertRaisesRegex(ValueError, r"^polynomial dimensions must match$"):
            negacyclic_mul((), (), 17)

    def test_length_mismatch_refused(self):
        with self.assertRaisesRegex(ValueError, r"^polynomial dimensions must match$"):
            negacyclic_mul((1, 2), (1, 2, 3), 17)


class AddTests(unittest.TestCase):
    def test_sum_by_hand(self):
        self.assertEqual(add((5, 6), (7, 9), 10), (2, 5))
        self.assertEqual(add((1, 2, 3), (4, 5, 6), 100), (5, 7, 9))

    def test_length_mismatch_refused(self):
        with self.assertRaisesRegex(ValueError, r"^vector dimensions must match$"):
            add((1, 2), (3,), 17)


GR = (((1, 2), (3, 0)), ((0, 1), (2, 5)))
GM = (((4, 1),), ((1, 3),))
R = ((1, 1), (2, 3))
M = ((5, 2),)


class MatrixCommitTests(unittest.TestCase):
    def test_commitment_by_hand(self):
        # Row 0: (-1,3) + (6,9) + (18,13) = (23,25) = (6,8) mod 17.
        # Row 1: (-1,1) + (-11,16) + (-1,17) = (-13,34) = (4,0) mod 17.
        self.assertEqual(matrix_commit(GR, GM, R, M, 17), ((6, 8), (4, 0)))

    def test_matches_second_implementation(self):
        q = 12289
        gr = (((1, 2, 3, 4), (9, 0, 1, 7)), ((5, 6, 7, 8), (2, 2, 0, 1)), ((0, 0, 0, 3), (1, 0, 0, 0)))
        gm = (((4, 1, 0, 2), (3, 3, 3, 3)), ((1, 0, 0, 0), (0, 1, 0, 0)), ((7, 7, 0, 1), (0, 0, 5, 0)))
        r = ((1, 1, 0, 0), (2, 3, 4, 5))
        m = ((5, 2, 9, 1), (0, 6, 0, 8))
        self.assertEqual(matrix_commit(gr, gm, r, m, q), reference_commit(gr, gm, r, m, q))

    def test_empty_matrices_refused(self):
        with self.assertRaisesRegex(ValueError, r"^matrix row dimensions differ$"):
            matrix_commit((), (), R, M, 17)

    def test_extra_gm_row_refused(self):
        with self.assertRaisesRegex(ValueError, r"^matrix row dimensions differ$"):
            matrix_commit(GR, GM + (((1, 1),),), R, M, 17)

    def test_extra_gr_row_refused(self):
        with self.assertRaisesRegex(ValueError, r"^matrix row dimensions differ$"):
            matrix_commit(GR + (((1, 0), (0, 1)),), GM, R, M, 17)

    def test_short_gr_row_refused(self):
        gr = (((1, 2),), ((0, 1),))
        with self.assertRaisesRegex(ValueError, r"^matrix column dimensions differ$"):
            matrix_commit(gr, GM, R, M, 17)

    def test_short_gm_row_refused(self):
        with self.assertRaisesRegex(ValueError, r"^matrix column dimensions differ$"):
            matrix_commit(GR, GM, R, M + ((1, 0),), 17)

    def test_short_second_gr_row_refused(self):
        # Row 0 is the right length; only row 1 is short.
        gr = (GR[0], ((0, 1),))
        with self.assertRaisesRegex(ValueError, r"^matrix column dimensions differ$"):
            matrix_commit(gr, GM, R, M, 17)

    def test_short_second_gm_row_refused(self):
        # Row 0 is the right length; only row 1 is short.
        gm = (((4, 1), (1, 1)), ((1, 3),))
        with self.assertRaisesRegex(ValueError, r"^matrix column dimensions differ$"):
            matrix_commit(GR, gm, R, M + ((1, 0),), 17)


class ExhaustiveRelationTests(unittest.TestCase):
    def test_width_three_modulus_five_by_hand(self):
        # a + 2b + 4c = 0 with every coefficient in -2..2.
        self.assertEqual(sorted(exhaustive_scalar_relations(3, 5)), [
            (-2, -1, 1), (-2, 1, 0), (0, -2, 1), (0, 0, 0),
            (0, 2, -1), (2, -1, 0), (2, 1, -1),
        ])

    def test_width_two(self):
        # Modulus 5 gives the range -2..2; modulus 4 gives its four centred
        # residues -2..1, so (2, -1) is not enumerated.
        self.assertEqual(sorted(exhaustive_scalar_relations(2, 5)), [(-2, 1), (0, 0), (2, -1)])
        self.assertEqual(sorted(exhaustive_scalar_relations(2, 4)), [(-2, 1), (0, 0)])

    def test_smallest_valid_arguments(self):
        self.assertEqual(sorted(exhaustive_scalar_relations(2, 3)), [(0, 0)])
        self.assertEqual(sorted(exhaustive_scalar_relations(1, 3)), [(0,)])

    def test_matches_brute_force(self):
        for width, modulus in ((4, 5), (3, 7)):
            half = modulus // 2
            expected = sorted(
                v for v in itertools.product(range(-half, half + 1), repeat=width)
                if sum(c * 2 ** i for i, c in enumerate(v)) == 0
            )
            with self.subTest(width=width, modulus=modulus):
                self.assertEqual(sorted(exhaustive_scalar_relations(width, modulus)), expected)

    def test_width_zero_refused(self):
        with self.assertRaisesRegex(ValueError, r"^invalid exhaustive dimensions$"):
            exhaustive_scalar_relations(0, 5)

    def test_modulus_two_refused(self):
        with self.assertRaisesRegex(ValueError, r"^invalid exhaustive dimensions$"):
            exhaustive_scalar_relations(2, 2)


if __name__ == "__main__":
    unittest.main()
