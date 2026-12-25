"""Tests that close the survivors of the `pqct/linear_equation_transcript.py` campaign.

The tests that name the module use one key whose every matrix entry is the
ring element 1, with a single randomness column, a challenge of 1 or a
two-term challenge, and build every response from an all-zero cycle mask
(the one nonzero mask they derive is only checked for a zero weighted
sum). With the zero mask, a
response that subtracts the mask or adds the sampled values is the same
response, and a mask value moved to another coefficient commits to the same
zero. With every message column of the key equal, the commitment does not
depend on the order of its message slots, so f_0 committed last, or a tail
built from shifted columns, still satisfies the equation; with one
randomness column, randomness order cannot show. No response, reconstructed
f_0 or commitment is
compared with a number: the tail is only checked by its length, f_0 only
through the module's own range gate, and the commitment equation only for
True on one honest transcript built by the module itself and False on one
wrong opening. The range gate is only seen far from its edges, so neither
bound, the half-width rounding nor the modulus floor is tested. Refusals are
caught as bare LinearEquationError with no message read, and only two of
them are reached; the randomness gates, the column-length gate, the empty
and mixed-parameter tail gates, the row and width gates of the equation and
its exception handling are never reached. Reconstruction is never run on a
tail of three or more elements, where 2^j first differs from 2j. The
published `randomness` field is never read.

Here a seeded key with two randomness columns, three message columns and two
rows is used, the mask and challenge are nonzero, and every response,
reconstruction and commitment is compared with values computed in this file
by a separate negacyclic product. Each refusal that raises is matched on
its message (anchored, except the TypeError text Python writes for a
non-iterable mask); the gates of `check_commitment_equation` return False
and carry no message. Two gates are not tested because no real `HMCKey` or
`CycleMask` can reach them: the wrap around `key.commit` (every error it
could raise is prechecked) and the two-coordinate floor of
`compute_response_tail` (`CycleMask` already refuses fewer than two values).

The range gate is pinned as written: at q=17 it accepts 8 and refuses -8,
although -8 is the centered representative of 9. The test records that
behaviour; it does not vouch for it.
"""

import unittest

from pqct.linear_equation_transcript import (
    LinearEquationError,
    build_cycle_mask_commitment,
    check_commitment_equation,
    compute_response_tail,
    f0_in_canonical_range,
    reconstruct_f0_over_integers,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=17, k=1)
P_OTHER = ToyParameters(n=4, q=41, k=1)
Q = 17
KEY = generate_hmc_key(b"let|campaign", P, 2, 3, ring_rows=2)

# d' = (0, 2, -1, 0): d_j = d'_j - 2 d'_(j+1) = (0-4, 2+2, -1-0).
SAMPLED = (0, 2, -1, 0)
MASK = (-4, 4, -1)                 # -4 + 8 - 4 = 0
COLUMNS = (5, -2, 7)
X = (3, 1, 0, 2)                   # challenge 3 + x + 2x^3
R_D = ((1, 2, 0, 3), (5, 0, 1, 0))
R_C = ((2, 0, 0, 1), (0, 3, 4, 0))


def el(coeffs, params=P):
    return RingElement.from_coeffs(coeffs, params)


def nmul(a, b):
    """Negacyclic product in Z_17[x]/(x^4+1), written out independently."""
    n = len(a)
    out = [0] * n
    for i in range(n):
        for j in range(n):
            if i + j < n:
                out[i + j] += a[i] * b[j]
            else:
                out[i + j - n] -= a[i] * b[j]
    return tuple(v % Q for v in out)


def vadd(*vectors):
    return tuple(sum(parts) % Q for parts in zip(*vectors))


def const(value):
    return (value % Q, 0, 0, 0)


def ref_commit(message, randomness):
    """Com(m; r) = G_r r + G_m m, row by row, as coefficient tuples."""
    rows = []
    for gr_row, gm_row in zip(KEY.G_r, KEY.G_m):
        terms = [nmul(g.coeffs, r) for g, r in zip(gr_row, randomness)]
        terms += [nmul(g.coeffs, m) for g, m in zip(gm_row, message)]
        rows.append(vadd(*terms))
    return tuple(rows)


def coeffs(elements):
    return tuple(e.coeffs for e in elements)


# f_j = x*c_j + d_j for every j, computed here.
F = tuple(vadd(nmul(X, const(c)), const(d)) for c, d in zip(COLUMNS, MASK))
Z = tuple(vadd(nmul(X, rc), rd) for rc, rd in zip(R_C, R_D))
C_COMMIT = ref_commit(tuple(const(c) for c in COLUMNS), R_C)
D_COMMIT = ref_commit(tuple(const(d) for d in MASK), R_D)


class BuildCycleMaskCommitment(unittest.TestCase):
    def test_commitment_by_value(self):
        r = tuple(el(v) for v in R_D)
        built = build_cycle_mask_commitment(KEY, SAMPLED, r)
        self.assertEqual(built.mask.values, MASK)
        self.assertEqual(built.mask.sampled_values, SAMPLED)
        self.assertEqual(coeffs(built.randomness), R_D)
        self.assertEqual(coeffs(built.commitment), D_COMMIT)

    def test_bad_endpoint_refused_with_derivation_message(self):
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^sampled endpoints must be zero$"):
            build_cycle_mask_commitment(KEY, (1, 2, -1, 0),
                                        tuple(el(v) for v in R_D))

    def test_non_iterable_mask_refused(self):
        with self.assertRaisesRegex(LinearEquationError, r"not iterable"):
            build_cycle_mask_commitment(KEY, None, tuple(el(v) for v in R_D))

    def test_mask_shorter_than_key_refused(self):
        with self.assertRaisesRegex(
                LinearEquationError,
                r"^HMC message width must equal the cycle-mask length k$"):
            build_cycle_mask_commitment(KEY, (0, 1, 0),
                                        tuple(el(v) for v in R_D))

    def test_mask_longer_than_key_refused(self):
        with self.assertRaisesRegex(
                LinearEquationError,
                r"^HMC message width must equal the cycle-mask length k$"):
            build_cycle_mask_commitment(KEY, (0, 1, 1, 1, 0),
                                        tuple(el(v) for v in R_D))

    def test_short_randomness_refused(self):
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^randomness width mismatch$"):
            build_cycle_mask_commitment(KEY, SAMPLED, (el(R_D[0]),))

    def test_partly_foreign_randomness_refused(self):
        r = (el(R_D[0]), el(R_D[1], P_OTHER))
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^randomness parameter mismatch$"):
            build_cycle_mask_commitment(KEY, SAMPLED, r)

    def test_wholly_foreign_randomness_refused(self):
        r = (el(R_D[0], P_OTHER), el(R_D[1], P_OTHER))
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^randomness parameter mismatch$"):
            build_cycle_mask_commitment(KEY, SAMPLED, r)


class ResponseTail(unittest.TestCase):
    def setUp(self):
        self.mask = build_cycle_mask_commitment(
            KEY, SAMPLED, tuple(el(v) for v in R_D)).mask

    def test_tail_by_value(self):
        tail = compute_response_tail(el(X), COLUMNS, self.mask)
        self.assertEqual(coeffs(tail), F[1:])
        # Hand check of f_1 = -2x + 4 = (-2, -2, 0, -4) mod 17.
        self.assertEqual(tail[0].coeffs, (15, 15, 0, 13))

    def test_longer_columns_refused(self):
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^column/mask length mismatch$"):
            compute_response_tail(el(X), COLUMNS + (1,), self.mask)

    def test_shorter_columns_refused(self):
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^column/mask length mismatch$"):
            compute_response_tail(el(X), COLUMNS[:2], self.mask)


class Reconstruction(unittest.TestCase):
    def test_two_element_tail(self):
        # Centered: f_1 = (1, -3, 0, 8), f_2 = (-8, 2, 5, 0).
        # f_0 = -(2 f_1 + 4 f_2) = -(-30, 2, 20, 16).
        tail = (el((1, -3, 0, 8)), el((-8, 2, 5, 0)))
        self.assertEqual(reconstruct_f0_over_integers(tail),
                         (30, -2, -20, -16))

    def test_three_element_tail(self):
        # f_0 = -(2*(1,0,0,0) + 4*(0,1,0,0) + 8*(0,0,1,-1)) = (-2, -4, -8, 8).
        tail = (el((1, 0, 0, 0)), el((0, 1, 0, 0)), el((0, 0, 1, -1)))
        self.assertEqual(reconstruct_f0_over_integers(tail),
                         (-2, -4, -8, 8))

    def test_one_element_tail(self):
        self.assertEqual(reconstruct_f0_over_integers((el((1, 0, 0, -1)),)),
                         (-2, 0, 0, 2))

    def test_empty_tail_refused(self):
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^response tail cannot be empty$"):
            reconstruct_f0_over_integers(())

    def test_mixed_parameters_refused(self):
        tail = (el((1, 0, 0, 0)), el((1, 0, 0, 0), P_OTHER))
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^response parameter mismatch$"):
            reconstruct_f0_over_integers(tail)


class CanonicalRange(unittest.TestCase):
    def test_edges_at_17(self):
        self.assertTrue(f0_in_canonical_range((8,), 17))
        self.assertTrue(f0_in_canonical_range((-7,), 17))
        self.assertFalse(f0_in_canonical_range((9,), 17))
        self.assertFalse(f0_in_canonical_range((-8,), 17))

    def test_every_coefficient_must_fit(self):
        self.assertFalse(f0_in_canonical_range((0, 9), 17))
        self.assertTrue(f0_in_canonical_range((0, 8, -7), 17))

    def test_modulus_floor(self):
        with self.assertRaisesRegex(LinearEquationError,
                                    r"^modulus must exceed 2$"):
            f0_in_canonical_range((0,), 2)
        self.assertTrue(f0_in_canonical_range((1, 0), 3))
        self.assertFalse(f0_in_canonical_range((-1,), 3))


class CommitmentEquation(unittest.TestCase):
    def args(self, **over):
        values = dict(
            key=KEY,
            challenge=el(X),
            c_commitment=tuple(el(v) for v in C_COMMIT),
            mask_commitment=tuple(el(v) for v in D_COMMIT),
            f0_element=el(F[0]),
            response_tail=tuple(el(v) for v in F[1:]),
            z_randomness=tuple(el(v) for v in Z),
        )
        values.update(over)
        return values

    def test_honest_transcript_accepted(self):
        self.assertIs(check_commitment_equation(**self.args()), True)

    def test_wrong_opening_refused(self):
        z = (el(Z[0]), el(vadd(Z[1], const(1))))
        self.assertIs(check_commitment_equation(**self.args(z_randomness=z)),
                      False)

    def test_swapped_opening_refused(self):
        z = (el(Z[1]), el(Z[0]))
        self.assertIs(check_commitment_equation(**self.args(z_randomness=z)),
                      False)

    def test_extra_row_on_one_side_refused(self):
        c = tuple(el(v) for v in C_COMMIT)
        d = tuple(el(v) for v in D_COMMIT)
        self.assertIs(check_commitment_equation(
            **self.args(mask_commitment=d + (d[0],))), False)
        self.assertIs(check_commitment_equation(
            **self.args(c_commitment=c + (c[0],))), False)

    def test_short_opening_refused(self):
        self.assertIs(check_commitment_equation(
            **self.args(z_randomness=(el(Z[0]),))), False)

    def test_wrong_response_length_refused(self):
        tail = tuple(el(v) for v in F[1:])
        self.assertIs(check_commitment_equation(
            **self.args(response_tail=tail + (tail[0],))), False)
        self.assertIs(check_commitment_equation(
            **self.args(response_tail=tail[:1])), False)

    def test_malformed_arguments_return_false(self):
        self.assertIs(check_commitment_equation(
            **self.args(z_randomness=None)), False)
        self.assertIs(check_commitment_equation(
            **self.args(challenge=el(X, P_OTHER))), False)

    def test_reference_values_are_distinct(self):
        # Guards the inputs above: the slots and openings really differ.
        self.assertEqual(len(set(F)), 3)
        self.assertNotEqual(Z[0], Z[1])
        self.assertNotEqual(KEY.G_r[0][0], KEY.G_r[0][1])


if __name__ == "__main__":
    unittest.main()
