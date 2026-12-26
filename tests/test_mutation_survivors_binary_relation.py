"""Tests that close the survivors of the `pqct/binary_relation.py` campaign.

`tests/test_binary_relation.py` builds one identity, checks its response
vector and that it verifies, refuses one non-binary bit, and runs one honest
and one tampered batched opening with a single key; the other test file that
names the module only lists `BinaryIdentity` by name. The one refusal is
caught as a bare `ValueError`, never by message, and none of the type gates,
the empty-vector gate, the bits/mask dimension gate, the canonical-scalar
gate, the batch length and width gates or the `BinaryIdentity` constructor's
own checks is ever tripped, so each of them can be widened, narrowed or
removed unseen. No input carries two faults at once, so the order in which
the gates run, which decides the exception raised, is never seen. The
stored vectors are never checked to be tuples. The verifier is only ever
handed identities that `build_binary_identity` produced, for which the
equation holds in every coordinate, so a verifier that accepts when any one
coordinate holds is indistinguishable from the real one. A batch list of the
wrong length, which `zip` would truncate, and an empty batch are never
offered. What they do see is the formulas: a wrong response, mask or opening
term, or a wrong stored field, breaks the honest identity or the honest batch.

Here identities are compared field by field against numbers written out in
this file, hand-built identities are run through the verifier against a
second copy of its equation, each gate is tripped by its own message, inputs
with two faults pin which gate speaks first, and the batched equation is
checked against commitments computed here from the key's numbers, including
bit commitments equal to zero and to q-1.
"""

import unittest

from pqct.binary_relation import (
    BinaryIdentity,
    batch_linear_opening,
    build_binary_identity,
    verify_binary_identity,
)
from pqct.reduced_transcript import ToyVectorCommitmentKey

GENS = (3, 5, 7)
H = 11
Q = 101
KEY = ToyVectorCommitmentKey(GENS, H, Q)
BITS = ((0, 1, 1), (1, 0, 1))
MASKS = ((2, -1, 3), (-2, 4, 1))
RB = (7, -3)
RT = (5, 2)
WEIGHTS = (2, -3)
X = 9


def commit(message, randomness):
    """The toy commitment written out from the key's numbers."""
    return (sum(g * m for g, m in zip(GENS, message)) + H * randomness) % Q


def equation(g, x, e, f):
    """Second copy of g*(x-g) = x*e + f, one coordinate."""
    return g * (x - g) == x * e + f


def honest(**overrides):
    args = dict(
        bit_commitments=tuple(commit(b, r) for b, r in zip(BITS, RB)),
        mask_commitments=tuple(commit(t, r) for t, r in zip(MASKS, RT)),
        bits=BITS,
        masks=MASKS,
        bit_openings=RB,
        mask_openings=RT,
        weights=WEIGHTS,
        challenge=X,
    )
    args.update(overrides)
    return args


class BuiltIdentity(unittest.TestCase):
    def test_every_field_matches_numbers_written_here(self):
        identity = build_binary_identity((0, 1, 1, 0), (3, -2, 4, 5), 7)
        self.assertEqual(identity.bits, (0, 1, 1, 0))
        self.assertEqual(identity.mask, (3, -2, 4, 5))
        self.assertEqual(identity.challenge, 7)
        # g = 7b + t
        self.assertEqual(identity.response, (3, 5, 11, 5))
        # e = t(1 - 2b)
        self.assertEqual(identity.quadratic_mask, (3, 2, -4, 5))
        # f = -t^2
        self.assertEqual(identity.linear_mask, (-9, -4, -16, -25))
        for field in (identity.bits, identity.mask, identity.response,
                      identity.quadratic_mask, identity.linear_mask):
            self.assertIs(type(field), tuple)

    def test_negative_challenge_fields(self):
        identity = build_binary_identity((1, 0), (6, -4), -5)
        self.assertEqual(identity.response, (1, -4))
        self.assertEqual(identity.quadratic_mask, (-6, -4))
        self.assertEqual(identity.linear_mask, (-36, -16))
        self.assertEqual(identity.challenge, -5)

    def test_a_single_zero_bit_is_accepted(self):
        self.assertEqual(build_binary_identity((0,), (4,), 3).response, (4,))


class BuildGates(unittest.TestCase):
    def test_empty_vectors_are_refused_as_empty(self):
        with self.assertRaisesRegex(ValueError, "vector cannot be empty"):
            build_binary_identity((), (), 3)

    def test_boolean_coordinates_are_refused(self):
        with self.assertRaisesRegex(TypeError, "vector coordinates must be integers"):
            build_binary_identity((True, 0), (1, 2), 3)
        with self.assertRaisesRegex(TypeError, "vector coordinates must be integers"):
            build_binary_identity((1, 0), (False, 2), 3)

    def test_float_coordinates_are_refused(self):
        with self.assertRaisesRegex(TypeError, "vector coordinates must be integers"):
            build_binary_identity((0, 1), (1.5, 2), 3)

    def test_dimension_mismatch_is_refused_both_ways(self):
        with self.assertRaisesRegex(ValueError, "bits and mask dimensions differ"):
            build_binary_identity((0, 1, 1), (1, 2), 3)
        with self.assertRaisesRegex(ValueError, "bits and mask dimensions differ"):
            build_binary_identity((0, 1), (1, 2, 3), 3)

    def test_non_binary_bits_are_refused(self):
        for bad in (2, -1):
            with self.assertRaisesRegex(ValueError, "bits must be binary"):
                build_binary_identity((0, bad), (1, 1), 3)

    def test_non_integer_challenges_are_refused(self):
        for bad in (True, 2.5):
            with self.assertRaisesRegex(TypeError, "challenge must be an integer"):
                build_binary_identity((0, 1), (1, 2), bad)

    def test_the_bit_gate_runs_before_the_challenge_gate(self):
        for bad in (True, 2.5):
            with self.assertRaisesRegex(ValueError, "bits must be binary"):
                build_binary_identity((0, 2), (1, 1), bad)


class ConstructorGates(unittest.TestCase):
    def test_a_short_linear_mask_is_refused(self):
        with self.assertRaisesRegex(ValueError, "equal nonzero width"):
            BinaryIdentity((0, 1), (1, 2), 3, (1, 5), (1, -2), (-1,))

    def test_each_short_vector_is_refused(self):
        fields = [(0, 1), (1, 2), 3, (1, 5), (1, -2), (-1, -4)]
        BinaryIdentity(*fields)
        for index in (0, 1, 3, 4, 5):
            short = list(fields)
            short[index] = fields[index][:1]
            with self.subTest(index=index):
                with self.assertRaisesRegex(ValueError, "equal nonzero width"):
                    BinaryIdentity(*short)

    def test_all_empty_vectors_are_refused(self):
        with self.assertRaisesRegex(ValueError, "equal nonzero width"):
            BinaryIdentity((), (), 3, (), (), ())

    def test_a_bit_of_two_is_refused(self):
        with self.assertRaisesRegex(ValueError, "bits must be binary"):
            BinaryIdentity((2,), (1,), 3, (7,), (-3,), (-1,))


class Verifier(unittest.TestCase):
    def test_built_identities_verify(self):
        for bits, mask, x in (((0, 1, 1, 0), (3, -2, 4, 5), 7),
                              ((1, 0), (6, -4), -5),
                              ((1, 1, 0), (0, 9, -7), 13)):
            self.assertIs(verify_binary_identity(build_binary_identity(bits, mask, x)), True)

    def test_one_bad_coordinate_fails_the_whole_identity(self):
        # coordinate 0: 3*(7-3) = 12 = 7*3 - 9; coordinate 1: 5*(7-5) = 10 != 12
        identity = BinaryIdentity((0, 0), (3, 3), 7, (3, 5), (3, 3), (-9, -9))
        self.assertTrue(equation(3, 7, 3, -9))
        self.assertFalse(equation(5, 7, 3, -9))
        self.assertIs(verify_binary_identity(identity), False)

    def test_hand_built_identities_follow_a_second_copy_of_the_equation(self):
        cases = (
            BinaryIdentity((0,), (0,), 4, (2,), (2,), (0,)),     # 2*2 = 4 != 4*2 + 0 = 8
            BinaryIdentity((0,), (0,), 4, (2,), (1,), (0,)),     # 4 = 4
            BinaryIdentity((1,), (0,), 3, (5,), (2,), (-16,)),   # -10 = 6 - 16
            BinaryIdentity((1,), (0,), 3, (5,), (-16,), (2,)),   # masks exchanged
            BinaryIdentity((0,), (0,), 6, (1,), (1,), (-1,)),    # 5 = 6 - 1
        )
        expected = (False, True, True, False, True)
        for identity, want in zip(cases, expected):
            got = all(equation(g, identity.challenge, e, f) for g, e, f in
                      zip(identity.response, identity.quadratic_mask, identity.linear_mask))
            self.assertIs(got, want)
            self.assertIs(verify_binary_identity(identity), want)


class BatchedOpening(unittest.TestCase):
    def test_honest_batch_is_accepted(self):
        self.assertIs(batch_linear_opening(KEY, **honest()), True)

    def test_a_tampered_commitment_or_opening_is_refused(self):
        c = list(honest()["bit_commitments"])
        c[0] = (c[0] + 1) % Q
        self.assertIs(batch_linear_opening(KEY, **honest(bit_commitments=tuple(c))), False)
        self.assertIs(batch_linear_opening(KEY, **honest(bit_openings=(8, -3))), False)
        self.assertIs(batch_linear_opening(KEY, **honest(bit_openings=(7, -2))), False)

    def test_a_zero_bit_commitment_is_canonical(self):
        # 5 + 7 + 11*54 = 606 = 6*101
        self.assertEqual(commit((0, 1, 1), 54), 0)
        args = honest(bit_openings=(54, -3),
                      bit_commitments=(0, commit((1, 0, 1), -3)))
        self.assertIs(batch_linear_opening(KEY, **args), True)

    def test_a_q_minus_one_bit_commitment_is_canonical(self):
        # 5 + 7 + 11*8 = 100 = Q - 1
        self.assertEqual(commit((0, 1, 1), 8), Q - 1)
        args = honest(bit_openings=(8, -3),
                      bit_commitments=(Q - 1, commit((1, 0, 1), -3)))
        self.assertIs(batch_linear_opening(KEY, **args), True)

    def test_unit_weights_and_unit_challenge_still_accept(self):
        self.assertIs(batch_linear_opening(KEY, **honest(weights=(1, 1), challenge=1)), True)
        self.assertIs(batch_linear_opening(KEY, **honest(weights=(5, 1), challenge=-4)), True)


class BatchGates(unittest.TestCase):
    def test_an_empty_batch_is_refused(self):
        with self.assertRaisesRegex(ValueError, "batched input dimensions differ"):
            batch_linear_opening(KEY, (), (), (), (), (), (), X, mask_commitments=())

    def test_each_list_length_is_checked(self):
        base = honest()
        for field, value in (("bits", BITS[:1]),
                             ("bits", BITS + ((0, 0, 1),)),
                             ("weights", (2,)),
                             ("weights", (2, -3, 4)),
                             ("bit_commitments", base["bit_commitments"] + (0,)),
                             ("bit_commitments", base["bit_commitments"][:1]),
                             ("mask_commitments", base["mask_commitments"] + (0,)),
                             ("mask_commitments", base["mask_commitments"][:1]),
                             ("masks", MASKS[:1]),
                             ("bit_openings", RB + (1,)),
                             ("mask_openings", RT[:1])):
            with self.subTest(field=field, length=len(value)):
                with self.assertRaisesRegex(ValueError, "batched input dimensions differ"):
                    batch_linear_opening(KEY, **honest(**{field: value}))

    def test_non_canonical_commitments_are_refused(self):
        c1 = honest()["bit_commitments"][1]
        for bad in (Q, -1, True, 1.0):
            with self.assertRaisesRegex(ValueError, "bit commitments must be canonical scalars"):
                batch_linear_opening(KEY, **honest(bit_commitments=(bad, c1)))

    def test_wrong_widths_are_refused_by_the_batch_gate(self):
        with self.assertRaisesRegex(ValueError, "batched vector width differs from commitment key"):
            batch_linear_opening(KEY, **honest(masks=((2, -1, 3, 0), (-2, 4, 1, 0))))
        with self.assertRaisesRegex(ValueError, "batched vector width differs from commitment key"):
            batch_linear_opening(KEY, **honest(bits=((0, 1, 1, 0), (1, 0, 1, 0))))
        with self.assertRaisesRegex(ValueError, "batched vector width differs from commitment key"):
            batch_linear_opening(KEY, **honest(bits=((0, 1, 1, 0), (1, 0, 1, 0)),
                                              masks=((2, -1, 3, 0), (-2, 4, 1, 0))))

    def test_non_integer_challenge_is_refused(self):
        with self.assertRaisesRegex(TypeError, "challenge must be an integer"):
            batch_linear_opening(KEY, **honest(challenge=True))

    def test_the_challenge_gate_runs_before_any_identity_is_built(self):
        for bad in (True, 2.5):
            with self.assertRaisesRegex(TypeError, "challenge must be an integer"):
                batch_linear_opening(KEY, **honest(bits=((0, 2, 1), (1, 0, 1)), challenge=bad))


if __name__ == "__main__":
    unittest.main()
