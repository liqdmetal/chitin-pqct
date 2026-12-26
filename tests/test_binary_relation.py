import unittest

from pqct.binary_relation import (
    BinaryIdentity,
    batch_linear_opening,
    build_binary_identity,
    verify_binary_identity,
)
from pqct.reduced_transcript import ToyVectorCommitmentKey


class BinaryRelationTests(unittest.TestCase):
    def test_binary_identity_holds_for_zero_and_one_bits(self):
        identity = build_binary_identity((0, 1, 1), (3, -2, 4), 7)
        self.assertTrue(verify_binary_identity(identity))
        self.assertEqual(identity.response, (3, 5, 11))

    def test_nonbinary_witness_is_rejected(self):
        with self.assertRaises(ValueError):
            build_binary_identity((0, 2), (1, 1), 3)

    def test_partial_amortized_opening_equation(self):
        key = ToyVectorCommitmentKey((3, 5, 7), 11, 12289)
        self.assertTrue(
            batch_linear_opening(
                key,
                bit_commitments=(key.commit((0, 1, 1), 7), key.commit((1, 0, 1), -3)),
                mask_commitments=(key.commit((2, -1, 3), 5), key.commit((-2, 4, 1), 2)),
                bits=((0, 1, 1), (1, 0, 1)),
                masks=((2, -1, 3), (-2, 4, 1)),
                bit_openings=(7, -3),
                mask_openings=(5, 2),
                weights=(2, -1),
                challenge=9,
            )
        )

    def test_tampered_opening_fails(self):
        key = ToyVectorCommitmentKey((3, 5, 7), 11, 12289)
        self.assertFalse(
            batch_linear_opening(
                key,
                bit_commitments=(key.commit((0, 1, 1), 7), key.commit((1, 0, 1), -3)),
                mask_commitments=(key.commit((2, -1, 3), 5), key.commit((-2, 4, 1), 2)),
                bits=((0, 1, 1), (1, 0, 1)),
                masks=((2, -1, 3), (-2, 4, 1)),
                bit_openings=(8, -3),
                mask_openings=(5, 2),
                weights=(2, -1),
                challenge=9,
            )
        )


KEY = ToyVectorCommitmentKey((3, 5, 7), 11, 12289)
BITS = ((0, 1, 1), (1, 0, 1))
MASKS = ((2, -1, 3), (-2, 4, 1))
RB = (7, -3)
RT = (5, 2)


def honest_batch(**overrides):
    args = dict(
        bit_commitments=tuple(KEY.commit(b, r) for b, r in zip(BITS, RB)),
        mask_commitments=tuple(KEY.commit(t, r) for t, r in zip(MASKS, RT)),
        bits=BITS,
        masks=MASKS,
        bit_openings=RB,
        mask_openings=RT,
        weights=(2, -1),
        challenge=9,
    )
    args.update(overrides)
    return args


class FindingsClosed(unittest.TestCase):
    """The review findings of 2026-12-25, each pinned at its failure."""

    def test_masks_that_do_not_open_the_public_mask_commitments_are_refused(self):
        # The batch once rebuilt its mask commitment from the private masks,
        # so that term cancelled and any masks passed.
        self.assertIs(batch_linear_opening(KEY, **honest_batch()), True)
        forged = ((9, 9, 9), (-2, 4, 1))
        self.assertIs(batch_linear_opening(KEY, **honest_batch(masks=forged)), False)
        self.assertIs(batch_linear_opening(KEY, **honest_batch(mask_openings=(6, 2))), False)
        commitments = honest_batch()["mask_commitments"]
        moved = ((commitments[0] + 1) % KEY.modulus, commitments[1])
        self.assertIs(batch_linear_opening(KEY, **honest_batch(mask_commitments=moved)), False)

    def test_mask_commitments_are_gated_like_bit_commitments(self):
        c1 = honest_batch()["mask_commitments"][1]
        for bad in (KEY.modulus, -1, True, 1.0):
            with self.assertRaisesRegex(ValueError, "mask commitments must be canonical scalars"):
                batch_linear_opening(KEY, **honest_batch(mask_commitments=(bad, c1)))
        with self.assertRaisesRegex(ValueError, "batched input dimensions differ"):
            batch_linear_opening(KEY, **honest_batch(mask_commitments=(c1,)))

    def test_a_challenge_zero_modulo_q_is_refused(self):
        # With x = 0 the bit commitments leave the equation entirely.
        tampered = (1, 2)
        for x in (0, KEY.modulus, -KEY.modulus):
            with self.assertRaisesRegex(ValueError, "challenge must be nonzero modulo q"):
                batch_linear_opening(KEY, **honest_batch(bit_commitments=tampered, challenge=x))

    def test_a_weight_zero_modulo_q_is_refused(self):
        # A zero weight drops that member's bit commitment from the check.
        honest_c = honest_batch()["bit_commitments"]
        tampered = (honest_c[0], (honest_c[1] + 1) % KEY.modulus)
        for w in (0, KEY.modulus):
            with self.assertRaisesRegex(ValueError, "weights must be nonzero modulo q"):
                batch_linear_opening(KEY, **honest_batch(bit_commitments=tampered, weights=(2, w)))

    def test_non_integer_weights_are_refused(self):
        for bad in (True, 1.0):
            with self.assertRaisesRegex(TypeError, "weights must be integers"):
                batch_linear_opening(KEY, **honest_batch(weights=(2, bad)))

    def test_the_constructor_refuses_true_and_float_bits(self):
        BinaryIdentity((1,), (0,), 3, (3,), (0,), (0,))
        for bad in (True, False, 1.0, 0.0):
            with self.assertRaisesRegex(ValueError, "bits must be binary"):
                BinaryIdentity((bad,), (0,), 3, (3,), (0,), (0,))

    def test_a_built_identity_always_verifies_so_the_batch_need_not_recheck_it(self):
        # Why the batch no longer re-runs the identity check: for any binary
        # b, integer t and integer x the equation holds by algebra.
        for x in (-7, -1, 0, 1, 2, 13):
            for b0 in (0, 1):
                for b1 in (0, 1):
                    for t0 in (-5, 0, 3):
                        for t1 in (-2, 4):
                            identity = build_binary_identity((b0, b1), (t0, t1), x)
                            self.assertIs(verify_binary_identity(identity), True)


if __name__ == "__main__":
    unittest.main()
