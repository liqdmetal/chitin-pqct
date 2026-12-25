"""Tests that close the survivors of the `pqct/hmc_transcript.py` campaign.

The tests that name the module only ask whether one honest proof verifies and
whether a few altered ones do not. The challenge is never compared with a
value computed outside the module, so the transcript frame, its length
prefixes, the byte order in which the digest is read, what the hash binds
besides the statement, and the challenge range (including the small-q branch
of its bound) can all change while prover and verifier keep agreeing with
each other. The proof is never compared with expected values: its tail, its
opening response and its mask commitment are only checked through the
verifier, which recomputes them with the same arithmetic. The one refusal
they trigger on the prover is matched by type only, never by message, and the
width gates, the masked-response gate and the challenge's own dimension and
empty-statement gates are never reached. No input they build makes the
verifier raise, so its except clause never runs. Their "integer boundary"
case is in fact refused by the commitment check, because its tail
reconstructs a representable first coordinate, so the representable range
and its two end points are never exercised. `_sub_vectors` and `_scalar_ring`
are never called by the module, the dimension gate of `_add_vectors` and the
empty-input branch of `_relation_is_exactly_zero` cannot be reached through
the public functions, and the empty-tail gate of `_reconstruct_first` is
reached only with a one-column key, which those tests never build.

Here the frame and the challenge are recomputed in this file with `hashlib`,
the proof is compared whole with coefficients worked out from the
independently recomputed challenge, every refusal is matched by its message,
malformed inputs are fed to the verifier, the representable range is probed
at exactly +-(q-1)/2 for q = 17, and the helpers are called directly.
"""

import unittest
from hashlib import sha256

from pqct import hmc_transcript as T
from pqct.hmc_transcript import (
    HMCProof,
    HMCTranscriptError,
    derive_hmc_challenge,
    prove_hmc_relation,
    verify_hmc_relation,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=12289, k=2)
P17 = ToyParameters(n=4, q=17, k=2)
KEY = generate_hmc_key(b"hmc-transcript|campaign", P, 2, 3, ring_rows=2)
KEY17 = generate_hmc_key(b"hmc-transcript|campaign-q17", P17, 2, 3, ring_rows=2)
MAGIC = b"PQCT-HMC-TRANSCRIPT-V1"

# An exact relation col0 + 2*col1 + 4*col2 = 0, component by component.
COLS_INT = ((2, 0, -6, -8), (1, -2, 3, 0), (-1, 1, 0, 2))
# A mask that satisfies the same relation: m0 + 2*m1 + 4*m2 = 0.
MASK_INT = ((-6, 8, -2, -2), (3, 0, -1, 1), (0, -2, 1, 0))
REL_OPEN_INT = ((1, 0, -1, 2), (0, 3, 0, -1))
MASK_OPEN_INT = ((2, -1, 0, 0), (1, 1, 1, -3))
STATEMENT = b"account=toy;asset=dero;nonce=11"


def el(params, *coeffs):
    return RingElement.from_coeffs(coeffs + (0,) * (params.n - len(coeffs)), params)


def vec(params, rows):
    return tuple(el(params, *row) for row in rows)


def frame(*parts):
    """Second implementation of the transcript frame."""
    return MAGIC + b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def expected_challenge(key, statement, relation, mask, bound):
    data = frame(b"challenge", key.encode(), statement,
                 frame(*(e.encode() for e in relation)),
                 frame(*(e.encode() for e in mask)))
    return 1 + int.from_bytes(sha256(data).digest(), "big") % bound


COLS = vec(P, COLS_INT)
MASK = vec(P, MASK_INT)
REL_OPEN = vec(P, REL_OPEN_INT)
MASK_OPEN = vec(P, MASK_OPEN_INT)


class FrameAndHelpers(unittest.TestCase):
    def test_frame_bytes(self):
        self.assertEqual(
            T._frame(b"ab", b""),
            b"PQCT-HMC-TRANSCRIPT-V1" + b"\x00\x00\x00\x02ab" + b"\x00\x00\x00\x00")
        self.assertEqual(T._frame(), b"PQCT-HMC-TRANSCRIPT-V1")

    def test_encode_vector_is_framed(self):
        a, b = el(P, 1, 2, 3, 4), el(P, -1)
        self.assertEqual(
            T._encode_vector((a, b)),
            MAGIC + len(a.encode()).to_bytes(4, "big") + a.encode()
            + len(b.encode()).to_bytes(4, "big") + b.encode())

    def test_add_vectors(self):
        self.assertEqual(T._add_vectors((el(P, 5, 1),), (el(P, 2, 3),)), (el(P, 7, 4),))
        with self.assertRaisesRegex(HMCTranscriptError, "vector dimensions differ"):
            T._add_vectors((el(P, 1),), (el(P, 1), el(P, 2)))

    def test_scale_vector(self):
        self.assertEqual(T._scale_vector(3, (el(P, 1, -2, 0, 5),)), (el(P, 3, -6, 0, 15),))

    def test_sub_vectors(self):
        self.assertEqual(T._sub_vectors((el(P, 5, 1),), (el(P, 2, 3),)), (el(P, 3, -2),))

    def test_scalar_ring(self):
        self.assertEqual(T._scalar_ring(P, 7), RingElement((7, 0, 0, 0), P))

    def test_reconstruct_first(self):
        tail = (el(P, 1, 0, -1, 2), el(P, -1, 1, 0, 2))
        # -(2*t1 + 4*t2) = -(-2, 4, -2, 12)
        self.assertEqual(T._reconstruct_first(tail), el(P, 2, -4, 2, -12))
        with self.assertRaisesRegex(HMCTranscriptError, "response tail cannot be empty"):
            T._reconstruct_first(())


class Representable(unittest.TestCase):
    def test_both_ends_of_the_centered_range_are_representable(self):
        # q = 17, (q-1)/2 = 8: raw = -2*(-4, 4) = (8, -8)
        tail = (el(P17, -4, 4, 0, 0),)
        self.assertTrue(T._first_is_integer_representable(el(P17, 8, -8, 0, 0), tail))

    def test_wrapped_reconstruction_is_not_representable(self):
        tail = (el(P17, 5, 0, 0, 0),)          # raw -10, reduces to 7
        self.assertFalse(T._first_is_integer_representable(el(P17, 7), tail))

    def test_first_must_equal_the_reconstruction(self):
        tail = (el(P17, 1, 0, 0, 0),)          # raw -2, in range
        self.assertFalse(T._first_is_integer_representable(el(P17, 0), tail))
        self.assertTrue(T._first_is_integer_representable(el(P17, -2), tail))


class ExactRelation(unittest.TestCase):
    def test_empty_vector_is_not_a_relation(self):
        self.assertFalse(T._relation_is_exactly_zero(()))

    def test_every_component_must_vanish(self):
        self.assertFalse(T._relation_is_exactly_zero((el(P, 0, 1, 0, 0),)))

    def test_weights_are_powers_of_two(self):
        self.assertTrue(T._relation_is_exactly_zero((el(P, 2), el(P, -1))))
        self.assertTrue(T._relation_is_exactly_zero(COLS))
        self.assertFalse(T._relation_is_exactly_zero((el(P, 1), el(P, -1))))


class Challenge(unittest.TestCase):
    def setUp(self):
        self.rel = KEY.commit(COLS, REL_OPEN)
        self.mask = KEY.commit(MASK, MASK_OPEN)

    def test_challenge_matches_second_implementation(self):
        for i in range(12):
            stmt = b"stmt-%d" % i
            self.assertEqual(derive_hmc_challenge(KEY, stmt, self.rel, self.mask),
                             expected_challenge(KEY, stmt, self.rel, self.mask, 31))

    def test_small_modulus_bounds_challenge_by_q_minus_one(self):
        rel = vec(P17, ((1, 2, 3, 4), (5, 6, 7, 8)))
        mask = vec(P17, ((0, 1, 0, 1), (16, 0, 3, 0)))
        for i in range(12):
            stmt = b"small-%d" % i
            self.assertEqual(derive_hmc_challenge(KEY17, stmt, rel, mask),
                             expected_challenge(KEY17, stmt, rel, mask, 16))

    def test_gates(self):
        with self.assertRaisesRegex(HMCTranscriptError, "statement cannot be empty"):
            derive_hmc_challenge(KEY, b"", self.rel, self.mask)
        with self.assertRaisesRegex(HMCTranscriptError, "commitment dimensions differ"):
            derive_hmc_challenge(KEY, STATEMENT, self.rel[:1], self.mask)
        with self.assertRaisesRegex(HMCTranscriptError, "commitment dimensions differ"):
            derive_hmc_challenge(KEY, STATEMENT, self.rel, self.mask[:1])


class Prove(unittest.TestCase):
    def test_proof_is_exact(self):
        rel = KEY.commit(COLS, REL_OPEN)
        mask_commitment = KEY.commit(MASK, MASK_OPEN)
        c = expected_challenge(KEY, STATEMENT, rel, mask_commitment, 31)
        self.assertNotEqual(c, 1)
        tail = tuple(el(P, *(c * a + m for a, m in zip(col, msk)))
                     for col, msk in zip(COLS_INT[1:], MASK_INT[1:]))
        opening = tuple(el(P, *(c * a + b for a, b in zip(r, s)))
                        for r, s in zip(REL_OPEN_INT, MASK_OPEN_INT))
        proof = prove_hmc_relation(KEY, STATEMENT, COLS, REL_OPEN, MASK, MASK_OPEN)
        self.assertEqual(proof, HMCProof(mask_commitment, tail, opening))

    def test_width_gates(self):
        short = (el(P, -2), el(P, 1))      # satisfies the relation, width 2
        with self.assertRaisesRegex(HMCTranscriptError, "relation width mismatch"):
            prove_hmc_relation(KEY, STATEMENT, short, REL_OPEN, MASK, MASK_OPEN)
        with self.assertRaisesRegex(HMCTranscriptError, "relation width mismatch"):
            prove_hmc_relation(KEY, STATEMENT, COLS, REL_OPEN, short, MASK_OPEN)

    def test_nonconserving_columns_refused_by_their_gate(self):
        bad = (el(P, 3, 0, -6, -8),) + COLS[1:]
        with self.assertRaisesRegex(HMCTranscriptError, "columns do not satisfy exact ring relation"):
            prove_hmc_relation(KEY, STATEMENT, bad, REL_OPEN, MASK, MASK_OPEN)

    def test_nonconserving_mask_refused(self):
        bad = (el(P, -5, 8, -2, -2),) + MASK[1:]
        with self.assertRaisesRegex(HMCTranscriptError, "masked response relation failed"):
            prove_hmc_relation(KEY, STATEMENT, COLS, REL_OPEN, bad, MASK_OPEN)


class Verify(unittest.TestCase):
    def setUp(self):
        self.rel = KEY.commit(COLS, REL_OPEN)
        self.proof = prove_hmc_relation(KEY, STATEMENT, COLS, REL_OPEN, MASK, MASK_OPEN)

    def test_honest_proof_verifies(self):
        self.assertTrue(verify_hmc_relation(KEY, STATEMENT, self.rel, self.proof))

    def test_commitment_mismatch_rejected(self):
        self.assertFalse(verify_hmc_relation(KEY, b"another statement", self.rel, self.proof))
        other = KEY.commit(MASK, REL_OPEN)
        self.assertFalse(verify_hmc_relation(
            KEY, STATEMENT, self.rel, HMCProof(other, self.proof.response_tail, self.proof.opening_response)))

    def test_malformed_inputs_return_false(self):
        self.assertFalse(verify_hmc_relation(KEY, b"", self.rel, self.proof))
        foreign = vec(P17, ((1, 0, 0, 0), (0, 1, 0, 0)))
        self.assertFalse(verify_hmc_relation(KEY, STATEMENT, foreign, self.proof))
        self.assertFalse(verify_hmc_relation(
            KEY, STATEMENT, self.rel, HMCProof(self.proof.mask_commitment, None, self.proof.opening_response)))
        self.assertFalse(verify_hmc_relation(
            KEY, STATEMENT, self.rel, HMCProof(self.proof.mask_commitment, self.proof.response_tail[:1],
                                               self.proof.opening_response)))


if __name__ == "__main__":
    unittest.main()
