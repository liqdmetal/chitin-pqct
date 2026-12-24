"""Tests that close the survivors of `tools/mutate_reduced_transcript.py`.

The campaign's first measurement left 33 of 40 mutants alive. The tests that
name the module prove one honest transcript and reject three tampered ones.
That reaches the verifier's equation and little else: no gate was ever
tripped, no encoding was pinned, and the challenge was never compared with
anything, so it could drop the key or the mask commitment from its hash and
could come out as zero.

The challenge and the framing are checked against a second implementation
written here from the module's docstrings.
"""

import hashlib
import unittest

from pqct import reduced_transcript as R
from pqct.reduced_transcript import (
    ReducedProof,
    ReducedRelationParameters,
    SequenceIntSampler,
    ToyVectorCommitmentKey,
    TranscriptError,
    derive_challenge,
    prove_reduced_relation,
    verify_reduced_relation,
)

Q = 12289
KEY = ToyVectorCommitmentKey((3, 5, 7), 11, Q)
STATEMENT = b"account-v0|asset-demo|epoch-1"
COLUMNS = (2, -1, 0)
OPENING = 7
WIDE = ReducedRelationParameters(
    mask_sample_bound=4, response_bound=50000, opening_bound=100000
)


def uint(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return len(raw).to_bytes(4, "big") + raw


def frame(*parts):
    out = b"PQCT-REDUCED-TRANSCRIPT-V1"
    for part in parts:
        out += len(part).to_bytes(4, "big") + part
    return out


def reference_key_encoding(key):
    return frame(
        b"toy-vector-commitment-key",
        uint(key.modulus),
        uint(len(key.generators)),
        *(uint(g % key.modulus) for g in key.generators),
        uint(key.randomness_generator % key.modulus),
    )


def reference_challenge(key, statement, relation_commitment, mask_commitment):
    """Counter 0 only: the rejection branch has probability about q / 2^256."""
    digest = hashlib.sha256(
        frame(
            b"challenge",
            reference_key_encoding(key),
            statement,
            uint(relation_commitment),
            uint(mask_commitment),
            uint(0),
        )
    ).digest()
    return 1 + int.from_bytes(digest, "big") % (key.modulus - 1)


def prove(params=WIDE, columns=COLUMNS, samples=(2, -1, 3)):
    return prove_reduced_relation(
        KEY, STATEMENT, columns, OPENING, SequenceIntSampler(samples), params
    )


class TestSampler(unittest.TestCase):
    def test_an_exhausted_sampler_says_so(self):
        with self.assertRaisesRegex(AssertionError, "exhausted"):
            SequenceIntSampler(()).sample(0, 1)

    def test_a_value_outside_the_interval_is_refused_on_both_sides(self):
        with self.assertRaisesRegex(AssertionError, "outside requested interval"):
            SequenceIntSampler((5,)).sample(0, 4)
        with self.assertRaisesRegex(AssertionError, "outside requested interval"):
            SequenceIntSampler((-1,)).sample(0, 4)

    def test_the_sampler_advances(self):
        sampler = SequenceIntSampler((1, 2))
        self.assertEqual([sampler.sample(0, 5), sampler.sample(0, 5)], [1, 2])


class Encodings(unittest.TestCase):
    def test_the_unsigned_encoder_refuses_negatives_and_bools(self):
        with self.assertRaisesRegex(TranscriptError, "non-negative integer"):
            R._encode_uint(-1)
        with self.assertRaisesRegex(TranscriptError, "non-negative integer"):
            R._encode_uint(True)

    def test_an_unsigned_integer_carries_its_length(self):
        self.assertEqual(R._encode_uint(0), b"\x00\x00\x00\x01\x00")
        self.assertEqual(R._encode_uint(258), b"\x00\x00\x00\x02\x01\x02")

    def test_a_signed_integer_carries_its_sign(self):
        self.assertEqual(R._encode_sint(-5), b"-" + uint(5))
        self.assertEqual(R._encode_sint(5), b"+" + uint(5))

    def test_a_frame_is_the_domain_then_length_prefixed_parts(self):
        self.assertEqual(R._frame(b"ab", b"c"), frame(b"ab", b"c"))
        self.assertNotEqual(R._frame(b"ab", b"c"), R._frame(b"a", b"bc"))

    def test_the_key_encoding_matches_a_second_implementation(self):
        for key in (
            KEY,
            ToyVectorCommitmentKey((3, 5, 7), 11, 12301),
            ToyVectorCommitmentKey((3, 5, 8), 11, Q),
            ToyVectorCommitmentKey((3, 5, 7), 13, Q),
        ):
            self.assertEqual(key.encode(), reference_key_encoding(key))
        self.assertEqual(
            len({reference_key_encoding(k) for k in (
                KEY,
                ToyVectorCommitmentKey((3, 5, 7), 11, 12301),
                ToyVectorCommitmentKey((3, 5, 8), 11, Q),
                ToyVectorCommitmentKey((3, 5, 7), 13, Q),
            )}),
            4,
        )


class KeyAndParameterGates(unittest.TestCase):
    def test_each_key_gate_refuses_by_its_own_message(self):
        for generators, randomness_generator, modulus, message in (
            ((3,), 11, Q, "at least two message generators"),
            ((1, 1), 1, 2, "modulus must be greater than two"),
            ((3, 5), Q, Q, "randomness generator must be nonzero"),
            ((3, Q), 11, Q, "message generators must be nonzero"),
        ):
            with self.assertRaisesRegex(ValueError, message):
                ToyVectorCommitmentKey(generators, randomness_generator, modulus)

    def test_negative_bounds_are_refused(self):
        for bounds in ((-1, 1, 1), (1, -1, 1), (1, 1, -1)):
            with self.assertRaisesRegex(ValueError, "nonnegative"):
                ReducedRelationParameters(*bounds)

    def test_commit_refuses_a_wrong_width_and_a_bool_randomness(self):
        with self.assertRaisesRegex(TranscriptError, "message width mismatch"):
            KEY.commit((1, 2), 0)
        with self.assertRaisesRegex(TranscriptError, "randomness must be an integer"):
            KEY.commit((1, 2, 3), True)


class Challenge(unittest.TestCase):
    def test_the_challenge_matches_a_second_implementation(self):
        other_key = ToyVectorCommitmentKey((3, 5, 8), 11, Q)
        cases = [
            (KEY, STATEMENT, 1, 2),
            (KEY, STATEMENT, 1, 3),
            (KEY, STATEMENT, 4, 2),
            (KEY, b"another statement", 1, 2),
            (other_key, STATEMENT, 1, 2),
        ]
        values = [derive_challenge(*case) for case in cases]
        self.assertEqual(values, [reference_challenge(*case) for case in cases])
        self.assertEqual(len(set(values)), len(values), values)
        self.assertTrue(all(1 <= value <= Q - 1 for value in values))

    def test_each_challenge_gate_refuses_by_its_own_message(self):
        with self.assertRaisesRegex(TranscriptError, "statement context cannot be empty"):
            derive_challenge(KEY, b"", 1, 1)
        with self.assertRaisesRegex(TranscriptError, "noncanonical relation commitment"):
            derive_challenge(KEY, STATEMENT, Q, 1)
        with self.assertRaisesRegex(TranscriptError, "noncanonical mask commitment"):
            derive_challenge(KEY, STATEMENT, 1, -1)


class Prover(unittest.TestCase):
    def test_each_prover_gate_refuses_by_its_own_message(self):
        with self.assertRaisesRegex(TranscriptError, "relation width mismatch"):
            prove(columns=(2, -1))
        with self.assertRaisesRegex(TranscriptError, "do not satisfy the exact weighted"):
            prove(columns=(1, 0, 0))
        tight_response = ReducedRelationParameters(4, 1, 100000)
        with self.assertRaisesRegex(TranscriptError, "response exceeds configured norm"):
            prove(params=tight_response)
        tight_opening = ReducedRelationParameters(4, 50000, 3)
        with self.assertRaisesRegex(TranscriptError, "opening response exceeds"):
            prove(params=tight_opening)

    def test_the_opening_response_carries_the_sampled_mask_opening(self):
        proof = prove()
        commitment = KEY.commit(COLUMNS, OPENING)
        challenge = reference_challenge(KEY, STATEMENT, commitment, proof.mask_commitment)
        self.assertEqual(proof.opening_response, challenge * OPENING + 3)


class Verifier(unittest.TestCase):
    def setUp(self):
        self.proof = prove()
        self.commitment = KEY.commit(COLUMNS, OPENING)

    def test_the_omitted_first_coordinate_is_bounded_too(self):
        tail_norm = max(abs(value) for value in self.proof.response_tail)
        first = -sum(
            (1 << (index + 1)) * value
            for index, value in enumerate(self.proof.response_tail)
        )
        self.assertGreater(abs(first), tail_norm)
        at_tail = ReducedRelationParameters(4, tail_norm, 100000)
        at_first = ReducedRelationParameters(4, abs(first), 100000)
        self.assertIs(
            verify_reduced_relation(KEY, STATEMENT, self.commitment, self.proof, at_first),
            True,
        )
        self.assertIs(
            verify_reduced_relation(KEY, STATEMENT, self.commitment, self.proof, at_tail),
            False,
        )

    def test_an_error_inside_verification_is_a_refusal(self):
        self.assertIs(
            verify_reduced_relation(KEY, b"", self.commitment, self.proof, WIDE), False
        )
        malformed = ReducedProof(self.proof.mask_commitment, self.proof.response_tail, "x")
        self.assertIs(
            verify_reduced_relation(KEY, STATEMENT, self.commitment, malformed, WIDE),
            False,
        )


if __name__ == "__main__":
    unittest.main()
