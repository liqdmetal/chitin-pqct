import inspect
import unittest

from pqct.hmc import HMCKey, bounded_ring_element
from pqct import hmc_transcript as T
from pqct.hmc_transcript import (
    HMCProof,
    HMCTranscriptError,
    derive_hmc_challenge,
    prove_hmc_relation,
    verify_hmc_relation,
)
from pqct.ring_commitment import ToyParameters


class HMCTranscriptTests(unittest.TestCase):
    def setUp(self):
        self.p = ToyParameters(n=4, q=12289, k=2)
        r = lambda values: bounded_ring_element(values, self.p)
        self.key = HMCKey(
            G_r=((r((1, 0, 1, 0)), r((0, 1, 0, 1))), (r((2, 1, 0, 0)), r((0, 0, 1, 2)))),
            G_m=((r((1, 1, 0, 0)), r((0, 1, 1, 0)), r((1, 0, 0, 1))), (r((1, 0, 0, 1)), r((2, 0, 1, 0)), r((0, 1, 1, 0)))),
            params=self.p,
        )
        self.r = r
        self.columns = (r((6, 0, 0, 0)), r((1, 0, 0, 0)), r((-2, 0, 0, 0)))
        self.relation_opening = (r((2, 0, 1, 0)), r((0, 1, 0, 2)))
        self.mask = (r((18, 0, 0, 0)), r((3, 0, 0, 0)), r((-6, 0, 0, 0)))
        self.mask_opening = (r((1, 0, 0, 0)), r((0, 2, 0, 0)))
        self.statement = b"account=toy;asset=dero;nonce=7"

    def make_proof(self):
        relation_commitment = self.key.commit(self.columns, self.relation_opening)
        proof = prove_hmc_relation(self.key, self.statement, self.columns, self.relation_opening, self.mask, self.mask_opening)
        return relation_commitment, proof

    def test_honest_hmc_transcript_verifies(self):
        commitment, proof = self.make_proof()
        self.assertTrue(verify_hmc_relation(self.key, self.statement, commitment, proof))

    def test_tampered_hmc_response_fails(self):
        commitment, proof = self.make_proof()
        changed = self.r((proof.response_tail[0].coeffs[0] + 1, 0, 0, 0))
        tampered = HMCProof(proof.mask_commitment, (changed, *proof.response_tail[1:]), proof.opening_response)
        self.assertFalse(verify_hmc_relation(self.key, self.statement, commitment, tampered))

    def test_statement_binding_fails(self):
        commitment, proof = self.make_proof()
        self.assertFalse(verify_hmc_relation(self.key, b"nonce=8", commitment, proof))

    def test_nonconserving_relation_cannot_be_proved(self):
        bad = (self.r((6, 0, 0, 0)), self.r((1, 0, 0, 0)), self.r((-1, 0, 0, 0)))
        with self.assertRaises(HMCTranscriptError):
            prove_hmc_relation(self.key, self.statement, bad, self.relation_opening, self.mask, self.mask_opening)

    def forge_wrapped_transcript(self):
        """A transcript whose commitment equation holds but whose first coordinate wraps q.

        The tail (3000, 2000) reconstructs -(2*3000 + 4*2000) = -14000 over the
        integers, outside the centered range of q = 12289, so the first
        coordinate the verifier rebuilds is -14000 mod q. The mask commitment
        is chosen as Com(response; opening) - g*C for a guessed challenge g
        and kept when the transcript hash returns g, so only the integer
        boundary can refuse it.
        """
        commitment = self.key.commit(self.columns, self.relation_opening)
        tail = (self.r((3000, 0, 0, 0)), self.r((2000, 0, 0, 0)))
        first = self.r((-(2 * 3000 + 4 * 2000), 0, 0, 0))
        for trial in range(1, 400):
            opening = (self.r((trial, 0, 0, 0)), self.r((0, trial % 7, 0, 0)))
            actual = self.key.commit((first, *tail), opening)
            for guess in range(1, 32):
                mask_commitment = tuple(a.sub(c.scalar_mul(guess)) for a, c in zip(actual, commitment))
                if derive_hmc_challenge(self.key, self.statement, commitment, mask_commitment) == guess:
                    return commitment, guess, actual, HMCProof(mask_commitment, tail, opening)
        self.fail("no forged transcript found")

    def test_modular_wraparound_is_rejected_by_integer_boundary(self):
        commitment, challenge, actual, proof = self.forge_wrapped_transcript()
        # The integer reconstruction leaves the centered range of q ...
        self.assertGreater(2 * 3000 + 4 * 2000, self.p.q // 2)
        # ... while the commitment equation c*C + D = Com(response; opening) holds,
        expected = tuple(c.scalar_mul(challenge).add(d) for c, d in zip(commitment, proof.mask_commitment))
        self.assertEqual(actual, expected)
        # so the refusal comes from the integer boundary and nothing else.
        self.assertFalse(verify_hmc_relation(self.key, self.statement, commitment, proof))


class HMCTranscriptAuditFindingsTests(unittest.TestCase):
    """Pins for the adversarial review's code findings on this module."""

    def setUp(self):
        self.p = ToyParameters(n=4, q=17, k=2)

    def el(self, value):
        return bounded_ring_element((value, 0, 0, 0), self.p)

    def test_prover_gate_on_representability_cannot_fire_so_it_is_gone(self):
        half = self.p.q // 2
        exact = 0
        for c1 in range(-half, half + 1):
            for c2 in range(-half, half + 1):
                c0 = -(2 * c1 + 4 * c2)
                if abs(c0) > half:
                    continue
                exact += 1
                # Once the exact relation holds the tail rebuilds the first column.
                self.assertEqual(T._reconstruct_first((self.el(c1), self.el(c2))), self.el(c0))
        self.assertGreater(exact, 0)
        self.assertNotIn("not representable", inspect.getsource(T.prove_hmc_relation))

    def test_verifier_has_one_integer_boundary_check(self):
        half = self.p.q // 2
        for c1 in range(-half, half + 1):
            for c2 in range(-half, half + 1):
                tail = (self.el(c1), self.el(c2))
                first = T._reconstruct_first(tail)
                in_range = abs(2 * c1 + 4 * c2) <= half
                # The exact relation over the rebuilt first coordinate IS the boundary test.
                self.assertEqual(T._relation_is_exactly_zero((first, *tail)), in_range)
        self.assertFalse(hasattr(T, "_first_is_integer_representable"))

    def test_uncalled_helpers_are_removed(self):
        self.assertFalse(hasattr(T, "_sub_vectors"))
        self.assertFalse(hasattr(T, "_scalar_ring"))


if __name__ == "__main__":
    unittest.main()
