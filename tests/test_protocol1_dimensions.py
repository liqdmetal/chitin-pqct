import unittest

from pqct.binary_protocol1 import Protocol1Error, Protocol1Parameters, prove_protocol1, verify_protocol1
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.ring_commitment import ToyParameters


class Protocol1DimensionTests(unittest.TestCase):
    """E and F carry one ring element per bit; z_b,i has the randomness width.

    Up to 2026-12-25 z_b,i was c * r_i + t_i, which only type-checked when the
    randomness width equalled the bit width, so this one-randomness-element,
    two-bit key raised "vector dimensions differ". z_b,i is now c * r_i + rho_i
    with rho_i the per-vector G mask opening.
    """

    def setUp(self):
        p = ToyParameters(n=2, q=12289, k=1)
        r = lambda values: bounded_ring_element(values, p)
        self.r = r
        self.base = HMCKey(((r((1, 0)),),), ((r((1, 0)), r((0, 1))),), p)
        self.bits = ((r((0, 0)), r((1, 0))),)
        self.openings = ((r((1, 0)),),)
        self.commitments = (self.base.commit(self.bits[0], self.openings[0]),)
        self.e = HMCKey(((r((1, 0)),),), (tuple(r((1, 0)) for _ in range(2)),), p)
        self.g = HMCKey(((r((1, 0)),),), ((r((1, 0)), r((0, 1))),), p)
        self.masks = (((r((1, 0)),), (r((1, 0)),)),)
        self.params = Protocol1Parameters(100, 100, 3)

    def prove(self, rho_g):
        r = self.r
        return prove_protocol1(
            b"dimension-test", self.base, self.e, self.e, self.g, self.commitments,
            self.bits, self.openings, self.masks, (r((1, 0)),), (r((1, 0)),), rho_g,
            self.params,
        )

    def test_protocol1_uses_one_ring_element_per_bit_in_e_and_f(self):
        proof = self.prove(((self.r((1, 0)),),))
        self.assertEqual(len(proof.responses_g), 1)
        self.assertEqual(len(proof.responses_g[0]), 2)
        self.assertEqual(len(proof.commitment_g), 1)
        self.assertEqual(len(proof.response_zb[0]), 1)
        self.assertIs(verify_protocol1(b"dimension-test", self.base, self.e, self.e, self.g,
                                       self.commitments, proof, self.params), True)

    def test_one_g_mask_opening_per_vector(self):
        two = ((self.r((1, 0)),), (self.r((0, 1)),))
        with self.assertRaisesRegex(Protocol1Error, "G mask openings must be one per vector"):
            self.prove(two)


if __name__ == "__main__":
    unittest.main()
