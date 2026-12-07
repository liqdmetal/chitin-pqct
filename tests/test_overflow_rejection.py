"""Overflow rejection, pinned at the two places it actually happens.

docs/ROADMAP.md's P2 item asks for "negative, overflow, replay, and
cross-context rejection tests". Replay and cross-context are already pinned
(tests/test_txid_identity.py, tests/test_cross_context_binding.py). This file is
the overflow half -- and measuring it first changed what could be claimed.

There is no range check at the node, and none is needed, because an amount that
overflows its bit width cannot be REPRESENTED:

  1. ``relations.decompose_unsigned`` returns exactly ``width`` bits and refuses
     any value >= 2**width, so there is no bit vector to commit to. An honest
     prover hits this and cannot emit a proof at all.
  2. ``decode_transaction`` pins the wire's ``bit_width`` field to
     ``config.p5.k``, so a peer cannot smuggle a wider field past the profile it
     claims to use, and the commitment row width read from the wire is the
     profile's ``k`` regardless.

"The node rejects an overflow" and "an overflow never reaches the node" are
different claims, and only the second is true. Both halves are pinned here so
the difference stays visible.

This is a test-only commit: no production code changed, so there is no
fails-on-the-old-tree negative control to run. What bounds the pins instead is
controls, which must pass on ANY tree: the largest representable amount is still
accepted end-to-end at exactly the boundary, and the unpatched wire still
decodes -- so every refusal below is a real bound and not a broken fixture.
"""
import unittest
from decimal import Decimal

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.public_transaction import (
    MAGIC,
    CodecError,
    PublicTransaction,
    VerifierConfig,
    decode_transaction,
    transaction_statement,
)
from pqct.range_policy import MAX_BIT_WIDTH, MIN_BIT_WIDTH
from pqct import relations
from pqct.ring_commitment import ToyParameters
from pqct.transaction_proof import TransactionProofError, prove_transaction
from pqct.tx_envelope import TransactionEnvelope

CHAIN = b"chitin-testnet-0"
K = 5                      # the profile's amount bit width
CEILING = 1 << K           # 32: the first unrepresentable amount


def _config(signs):
    params = ToyParameters(n=8, q=12289, k=1)
    m, k = 1, K
    key = generate_hmc_key(b"overflow|key", params, m, k)
    p1 = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=k, m=m, d=8, phi1=2, phi2=8,
    )
    p5 = protocol5_params_for_lambdas(
        signs, p=2, w=4, k=k, B=1, m=m, d=8,
        phi2=Decimal("4"), phi3=Decimal("4"),
    )
    return VerifierConfig(key, p1, p5, signs, allow_proof_only=True)


def _envelope():
    return TransactionEnvelope(CHAIN, b"\x11" * 32, nonce=1, expiry_height=1000)


class OverflowTests(unittest.TestCase):
    """Amounts chosen so conservation ALREADY holds: only width can refuse."""

    def setUp(self):
        self.signs = (1, -1)
        self.config = _config(self.signs)

    def _prove(self, amounts, config=None):
        config = config or self.config
        env = _envelope()
        return prove_transaction(
            seed=b"overflow-seed",
            statement=transaction_statement(config, env),
            key=config.key, amounts=amounts, bit_width=config.p5.k,
            distribution=Protocol1DistributionParameters(
                B=1, gaussian_tail=8, phi1=1, phi2=2),
            p1_params=config.p1, p5=config.p5, phi2=Decimal("4"),
            phi3=Decimal("4"),
        )

    # ---------------------------------------------------------- CONTROL --

    def test_control_the_largest_representable_amount_is_accepted(self):
        """2**k - 1 is inside the range, so it MUST prove.

        Without this, the refusal below could be 'the prover rejects big
        numbers' rather than 'the range ends at 2**k'.
        """
        amounts = (SignedAmount(CEILING - 1, 1), SignedAmount(CEILING - 1, -1))
        proof = self._prove(amounts)
        self.assertEqual(proof.bit_width, K)

    # ------------------------------------------------------------- PIN --

    def test_an_amount_at_the_boundary_cannot_be_proved(self):
        """Conservation holds (32 + -32 = 0); only the width makes it absurd."""
        amounts = (SignedAmount(CEILING, 1), SignedAmount(CEILING, -1))
        self.assertEqual(sum(a.value * a.sign for a in amounts), 0,
                         "the fixture must be conserved, or this measures the "
                         "conservation gate instead of the width")
        with self.assertRaises((TransactionProofError, ValueError)) as caught:
            self._prove(amounts)
        self.assertIn("5-bit range", str(caught.exception))

    def test_the_decomposer_refuses_exactly_at_two_to_the_k(self):
        """The bound is a predicate, not an adjective: name where it flips."""
        self.assertEqual(len(relations.decompose_unsigned(CEILING - 1, K)), K)
        with self.assertRaises(ValueError):
            relations.decompose_unsigned(CEILING, K)

    def test_the_width_interval_is_the_stated_one(self):
        self.assertEqual((MIN_BIT_WIDTH, MAX_BIT_WIDTH), (1, 64))


class WireWidthTests(unittest.TestCase):
    """A peer must not be able to widen the field to carry a bigger amount."""

    def setUp(self):
        self.signs = (1, 1, -1)
        self.config = _config(self.signs)
        env = _envelope()
        proof = prove_transaction(
            seed=b"wire-seed",
            statement=transaction_statement(self.config, env),
            key=self.config.key,
            amounts=(SignedAmount(10, 1), SignedAmount(6, 1),
                     SignedAmount(16, -1)),
            bit_width=self.config.p5.k,
            distribution=Protocol1DistributionParameters(
                B=1, gaussian_tail=8, phi1=1, phi2=2),
            p1_params=self.config.p1, p5=self.config.p5, phi2=Decimal("4"),
            phi3=Decimal("4"),
        )
        self.wire = PublicTransaction(
            self.config.profile_id, env, proof.public_proof(), proof_only=True,
        ).encode(self.config)
        # The header is MAGIC | profile_id(32) | envelope | mode(1) |
        # bit_width(2) | count(2). Derive the offset from the parts rather than
        # hardcoding it, so a format change cannot silently point this test at
        # the wrong two bytes -- an earlier draft patched an arbitrary offset
        # and "proved" a refusal that was really a bad magic number.
        self.bw_offset = len(MAGIC) + 32 + len(env.encode()) + 1

    # ---------------------------------------------------------- CONTROL --

    def test_control_the_unpatched_wire_decodes(self):
        """If this fails, every refusal below is vacuous."""
        self.assertEqual(int.from_bytes(
            self.wire[self.bw_offset:self.bw_offset + 2], "big"), K,
            "the offset must land on the bit_width field")
        self.assertIsInstance(decode_transaction(self.wire, self.config),
                              PublicTransaction)

    # ------------------------------------------------------------- PIN --

    def test_a_wider_width_field_is_refused(self):
        for bad in (K + 1, 64, 0):
            patched = bytearray(self.wire)
            patched[self.bw_offset:self.bw_offset + 2] = bad.to_bytes(2, "big")
            with self.assertRaises(CodecError) as caught:
                decode_transaction(bytes(patched), self.config)
            self.assertIn("shape does not match profile", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
