"""Node liveness: a transaction that can never be committed must not halt blocks.

The node validates admission against the CURRENT state root, and every seal
clears the mempool and moves that root. So a transaction accepted at height H
has exactly one candidate block: H+1. If its envelope is already expired at
H+1 it is not early or late -- it is unusable, and the node had no rule saying
so.

MEASURED at HEAD (before this fix), height 0, envelope expiry 0:

    validate -> (True, 'valid')
    submit   -> (True, 'accepted txid=eb930b96... [NO-VALUE (proof only)]')
    seal     -> NodeError: expired transaction   (x3 attempts)
    height   -> 0
    mempool  -> 1

and a second, perfectly good transaction submitted afterwards did not help:
`seal_block` revalidates the whole mempool, so the one unusable entry blocked
it too, and the chain stayed at height 0 with both entries pending. The only
exit was `evict(txid)`, which needs the txid of a transaction the operator was
told was accepted.

Two rules are pinned here, and they are different rules:

1. ADMISSION matches INCLUSION. A node must not accept a transaction it cannot
   commit. This is the guard that closes the common case.
2. SEALING never halts on an entry it did not admit. Admission refuses an
   already-expired envelope, but an entry admitted at one height can go stale
   before a block is built -- that is ordinary mempool life, not a malformed
   input -- so the seal-side rule is reached by admitting first and then moving
   the chain on. It cannot be reached by injecting an envelope on the Python
   object: `seal_block` re-decodes the payload, so a replaced envelope is
   invisible to it. Measured -- the first version of this file did exactly that
   and passed for the wrong reason.

The guards below FAIL on the pre-fix tree; the controls PASS on both trees, so
neither is confusable with a broken harness.
"""

import unittest
from decimal import Decimal

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.experimental_node import ExperimentalNode, NodeError
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.ring_commitment import ToyParameters
from pqct.transaction_proof import prove_transaction
from pqct.tx_envelope import TransactionEnvelope
from pqct.public_transaction import (
    PublicTransaction,
    VerifierConfig,
    transaction_statement,
)


class InclusionLivenessBase(unittest.TestCase):
    def setUp(self):
        self.chain = b"chitin-testnet-0"
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.m, self.k = 1, 5
        self.key = generate_hmc_key(b"live|key", self.params, self.m, self.k)
        self.distribution = Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=1, phi2=2
        )
        self.p1 = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=self.k, m=self.m, d=8, phi1=2, phi2=8,
        )
        # Conserving over the integers: 10 + 6 - 16 = 0.
        self.amounts = (
            SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1)
        )
        self.signs = tuple(a.sign for a in self.amounts)
        self.p5 = protocol5_params_for_lambdas(
            self.signs, p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        self.config = VerifierConfig(
            self.key, self.p1, self.p5, self.signs, allow_proof_only=True
        )
        self.node = ExperimentalNode(chain_id=self.chain, verifier=self.config)

    def _encode(self, node, *, nonce, expiry, seed=b"live-seed"):
        envelope = TransactionEnvelope(
            chain_id=self.chain, prev_state_root=node.state_root,
            nonce=nonce, expiry_height=expiry,
        )
        statement = transaction_statement(self.config, envelope)
        proof = prove_transaction(
            seed=seed, statement=statement, key=self.key, amounts=self.amounts,
            bit_width=self.k, distribution=self.distribution,
            p1_params=self.p1, p5=self.p5,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        return PublicTransaction(
            self.config.profile_id, envelope, proof.public_proof(),
            proof_only=True,
        ).encode(self.config)

    def payload(self, *, nonce, expiry, seed=b"live-seed"):
        return self._encode(
            self.node, nonce=nonce, expiry=expiry, seed=seed
        )

    def seal_attempts(self, count):
        """Try to seal `count` times; return (height reached, first error)."""
        first_error = None
        for _ in range(count):
            try:
                self.node.seal_block()
            except NodeError as error:
                if first_error is None:
                    first_error = str(error)
        return self.node.height, first_error


class AdmissionMatchesInclusionTests(InclusionLivenessBase):
    """Guard 1: a transaction that cannot be committed is refused on arrival."""

    def test_envelope_expiring_at_the_current_height_is_refused(self):
        """expiry == height is unusable: the only block it fits is height+1."""
        accepted, reason = self.node.submit(self.payload(nonce=1, expiry=0))
        self.assertFalse(
            accepted,
            "an envelope already expired at the inclusion height was accepted",
        )
        self.assertIn("expired", reason)
        self.assertEqual(self.node.mempool, [])

    def test_validate_agrees_with_submit_about_includability(self):
        """The read-only check must not bless what admission would refuse."""
        valid, _ = self.node.validate(self.payload(nonce=1, expiry=0))
        self.assertFalse(
            valid,
            "validate() reported valid for a transaction submit() cannot commit",
        )

    def test_the_boundary_is_a_boundary_not_a_blanket_refusal(self):
        """offset 0 is refused, offset 1 is accepted -- the rule is exact."""
        for offset, expected in ((0, False), (1, True)):
            with self.subTest(offset=offset):
                node = ExperimentalNode(
                    chain_id=self.chain, verifier=self.config
                )
                payload = self._encode(
                    node, nonce=1, expiry=node.height + offset,
                    seed=b"boundary",
                )
                accepted, reason = node.submit(payload)
                self.assertEqual(accepted, expected, reason)

    def test_a_refused_arrival_does_not_block_later_blocks(self):
        """The consequence, measured: the chain still advances."""
        self.node.submit(self.payload(nonce=1, expiry=0))
        height, error = self.seal_attempts(1)
        self.assertIsNone(
            error,
            "sealing was blocked by a transaction that could never be included",
        )
        self.assertEqual(height, 1)

    def test_one_unusable_entry_cannot_block_a_good_one(self):
        """Measured at HEAD: the good transaction was blocked too."""
        self.node.submit(self.payload(nonce=1, expiry=0))
        accepted, reason = self.node.submit(
            self.payload(nonce=2, expiry=1000, seed=b"good")
        )
        self.assertTrue(accepted, reason)
        height, error = self.seal_attempts(1)
        self.assertIsNone(error, f"seal blocked: {error}")
        self.assertEqual(height, 1)
        self.assertEqual(self.node.mempool, [])


class SealNeverHaltsTests(InclusionLivenessBase):
    """Guard 2: a pending entry that expired while waiting is dropped, not raised.

    Reached by admitting a valid entry and then moving the chain on, which is
    the ordinary way a mempool entry goes stale. The node has no second path to
    advance height, so the height is forced; the state root is left alone so the
    entry fails on expiry and nothing else.
    """

    def _admit_then_advance(self, nonce=1, extra=3):
        accepted, reason = self.node.submit(
            self.payload(nonce=nonce, expiry=self.node.height + 1)
        )
        self.assertTrue(accepted, reason)
        txid = self.node.mempool[0].txid
        self.node.height += extra
        self.assertTrue(
            self.node.mempool[0].envelope.is_expired(self.node.height + 1),
            "the pending entry was not stale after the chain moved on",
        )
        return txid

    def test_stale_pending_entry_does_not_halt_the_chain(self):
        self._admit_then_advance()
        height, error = self.seal_attempts(1)
        self.assertIsNone(error, "a stale pending entry halted sealing")
        self.assertEqual(height, 4)

    def test_the_drop_is_recorded_not_silent(self):
        txid = self._admit_then_advance()
        before = len(self.node.rejections)
        self.node.seal_block()
        self.assertEqual(len(self.node.rejections), before + 1)
        self.assertIn("expired before inclusion", self.node.rejections[-1])
        self.assertIn(txid.hex()[:16], self.node.rejections[-1])

    def test_a_dropped_entry_is_not_committed_or_marked_spent(self):
        self._admit_then_advance()
        state_before = self.node.state_root
        block = self.node.seal_block()
        self.assertEqual(block.txids, ())
        self.assertEqual(self.node.guard.seen, set())
        # A dropped entry is marked nowhere: the nonce namespace is untouched
        # AND the node's own txid store stays empty, so the block committed no
        # replay marker either. Only reading .seen would stay green even if a
        # dropped entry had been marked, because the node never writes .seen.
        self.assertEqual(self.node.guard.seen_txids, set())
        self.assertNotEqual(self.node.state_root, state_before)

    def test_a_later_dependent_entry_is_dropped_with_it(self):
        """Same rule as evict(): a dependent suffix cannot survive its head."""
        self._admit_then_advance(nonce=1)
        self.node.height -= 3
        accepted, reason = self.node.submit(
            self.payload(nonce=2, expiry=1000, seed=b"second")
        )
        self.assertTrue(accepted, reason)
        self.assertEqual(len(self.node.mempool), 2)
        self.node.height += 3
        self.node.seal_block()
        self.assertEqual(self.node.mempool, [])
        self.assertEqual(self.node.blocks[-1].txids, ())


class ControlsStillHoldTests(InclusionLivenessBase):
    """Controls: these pass on the pre-fix tree AND after it.

    A control that fails on HEAD is a guard wearing the wrong label, and a
    control that cannot fail on either tree bounds nothing.
    """

    def test_control_a_transaction_valid_at_the_next_height_is_accepted(self):
        accepted, reason = self.node.submit(self.payload(nonce=1, expiry=1))
        self.assertTrue(accepted, reason)
        self.assertEqual(self.node.seal_block().height, 1)
        self.assertEqual(self.node.mempool, [])

    def test_control_a_genuinely_expired_transaction_is_still_rejected(self):
        """Past expiry is refused on both trees -- the fix did not loosen this."""
        self.node.seal_block()
        self.node.seal_block()
        self.assertEqual(self.node.height, 2)
        accepted, reason = self.node.submit(self.payload(nonce=1, expiry=1))
        self.assertFalse(accepted)
        self.assertIn("expired", reason)

    def test_control_ordinary_sealing_still_advances_and_clears(self):
        self.assertTrue(self.node.submit(self.payload(nonce=1, expiry=1000))[0])
        block = self.node.seal_block()
        self.assertEqual(len(block.txids), 1)
        self.assertEqual(self.node.height, 1)
        self.assertEqual(self.node.mempool, [])

    def test_control_a_fresh_pending_entry_is_never_dropped(self):
        """The drop rule must not eat work that is still includable."""
        self.assertTrue(self.node.submit(self.payload(nonce=1, expiry=1000))[0])
        self.node.seal_block()
        self.assertEqual(self.node.rejections, [])


if __name__ == "__main__":
    unittest.main()
