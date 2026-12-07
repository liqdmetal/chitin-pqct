"""Cross-context rejection: a transaction proved for one context is refused in another.

Roadmap P2 carries "Add negative, overflow, replay, and cross-context rejection
tests" as one item. NEGATIVE is covered by ``test_decoder_negative_coverage.py``
and ``test_envelope_decoder_refusals.py``; OVERFLOW is enforced and pinned by
``tests/test_range_policy.py`` and ``tests/test_amount_ceiling.py``.
CROSS-CONTEXT was the untested third: nothing in the suite proved that a proof
made for one (chain, nonce, expiry, previous state root) is refused under a
different one.

MEASURED BEFORE WRITING THESE PINS, at the tree this file was added to: the
composed verifier already refuses all four. This file therefore adds COVERAGE of
behaviour that is already correct -- it does not fix a defect, and says so rather
than implying one was found. The value is that the binding is now pinned, and
that each pin is proved LOAD-BEARING rather than assumed so.

WHY EACH FIELD MATTERS (the part a future edit can silently break):

* ``chain_id`` -- domain separation between networks. Without it in the
  statement a testnet transaction is a valid mainnet transaction, and value
  moved on one network replays on the other. ``tx_envelope`` says so directly:
  the field exists for exactly this.
* ``nonce`` -- BINDING without uniqueness. The proof must be for THIS nonce, so
  two transactions cannot share one proof even though nothing enforces nonce
  uniqueness itself. That open question is ``docs/BINDING_SPEC.md`` section 2
  (N1 vs N2) and is a user decision; it is not a defect this file may close, and
  nothing here should be read as making the nonce replay protection.
* ``expiry_height`` -- otherwise a transaction states nothing about when it
  stops being valid, and an expired one could be re-proved under a fresh value.
* ``prev_state_root`` -- the anti-fork binding. A proof made against one state
  must not be spendable against another, or a sender can spend on two forks with
  one proof.

THE ANTI-VACUITY PROOF IS A MUTATION BATTERY, not a claim. A test asserting
"refused" also passes if the harness is broken and everything is refused, so each
field has a second test that REMOVES it from the statement digest and shows the
verifier turning to ``accepted=True``. That demonstrates the pin reddens exactly
when the binding it names stops working. Every mutation is reverted per test via
``addCleanup`` so the four mutations cannot contaminate each other.
"""

import hashlib
import unittest

from pqct.public_transaction import transaction_statement
from pqct.transaction_proof import verify_public_transaction
from pqct.tx_envelope import STATEMENT_DOMAIN, TransactionEnvelope, _put_uint

from tests.test_experimental_node import NodeTestBase


class CrossContextBindingTests(NodeTestBase):
    """A proof is usable only in the context it was proved for."""

    def _swap(self, **changes):
        """The same proven transaction re-wrapped in a different envelope."""
        envelope, proof = self.build_tx(nonce=1)
        fields = {
            'chain_id': envelope.chain_id,
            'prev_state_root': envelope.prev_state_root,
            'nonce': envelope.nonce,
            'expiry_height': envelope.expiry_height,
        }
        fields.update(changes)
        return TransactionEnvelope(**fields), proof.public_proof()

    def _verify(self, envelope, proof):
        """Ask the VERIFIER directly, so a node pre-check cannot stand in for it.

        This matters: ``ExperimentalNode.submit`` refuses a foreign chain_id at
        ``experimental_node.py:114`` BEFORE any cryptography runs, so a node-level
        test would pass even if the statement bound nothing. Every pin below
        therefore bypasses the node.
        """
        return verify_public_transaction(
            statement=transaction_statement(self.config, envelope),
            key=self.key, proof=proof, p1_params=self.p1, p5=self.p5,
        )

    # ---- controls: the untouched context must still be accepted -----------

    def test_control_the_unswapped_context_still_verifies(self):
        envelope, proof = self.build_tx(nonce=1)
        result = self._verify(envelope, proof.public_proof())
        self.assertTrue(result.accepted, (
            "the unmutated transaction was refused, so every refusal below is "
            "uninformative: the harness is broken, not the binding"))

    def test_control_the_node_accepts_the_unswapped_context(self):
        envelope, proof = self.build_tx(nonce=1)
        accepted, reason = self.submit(envelope, proof)
        self.assertTrue(accepted, f"node refused a valid transaction: {reason}")

    def test_control_a_changed_nonce_is_it_is_the_statement_that_changes(self):
        """The swap really does change the statement, so a refusal is earned.

        Without this, a swap that silently dropped the field would look bound
        because the statement never moved.
        """
        envelope, _ = self.build_tx(nonce=1)
        other, _ = self.build_tx(nonce=2)
        self.assertNotEqual(
            transaction_statement(self.config, envelope),
            transaction_statement(self.config, other),
            "two different nonces produced the same statement digest, so the "
            "nonce pin cannot be measuring what it claims",
        )

    # ---- pins: one per bound field ----------------------------------------

    def test_a_chain_id_swap_after_proving_is_refused(self):
        envelope, proof = self._swap(chain_id=b"chitin-othernet-9")
        result = self._verify(envelope, proof)
        self.assertFalse(result.accepted, (
            "a proof made for one chain verified on another: chain domain "
            "separation is not bound into the statement"))
        self.assertFalse(result.binary_ok,
                         "the binary half accepted a statement for another chain")

    def test_a_nonce_swap_after_proving_is_refused(self):
        envelope, proof = self._swap(nonce=99)
        result = self._verify(envelope, proof)
        self.assertFalse(result.accepted, (
            "a proof made for nonce 1 verified under nonce 99: the nonce is "
            "carried but not bound, so the field constrains nothing"))

    def test_an_expiry_swap_after_proving_is_refused(self):
        envelope, proof = self._swap(expiry_height=99_999)
        result = self._verify(envelope, proof)
        self.assertFalse(result.accepted, (
            "a proof made for expiry 1000 verified under expiry 99999: a "
            "transaction can move its own validity window without re-proving"))

    def test_a_previous_state_root_swap_after_proving_is_refused(self):
        envelope, proof = self._swap(prev_state_root=b"\x11" * 32)
        result = self._verify(envelope, proof)
        self.assertFalse(result.accepted, (
            "a proof made against one state root verified against another: the "
            "anti-fork binding is missing, so one proof can spend on two forks"))

    # ---- the mutation battery ---------------------------------------------

    def _statement_without(self, omitted):
        """Replace statement() with one that omits exactly one field from the digest."""
        original = TransactionEnvelope.statement

        def mutated(self_envelope, *, bit_width, account_count):
            hasher = hashlib.shake_256()
            hasher.update(STATEMENT_DOMAIN)
            if omitted != 'chain_id':
                hasher.update(_put_uint(len(self_envelope.chain_id), 2))
                hasher.update(self_envelope.chain_id)
            if omitted != 'prev_state_root':
                hasher.update(self_envelope.prev_state_root)
            if omitted != 'nonce':
                hasher.update(_put_uint(self_envelope.nonce, 8))
            if omitted != 'expiry_height':
                hasher.update(_put_uint(self_envelope.expiry_height, 8))
            hasher.update(_put_uint(bit_width, 4))
            hasher.update(_put_uint(account_count, 4))
            return hasher.digest(32)

        TransactionEnvelope.statement = mutated
        self.addCleanup(setattr, TransactionEnvelope, 'statement', original)

    def _assert_binding_is_load_bearing(self, omitted, **changes):
        # The mutation goes in BEFORE proving, so the swap and the omission are
        # the same variable: prove under the mutated digest, then verify the
        # swapped envelope under the same mutated digest.
        self._statement_without(omitted)
        envelope, proof = self._swap(**changes)
        result = self._verify(envelope, proof)
        self.assertTrue(result.accepted, (
            f"omitting {omitted} from the statement did NOT make the {omitted} "
            f"swap acceptable, so that pin is passing for some other reason and "
            f"bounds nothing (accepted={result.accepted}, "
            f"binary_ok={result.binary_ok}, conservation_ok="
            f"{result.conservation_ok})"))

    def test_without_chain_id_in_the_statement_the_chain_pin_reddens(self):
        self._assert_binding_is_load_bearing(
            'chain_id', chain_id=b"chitin-othernet-9")

    def test_without_nonce_in_the_statement_the_nonce_pin_reddens(self):
        self._assert_binding_is_load_bearing('nonce', nonce=99)

    def test_without_expiry_in_the_statement_the_expiry_pin_reddens(self):
        self._assert_binding_is_load_bearing('expiry_height', expiry_height=99_999)

    def test_without_prev_root_in_the_statement_the_root_pin_reddens(self):
        self._assert_binding_is_load_bearing(
            'prev_state_root', prev_state_root=b"\x11" * 32)


if __name__ == "__main__":
    unittest.main()
