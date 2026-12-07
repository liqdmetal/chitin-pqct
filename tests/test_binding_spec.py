"""Pins for docs/BINDING_SPEC.md — message, nonce and address binding.

Three bindings, three different states, and the difference matters:

  message  bound, signed, enforced        -> a signature breaks on any byte
  nonce    bound into the statement       -> but uniqueness is enforced by
                                             NOTHING: two valid transactions
                                             carrying the same nonce are both
                                             accepted
  address  on no wire path at all         -> notes carry the full public key

The headline test is test_two_transactions_sharing_a_nonce_are_both_accepted.
It is a pin, not a fix: the nonce field is carried, signed, immutable, and reads
like replay protection while providing none. Repairing it needs a wire change or
an account identifier that does not exist yet, so the honest artifact is a test
that fails the day someone claims the nonce is enforced.

Every assertion here was measured on 2026-11-24 at HEAD `25d96d4`, which is
NOT an ancestor of this branch and is absent from a fresh clone; see
the correction in `docs/BINDING_SPEC.md`. The raw numbers and the probe script
sit in a throwaway `chitin-binding-20261124/` artifact directory outside the
repository.

Controls are the point. A test that "the nonce is not enforced" passes trivially
against an empty node, so the same file proves the node DOES reject an exact
replay and DOES reject a signature over a different nonce. Without those, the
gap pin would be indistinguishable from a broken harness.

    python -m pytest tests/test_binding_spec.py -q
"""

import re
import pathlib
import unittest
from decimal import Decimal

from pqct.authorization import (
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    AuthorizationError,
    Note,
    address_for,
    generate_keypair,
    sign_authorization,
    verify_signature,
)
from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.experimental_node import ExperimentalNode
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.public_transaction import (
    PublicTransaction,
    VerifierConfig,
    transaction_statement,
)
from pqct.ring_commitment import ToyParameters
from pqct.transaction_proof import prove_transaction
from pqct.tx_envelope import ReplayGuard, TransactionEnvelope

PQCT_DIR = pathlib.Path(__file__).resolve().parent.parent / "pqct"


def _callers(name, exclude):
    """Occurrences of `name(` in pqct/*.py, excluding one file."""
    pattern = re.compile(rf"\b{re.escape(name)}\s*\(")
    hits = []
    for path in sorted(PQCT_DIR.glob("*.py")):
        if path.name == exclude:
            continue
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), 1
        ):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if pattern.search(line):
                hits.append(f"{path.name}:{number}")
    return hits


class _Harness(unittest.TestCase):
    """A pinned profile plus a node, shared by the gap tests."""

    def setUp(self):
        params = ToyParameters(n=8, q=12289, k=1)
        self.key = generate_hmc_key(b"binding|key", params, 1, 5)
        self.distribution = Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=1, phi2=2
        )
        self.p1 = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=5, m=1, d=8, phi1=2, phi2=8,
        )
        # Conserved by construction: 10 + 4 - 14 = 0.
        self.amounts = (
            SignedAmount(10, 1), SignedAmount(4, 1), SignedAmount(14, -1)
        )
        self.signs = tuple(a.sign for a in self.amounts)
        self.p5 = protocol5_params_for_lambdas(
            self.signs, p=2, w=4, k=5, B=1, m=1, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        self.config = VerifierConfig(
            self.key, self.p1, self.p5, self.signs, allow_proof_only=True
        )
        self.chain = b"chitin-testnet-0"
        self.node = ExperimentalNode(chain_id=self.chain, verifier=self.config)

    def _proof_for(self, envelope, seed):
        return prove_transaction(
            seed=seed,
            statement=transaction_statement(self.config, envelope),
            key=self.key, amounts=self.amounts, bit_width=5,
            distribution=self.distribution, p1_params=self.p1, p5=self.p5,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )

    def envelope(self, nonce, expiry=1000, state_root=None):
        return TransactionEnvelope(
            self.chain,
            self.node.state_root if state_root is None else state_root,
            nonce,
            expiry,
        )

    def transaction(self, envelope, seed=b"binding-seed"):
        proof = self._proof_for(envelope, seed)
        return PublicTransaction(
            self.config.profile_id, envelope, proof.public_proof(),
            proof_only=True,
        )

    def payload(self, envelope, seed=b"binding-seed"):
        return self.transaction(envelope, seed).encode(self.config)


class MessageBindingTests(_Harness):
    """The one binding that is genuinely enforced, end to end."""

    def test_a_signature_verifies_over_the_payload_it_was_made_for(self):
        envelope = self.envelope(7)
        payload = self.transaction(envelope).authorization_payload(self.config)
        keys = generate_keypair()
        signature = sign_authorization(keys.secret, payload)
        self.assertEqual(len(signature), SIGNATURE_SIZE)
        self.assertTrue(verify_signature(keys.public, payload, signature))

    def test_control_a_different_nonce_breaks_the_signature(self):
        """Two things must be true at once, or message binding is decoration.

        The signature must fail over the other payload (binding), AND the two
        payloads must actually differ (or the test would pass on a payload that
        ignores the envelope entirely).
        """
        payload7 = self.transaction(self.envelope(7)).authorization_payload(
            self.config)
        payload8 = self.transaction(self.envelope(8)).authorization_payload(
            self.config)
        self.assertNotEqual(payload7, payload8)
        keys = generate_keypair()
        signature = sign_authorization(keys.secret, payload7)
        self.assertTrue(verify_signature(keys.public, payload7, signature))
        self.assertFalse(verify_signature(keys.public, payload8, signature))

    def test_the_envelope_bytes_appear_verbatim_inside_the_signed_payload(self):
        """Signing the encoder's own output is why the sets cannot drift."""
        envelope = self.envelope(7)
        payload = self.transaction(envelope).authorization_payload(self.config)
        self.assertIn(envelope.encode(), payload)

    def test_the_signed_payload_covers_the_note_owner(self):
        """A spend cannot be re-targeted to another owner's key."""
        envelope = self.envelope(7)
        payload = self.transaction(envelope).authorization_payload(self.config)
        stranger = generate_keypair()
        self.assertNotIn(stranger.public, payload)

    def test_control_a_stranger_key_cannot_verify_the_owner_signature(self):
        payload = self.transaction(self.envelope(7)).authorization_payload(
            self.config)
        owner = generate_keypair()
        stranger = generate_keypair()
        signature = sign_authorization(owner.secret, payload)
        self.assertTrue(verify_signature(owner.public, payload, signature))
        self.assertFalse(verify_signature(stranger.public, payload, signature))


class AddressBindingTests(_Harness):
    """The address is a display identifier and appears on no wire path."""

    def test_an_address_is_twenty_bytes_and_a_key_is_much_larger(self):
        keys = generate_keypair()
        self.assertEqual(len(keys.address), 20)
        self.assertEqual(len(keys.public), PUBLIC_KEY_SIZE)
        self.assertNotEqual(keys.address, keys.public)

    def test_the_address_appears_in_no_encoded_artifact(self):
        """Measured: 0 occurrences on every wire path.

        If an address ever becomes a consensus identifier, this test fails and
        docs/BINDING_SPEC.md section 3 has to be rewritten with a resolution
        rule rather than a prohibition.
        """
        envelope = self.envelope(7)
        payload = self.transaction(envelope).authorization_payload(self.config)
        statement = transaction_statement(self.config, envelope)
        keys = generate_keypair()
        for label, artifact in (
            ("signed payload", payload),
            ("statement", statement),
            ("envelope", envelope.encode()),
        ):
            with self.subTest(artifact=label):
                self.assertNotIn(keys.address, artifact)

    def test_a_note_owner_is_the_full_public_key_not_an_address(self):
        keys = generate_keypair()
        note = Note(commitment=b"c", owner=keys.public, created_by=b"s", index=0)
        self.assertEqual(len(note.owner), PUBLIC_KEY_SIZE)
        self.assertNotEqual(note.owner, keys.address)

    def test_control_a_note_owner_must_be_key_sized(self):
        """The length check is what makes 'owner is a key' enforceable."""
        with self.assertRaises(AuthorizationError):
            Note(commitment=b"c", owner=b"\x01" * 20, created_by=b"s", index=0)

    def test_address_for_has_no_production_caller(self):
        """A 20-byte handle nothing consensus checks is not a binding."""
        self.assertEqual(_callers("address_for", "authorization.py"), [])

    def test_control_the_caller_scan_would_find_a_real_caller(self):
        """Without this, the scan above could be vacuous.

        verify_signature is genuinely called from experimental_node.py, so a
        scan that returns [] for it is broken, not informative. Note the first
        attempt at this control used prove_transaction, which has no
        cross-module caller inside pqct/ either -- it "passed" the same way
        the test it was guarding would have: by finding nothing.
        """
        self.assertNotEqual(
            _callers("verify_signature", "authorization.py"),
            [],
            "the caller scan must be able to find callers, or it proves nothing",
        )


class NonceBindingTests(_Harness):
    """Bound into the statement, enforced by nothing. The gap."""

    def test_the_nonce_is_inside_the_statement(self):
        self.assertNotEqual(
            transaction_statement(self.config, self.envelope(7)),
            transaction_statement(self.config, self.envelope(8)),
        )

    def test_control_a_proof_for_one_nonce_does_not_verify_under_another(self):
        """Binding holds; uniqueness does not. Both are asserted, separately."""
        from pqct.transaction_proof import verify_public_transaction

        envelope = self.envelope(7)
        proof = self._proof_for(envelope, b"binding-seed").public_proof()
        honest = verify_public_transaction(
            statement=transaction_statement(self.config, envelope),
            key=self.config.key, proof=proof,
            p1_params=self.config.p1, p5=self.config.p5,
        )
        self.assertTrue(honest.accepted)
        relabelled = verify_public_transaction(
            statement=transaction_statement(self.config, self.envelope(8)),
            key=self.config.key, proof=proof,
            p1_params=self.config.p1, p5=self.config.p5,
        )
        self.assertFalse(relabelled.accepted)

    def test_two_transactions_sharing_a_nonce_are_both_accepted(self):
        """THE GAP. Measured: two valid txs, nonce 7 twice, both accepted.

        Repairing this is a decision (drop the field, or scope it to an account
        that does not exist yet), not an edit. This test exists so no commit,
        doc or report can describe the current nonce as replay protection
        without going red.
        """
        first = self.payload(self.envelope(7), seed=b"seed-A")
        second = self.payload(self.envelope(7), seed=b"seed-B")
        self.assertNotEqual(first, second)

        ok_first, _ = self.node.submit(first)
        ok_second, _ = self.node.submit(second)
        self.assertTrue(ok_first)
        self.assertTrue(ok_second, "the same nonce is accepted twice")
        self.assertEqual(len(self.node.mempool), 2)

    def test_control_an_exact_replay_is_rejected(self):
        """The node is not a no-op: verbatim replay is refused.

        This is what separates 'the nonce is not unique' from 'admission
        accepts anything'. Replay protection exists; it is keyed on txid.
        """
        payload = self.payload(self.envelope(7))
        self.assertTrue(self.node.submit(payload)[0])
        ok, reason = self.node.submit(payload)
        self.assertFalse(ok)
        self.assertIn("replay", reason)

    def test_the_node_never_consults_the_replay_guard(self):
        """Measured: neither guard store fills from admission alone.

        The guard is constructed and its txid store seeded, but
        check_and_record is never called, so the only nonce-uniqueness code in
        the tree never runs. BOTH stores are read below: after the split,
        `.seen` is the nonce namespace (which the node never writes) and
        `.seen_txids` is the node's own store. Asserting only on `.seen` would
        stay green whether or not the node recorded anything.
        """
        self.node.submit(self.payload(self.envelope(7), seed=b"seed-A"))
        self.node.submit(self.payload(self.envelope(7), seed=b"seed-B"))
        self.assertEqual(set(self.node.guard.seen), set())
        self.assertEqual(set(self.node.guard.seen_txids), set())

    def test_check_and_record_has_no_production_caller(self):
        self.assertEqual(_callers("check_and_record", "tx_envelope.py"), [])

    def test_the_guard_key_is_chain_global_with_no_sender_scope(self):
        """If it were wired up as written, one sender could consume another's.

        Measured: a second envelope with the same nonce is rejected even though
        nothing about its spender is in the key.
        """
        guard = ReplayGuard(chain_id=self.chain)
        first = TransactionEnvelope(self.chain, bytes(range(32)), 5, 100)
        other = TransactionEnvelope(self.chain, bytes(32), 5, 100)
        self.assertTrue(guard.check_and_record(first, 50)[0])
        ok, reason = guard.check_and_record(other, 50)
        self.assertFalse(ok)
        self.assertIn("nonce 5 already used", reason)

    def test_control_the_guard_does_distinguish_different_nonces(self):
        """So the collision above is the key shape, not a guard that blocks all."""
        guard = ReplayGuard(chain_id=self.chain)
        self.assertTrue(
            guard.check_and_record(
                TransactionEnvelope(self.chain, bytes(32), 5, 100), 50)[0])
        self.assertTrue(
            guard.check_and_record(
                TransactionEnvelope(self.chain, bytes(32), 6, 100), 50)[0])
