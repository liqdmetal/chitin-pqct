"""Node rejection coverage: the guards the suite never reached.

The suite asserts on rejection MESSAGES, and a grep for a message proves a test
mentions it. It does not prove the node ever executed that branch. Tracing with
sys.settrace across the whole suite (166 test modules) showed 6 of the 15
`raise NodeError` sites in pqct/experimental_node.py never execute:

    line 90   node requires a pinned verifier configuration
    line 99   genesis note has another commitment profile
    line 104  noncanonical genesis commitment
    line 125  duplicate input note
    line 128  duplicate output note (since removed from the node)
    line 141  output note already exists

This file covers three of them (90, 99, 125). The other three were judged
unreachable when it was written; they are recorded below with what is true
since 2026-12-25: one gate was removed, and
tests/test_mutation_survivors_experimental_node.py reaches the other two.

WHY THESE MATTER (not just "a line was unexecuted"):

* duplicate input note — the node's OWN duplicate check, distinct from the
  registry's. Without it a transaction listing one input twice passes the input
  loop twice: registry.get_unspent returns the same still-unspent note both
  times, so the spend is counted twice before apply_spend ever runs. The
  registry rejects it later, but the node's admission decision is the thing the
  operator is told.
* the three construction gates — a node that starts with an unpinned verifier
  or a genesis note from another profile mints a registry entry whose
  commitment does not bind its amount. Genesis is trusted input, but "trusted"
  means the operator chose it, not that its encoding may be unsigned.

The other three were NOT given a test here. What was said about them, and
what is true since 2026-12-25 (line numbers above are from the trace; the
code has moved):

* `noncanonical genesis commitment` — was UNREACHABLE while the reader refused
  trailing bytes before it. The node fires it only when
  `note_commitment(config, decode(bytes)) != bytes`, and note_commitment
  re-encodes exactly what it decoded: probed 20,027 encodings (20,000 random
  byte strings of length 0-39 plus structured edge cases around q and
  padded/overlong forms), 18 were accepted by the reader and **re-encoded to
  the identical bytes in every case**. The reader's trailing-bytes refusal
  is gone from genesis, so trailing bytes now reach this gate and it refuses
  them; `tests/test_mutation_survivors_experimental_node.py` trips it.
* `duplicate output note` — REMOVED from the node. It was unreachable under
  EVERY profile, not only this one-output one: encode() pins each output
  note's index to its position, and the index is hashed into the note id, so
  two outputs can never share an id. The same file shows this on a
  two-output profile.
* `output note already exists` — this said a test needs a proof whose output
  commitment collides with an existing note's, a "fixture seam". Wrong: no
  collision is needed. A second honest proof for the same envelope that
  reuses the first proof's output opening (`openings_override`) proves the
  same output commitment, so the same output note can be offered twice; the
  same file reaches the gate that way, through the pending registry.

MEASURED: tracing the whole suite before this file shows 6 of 15 raise sites
unexecuted (90, 99, 104, 125, 128, 141). After it, 3 remain (104, 128, 141).
The three reached (90, 99, 125) are the ones this file exists for.
"""

import unittest
from dataclasses import replace
from decimal import Decimal

from pqct.authorization import (
    Note,
    generate_keypair,
    sign_authorization,
)
from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.experimental_node import ExperimentalNode, NodeError
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.public_transaction import (PublicTransaction, VerifierConfig,
                                     note_commitment, transaction_statement)
from pqct.protocol1_sampling import XofByteSource, sample_box_ring_vector
from pqct.relations import decompose_unsigned
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import prove_transaction
from pqct.tx_envelope import TransactionEnvelope


class NodeRejectionCoverageTests(unittest.TestCase):
    def setUp(self):
        self.chain = b"chitin-testnet-0"
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.m, self.k = 1, 5
        self.key = generate_hmc_key(b"value|key", self.params, self.m, self.k)
        self.distribution = Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=1, phi2=2
        )
        self.p1 = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=self.k, m=self.m, d=8, phi1=2, phi2=8,
        )
        self.amounts = (SignedAmount(10, 1), SignedAmount(6, 1),
                        SignedAmount(16, -1))
        self.signs = tuple(a.sign for a in self.amounts)
        self.p5 = protocol5_params_for_lambdas(
            self.signs, p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        self.config = VerifierConfig(self.key, self.p1, self.p5, self.signs,
                                     allow_proof_only=True)
        self.alice = generate_keypair()
        self.bob = generate_keypair()
        self.genesis = []
        for index, amount in enumerate(self.amounts[:2]):
            opening = sample_box_ring_vector(XofByteSource(
                b"value-seed|rb|" + index.to_bytes(4, "big")), self.params,
                self.m, 1)
            bits = tuple(RingElement.from_coeffs((bit,) + (0,) * 7, self.params)
                         for bit in decompose_unsigned(amount.value, self.k))
            row = self.key.commit(bits, opening)
            self.genesis.append(Note(note_commitment(self.config, row),
                                     self.alice.public, b"genesis", index))
        self.node = ExperimentalNode(self.chain, self.config,
                                     tuple(self.genesis))
        self.alice_ids = tuple(note.note_id for note in self.genesis)

    # ---- fixtures, matching tests/test_node_value.py --------------------

    def _proof_for(self, envelope):
        statement = transaction_statement(self.config, envelope)
        proof = prove_transaction(
            seed=b"value-seed", statement=statement, key=self.key,
            amounts=self.amounts, bit_width=self.k,
            distribution=self.distribution, p1_params=self.p1, p5=self.p5,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        return statement, proof

    def _envelope(self, nonce):
        return TransactionEnvelope(
            chain_id=self.chain, prev_state_root=self.node.state_root,
            nonce=nonce, expiry_height=10_000,
        )

    def _transaction(self, *, nonce=1, spent_ids=None, outputs=None,
                     signer=None, sign_statement=None, expiry=10_000):
        envelope = self._envelope(nonce)
        envelope = replace(envelope, expiry_height=expiry)
        statement, proof = self._proof_for(envelope)
        spent_ids = spent_ids if spent_ids is not None else self.alice_ids
        outputs = outputs if outputs is not None else [
            Note(note_commitment(self.config, proof.bit_commitments[2]),
                 self.bob.public, statement, 0)
        ]
        signer = signer or self.alice
        tx = PublicTransaction(self.config.profile_id, envelope,
                               proof.public_proof(), tuple(spent_ids),
                               tuple(outputs))
        message = (sign_statement if sign_statement is not None
                   else tx.authorization_payload(self.config))
        sigs = [sign_authorization(signer.secret, message) for _ in spent_ids]
        return replace(tx, signatures=tuple(sigs))

    def _submit(self, **kwargs):
        return self.node.submit(self._transaction(**kwargs).encode(self.config))

    # ---- GUARD 1: the node's own duplicate-input check ------------------

    def test_one_input_listed_twice_is_refused_by_the_node(self):
        """The node's duplicate check, not the registry's.

        A transaction naming the same unspent note twice must be refused at
        admission. get_unspent returns that note for BOTH occurrences (the copy
        is not applied until after verification), so without this check the
        input loop counts the same spend twice and the node reports acceptance
        for a transition the registry will later refuse.
        """
        ok, reason = self._submit(spent_ids=[self.alice_ids[0],
                                             self.alice_ids[0]])
        self.assertFalse(ok, f"duplicate input accepted: {reason}")
        self.assertIn("duplicate input note", reason)
        # The rejection must leave nothing reserved either.
        self.assertEqual(self.node.mempool, [])
        self.assertEqual(self.node.summary()["spent_notes"], 0)

    def test_one_input_listed_twice_is_refused_by_validate_too(self):
        """validate() must reach the same branch submit() does."""
        payload = self._transaction(
            spent_ids=[self.alice_ids[0], self.alice_ids[0]]).encode(
                self.config)
        ok, reason = self.node.validate(payload)
        self.assertFalse(ok)
        self.assertIn("duplicate input note", reason)

    def test_distinct_inputs_are_still_accepted(self):
        """CONTROL: the guard must not refuse two genuinely different notes.

        Must pass before and after any change; a duplicate check that fires on
        distinct ids would make the guard vacuous.
        """
        ok, reason = self._submit(nonce=1)
        self.assertTrue(ok, reason)
        self.assertIn("authorized", reason)

    # ---- GUARD 2: the node will not start on an unpinned verifier ------

    def test_node_refuses_a_verifier_that_is_not_a_pinned_config(self):
        with self.assertRaises(NodeError) as caught:
            ExperimentalNode(self.chain, "not-a-verifier-config",
                             tuple(self.genesis))
        self.assertIn("pinned verifier configuration", str(caught.exception))

    def test_node_accepts_its_own_pinned_config(self):
        """CONTROL: a correctly typed config still constructs."""
        node = ExperimentalNode(self.chain, self.config, tuple(self.genesis))
        self.assertEqual(node.chain_id, self.chain)

    # ---- GUARD 3: genesis must be under THIS profile -------------------

    def test_genesis_note_from_another_profile_is_refused(self):
        """A genesis commitment carrying a different profile prefix.

        The node concatenates its own prefix onto the commitment it expects, so
        a note minted under another profile can never match. Without the check
        the decode below would read bytes that are not a vector of this profile
        and fail far from the cause.
        """
        foreign = Note(b"CHITIN-NOTE-COMMITMENT-V2" + b"\x00" * 8 + b"junk",
                       self.alice.public, b"genesis", 0)
        with self.assertRaises(NodeError) as caught:
            ExperimentalNode(self.chain, self.config, (foreign,))
        self.assertIn("another commitment profile", str(caught.exception))

    def test_genesis_under_the_right_profile_still_constructs(self):
        """CONTROL: the real genesis notes pass the same prefix check."""
        node = ExperimentalNode(self.chain, self.config, tuple(self.genesis))
        self.assertEqual(len(node.registry.unspent), 2)


if __name__ == "__main__":
    unittest.main()
