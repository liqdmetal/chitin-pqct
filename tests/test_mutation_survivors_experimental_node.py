"""Tests that close the survivors of the `experimental_node` mutation campaign.

The tests that name the module only ever compare state roots with each other:
two chains give different genesis roots, two txid lists give different block
roots, a sealed root differs from the one before. No root is ever checked
against its byte format, so a dropped length prefix, a wrong width or byte
order, a root that forgets the previous root, the profile id, the sorting of
genesis ids or the block's own txids all pass unseen. The chain-id gate is
exercised only on the empty id; its type check and its upper bound of 64 bytes
are never touched. A genesis commitment with trailing bytes is never offered.

Mempool behaviour is read only in its simplest shape. Eviction is called on a
single-entry mempool, so dropping one entry and dropping the suffix look the
same. Stale entries are made by advancing the height three blocks past expiry,
so judging the drop at the current height instead of the inclusion height is
indistinguishable, and the drop message is searched for a phrase and a txid,
never read whole, so its dropped-entry count is free to be wrong. The output
already-exists gate is never reached, so it may consult the committed registry
instead of the pending one. The published `account_count` and the summary's
`total_txs` are never compared with a value. No test reads the replay markers
after a second block, so a seal that starts from an empty replay set and
drops the markers of earlier blocks goes unseen.
The summary is never built for a chain id that is not ASCII.

Here every root is recomputed from the format written out in this file, each
gate is tripped by its exact message, the drop and evict rules are run on
two-entry mempools in both orders, a second proof for the same envelope that
reuses the first proof's output opening reaches the output gate through the
pending registry (genesis now refuses a repeated commitment), whole summary dictionaries are compared before and after sealing, and a
second, empty block is sealed after a block that spent notes and recorded a
txid. The envelopes are built on roots written out here, not read from a node.
"""

import hashlib
import unittest
from dataclasses import replace
from decimal import Decimal

from pqct.authorization import Note, generate_keypair, sign_authorization
from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.experimental_node import Block, ExperimentalNode, NodeError, next_state_root
from pqct.experimental_node import genesis_state_root
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import (Protocol1DistributionParameters, XofByteSource,
                                     sample_box_ring_vector)
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.public_transaction import (PublicTransaction, VerifierConfig, note_commitment,
                                     transaction_statement)
from pqct.relations import decompose_unsigned
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import prove_transaction
from pqct.tx_envelope import TransactionEnvelope
from pqct.wire_codec import CodecError

CHAIN = b"chitin-testnet-0"
STATUS = "EXPERIMENTAL -- valueless, unproven crypto, not consensus"
CHAIN_ID_MESSAGE = r"^chain_id must contain 1\.\.64 bytes$"


# ---- second implementations, written from the format, not imported ----------

def hand_genesis_root(chain_id):
    return hashlib.shake_256(b"CHITIN-GENESIS-V2" + len(chain_id).to_bytes(2, "big")
                             + chain_id).digest(32)


def hand_next_root(prev, items):
    data = b"CHITIN-BLOCK-V2" + prev + len(items).to_bytes(4, "big")
    for item in items:
        data += len(item).to_bytes(2, "big") + item
    return hashlib.shake_256(data).digest(32)


def hand_txid(payload):
    return hashlib.shake_256(b"CHITIN-TXID-V1" + len(payload).to_bytes(8, "big")
                             + payload).digest(32)


# ---- one fixture for the whole file: three proofs, built once ----------------

F = {}


def setUpModule():
    params = ToyParameters(n=8, q=12289, k=1)
    key = generate_hmc_key(b"value|key", params, 1, 5)
    distribution = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
    p1 = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=5, m=1, d=8, phi1=2, phi2=8)
    amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
    signs = tuple(a.sign for a in amounts)
    p5 = protocol5_params_for_lambdas(signs, p=2, w=4, k=5, B=1, m=1, d=8,
                                      phi2=Decimal("4"), phi3=Decimal("4"))
    config = VerifierConfig(key, p1, p5, signs, allow_proof_only=True)

    def prove(envelope, seed):
        return prove_transaction(
            seed=seed, statement=transaction_statement(config, envelope), key=key,
            amounts=amounts, bit_width=5, distribution=distribution, p1_params=p1,
            p5=p5, phi2=Decimal("4"), phi3=Decimal("4"))

    def proof_only(envelope, proof):
        return PublicTransaction(config.profile_id, envelope, proof.public_proof(),
                                 proof_only=True).encode(config)

    F.update(config=config, prove=prove, proof_only=proof_only)

    # Proof-only transactions on a node with no genesis notes.
    root_n = hand_next_root(hand_genesis_root(CHAIN), (config.profile_id,))
    env1 = TransactionEnvelope(chain_id=CHAIN, prev_state_root=root_n, nonce=1,
                               expiry_height=1000)
    env2 = TransactionEnvelope(chain_id=CHAIN, prev_state_root=root_n, nonce=2,
                               expiry_height=1)
    proof1 = prove(env1, b"mut-p1")
    F.update(root_n=root_n, env1=env1, proof1=proof1,
             p1=proof_only(env1, proof1), p2=proof_only(env2, prove(env2, b"mut-p2")))

    # Genesis notes committing to the two proved amounts twice over, with
    # different openings: indices 0 and 1 open under "value-seed", 2 and 3 under
    # "value-seed-2", so every genesis commitment is distinct. A second proof for
    # the same envelope spends (2, 3) and reuses the first proof's OUTPUT
    # opening, so its output commitment, and with the same owner its note id,
    # repeat the first transfer's output.
    alice, bob, carol = generate_keypair(), generate_keypair(), generate_keypair()

    def opening(seed, index):
        return sample_box_ring_vector(XofByteSource(
            seed + b"|rb|" + index.to_bytes(4, "big")), params, 1, 1)

    commitments = []
    for seed in (b"value-seed", b"value-seed-2"):
        for index, amount in enumerate(amounts[:2]):
            bits = tuple(RingElement.from_coeffs((bit,) + (0,) * 7, params)
                         for bit in decompose_unsigned(amount.value, 5))
            commitments.append(note_commitment(config, key.commit(bits, opening(seed, index))))
    g = [Note(commitments[i], alice.public, b"genesis", i) for i in range(4)]
    listed = tuple(sorted(g, key=lambda n: n.note_id, reverse=True))
    root_g = hand_next_root(hand_genesis_root(CHAIN),
                            (config.profile_id,) + tuple(sorted(n.note_id for n in g)))
    env = TransactionEnvelope(chain_id=CHAIN, prev_state_root=root_g, nonce=1,
                              expiry_height=10_000)
    statement = transaction_statement(config, env)
    proof = prove(env, b"value-seed")
    proof_b = prove_transaction(
        seed=b"value-seed-2", statement=statement, key=key, amounts=amounts,
        bit_width=5, distribution=distribution, p1_params=p1, p5=p5,
        phi2=Decimal("4"), phi3=Decimal("4"),
        openings_override=(opening(b"value-seed-2", 0), opening(b"value-seed-2", 1),
                           opening(b"value-seed", 2)))
    out = Note(note_commitment(config, proof.bit_commitments[2]), bob.public, statement, 0)

    def transfer(spent, outputs, signer=alice, with_proof=proof):
        tx = PublicTransaction(config.profile_id, env, with_proof.public_proof(),
                               tuple(n if isinstance(n, bytes) else n.note_id for n in spent),
                               tuple(outputs))
        message = tx.authorization_payload(config)
        sigs = tuple(sign_authorization(signer.secret, message) for _ in spent)
        return replace(tx, signatures=sigs).encode(config)

    F.update(g=g, listed=listed, root_g=root_g, out=out, transfer=transfer,
             tx1=transfer(g[:2], [out]),
             double=transfer(g[:2], [replace(out, owner=carol.public)]),
             exists=transfer(g[2:], [out], with_proof=proof_b),
             copied=transfer(g[2:], [replace(out, owner=carol.public)], with_proof=proof_b),
             theft=transfer(g[:2], [out], signer=bob),
             dup=transfer([g[0], g[0]], [out]),
             swapped=transfer([g[1], g[0]], [out]),
             unproved=transfer(g[:2], [replace(out, commitment=g[0].commitment)]),
             unknown=transfer([b"\xaa" * 32, g[1]], [out]))


def plain():
    return ExperimentalNode(CHAIN, F["config"])


def funded():
    return ExperimentalNode(CHAIN, F["config"], F["listed"])


def ids(notes):
    return tuple(n.note_id for n in notes)


class StateRoots(unittest.TestCase):
    def test_genesis_root_matches_the_format(self):
        for chain in (b"a", CHAIN, b"\x01" * 64, b"z" * 300):
            self.assertEqual(genesis_state_root(chain), hand_genesis_root(chain))

    def test_next_root_matches_the_format(self):
        prev = bytes(range(32))
        for items in ((), (b"a" * 32,), (b"\x01" * 5, b"\x02" * 40), (b"",)):
            self.assertEqual(next_state_root(prev, items), hand_next_root(prev, items))
        # A list and a generator are hashed the same way as the tuple.
        self.assertEqual(next_state_root(prev, [b"q" * 3]), hand_next_root(prev, (b"q" * 3,)))
        self.assertEqual(next_state_root(prev, iter([b"q" * 3])),
                         hand_next_root(prev, (b"q" * 3,)))

    def test_initial_root_binds_chain_and_profile(self):
        profile = F["config"].profile_id
        self.assertEqual(plain().state_root,
                         hand_next_root(hand_genesis_root(CHAIN), (profile,)))

    def test_initial_root_lists_genesis_ids_sorted_whatever_the_input_order(self):
        listed = F["listed"]
        self.assertNotEqual(ids(listed), tuple(sorted(ids(listed))))
        expected = hand_next_root(hand_genesis_root(CHAIN),
                                  (F["config"].profile_id,) + tuple(sorted(ids(listed))))
        self.assertEqual(funded().state_root, expected)


class Construction(unittest.TestCase):
    def test_chain_id_must_be_bytes(self):
        with self.assertRaisesRegex(NodeError, CHAIN_ID_MESSAGE):
            ExperimentalNode(bytearray(CHAIN), F["config"])

    def test_chain_id_length_bounds(self):
        for bad in (b"", b"c" * 65):
            with self.subTest(length=len(bad)):
                with self.assertRaisesRegex(NodeError, CHAIN_ID_MESSAGE):
                    ExperimentalNode(bad, F["config"])
        for good in (b"c", b"c" * 64):
            node = ExperimentalNode(good, F["config"])
            self.assertEqual(node.state_root, hand_next_root(
                hand_genesis_root(good), (F["config"].profile_id,)))

    def test_summary_replaces_non_ascii_chain_bytes(self):
        node = ExperimentalNode(b"\xffchain", F["config"])
        self.assertEqual(node.summary()["chain_id"], "\ufffdchain")

    def test_verifier_must_be_a_pinned_config(self):
        with self.assertRaisesRegex(NodeError, "^node requires a pinned verifier configuration$"):
            ExperimentalNode(CHAIN, "not-a-config")

    def test_genesis_from_another_profile_is_refused_by_the_prefix(self):
        g0 = F["g"][0]
        tail = g0.commitment[len(b"CHITIN-NOTE-COMMITMENT-V2") + 32:]
        foreign = replace(g0, commitment=b"CHITIN-NOTE-COMMITMENT-V2" + b"\x00" * 32 + tail)
        with self.assertRaisesRegex(NodeError, "^genesis note has another commitment profile$"):
            ExperimentalNode(CHAIN, F["config"], (foreign,))

    def test_genesis_with_trailing_bytes_is_refused_as_noncanonical(self):
        # The reader no longer refuses the trailing bytes first, so the node's
        # own re-encoding check is the gate that fires, with the node's error.
        g0 = F["g"][0]
        for tail in (b"\x00", b"\x01\x02\x03"):
            with self.subTest(tail=len(tail)):
                padded = replace(g0, commitment=g0.commitment + tail)
                with self.assertRaisesRegex(NodeError, "^noncanonical genesis commitment$"):
                    ExperimentalNode(CHAIN, F["config"], (padded,))

    def test_truncated_genesis_commitment_is_still_refused_by_the_reader(self):
        g0 = F["g"][0]
        short = replace(g0, commitment=g0.commitment[:-1])
        with self.assertRaises(CodecError):
            ExperimentalNode(CHAIN, F["config"], (short,))

    def test_genesis_refuses_a_commitment_minted_twice(self):
        # The proof binds commitments, not note ids, so two genesis notes with
        # one commitment would let a single proof spend both. Refused here.
        g0, g1 = F["g"][0], F["g"][1]
        again = replace(g0, index=9)
        self.assertNotEqual(again.note_id, g0.note_id)
        for notes in ((g0, again), (g0, g1, again), (again, g1, g0)):
            with self.subTest(count=len(notes)):
                with self.assertRaisesRegex(NodeError, "^duplicate genesis commitment$"):
                    ExperimentalNode(CHAIN, F["config"], notes)
        # Distinct commitments under one owner are still minted.
        self.assertEqual(ExperimentalNode(CHAIN, F["config"], (g0, g1)).registry.unspent,
                         {g0.note_id: g0, g1.note_id: g1})

    def test_two_outputs_can_never_share_a_note_id_or_a_commitment(self):
        # Why the node carries no duplicate-output check: the codec pins each
        # output's index to its position, so two outputs differ in index and
        # therefore in note id, under every profile. Shown on two outputs of
        # 8 whose proof reuses one opening, so their COMMITMENTS are equal, and
        # that the node refuses: the second output repeats a held commitment.
        params = ToyParameters(n=8, q=12289, k=1)
        key = generate_hmc_key(b"value|key", params, 1, 5)
        p1 = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=5, m=1, d=8, phi1=2, phi2=8)
        amounts = (SignedAmount(16, 1), SignedAmount(8, -1), SignedAmount(8, -1))
        signs = tuple(a.sign for a in amounts)
        p5 = protocol5_params_for_lambdas(signs, p=2, w=4, k=5, B=1, m=1, d=8,
                                          phi2=Decimal("4"), phi3=Decimal("4"))
        config = VerifierConfig(key, p1, p5, signs)
        self.assertEqual(config.output_positions, (1, 2))

        def opening(index):
            return sample_box_ring_vector(XofByteSource(
                b"two-outputs|rb|" + index.to_bytes(4, "big")), params, 1, 1)

        alice = generate_keypair()
        bits = tuple(RingElement.from_coeffs((bit,) + (0,) * 7, params)
                     for bit in decompose_unsigned(16, 5))
        g = Note(note_commitment(config, key.commit(bits, opening(0))), alice.public,
                 b"genesis", 0)
        root = hand_next_root(hand_genesis_root(CHAIN), (config.profile_id, g.note_id))
        env = TransactionEnvelope(chain_id=CHAIN, prev_state_root=root, nonce=1,
                                  expiry_height=10)
        statement = transaction_statement(config, env)
        proof = prove_transaction(
            seed=b"two-outputs", statement=statement, key=key, amounts=amounts,
            bit_width=5,
            distribution=Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2),
            p1_params=p1, p5=p5, phi2=Decimal("4"), phi3=Decimal("4"),
            openings_override=(opening(0), opening(1), opening(1)))
        self.assertEqual(proof.bit_commitments[1], proof.bit_commitments[2])
        first = Note(note_commitment(config, proof.bit_commitments[1]), alice.public,
                     statement, 0)
        tx = PublicTransaction(config.profile_id, env, proof.public_proof(), (g.note_id,),
                               (first, first))
        with self.assertRaisesRegex(
                CodecError, "^output note creation context/index is not canonical$"):
            tx.authorization_payload(config)
        # The only copy the codec will place second carries index 1, and the
        # index is hashed into the note id, so the copy is a different note.
        copy = replace(first, index=1)
        self.assertNotEqual(copy.note_id, first.note_id)
        tx = replace(tx, created_notes=(first, copy))
        tx = replace(tx, signatures=(sign_authorization(
            alice.secret, tx.authorization_payload(config)),))
        node = ExperimentalNode(CHAIN, config, (g,))
        self.assertEqual(node.state_root, root)
        message = "output commitment already held by an unspent note"
        self.assertEqual(node.submit(tx.encode(config)), (False, message))

    def test_canonical_genesis_is_minted_exactly(self):
        node = funded()
        self.assertEqual(node.registry.unspent, {n.note_id: n for n in F["g"]})
        self.assertEqual(node.registry.spent, set())


class Admission(unittest.TestCase):
    def test_accepted_record_and_message(self):
        node = plain()
        txid = hand_txid(F["p1"])
        self.assertEqual(node.submit(F["p1"]),
                         (True, "accepted txid=%s [NO-VALUE (proof only)]" % txid.hex()[:16]))
        self.assertEqual(len(node.mempool), 1)
        rec = node.mempool[0]
        self.assertEqual((rec.txid, rec.envelope, rec.account_count, rec.bit_width,
                          rec.conservation_gates, rec.payload),
                         (txid, F["env1"], 3, 5, (True, True, True, True), F["p1"]))
        self.assertEqual(node.rejections, [])

    def test_validate_is_read_only(self):
        node = plain()
        self.assertEqual(node.validate(F["p1"]), (True, "valid"))
        self.assertEqual((node.mempool, node.rejections), ([], []))

    def test_pending_transaction_cannot_be_admitted_again(self):
        node = plain()
        self.assertTrue(node.submit(F["p1"])[0])
        self.assertEqual(node.validate(F["p1"]), (False, "replay: transaction already accepted"))
        self.assertEqual(node.submit(F["p1"]), (False, "replay: transaction already accepted"))
        self.assertEqual(len(node.mempool), 1)
        self.assertEqual(node.rejections, ["replay: transaction already accepted"])

    def _variant(self, **changes):
        return F["proof_only"](replace(F["env1"], **changes), F["proof1"])

    def test_each_gate_refuses_by_its_own_message(self):
        cases = (
            (dict(chain_id=b"chitin-testnet-1"), "wrong chain"),
            (dict(expiry_height=0), "expired transaction"),
            (dict(prev_state_root=bytes(32)), "stale state root"),
            (dict(nonce=2), "proof rejected"),
        )
        for changes, message in cases:
            with self.subTest(message=message):
                node = plain()
                payload = self._variant(**changes)
                self.assertEqual(node.validate(payload), (False, message))
                self.assertEqual(node.submit(payload), (False, message))
                self.assertEqual((node.rejections, node.mempool), ([message], []))

    def test_envelope_expiring_at_the_next_block_is_admitted(self):
        node = plain()
        self.assertEqual(node.validate(F["p2"]), (True, "valid"))
        self.assertTrue(node.submit(F["p2"])[0])


class Sealing(unittest.TestCase):
    def test_block_publishes_both_transactions(self):
        node = plain()
        t1, t2 = hand_txid(F["p1"]), hand_txid(F["p2"])
        node.submit(F["p1"])
        node.submit(F["p2"])
        node.submit(b"junk")
        self.assertEqual(node.summary(), {
            "chain_id": "chitin-testnet-0", "height": 0,
            "state_root": F["root_n"].hex(), "blocks": 0, "mempool": 2,
            "total_txs": 0, "rejections": 1, "unspent_notes": 0, "spent_notes": 0,
            "status": STATUS})
        block = node.seal_block()
        root = hand_next_root(F["root_n"], (t1, t2))
        self.assertEqual(block, Block(1, F["root_n"], root, (t1, t2)))
        self.assertEqual((node.height, node.state_root, node.mempool, node.blocks),
                         (1, root, [], [block]))
        self.assertEqual(node.guard.seen_txids, {(CHAIN, t1), (CHAIN, t2)})
        self.assertEqual(node.summary(), {
            "chain_id": "chitin-testnet-0", "height": 1, "state_root": root.hex(),
            "blocks": 1, "mempool": 0, "total_txs": 2, "rejections": 1,
            "unspent_notes": 0, "spent_notes": 0, "status": STATUS})

    def test_sealed_transaction_is_refused_as_a_replay(self):
        node = plain()
        node.submit(F["p1"])
        node.seal_block()
        self.assertEqual(node.submit(F["p1"]), (False, "replay: transaction already accepted"))

    def test_replay_markers_survive_a_later_empty_block(self):
        node = plain()
        t1 = hand_txid(F["p1"])
        node.submit(F["p1"])
        node.seal_block()
        node.seal_block()
        self.assertEqual(node.guard.seen_txids, {(CHAIN, t1)})
        # The replay gate runs before the state-root gate, so the marker is
        # what refuses this payload, not its stale root.
        self.assertEqual(node.submit(F["p1"]), (False, "replay: transaction already accepted"))

    def test_stale_head_drops_the_whole_suffix(self):
        node = plain()
        t2 = hand_txid(F["p2"])
        node.submit(F["p2"])
        node.submit(F["p1"])
        node.height = 1
        block = node.seal_block()
        self.assertEqual(node.rejections, [
            "expired before inclusion: txid=%s expiry=1 < inclusion height 2 "
            "(dropped 2 pending entries)" % t2.hex()[:16]])
        self.assertEqual(block, Block(2, F["root_n"], hand_next_root(F["root_n"], ()), ()))
        self.assertEqual(node.mempool, [])

    def test_stale_tail_keeps_the_entries_before_it(self):
        node = plain()
        t1, t2 = hand_txid(F["p1"]), hand_txid(F["p2"])
        node.submit(F["p1"])
        node.submit(F["p2"])
        node.height = 1
        block = node.seal_block()
        self.assertEqual(node.rejections, [
            "expired before inclusion: txid=%s expiry=1 < inclusion height 2 "
            "(dropped 1 pending entry)" % t2.hex()[:16]])
        self.assertEqual(block, Block(2, F["root_n"], hand_next_root(F["root_n"], (t1,)), (t1,)))

    def test_evict_drops_the_named_entry_and_everything_after_it(self):
        t1, t2 = hand_txid(F["p1"]), hand_txid(F["p2"])
        for target, left in ((t1, ()), (t2, (t1,)), (b"\x00" * 32, (t1, t2))):
            with self.subTest(left=len(left)):
                node = plain()
                node.submit(F["p1"])
                node.submit(F["p2"])
                node.evict(target)
                self.assertEqual(tuple(p.txid for p in node.mempool), left)


class Transfers(unittest.TestCase):
    def test_authorized_transfer_is_admitted_without_touching_committed_notes(self):
        node = funded()
        txid = hand_txid(F["tx1"])
        self.assertEqual(node.submit(F["tx1"]),
                         (True, "accepted txid=%s [authorized]" % txid.hex()[:16]))
        self.assertEqual((node.mempool[0].account_count, node.mempool[0].payload), (3, F["tx1"]))
        self.assertEqual(node.registry.unspent, {n.note_id: n for n in F["g"]})

    def test_each_transfer_gate_refuses_by_its_own_message(self):
        unknown = (b"\xaa" * 32).hex()[:16]
        cases = (
            ("theft", "input not authorized by its owner"),
            ("dup", "duplicate input note"),
            ("swapped", "input note is not the commitment proved by this transaction"),
            ("unproved", "output note is not the commitment proved by this transaction"),
            ("unknown", "note %s does not exist (no provenance)" % unknown),
        )
        for name, message in cases:
            with self.subTest(name=name):
                node = funded()
                self.assertEqual(node.submit(F[name]), (False, message))
                self.assertEqual(node.rejections, [message])

    def test_pending_spend_reserves_its_inputs(self):
        node = funded()
        self.assertTrue(node.submit(F["tx1"])[0])
        message = "note %s already spent (double-spend)" % F["g"][0].note_id.hex()[:16]
        self.assertEqual(node.submit(F["double"]), (False, message))

    def test_pending_output_cannot_be_created_twice(self):
        node = funded()
        self.assertTrue(node.submit(F["tx1"])[0])
        self.assertEqual(node.submit(F["exists"]), (False, "output note already exists"))

    def test_reused_opening_proof_is_admitted_on_its_own(self):
        # CONTROL: the second proof is a valid transfer by itself, so the gate
        # above refused it for its output and nothing else.
        node = funded()
        self.assertTrue(node.submit(F["exists"])[0])
        self.assertEqual(node.submit(F["tx1"]), (False, "output note already exists"))

    def test_output_repeating_a_held_commitment_is_refused(self):
        # A NEW note id whose commitment an unspent (here pending) note already
        # holds: a later proof could spend both notes, so it is refused.
        message = "output commitment already held by an unspent note"
        node = funded()
        self.assertTrue(node.submit(F["tx1"])[0])
        self.assertEqual(node.validate(F["copied"]), (False, message))
        self.assertEqual(node.submit(F["copied"]), (False, message))
        self.assertEqual((len(node.mempool), node.rejections), (1, [message]))

    def test_seal_moves_the_notes(self):
        node = funded()
        node.submit(F["tx1"])
        txid = hand_txid(F["tx1"])
        block = node.seal_block()
        self.assertEqual(block, Block(1, F["root_g"], hand_next_root(F["root_g"], (txid,)),
                                      (txid,)))
        g, out = F["g"], F["out"]
        self.assertEqual(node.registry.unspent,
                         {g[2].note_id: g[2], g[3].note_id: g[3], out.note_id: out})
        self.assertEqual(node.registry.spent, {g[0].note_id, g[1].note_id})
        self.assertEqual(node.summary(), {
            "chain_id": "chitin-testnet-0", "height": 1, "state_root": block.state_root.hex(),
            "blocks": 1, "mempool": 0, "total_txs": 1, "rejections": 0,
            "unspent_notes": 3, "spent_notes": 2, "status": STATUS})

    def test_spent_notes_survive_a_later_empty_block(self):
        node = funded()
        node.submit(F["tx1"])
        node.seal_block()
        node.seal_block()
        g, out = F["g"], F["out"]
        self.assertEqual(node.registry.spent, {g[0].note_id, g[1].note_id})
        self.assertEqual(node.registry.unspent,
                         {g[2].note_id: g[2], g[3].note_id: g[3], out.note_id: out})
        self.assertEqual((node.summary()["spent_notes"], node.summary()["unspent_notes"]), (2, 3))


if __name__ == "__main__":
    unittest.main()
