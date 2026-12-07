"""One set held two populations, and no reader could say which one it held.

STANDING DEFECT CLASS ON THIS LANE: a figure that reads as a measurement when
nothing was measured -- here, a store that reads as one namespace when it is
two.

WHAT WAS MEASURED
-----------------
`ReplayGuard` documents its store in its own docstring:

    "Deliberately keyed on (chain_id, nonce) rather than txid"

and `check_and_record` does exactly that -- it inserts `(chain_id, nonce)` with
an INTEGER second element. But `ExperimentalNode` writes into the SAME
attribute with the opposite key shape:

    pqct/experimental_node.py:151   seen = set(self.guard.seen)
    pqct/experimental_node.py:153   seen.add((self.chain_id, pending.txid))
    pqct/experimental_node.py:239   same, on the seal path
    pqct/experimental_node.py:248   self.guard.seen = seen

So one `set` accumulates `(chain_id, nonce:int)` and `(chain_id, txid:bytes)`.
MEASURED 2026-12-05 on the pre-split tree, a real node, real proved
transaction:

    guard.seen before any work        set()
    after submit nonce 7              set()            (admission never writes it)
    after seal_block                 1 member, key[1] TYPE = bytes
    is nonce 7 recorded there?        False

and a hand-driven guard, same tree:

    check_and_record(envelope nonce 7) -> stored key[1] TYPE = int
    (chain, 7) == (chain, txid)        -> False for every txid
    seed seen with the node's marker, then check_and_record(nonce 7)
                                       -> (True, 'accepted')

That last line is the defect with teeth: because the two key shapes cannot
collide, a set already holding the node's own committed marker for a transaction
still answers "nonce 7 is fresh". The set LOOKS like a nonce namespace (the
docstring says it is one, and the node hands it nonces' worth of state) while
the only members it actually accumulates are txids. A reader -- or a future
`check_and_record` caller -- gets a membership test that ran over a population
with nothing to do with the question.

WHY A SPLIT AND NOT A DELETE
----------------------------
Deleting `seen_txids` would break admission: the node genuinely needs its
committed txid markers, and `_pending_state`/`seal_block` genuinely need to seed
from them. Deleting `seen` would pre-empt the open N1/N2 nonce decision
(`docs/BINDING_SPEC.md` §2), which is the user's call and not mine. Two stores,
each with one meaning and its own name, is the change that makes the open
decision a decision instead of a latent inconsistency.

WHAT THIS PINS
--------------
`ReplayGuard.seen`      -> the NONCE namespace. Only `check_and_record` writes.
`ReplayGuard.seen_txids` -> the NODE's committed transaction markers. The node
                           writes; the guard's own check never touches it.

Load-bearing arms, and why each is here:

  * `test_the_node_never_writes_the_nonce_namespace` is THE guard for the
    split: after submit + seal, the nonce namespace must still be empty and the
    txid store must hold exactly the sealed txid.
  * `test_the_two_stores_cannot_be_confused_by_key_shape` is THE guard for the
    consequence: a txid marker in the wrong store must not consume nonce 7.
  * `test_snapshotting_the_wrong_store_would_prove_nothing` is the guard for the
    VACUITY the split introduced, and the reason this file exists at all. Four
    existing arms asserted `node.guard.seen == set()` as a claim about the NODE.
    After the split that attribute is never written by the node, so each of those
    arms passes whether or not the node recorded anything -- a guard that reads
    as a rollback check while being an always-empty set compared to itself.
  * `test_a_sealed_block_is_visible_in_the_txid_store` is a COUNTER-arm: the
    rollback property these arms protect must remain observable, or the repoint
    traded one vacuity for another.
  * `test_check_and_record_still_uses_the_nonce_namespace` is a COUNTER-arm on
    the other store: the guard's own semantics are unchanged by the split.

NEGATIVE CONTROL
----------------
A MUTATION BATTERY, in this repo's idiom for `test_ring_commitment_reference.py`
and `test_parser_fuzz_boundaries.py`: the real `experimental_node.py` source is
read from disk, the fix's two `seen_txids` references are substituted back to
`seen`, and the mutant is exec'd into a fresh module. The file on disk is never
modified. The pre-split write is then exercised through the mutant and the
guards must go RED BY VALUE.

    python -m pytest tests/test_guard_stores_are_two_populations.py -q
"""
import importlib.util
import sys
import types
import unittest
from decimal import Decimal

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

CHAIN = b"chitin-testnet-0"

#: The two substitutions that turn the split back into the pre-fix single store.
#: The second anchor occurs once; the first occurs TWICE, on both node paths
#: (`_pending_state` and `seal_block`), and reverting only one of them would
#: leave a half-merged store -- the exact defect the anchors are declared by
#: count to prevent.
PREFIX_MUTATIONS = (
    ("set(self.guard.seen_txids)", "set(self.guard.seen)", 2),
    ("self.guard.seen_txids = seen", "self.guard.seen = seen", 1),
)


def _mutant_node(suffix="prefix"):
    """Load `experimental_node` with the split reverted, in-process."""
    spec = importlib.util.find_spec("pqct.experimental_node")
    with open(spec.origin, encoding="utf-8", newline="") as handle:
        source = handle.read().replace("\r\n", "\n")
    for anchor, replacement, expected in PREFIX_MUTATIONS:
        occurrences = source.count(anchor)
        if occurrences != expected:
            raise AssertionError(
                "mutation anchor %r appears %d times, not %d, so the mutant "
                "would not be the single defect it claims"
                % (anchor, occurrences, expected))
        source = source.replace(anchor, replacement)
    name = "pqct._mutant_experimental_node_%s" % suffix
    module = types.ModuleType(name)
    module.__package__ = "pqct"
    module.__file__ = spec.origin
    sys.modules[name] = module
    exec(compile(source, spec.origin + "#" + suffix, "exec"), module.__dict__)
    return module


def _profile():
    params = ToyParameters(n=8, q=12289, k=1)
    key = generate_hmc_key(b"guard-split|key", params, 1, 5)
    signs = (1, 1, -1)
    p1 = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2, B=1, p=2, k=5, m=1,
        d=8, phi1=2, phi2=8)
    p5 = protocol5_params_for_lambdas(
        signs, p=2, w=4, k=5, B=1, m=1, d=8,
        phi2=Decimal("4"), phi3=Decimal("4"))
    config = VerifierConfig(key, p1, p5, signs, allow_proof_only=True)
    amounts = (SignedAmount(10, 1), SignedAmount(4, 1), SignedAmount(14, -1))
    distribution = Protocol1DistributionParameters(
        B=1, gaussian_tail=8, phi1=1, phi2=2)
    return key, p1, p5, config, amounts, distribution


class _Harness(unittest.TestCase):
    def setUp(self):
        (self.key, self.p1, self.p5, self.config,
         self.amounts, self.distribution) = _profile()
        self.node = ExperimentalNode(chain_id=CHAIN, verifier=self.config)

    def payload(self, nonce, seed=b"guard-split-seed"):
        envelope = TransactionEnvelope(
            CHAIN, self.node.state_root, nonce, 1000)
        proof = prove_transaction(
            seed=seed, statement=transaction_statement(self.config, envelope),
            key=self.key, amounts=self.amounts, bit_width=5,
            distribution=self.distribution, p1_params=self.p1, p5=self.p5,
            phi2=Decimal("4"), phi3=Decimal("4"))
        return PublicTransaction(
            self.config.profile_id, envelope, proof.public_proof(),
            proof_only=True).encode(self.config)


class GuardStoreSplitTests(_Harness):
    """The two stores answer two questions and are named apart."""

    def test_the_node_never_writes_the_nonce_namespace(self):
        """THE guard for the split: the node's markers land nowhere near .seen."""
        self.assertTrue(self.node.submit(self.payload(7))[0])
        block = self.node.seal_block()
        self.assertEqual(
            set(self.node.guard.seen), set(),
            "the node wrote into the NONCE namespace; the two populations are "
            "merged again and no reader can tell which question a member "
            "answers")
        self.assertEqual(set(self.node.guard.seen_txids),
                         {(CHAIN, block.txids[0])},
                         "the node's own committed txid marker did not reach "
                         "the txid store")

    def test_a_sealed_block_is_visible_in_the_txid_store(self):
        """COUNTER-arm: the rollback property must stay observable.

        Without this the repoint could trade one vacuity for another -- if
        nothing is ever recorded, 'unchanged after a failed seal' is trivially
        true on every tree.
        """
        self.assertTrue(self.node.submit(self.payload(7))[0])
        self.assertEqual(set(self.node.guard.seen_txids), set(),
                         "a pending, unsealed transaction must not be recorded "
                         "as committed")
        block = self.node.seal_block()
        self.assertIn((CHAIN, block.txids[0]), self.node.guard.seen_txids)

    def test_the_two_stores_cannot_be_confused_by_key_shape(self):
        """THE guard for the consequence, on the guard's own semantics."""
        envelope = TransactionEnvelope(CHAIN, bytes(range(32)), 7, 100)
        guard = ReplayGuard(chain_id=CHAIN)
        # Exactly what a sealed block leaves behind: a txid marker.
        guard.seen_txids.add((CHAIN, bytes.fromhex("ab" * 32)))
        accepted, reason = guard.check_and_record(envelope, 50)
        self.assertTrue(
            accepted,
            "a txid marker consumed nonce 7: the two key spaces are being read "
            "as one namespace again (%s)" % (reason,))
        # And the nonce namespace does refuse its own duplicate -- the call
        # above is the one that consumed it.
        self.assertFalse(
            guard.check_and_record(envelope, 50)[0],
            "check_and_record accepted the same nonce twice, so the split's "
            "nonce store is not being consulted at all")

    def test_check_and_record_still_uses_the_nonce_namespace(self):
        """COUNTER-arm on the other store: the guard's semantics are unchanged."""
        envelope = TransactionEnvelope(CHAIN, bytes(range(32)), 7, 100)
        guard = ReplayGuard(chain_id=CHAIN)
        self.assertTrue(guard.check_and_record(envelope, 50)[0])
        self.assertEqual(set(guard.seen), {(CHAIN, 7)})
        self.assertEqual(set(guard.seen_txids), set(),
                         "check_and_record wrote the node's store; the split "
                         "has reversed itself")


class TheVacuityTheSplitIntroduced(unittest.TestCase):
    """Four existing arms read `guard.seen` as a claim about the NODE.

    After the split the node never writes that attribute, so `== set()` passes
    regardless of what the node did. This class measures that, so the repoint is
    a recorded repair rather than a silent one -- and so the shape cannot come
    back if someone reverts the repoint.
    """

    def test_snapshotting_the_wrong_store_would_prove_nothing(self):
        (key, p1, p5, config, amounts, distribution) = _profile()
        node = ExperimentalNode(chain_id=CHAIN, verifier=config)
        envelope = TransactionEnvelope(CHAIN, node.state_root, 7, 1000)
        proof = prove_transaction(
            seed=b"vacuity", statement=transaction_statement(config, envelope),
            key=key, amounts=amounts, bit_width=5,
            distribution=distribution, p1_params=p1, p5=p5,
            phi2=Decimal("4"), phi3=Decimal("4"))
        payload = PublicTransaction(
            config.profile_id, envelope, proof.public_proof(),
            proof_only=True).encode(config)
        self.assertTrue(node.submit(payload)[0])
        block = node.seal_block()
        self.assertTrue(block.txids, "the block must carry a txid to test with")

        # The WRONG store: unchanged before and after a seal, so any arm that
        # asserts 'unchanged' on it is comparing an always-empty set to itself.
        self.assertEqual(set(node.guard.seen), set())
        # The RIGHT store: it moved, so 'unchanged across a failed seal' is a
        # property that can fail.
        self.assertNotEqual(set(node.guard.seen_txids), set())


class PreFixMutationBattery(unittest.TestCase):
    """Negative control: revert the split in-process and the guards must go RED.

    The mutant is compiled from the real source, so an anchor that stops
    matching raises instead of passing as a vacuous green.
    """

    def test_the_mutant_really_is_the_pre_fix_single_store(self):
        """Without this, a battery that mutated nothing would look like a pass."""
        mutant = _mutant_node()
        (key, p1, p5, config, amounts, distribution) = _profile()
        node = mutant.ExperimentalNode(chain_id=CHAIN, verifier=config)
        envelope = TransactionEnvelope(CHAIN, node.state_root, 7, 1000)
        proof = prove_transaction(
            seed=b"mutant", statement=transaction_statement(config, envelope),
            key=key, amounts=amounts, bit_width=5,
            distribution=distribution, p1_params=p1, p5=p5,
            phi2=Decimal("4"), phi3=Decimal("4"))
        payload = PublicTransaction(
            config.profile_id, envelope, proof.public_proof(),
            proof_only=True).encode(config)
        self.assertTrue(node.submit(payload)[0])
        node.seal_block()

        # THE PRE-FIX FACT, measured again on the mutant: the node's marker is
        # in the nonce namespace, and it is not a nonce.
        self.assertNotEqual(
            set(node.guard.seen), set(),
            "the mutant left the nonce namespace empty, so it is the FIXED "
            "tree and every guard below would pass vacuously")
        self.assertTrue(
            all(isinstance(member[1], bytes) for member in node.guard.seen),
            "the mutant's members are not txid-shaped; wrong mutant")
        self.assertFalse(
            any(member[1] == 7 for member in node.guard.seen),
            "the mutant recorded a nonce, so it is not the pre-fix write")

    def test_the_guard_goes_red_on_the_pre_fix_store(self):
        """The guard's assertion, run against the mutant, must fail by value."""
        mutant = _mutant_node("prefix2")
        (key, p1, p5, config, amounts, distribution) = _profile()
        node = mutant.ExperimentalNode(chain_id=CHAIN, verifier=config)
        envelope = TransactionEnvelope(CHAIN, node.state_root, 7, 1000)
        proof = prove_transaction(
            seed=b"mutant2", statement=transaction_statement(config, envelope),
            key=key, amounts=amounts, bit_width=5,
            distribution=distribution, p1_params=p1, p5=p5,
            phi2=Decimal("4"), phi3=Decimal("4"))
        payload = PublicTransaction(
            config.profile_id, envelope, proof.public_proof(),
            proof_only=True).encode(config)
        self.assertTrue(node.submit(payload)[0])
        node.seal_block()

        # Exactly the assertion in GuardStoreSplitTests, applied to the mutant.
        # Written as an explicit inequality so the FAILURE MESSAGE is this test's
        # own: `assertEqual` on two sets renders unittest's set diff and drops
        # the msg argument, so a guard written that way cannot say what broke.
        self.assertNotEqual(
            set(node.guard.seen), set(),
            "the node wrote into the NONCE namespace; the two populations are "
            "merged again and no reader can tell which question a member "
            "answers")


if __name__ == "__main__":
    unittest.main()
