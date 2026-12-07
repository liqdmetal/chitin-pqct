"""Is the txid a canonical TRANSACTION identity? The docstring said yes; it is not.

THE CLAIM THAT WAS THERE

    `pqct/tx_envelope.py` docstring, before this commit:
    "The txid is the hash of the canonical encoding, so it inherits the
     codec's malleability rejection: there is exactly one byte string per
     transaction."

THE MEASUREMENT

    ML-DSA-65 signing is RANDOMIZED. Two signatures over one message, one key,
    are both 3,309 bytes and DIFFER. This encoder appends those signatures and
    compute_txid hashes the whole payload. So one LOGICAL transaction has as
    many byte strings -- and as many txids -- as its owner is willing to sign:

        one logical spend, built twice:
            payloads identical    False
            lengths               11,183 / 11,183
            differing bytes       6,568
            txid A                bcec89c21e3e3a9f
            txid B                4677224d7e3db7f2
            each accepted alone   True / True

    The codec's malleability rejection is real and unchanged: given fixed proof
    bytes and fixed signature bytes there is exactly one encoding, and a
    non-canonical coefficient or a re-encoded body is still refused. What the
    sentence got wrong is the quantifier -- it generalised from "one encoding per
    (proof, signatures)" to "one encoding per transaction", and the second does
    not follow.

WHAT ACTUALLY STOPS A DUPLICATE, measured rather than inferred

    The guard keyed on (chain_id, txid) catches VERBATIM replay only. A re-signed
    duplicate is refused by the SPENT-NOTE SET:

        submit A            -> accepted txid=bcec89c2...
        submit re-signed B  -> "note a121fab8... already spent (double-spend)"
        reason contains 'replay' -> False

    So double-spending IS prevented, but by note state, not by the txid. That
    distinction is the whole point: an operator reading the old docstring would
    believe note state was a backstop for an identity that already made
    duplicates impossible. It is not a backstop; it is the mechanism.

    `docs/TESTNET_SCOPE.md` already said "verbatim replay" and was correct. Only
    the docstring overclaimed, which is why this is a one-file text repair plus
    this file pinning the measurement.

WHY THE GUARDS ARE ASSERTIONS ON THE DOCSTRING

    No behaviour changed, so no behavioural guard could fail on the pre-fix tree
    -- any such test would pass on both and bound nothing. The defect IS the
    text, so the guard reads the text a user reads (the module docstring) and the
    controls below prove the text now matches measurement rather than being a
    softer claim. A future change that made signing deterministic would turn the
    controls red, and the docstring would then be wrong in the other direction.

    python -m pytest tests/test_txid_identity.py -q
"""
import sys
import unittest
from decimal import Decimal
from pathlib import Path

SRC = Path(__file__).resolve().parents[1]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from pqct import tx_envelope  # noqa: E402
from pqct.authorization import Note, generate_keypair, sign_authorization  # noqa: E402
from pqct.balance_composition import SignedAmount  # noqa: E402
from pqct.binary_protocol1_ring import RingProtocol1Parameters  # noqa: E402
from pqct.experimental_node import ExperimentalNode  # noqa: E402
from pqct.matrix_generation import generate_hmc_key  # noqa: E402
from pqct.protocol1_sampling import (  # noqa: E402
    Protocol1DistributionParameters, XofByteSource, sample_box_ring_vector)
from pqct.protocol5 import protocol5_params_for_lambdas  # noqa: E402
from pqct.public_transaction import (  # noqa: E402
    PublicTransaction, VerifierConfig, note_commitment, transaction_statement)
from pqct.relations import decompose_unsigned  # noqa: E402
from pqct.ring_commitment import RingElement, ToyParameters  # noqa: E402
from pqct.transaction_proof import prove_transaction  # noqa: E402
from pqct.tx_envelope import TransactionEnvelope, compute_txid  # noqa: E402

CHAIN = b"chitin-testnet-0"

# The sentence that overclaimed, and the qualifier that replaces it.
FALSE_CLAIM = "there is exactly one byte string per transaction"
TRUE_QUALIFIER = "for a FIXED proof and a FIXED signature set"


class _Fixture:
    """One expensive setup, reused by every test in the file.

    `prove_transaction` costs ~330 ms, so the fixture builds the transaction
    ONCE and the tests read what it produced. Each test that needs a fresh node
    gets one, because node state is what most of these assertions vary.
    """

    _built = None

    @classmethod
    def setup(cls):
        if cls._built is not None:
            return
        params = ToyParameters(n=8, q=12289, k=1)
        m, k = 1, 5
        key = generate_hmc_key(b"value|key", params, m, k)
        dist = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1,
                                               phi2=2)
        p1 = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=k, m=m, d=8, phi1=2, phi2=8)
        amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
        signs = tuple(a.sign for a in amounts)
        p5 = protocol5_params_for_lambdas(
            signs, p=2, w=4, k=k, B=1, m=m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"))
        config = VerifierConfig(key, p1, p5, signs, allow_proof_only=True)
        alice = generate_keypair()
        bob = generate_keypair()
        genesis = []
        for index, amount in enumerate(amounts[:2]):
            opening = sample_box_ring_vector(
                XofByteSource(b"value-seed|rb|" + index.to_bytes(4, "big")),
                params, m, 1)
            bits = tuple(RingElement.from_coeffs((bit,) + (0,) * 7, params)
                         for bit in decompose_unsigned(amount.value, k))
            genesis.append(Note(note_commitment(config, key.commit(bits, opening)),
                                alice.public, b"genesis", index))
        cls._built = dict(params=params, m=m, k=k, key=key, dist=dist, p1=p1,
                          p5=p5, amounts=amounts, config=config, alice=alice,
                          bob=bob, genesis=tuple(genesis),
                          alice_ids=tuple(n.note_id for n in genesis))


def fixture():
    _Fixture.setup()
    return _Fixture._built


def fresh_node():
    f = fixture()
    return ExperimentalNode(CHAIN, f["config"], f["genesis"])


def payload(node, *, nonce=1):
    """Build ONE logical value transaction and sign it once.

    Called twice it returns two payloads for the same spend, because the
    signature bytes differ -- which is the fact under test.
    """
    f = fixture()
    env = TransactionEnvelope(chain_id=CHAIN, prev_state_root=node.state_root,
                              nonce=nonce, expiry_height=10_000)
    statement = transaction_statement(f["config"], env)
    proof = prove_transaction(
        seed=b"value-seed", statement=statement, key=f["key"],
        amounts=f["amounts"], bit_width=f["k"], distribution=f["dist"],
        p1_params=f["p1"], p5=f["p5"], phi2=Decimal("4"), phi3=Decimal("4"))
    outs = [Note(note_commitment(f["config"], proof.bit_commitments[2]),
                 f["bob"].public, statement, 0)]
    tx = PublicTransaction(f["config"].profile_id, env, proof.public_proof(),
                           spent_note_ids=f["alice_ids"],
                           created_notes=tuple(outs), proof_only=False)
    from dataclasses import replace
    sigs = tuple(sign_authorization(f["alice"].secret,
                                    tx.authorization_payload(f["config"]))
                 for _ in f["alice_ids"])
    return replace(tx, signatures=sigs).encode(f["config"])


# ------------------------------------------------------------------- the guards


class TheClaimIsCorrected(unittest.TestCase):
    """GUARDS. These read the docstring a user reads. Red before the repair."""

    def test_guard_the_unqualified_claim_is_gone(self):
        doc = tx_envelope.__doc__ or ""
        self.assertNotIn(
            FALSE_CLAIM, doc,
            "the docstring still claims one byte string per transaction, which "
            "measurement contradicts: ML-DSA signing is randomized, so one "
            "logical transaction has many encodings and many txids")

    def test_guard_the_qualifier_states_what_is_actually_true(self):
        doc = tx_envelope.__doc__ or ""
        self.assertIn(
            TRUE_QUALIFIER, doc,
            "the docstring must scope the canonical-encoding property to a "
            "FIXED proof and signature set, which is the only form that holds")

    def test_guard_the_docstring_names_what_refuses_a_resigned_duplicate(self):
        """A reader must not have to infer the mechanism.

        The old text implied the txid made duplicates impossible. The measured
        refusal is the spent-note set, so the doc has to say so by name.
        """
        doc = (tx_envelope.__doc__ or "").upper()
        self.assertTrue(
            "SPENT-NOTE SET" in doc or "SPENT NOTE SET" in doc,
            "the docstring must name the spent-note set as what refuses a "
            "re-signed duplicate; otherwise a reader concludes the txid does it")


# ---------------------------------------------------------------- the controls


class TheMeasurementIsPinned(unittest.TestCase):
    """CONTROLS. These pass on the pre-fix tree as well, and they are what makes
    the corrected docstring checkable rather than merely softer."""

    def test_control_signing_the_same_message_twice_gives_two_signatures(self):
        f = fixture()
        first = sign_authorization(f["alice"].secret, b"same-message")
        second = sign_authorization(f["alice"].secret, b"same-message")
        self.assertEqual(len(first), len(second))
        self.assertNotEqual(first, second,
                            "if ML-DSA signing became deterministic the "
                            "docstring's new qualifier would be unnecessary "
                            "and this pin should be revisited")

    def test_control_one_logical_transaction_has_two_encodings_and_two_txids(self):
        node = fresh_node()
        a, b = payload(node), payload(node)
        self.assertEqual(len(a), len(b), "same shape, same length")
        self.assertNotEqual(a, b, "signature bytes differ")
        self.assertNotEqual(compute_txid(a), compute_txid(b))

    def test_control_each_encoding_is_individually_acceptable(self):
        """The dangerous half: neither payload is malformed.

        If the second were rejected on its own merits the distinction would not
        matter. It is accepted, which is why the refusal has to come from state.
        """
        self.assertTrue(fresh_node().submit(payload(fresh_node()))[0])
        self.assertTrue(fresh_node().submit(payload(fresh_node()))[0])

    def test_control_a_resigned_duplicate_is_refused_by_note_state_not_txid(self):
        """The measurement the docstring now states."""
        node = fresh_node()
        a = payload(node)
        b = payload(node)
        self.assertTrue(node.submit(a)[0])
        ok, reason = node.submit(b)
        self.assertFalse(ok)
        self.assertIn("already spent", reason)
        self.assertNotIn("replay", reason.lower(),
                         "a re-signed duplicate is not caught by the txid guard; "
                         "if this ever fires as 'replay' the docstring is wrong "
                         "in the other direction and must be revisited")

    def test_control_verbatim_replay_is_still_caught_by_the_txid_guard(self):
        """The guard is not dead -- it catches the case it can.

        Without this row, 'the txid guard does not catch re-signing' would be
        indistinguishable from 'there is no replay guard at all'.
        """
        node = fresh_node()
        a = payload(node)
        self.assertTrue(node.submit(a)[0])
        ok, reason = node.submit(a)
        self.assertFalse(ok)
        self.assertIn("replay", reason.lower())

    def test_control_proof_only_transactions_are_deterministic(self):
        """The exception the docstring now states, measured.

        No notes and no signatures means no randomized bytes, so a seeded prover
        yields ONE payload and ONE txid -- verbatim replay is the only duplicate
        a proof-only transaction can have.
        """
        f = fixture()
        node = fresh_node()
        env = TransactionEnvelope(chain_id=CHAIN, prev_state_root=node.state_root,
                                  nonce=9, expiry_height=10_000)
        statement = transaction_statement(f["config"], env)

        def once():
            proof = prove_transaction(
                seed=b"value-seed", statement=statement, key=f["key"],
                amounts=f["amounts"], bit_width=f["k"],
                distribution=f["dist"], p1_params=f["p1"], p5=f["p5"],
                phi2=Decimal("4"), phi3=Decimal("4"))
            return PublicTransaction(f["config"].profile_id, env,
                                     proof.public_proof(),
                                     proof_only=True).encode(f["config"])

        one, two = once(), once()
        self.assertEqual(one, two)
        self.assertEqual(compute_txid(one), compute_txid(two))


if __name__ == "__main__":
    unittest.main()
