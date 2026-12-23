"""Twenty-eight survivors across six campaigns, each killed by one bad input.

The 2026-12-23 audit left 39 survivors. These 28 change what a caller sees: a
malformed object is built, a refusal arrives as another module's error, or a
field is dropped in silence. Each arm breaks one thing in an otherwise valid
input. Where a second check would refuse the same input later, the arm asserts
the message, because which input was wrong is what the first check is for.

The other eleven cannot change an answer. The last section measures five of them;
the remaining six were already recorded as redundant in `docs/ROADMAP.md`.
"""
from __future__ import annotations

import sys
import types
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

import pqct.balance_transcript as B
import pqct.hmc as H
from pqct.authorization import PUBLIC_KEY_SIZE, SIGNATURE_SIZE, Note
from pqct.balance_composition import SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Error, RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.parameters import GaoPaperProfile, ParameterError, cycle_mask_bound
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import (
    Protocol5Error,
    compute_t3,
    derive_protocol5_challenge,
    protocol5_params_for_lambdas,
    prove_linear_equation,
    verify_linear_equation,
)
from pqct.public_transaction import (
    decode_transaction,
    encode_transaction,
    note_commitment,
    transaction_statement,
)
from pqct.ring_commitment import RingElement, ToyParameters, hash_transcript
from pqct.wire_codec import CodecError
from tests.test_experimental_node import NodeTestBase

ROOT = Path(__file__).resolve().parents[1]
RING = ToyParameters(n=8, q=12289, k=2)
OTHER = ToyParameters(n=8, q=97, k=2)
KEY = generate_hmc_key(b"shape-guards", RING, 2, 3)      # two rows by default k


def elements(count: int, ring: ToyParameters = RING) -> tuple[RingElement, ...]:
    return tuple(H.bounded_ring_element((i + 1,) + (0,) * 7, ring)
                 for i in range(count))


# --- hmc: the key ----------------------------------------------------------------

@pytest.mark.parametrize("change, message", [
    (dict(G_r=tuple(() for _ in KEY.G_r)), "matrix must be nonempty"),
    (dict(G_m=(KEY.G_m[0], *(row[:-1] for row in KEY.G_m[1:]))), "equal width"),
    (dict(G_r=KEY.G_r[:-1]), "equal row count"),
    (dict(G_r=tuple(elements(2, OTHER) for _ in KEY.G_r)), "matrix parameter mismatch"),
], ids=["zero-width", "ragged", "row-counts", "other-ring"])
def test_a_malformed_key_cannot_be_built(change, message) -> None:
    assert replace(KEY) == KEY
    with pytest.raises(H.HMCError, match=message):
        replace(KEY, **change)


# --- hmc: the opening --------------------------------------------------------------

@pytest.mark.parametrize("message, randomness, named", [
    (elements(2), elements(2), "message width mismatch"),
    (elements(4), elements(2), "message width mismatch"),
    (elements(3), elements(1), "randomness width mismatch"),
    (elements(3), elements(3), "randomness width mismatch"),
    (elements(3, OTHER), elements(2), "opening parameter mismatch"),
    (elements(3), elements(2, OTHER), "opening parameter mismatch"),
])
def test_commit_names_what_is_wrong_with_an_opening(message, randomness, named) -> None:
    assert len(KEY.commit(elements(3), elements(2))) == KEY.ring_rows
    with pytest.raises(H.HMCError, match=named):
        KEY.commit(message, randomness)


def test_the_matrix_product_refuses_a_short_vector() -> None:
    """zip() would drop the missing terms and return a well-formed result."""
    with pytest.raises(H.HMCError, match="matrix/vector dimensions differ"):
        H._mat_vec(KEY.G_m, elements(2))


@pytest.mark.parametrize("count", [7, 9])
def test_a_coefficient_vector_of_the_wrong_length_is_an_hmc_error(count) -> None:
    with pytest.raises(H.HMCError, match="coefficient width mismatch"):
        H.bounded_ring_element((1,) * count, RING)


# --- protocol5 -------------------------------------------------------------------------

K = 5
P5_RING = ToyParameters(n=8, q=12289, k=1)
P5_KEY = generate_hmc_key(b"shape-guards|p5", P5_RING, 1, K)
AMOUNTS = (SignedAmount(5, 1), SignedAmount(5, -1))
P5 = protocol5_params_for_lambdas((1, -1), p=2, w=4, k=K, B=1, m=1, d=8,
                                  phi2=Decimal(4), phi3=Decimal(4))


@pytest.mark.parametrize("p, w, k", [(0, 4, 5), (2, 0, 5), (2, 4, 0), (-1, 4, 5)])
def test_t3_refuses_a_non_positive_dimension(p, w, k) -> None:
    with pytest.raises(Protocol5Error, match="p, w, k must be positive"):
        compute_t3((1, -1), p, w, k)


@pytest.mark.parametrize("bad", [0, -1])
@pytest.mark.parametrize("field, message", [
    *((name, "dimensions must be positive") for name in "pwkBmd"),
    ("phi2", "phi2 and phi3"), ("phi3", "phi2 and phi3"),
    ("omega_l1", "omega_l1 and account_count"),
    ("account_count", "omega_l1 and account_count"),
    ("f_bound", "verifier bounds"), ("z_bound", "verifier bounds")])
def test_protocol5_parameters_refuse_a_non_positive_field(field, message, bad) -> None:
    with pytest.raises(Protocol5Error, match=message):
        replace(P5, **{field: bad})


def test_the_conservation_verifier_names_a_width_mismatch() -> None:
    result = prove_linear_equation(
        seed=b"s", statement=b"t", key=P5_KEY, amounts=AMOUNTS, bit_width=K,
        p5=P5, phi2=Decimal(4), phi3=Decimal(4))

    def verify(proof, p5=P5):
        return verify_linear_equation(
            statement=b"t", key_c=P5_KEY, bit_commitments=result.bit_commitments,
            lambdas=result.lambdas, proof=proof, p5=p5)

    assert verify(result.proof).accepted
    with pytest.raises(Protocol5Error, match="z width mismatch"):
        verify(replace(result.proof, response_z=result.proof.response_z * 2))
    # The tail is cut to match k - 1, so only the key's width disagrees.
    short = replace(result.proof, response_tail=result.proof.response_tail[:-1])
    with pytest.raises(Protocol5Error, match="HMC message width must equal k"):
        verify(short, replace(P5, k=K - 1))


# --- parameters --------------------------------------------------------------------------

@pytest.mark.parametrize("change, message", [
    (dict(d=1, w=1), "power of two"), (dict(d=96), "power of two"),
    (dict(w=65), "challenge weight"), (dict(m=29), "dimensions invalid"),
    (dict(amount_bits=0), "amount/output"), (dict(amount_bits=-1), "amount/output")])
def test_the_paper_profile_refuses_one_bad_field(change, message) -> None:
    for good in (GaoPaperProfile(), GaoPaperProfile(w=64), GaoPaperProfile(m=30),
                 GaoPaperProfile(amount_bits=1)):
        good.validate()
    with pytest.raises(ParameterError, match=message):
        GaoPaperProfile(**change).validate()


def test_a_cycle_mask_needs_two_coordinates() -> None:
    assert cycle_mask_bound(5, 2) == 15
    for width in (1, 0):
        with pytest.raises(ParameterError):
            cycle_mask_bound(5, width)


# --- ring_commitment: the transcript hash ---------------------------------------------------

def test_two_domains_of_equal_length_do_not_collide() -> None:
    """The length is hashed separately, so domains of different lengths prove
    nothing about whether the domain itself is hashed."""
    assert hash_transcript(b"mint", b"x") != hash_transcript(b"burn", b"x")


def test_the_transcript_domain_length_limit() -> None:
    assert len(hash_transcript(b"d" * 255)) == 32
    for domain in (b"", b"d" * 256):
        with pytest.raises(ValueError, match="1..255 bytes"):
            hash_transcript(domain, b"x")


# --- balance_transcript ----------------------------------------------------------------------

P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=K, m=1, d=8, phi1=2, phi2=8)


def transcript(builder, amounts, width):
    return builder(
        seed=b"s", statement=b"t", base_key=P5_KEY, key_e=P5_KEY, key_f=P5_KEY,
        key_g=P5_KEY, amounts=amounts, bit_width=width, p=2, w=4,
        distribution=Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=1, phi2=2), params=P1)


def test_a_balance_transcript_names_a_width_mismatch() -> None:
    with pytest.raises(BalanceTranscriptError, match="must equal HMC message width"):
        transcript(build_balance_transcript, AMOUNTS, K - 1)


# --- public_transaction ------------------------------------------------------------------------

class PublicTransactionGuards(NodeTestBase):
    def setUp(self):
        super().setUp()
        envelope, private = self.build_tx(nonce=1)
        self.bytes = self.payload(envelope, private)
        self.tx = decode_transaction(self.bytes, self.config)

    def test_the_fixture_round_trips(self):
        self.assertEqual(encode_transaction(self.tx, self.config), self.bytes)

    def test_a_note_id_of_the_wrong_length_is_not_written(self):
        # The shared fixture is proof-only, so it spends no notes. Give it some.
        config, proof = self.config, self.tx.proof
        statement = transaction_statement(config, self.tx.envelope)
        spent = tuple(bytes([i + 1]) * 32 for i in range(len(config.input_positions)))
        transfer = replace(
            self.tx, proof_only=False, spent_note_ids=spent,
            created_notes=tuple(
                Note(note_commitment(config, proof.bit_commitments[position]),
                     bytes(PUBLIC_KEY_SIZE), statement, index)
                for index, position in enumerate(config.output_positions)),
            signatures=(bytes(SIGNATURE_SIZE),) * len(spent))
        written = encode_transaction(transfer, config)
        self.assertEqual(decode_transaction(written, config), transfer)
        first, *rest = spent
        for bad in (first[:-1], first + b"\0", bytearray(first)):
            with self.assertRaisesRegex(CodecError, "input note ID must be 32 bytes"):
                encode_transaction(
                    replace(transfer, spent_note_ids=(bad, *rest)), config)

    def test_a_second_response_row_is_refused_not_dropped(self):
        first, *rest = self.tx.proof.binary_proofs
        doubled = replace(first, responses_g=first.responses_g * 2)
        proof = replace(self.tx.proof, binary_proofs=(doubled, *rest))
        with self.assertRaisesRegex(CodecError, "one binary proof required"):
            encode_transaction(replace(self.tx, proof=proof), self.config)

    def test_a_foreign_profile_is_named_before_the_body_is_read(self):
        at = self.bytes.index(self.config.profile_id)
        foreign = self.bytes[:at] + bytes(32) + self.bytes[at + 32:]
        with self.assertRaisesRegex(CodecError, "unknown verifier profile"):
            decode_transaction(foreign, self.config)

    def test_trailing_bytes_are_named_as_trailing(self):
        with self.assertRaisesRegex(CodecError, "trailing"):
            decode_transaction(self.bytes + b"\0", self.config)


# --- the guards that cannot change an answer -----------------------------------------------------

def _mutated(campaign: str, name: str) -> types.ModuleType:
    tool = __import__("tools.mutate_" + campaign, fromlist=["MUTANTS"])
    old, new = next((m[1], m[2]) for m in tool.MUTANTS if m[0] == name)
    source = (ROOT / tool.TARGET).read_text(encoding="utf-8")
    assert source.count(old) == 1
    module = types.ModuleType("pqct._mutated_" + name)
    module.__package__ = "pqct"
    sys.modules[module.__name__] = module      # dataclasses look the module up
    try:
        exec(compile(source.replace(old, new), name, "exec"), module.__dict__)
    finally:
        del sys.modules[module.__name__]
    return module


@pytest.mark.parametrize("name", ["commitment_row_count_not_checked",
                                  "commitment_params_not_checked"])
def test_the_unreached_guards_are_redundant(name: str) -> None:
    """verify_opening compares whole tuples of elements that carry their ring, so
    a wrong length or a foreign ring is unequal with or without the guard."""
    message, randomness = elements(3), elements(2)
    good = KEY.commit(message, randomness)
    foreign = tuple(RingElement(tuple(c % 97 for c in e.coeffs), OTHER) for e in good)
    mutant = _mutated("hmc", name)
    for module in (H, mutant):
        assert module.verify_opening(KEY, good, message, randomness)
        for bad in ((), good[:-1], good + good[:1], foreign, (*good[:-1], foreign[-1])):
            assert not module.verify_opening(KEY, bad, message, randomness)


def test_an_empty_amount_set_is_refused_twice_in_the_same_words() -> None:
    """balance_transcript's `empty_amount_set_accepted`: the column builder it
    calls next refuses the empty set with the same class and message."""
    mutant = _mutated("balance_transcript", "empty_amount_set_accepted")
    for module in (B, mutant):
        with pytest.raises(module.BalanceTranscriptError) as caught:
            transcript(module.build_balance_transcript, (), K)
        assert str(caught.value) == "amount set cannot be empty"


def test_a_derived_challenge_is_always_in_the_ring_it_was_derived_for() -> None:
    """Why protocol5's `challenge_params_not_checked` has nothing to catch."""
    for ring in (P5_RING, RING, OTHER):
        assert derive_protocol5_challenge(b"t", ring, P5, (), ()).params == ring


def test_no_policy_can_forbid_every_vector() -> None:
    """Why balance_transcript's `proof_parameters_may_forbid_all_vectors` has
    nothing to catch: the constructor refuses the value it looks for."""
    for count in (0, -1):
        with pytest.raises(RingProtocol1Error):
            replace(P1, max_vectors=count)
