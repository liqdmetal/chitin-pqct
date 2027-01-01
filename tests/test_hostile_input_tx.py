"""Hostile-input pins for the transaction proof and the pinned verifier profile.

Each arm is an input found by an adversarial hunt on 2026-12-30 that the code
let escape as an AttributeError, TypeError or decimal error, answered for a
profile that can prove nothing, or worked on without end. The controls show
that the honest path is unchanged.
"""

from __future__ import annotations

import copy
import signal
from dataclasses import replace
from decimal import Decimal

import pytest

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import (
    RingProtocol1Error,
    RingProtocol1Parameters,
    RingProtocol1Proof,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import Protocol5Proof, protocol5_params_for_lambdas
from pqct.public_transaction import VerifierConfig
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import (
    PublicTransactionProof,
    TransactionProofError,
    TransactionVerification,
    prove_transaction,
    verify_public_transaction,
    verify_transaction,
)

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
STATEMENT = b"hostile-tx"
SIGNS = (1, 1, -1)
AMOUNTS = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
PHI = Decimal("4")


def unchecked(params, /, **changed):
    """`params` with fields its own constructor may refuse.

    A parameter set that checks itself is the first line of defence; the guards
    under test here are the second, so they are given the value directly.
    """
    altered = copy.copy(params)
    for name, value in changed.items():
        object.__setattr__(altered, name, value)
    return altered


def profile(width):
    key = generate_hmc_key(b"hostile-tx|key|%d" % width, RING, 1, width)
    p1 = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=width, m=1, d=8, phi1=2, phi2=8)
    p5 = protocol5_params_for_lambdas(
        SIGNS, p=2, w=4, k=max(width, 2), B=1, m=1, d=8, phi2=PHI, phi3=PHI)
    return key, p1, unchecked(p5, k=width)


KEY, P1, P5 = profile(K)
BASE = dict(seed=b"hostile-tx|seed", statement=STATEMENT, key=KEY, amounts=AMOUNTS,
            bit_width=K, distribution=DIST, p1_params=P1, p5=P5, phi2=PHI, phi3=PHI)

#: What the verifier answers for a proof whose parts have the wrong type.
MALFORMED = TransactionVerification(False, 0, (), False, (False,) * 4, False, False)


@pytest.fixture(scope="module")
def private():
    return prove_transaction(**BASE)


@pytest.fixture(scope="module")
def proof(private):
    return private.public_proof()


def verify(proof, **changed):
    arguments = dict(statement=STATEMENT, key=KEY, proof=proof, p1_params=P1, p5=P5)
    arguments.update(changed)
    return verify_public_transaction(**arguments)


def adapter(private, **changed):
    arguments = dict(
        statement=STATEMENT, key=KEY, bit_commitments=private.bit_commitments,
        binary_proofs=private.binary_proofs, conservation=private.conservation,
        signs=SIGNS, bit_width=K, p1_params=P1, p5=P5)
    arguments.update(changed)
    return verify_transaction(**arguments)


def first_binary(proof, **changed):
    first, *rest = proof.binary_proofs
    return replace(proof, binary_proofs=(replace(first, **changed), *rest))


def bounded(seconds, call):
    """Run `call`, and fail instead of waiting if it works past `seconds`."""
    if not hasattr(signal, "SIGALRM"):
        return call()

    def expired(*_):
        pytest.fail("still running after %d seconds" % seconds)

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        return call()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


# ---- verify_public_transaction: a malformed proof is a refusal ------------

def test_control_the_honest_proof_is_accepted(proof) -> None:
    result = verify(proof)
    assert result.accepted and result.dimensions_ok and result.binary_count == 3
    assert result.binary_failures == () and all(result.conservation_gates)


def test_control_a_bytearray_statement_and_list_containers_still_verify(proof) -> None:
    """Both were accepted before the type gate and are the same public data."""
    assert verify(proof, statement=bytearray(STATEMENT)).accepted
    as_lists = replace(
        proof, bit_commitments=[list(row) for row in proof.bit_commitments],
        binary_proofs=list(proof.binary_proofs), signs=list(proof.signs))
    assert verify(as_lists).accepted


@pytest.mark.parametrize("statement", (None, "hostile-tx", 5, memoryview(STATEMENT)),
                         ids=("none", "str", "int", "memoryview"))
def test_the_verifier_refuses_a_statement_that_is_not_bytes(proof, statement) -> None:
    result = verify(proof, statement=statement)
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("hostile", (None, 5, "proof"), ids=("none", "int", "str"))
def test_the_verifier_refuses_a_proof_that_is_not_a_public_proof(hostile) -> None:
    result = verify(hostile)
    assert result == MALFORMED and not result.accepted


def test_the_verifier_refuses_the_private_prover_result_as_a_proof(private) -> None:
    result = verify(private)
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("field", ("bit_commitments", "binary_proofs", "signs"))
@pytest.mark.parametrize("shape", ("none", "dict", "int"))
def test_the_verifier_refuses_a_proof_part_that_is_not_a_sequence(proof, field, shape) -> None:
    hostile = {"none": None, "int": 3,
               "dict": dict(enumerate(getattr(proof, field)))}[shape]
    result = verify(replace(proof, **{field: hostile}))
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("row", (None, 7, (0,), "x"), ids=("none", "int", "ints", "str"))
def test_the_verifier_refuses_a_commitment_row_that_is_not_ring_elements(proof, row) -> None:
    first, *rest = proof.bit_commitments
    hostile = (0,) * len(first) if row == (0,) else row
    result = verify(replace(proof, bit_commitments=(hostile, *rest)))
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("width", (5.0, Decimal(5)), ids=("float", "decimal"))
def test_the_verifier_refuses_a_bit_width_that_is_not_an_integer(proof, width) -> None:
    """Both compare equal to the key's width, so only the type refuses them."""
    assert width == KEY.message_width
    result = verify(replace(proof, bit_width=width))
    assert result == MALFORMED and not result.accepted


def test_the_verifier_refuses_a_missing_binary_proof(proof) -> None:
    result = verify(replace(proof, binary_proofs=(None, *proof.binary_proofs[1:])))
    assert result == MALFORMED and not result.accepted


def test_the_verifier_refuses_a_private_binary_result_in_the_proof(private, proof) -> None:
    hostile = (private.binary_proofs[0], *proof.binary_proofs[1:])
    result = verify(replace(proof, binary_proofs=hostile))
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("field", ("commitment_e", "commitment_f", "commitment_g",
                                   "response_zg", "response_zb"))
@pytest.mark.parametrize("hostile", (None, (0,)), ids=("none", "ints"))
def test_the_verifier_refuses_a_binary_proof_vector_of_the_wrong_type(
        proof, field, hostile) -> None:
    result = verify(first_binary(proof, **{field: hostile}))
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("hostile", (None, 5, ((0,) * K,), (None,)),
                         ids=("none", "int", "ints", "none-row"))
def test_the_verifier_refuses_binary_responses_of_the_wrong_type(proof, hostile) -> None:
    result = verify(first_binary(proof, responses_g=hostile))
    assert result == MALFORMED and not result.accepted


def test_the_verifier_refuses_a_missing_conservation_proof(proof) -> None:
    result = verify(replace(proof, conservation=None))
    assert result == MALFORMED and not result.accepted


def test_the_verifier_refuses_a_private_conservation_result_in_the_proof(private, proof) -> None:
    result = verify(replace(proof, conservation=private.conservation))
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("field", ("commitment_d", "response_tail", "response_z"))
@pytest.mark.parametrize("hostile", (None, (1,)), ids=("none", "ints"))
def test_the_verifier_refuses_a_conservation_vector_of_the_wrong_type(
        proof, field, hostile) -> None:
    result = verify(replace(proof, conservation=replace(proof.conservation, **{field: hostile})))
    assert result == MALFORMED and not result.accepted


@pytest.mark.parametrize("argument", ("key", "p1_params", "p5"))
@pytest.mark.parametrize("hostile", (None, 5), ids=("none", "int"))
def test_the_verifier_refuses_a_key_or_parameter_set_of_the_wrong_type(
        proof, argument, hostile) -> None:
    """These are the operator's arguments, so the module's own error names them."""
    with pytest.raises(TransactionProofError) as caught:
        verify(proof, **{argument: hostile})
    assert str(caught.value) == "key, p1_params and p5 have the wrong type"


def test_the_verifier_refuses_each_parameter_set_in_the_place_of_another(proof) -> None:
    for changed in (dict(key=P5), dict(p1_params=P5), dict(p5=P1)):
        with pytest.raises(TransactionProofError) as caught:
            verify(proof, **changed)
        assert str(caught.value) == "key, p1_params and p5 have the wrong type"


# ---- verify_transaction: the adapter for private results ------------------

def test_control_the_adapter_accepts_the_honest_private_result(private) -> None:
    assert adapter(private).accepted
    assert adapter(private, binary_proofs=list(private.binary_proofs),
                   signs=list(SIGNS)).accepted


@pytest.mark.parametrize("changed", (
    dict(conservation=None),
    dict(conservation=5),
    dict(binary_proofs=None),
    dict(binary_proofs=(None,) * 3),
    dict(bit_commitments=None),
    dict(bit_commitments=(None,) * 3),
    dict(signs=None),
    dict(statement="hostile-tx"),
), ids=("no-conservation", "int-conservation", "no-binary", "none-binary",
        "no-commitments", "none-rows", "no-signs", "str-statement"))
def test_the_adapter_refuses_a_part_of_the_wrong_type(private, changed) -> None:
    result = adapter(private, **changed)
    assert result == MALFORMED and not result.accepted


def test_the_adapter_refuses_public_proofs_where_private_results_belong(private) -> None:
    public = private.public_proof()
    assert adapter(private, binary_proofs=public.binary_proofs) == MALFORMED
    assert adapter(private, conservation=public.conservation) == MALFORMED


def test_the_adapter_refuses_lambdas_that_are_not_a_sequence(private) -> None:
    result = adapter(private, conservation=replace(private.conservation, lambdas=None))
    assert result == MALFORMED and not result.accepted


# ---- prove_transaction: wrong types and a slack that is not the profile's --

def test_control_an_integer_slack_equal_to_the_profile_still_proves(proof) -> None:
    again = prove_transaction(**dict(BASE, phi2=4, phi3=4))
    assert again.accepted and again.public_proof() == proof


@pytest.mark.parametrize("width", (5.0, Decimal(5), True), ids=("float", "decimal", "bool"))
def test_the_prover_refuses_a_bit_width_that_is_not_an_integer(width) -> None:
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, bit_width=width))
    assert str(caught.value) == "bit width must be an integer"


@pytest.mark.parametrize("name", ("phi2", "phi3"))
@pytest.mark.parametrize("slack", (
    Decimal("nan"), Decimal("sNaN"), Decimal("inf"), True, "4", 4.0, None,
    Decimal(5), Decimal("3.999"), 2 ** 20, 2 ** 70,
), ids=("nan", "snan", "inf", "bool", "str", "float", "none",
        "five", "just-under", "two-to-20", "two-to-70"))
def test_the_prover_refuses_a_slack_that_is_not_the_profile_slack(name, slack) -> None:
    """A large slack used to build a Gaussian table without end; see `bounded`."""
    with pytest.raises(TransactionProofError) as caught:
        bounded(20, lambda: prove_transaction(**dict(BASE, **{name: slack})))
    assert str(caught.value) == (
        "phi2 and phi3 must equal the slack of the protocol 5 parameter set")


@pytest.mark.parametrize("amounts", (None, 7), ids=("none", "int"))
def test_the_prover_refuses_amounts_that_are_not_a_sequence(amounts) -> None:
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, amounts=amounts))
    assert str(caught.value) == "amounts must be a sequence of signed amounts"


@pytest.mark.parametrize("value", (True, "10", None, 10.0),
                         ids=("bool", "str", "none", "float"))
def test_the_prover_refuses_an_amount_whose_value_is_not_an_integer(value) -> None:
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, amounts=(SignedAmount(value, 1), *AMOUNTS[1:])))
    assert str(caught.value) == "malformed signed amount: value must be an integer"


@pytest.mark.parametrize("name", ("seed", "statement"))
@pytest.mark.parametrize("hostile", ("text", 5), ids=("str", "int"))
def test_control_a_seed_or_statement_that_is_not_bytes_was_already_refused(
        name, hostile) -> None:
    with pytest.raises(TransactionProofError):
        prove_transaction(**dict(BASE, **{name: hostile}))


def test_control_amounts_from_a_generator_still_prove(proof) -> None:
    again = prove_transaction(**dict(BASE, amounts=(amount for amount in AMOUNTS)))
    assert again.accepted and again.public_proof() == proof


def test_the_prover_refuses_openings_that_are_not_ring_elements() -> None:
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, openings_override=((1,),) * 3))
    assert str(caught.value).startswith("amount decomposition failed: ")


@pytest.mark.parametrize("changed", (dict(B=2.0), dict(phi1=Decimal("1E+999999"))),
                         ids=("float-bound", "overflowing-slack"))
def test_the_prover_names_the_amount_whose_sampling_arithmetic_failed(changed) -> None:
    """An AttributeError and a decimal Overflow from the Protocol 1 sampler."""
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, distribution=replace(DIST, **changed)))
    assert str(caught.value).startswith("Protocol 1 proof for amount 0 failed: ")


def test_the_prover_refuses_an_infinite_dimension_in_the_conservation_half() -> None:
    hostile = unchecked(P5, d=Decimal("Infinity"))
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, p5=hostile))
    assert str(caught.value).startswith("Protocol 5 conservation proof failed: ")


@pytest.mark.parametrize("argument", ("key", "p1_params", "p5", "distribution"))
@pytest.mark.parametrize("hostile", (None, 5), ids=("none", "int"))
def test_the_prover_refuses_a_key_or_parameter_set_of_the_wrong_type(
        argument, hostile) -> None:
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**dict(BASE, **{argument: hostile}))
    assert str(caught.value) == "key, parameter sets and distribution have the wrong type"


def test_control_a_bytearray_seed_or_statement_still_proves(proof) -> None:
    for name in ("seed", "statement"):
        again = prove_transaction(**dict(BASE, **{name: bytearray(BASE[name])}))
        assert again.accepted and again.public_proof() == proof


# ---- a one-bit profile can prove nothing ----------------------------------

def one_bit_amounts():
    return tuple(SignedAmount(value, sign) for value, sign in zip((1, 0, 1), SIGNS))


def test_the_prover_refuses_a_one_bit_width_before_any_attempt() -> None:
    key, p1, p5 = profile(1)
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(
            seed=b"s", statement=b"st", key=key, amounts=one_bit_amounts(), bit_width=1,
            distribution=DIST, p1_params=p1, p5=p5, phi2=PHI, phi3=PHI)
    assert str(caught.value) == "bit width must be at least 2 for the protocol 5 cycle mask"


def test_the_profile_refuses_a_one_bit_width() -> None:
    key, p1, p5 = profile(1)
    with pytest.raises(ValueError) as caught:
        VerifierConfig(key, p1, p5, SIGNS, allow_proof_only=True)
    assert str(caught.value) == "profile bit width must be at least 2"


def test_control_a_two_bit_profile_proves_and_verifies() -> None:
    key, p1, p5 = profile(2)
    assert len(VerifierConfig(key, p1, p5, SIGNS, allow_proof_only=True).profile_id) == 32
    amounts = tuple(SignedAmount(value, sign) for value, sign in zip((1, 2, 3), SIGNS))
    result = prove_transaction(
        seed=b"s", statement=b"st", key=key, amounts=amounts, bit_width=2,
        distribution=DIST, p1_params=p1, p5=p5, phi2=PHI, phi3=PHI)
    assert result.accepted
    assert verify_public_transaction(
        statement=b"st", key=key, proof=result.public_proof(), p1_params=p1, p5=p5).accepted


def test_control_the_all_zero_proof_of_a_two_bit_profile_is_still_accepted() -> None:
    """The trivially true statement: every commitment and response is zero."""
    key, p1, p5 = profile(2)
    zero, rows = RingElement.zero(RING), key.ring_rows
    binary = RingProtocol1Proof((zero,) * rows, (zero,) * rows, (zero,) * rows,
                                ((zero,) * 2,), (zero,), (zero,))
    trivial = PublicTransactionProof(
        2, ((zero,) * rows,) * 3, (binary,) * 3,
        Protocol5Proof((zero,) * rows, (zero,), (zero,)), SIGNS)
    assert verify_public_transaction(
        statement=b"st", key=key, proof=trivial, p1_params=p1, p5=p5).accepted


# ---- VerifierConfig: one spelling per policy ------------------------------

def config(**changed):
    arguments = dict(key=KEY, p1=P1, p5=P5, signs=SIGNS, allow_proof_only=False)
    arguments.update(changed)
    return VerifierConfig(**arguments)


def test_control_the_two_boolean_settings_are_two_profiles() -> None:
    off, on = config(), config(allow_proof_only=True)
    assert off.allow_proof_only is False and on.allow_proof_only is True
    assert off.profile_id != on.profile_id
    assert config().profile_id == off.profile_id


@pytest.mark.parametrize("setting", (0, 1, None, "", "no", "yes", 1.0, b"1"),
                         ids=("zero", "one", "none", "empty", "no", "yes", "float", "bytes"))
def test_the_profile_refuses_a_proof_only_setting_that_is_not_a_bool(setting) -> None:
    """The text "no" is truthy, so it used to switch proof-only admission on."""
    with pytest.raises(ValueError) as caught:
        config(allow_proof_only=setting)
    assert str(caught.value) == "allow_proof_only must be a bool"


def with_bound(name, value):
    if name in ("g_bound", "zg_bound", "zb_bound"):
        return dict(p1=replace(P1, **{name: value}))
    return dict(p5=unchecked(P5, **{name: value}))


BOUNDS = ("g_bound", "zg_bound", "zb_bound", "f_bound", "z_bound")


@pytest.mark.parametrize("name", BOUNDS)
def test_the_profile_refuses_a_bound_spelled_as_float_or_text(name) -> None:
    """Each spelling of one value used to give a profile id of its own.

    The Protocol 5 bounds are set past that class's own constructor checks.
    """
    whole = int(getattr(P1 if name in BOUNDS[:3] else P5, name)) + 1
    for spelling in (float(whole), str(whole), "%d.0" % whole):
        with pytest.raises(ValueError) as caught:
            config(**with_bound(name, spelling))
        assert str(caught.value) == "profile bounds must be Decimal or int"


@pytest.mark.parametrize("name", BOUNDS)
def test_control_a_bound_as_decimal_or_integer_is_one_profile(name) -> None:
    whole = int(getattr(P1 if name in BOUNDS[:3] else P5, name)) + 1
    as_decimal = config(**with_bound(name, Decimal(whole)))
    assert config(**with_bound(name, whole)).profile_id == as_decimal.profile_id
    assert config(**with_bound(name, Decimal("%d.0" % whole))).profile_id == as_decimal.profile_id
    assert as_decimal.profile_id != config().profile_id


def test_the_profile_refuses_a_boolean_bound() -> None:
    with pytest.raises(ValueError) as caught:
        config(p1=replace(P1, g_bound=True))
    assert str(caught.value) == "profile bounds must be Decimal or int"


@pytest.mark.parametrize("argument", ("key", "p1", "p5"))
@pytest.mark.parametrize("hostile", (None, 7), ids=("none", "int"))
def test_the_profile_refuses_a_key_or_parameter_set_of_the_wrong_type(
        argument, hostile) -> None:
    with pytest.raises(ValueError) as caught:
        config(**{argument: hostile})
    assert str(caught.value) == "profile key and parameter sets have the wrong type"


# --------------------------------------------------------------------------
# encode_transaction: it must write only what decode_transaction reads back
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def transfer():
    """A profile and a transaction with notes that survives a round trip."""
    from pqct.authorization import PUBLIC_KEY_SIZE, SIGNATURE_SIZE, Note
    from pqct.public_transaction import (
        decode_transaction, note_commitment, transaction_statement)
    from tests.test_experimental_node import NodeTestBase

    class Base(NodeTestBase):
        def runTest(self):
            pass

    base = Base()
    base.setUp()
    config = base.config
    tx = decode_transaction(base.payload(*base.build_tx(nonce=1)), config)
    made_by = transaction_statement(config, tx.envelope)
    spent = tuple(bytes([i + 1]) * 32 for i in range(len(config.input_positions)))
    notes = tuple(
        Note(note_commitment(config, tx.proof.bit_commitments[position]),
             bytes(PUBLIC_KEY_SIZE), made_by, index)
        for index, position in enumerate(config.output_positions))
    return config, replace(
        tx, proof_only=False, spent_note_ids=spent, created_notes=notes,
        signatures=(bytes(SIGNATURE_SIZE),) * len(spent))


def encoded(transfer, **changed):
    from pqct.public_transaction import encode_transaction
    config, tx = transfer
    return encode_transaction(replace(tx, **changed), config)


def refused(transfer, message, **changed):
    from pqct.wire_codec import CodecError
    with pytest.raises(CodecError, match=message):
        encoded(transfer, **changed)


def test_control_an_encoded_transfer_decodes_to_itself(transfer):
    from pqct.public_transaction import decode_transaction
    config, tx = transfer
    assert decode_transaction(encoded(transfer), config) == tx


def test_control_lists_of_notes_ids_and_signatures_encode_as_tuples_do(transfer):
    _, tx = transfer
    assert encoded(
        transfer, spent_note_ids=list(tx.spent_note_ids),
        created_notes=list(tx.created_notes), signatures=list(tx.signatures),
    ) == encoded(transfer)


@pytest.mark.parametrize("cut", [lambda c: c[:-1], lambda c: c + b"z", lambda c: b"z"])
def test_the_encoder_refuses_a_note_commitment_of_another_size(transfer, cut):
    first, *rest = transfer[1].created_notes
    refused(transfer, "output commitment size differs from profile",
            created_notes=(replace(first, commitment=cut(first.commitment)), *rest))


@pytest.mark.parametrize("envelope", ["x", b"x", None, 5])
def test_the_encoder_refuses_an_envelope_of_the_wrong_type(transfer, envelope):
    refused(transfer, "only a transaction envelope", envelope=envelope)


@pytest.mark.parametrize("field", ["spent_note_ids", "created_notes", "signatures"])
@pytest.mark.parametrize("value", [None, 5])
def test_the_encoder_refuses_a_part_that_is_not_a_sequence(transfer, field, value):
    refused(transfer, "parts have the wrong type", **{field: value})


@pytest.mark.parametrize("field,value", [
    ("bit_commitments", None), ("binary_proofs", 5), ("signs", None),
    ("bit_width", None)])
def test_the_encoder_refuses_a_proof_part_of_the_wrong_type(transfer, field, value):
    refused(transfer, "wrong type", proof=replace(transfer[1].proof, **{field: value}))


def test_the_encoder_refuses_signs_that_only_compare_equal(transfer):
    config, tx = transfer
    for spelling in (float, lambda s: True if s == 1 else s):
        signs = tuple(spelling(s) for s in config.signs)
        assert signs == config.signs
        refused(transfer, "wrong type", proof=replace(tx.proof, signs=signs))


def test_the_encoder_refuses_a_note_that_is_not_a_note(transfer):
    _, tx = transfer
    for stranger in (None, 5, "note"):
        refused(transfer, "output note has the wrong type",
                created_notes=(stranger,) * len(tx.created_notes))


@pytest.mark.parametrize("field,value", [
    ("commitment", None), ("owner", None), ("created_by", "x"), ("index", 0.0)])
def test_the_encoder_refuses_a_note_field_of_the_wrong_type(transfer, field, value):
    first, *rest = transfer[1].created_notes
    refused(transfer, "output note has the wrong type",
            created_notes=(unchecked(first, **{field: value}), *rest))


def test_the_encoder_refuses_proof_vectors_without_ring_elements(transfer):
    proof = transfer[1].proof
    count = len(proof.conservation.response_z)
    refused(transfer, "pinned shape", proof=replace(
        proof, conservation=replace(proof.conservation, response_z=(1,) * count)))
    refused(transfer, "one binary proof", proof=first_binary(proof, responses_g=None))


def test_a_note_commitment_refuses_a_row_without_ring_elements(transfer):
    from pqct.public_transaction import note_commitment
    from pqct.wire_codec import CodecError
    config, _ = transfer
    for row in (None, 5, (1,) * config.key.ring_rows, (None,) * config.key.ring_rows):
        with pytest.raises(CodecError, match="note commitment does not match profile"):
            note_commitment(config, row)


class SubBytes(bytes):
    """Bytes that are not plain bytes."""


class SubInt(int):
    """An integer that is not a plain one."""


@pytest.mark.parametrize("field,value", [
    ("chain_id", b""), ("chain_id", b"x" * 65), ("prev_state_root", bytes(31)),
    ("nonce", -1), ("expiry_height", 2 ** 64)])
def test_the_encoder_refuses_an_envelope_value_altered_after_it_was_built(
        transfer, field, value):
    envelope = unchecked(transfer[1].envelope, **{field: value})
    refused(transfer, "transaction envelope is not canonical", envelope=envelope)


@pytest.mark.parametrize("field", ["chain_id", "prev_state_root", "nonce", "expiry_height"])
def test_the_encoder_refuses_an_envelope_field_of_another_type(transfer, field):
    honest = getattr(transfer[1].envelope, field)
    others = ((SubInt(honest), float(honest), None) if type(honest) is int
              else (SubBytes(honest), bytearray(honest), "text", None))
    for value in others:
        refused(transfer, "profile id or envelope field has the wrong type",
                envelope=unchecked(transfer[1].envelope, **{field: value}))


@pytest.mark.parametrize("spelling", [SubBytes, bytearray])
def test_the_encoder_refuses_a_profile_id_that_only_compares_equal(transfer, spelling):
    honest = transfer[1].profile_id
    assert spelling(honest) == honest
    refused(transfer, "profile id or envelope field has the wrong type",
            profile_id=spelling(honest))


def altered_rings(element):
    """The element with a ring that only equals its own, or is another one."""
    for field in ("n", "q", "k"):
        honest = getattr(element.params, field)
        for value in (float(honest), Decimal(honest), SubInt(honest), Decimal("sNaN"), None):
            yield unchecked(element, params=unchecked(element.params, **{field: value}))
    for field, value in (("n", 16), ("q", 17), ("k", element.params.k + 1)):
        yield unchecked(element, params=unchecked(element.params, **{field: value}))
    yield unchecked(element, params=None)


def each_position(elements):
    """Every index of a vector, which has to be longer than one to say more."""
    assert len(elements) > 1
    return range(len(elements))


def put(elements, index, value):
    return (*elements[:index], value, *elements[index + 1:])


def test_the_encoder_refuses_a_ring_altered_after_it_was_built(transfer):
    proof = transfer[1].proof
    tail = proof.conservation.response_tail
    for index in each_position(tail):
        for altered in altered_rings(tail[index]):
            refused(transfer, "proof vector does not match pinned shape", proof=replace(
                proof, conservation=replace(
                    proof.conservation, response_tail=put(tail, index, altered))))


def test_a_note_commitment_refuses_a_ring_altered_after_it_was_built(transfer):
    from pqct.public_transaction import note_commitment
    from pqct.wire_codec import CodecError
    config, tx = transfer
    first, *rest = tx.proof.bit_commitments[0]
    for altered in (*altered_rings(first), relabelled(first)):
        with pytest.raises(CodecError, match="note commitment does not match profile"):
            note_commitment(config, (altered, *rest))


def altered_coefficients(element):
    first, *rest = element.coeffs
    for coeffs in ((first + 0.9, *rest), (True, *rest), (str(first), *rest), (None, *rest),
                   (-1, *rest), (element.params.q, *rest), tuple(rest), None,
                   (SubInt(first), *rest), (*element.coeffs[:-1], 1.9),
                   list(element.coeffs)):
        yield unchecked(element, coeffs=coeffs)


def test_the_encoder_refuses_a_ring_element_altered_after_it_was_built(transfer):
    proof = transfer[1].proof
    tail = proof.conservation.response_tail
    for index in each_position(tail):
        for altered in altered_coefficients(tail[index]):
            refused(transfer, "ring element is not canonical", proof=replace(
                proof, conservation=replace(
                    proof.conservation, response_tail=put(tail, index, altered))))


def test_a_note_commitment_refuses_a_ring_element_altered_after_it_was_built(transfer):
    from pqct.public_transaction import note_commitment
    from pqct.wire_codec import CodecError
    config, tx = transfer
    first, *rest = tx.proof.bit_commitments[0]
    for altered in altered_coefficients(first):
        with pytest.raises(CodecError, match="ring element is not canonical"):
            note_commitment(config, (altered, *rest))


def relabelled(value):
    """The same value under a subclass of its own type."""
    kind = type(value)
    copied = copy.copy(value)
    object.__setattr__(copied, "__class__", type("Sub" + kind.__name__, (kind,), {}))
    return copied


def test_the_encoder_refuses_subclasses_of_the_types_it_writes(transfer):
    _, tx = transfer
    refused(transfer, "only a transaction envelope", envelope=relabelled(tx.envelope))
    note, *notes = tx.created_notes
    refused(transfer, "output note has the wrong type",
            created_notes=(relabelled(note), *notes))
    for changed in (dict(owner=SubBytes(note.owner)), dict(index=SubInt(note.index))):
        refused(transfer, "output note has the wrong type",
                created_notes=(unchecked(note, **changed), *notes))
    refused(transfer, "input note ID must be 32 bytes", spent_note_ids=tuple(
        SubBytes(note_id) for note_id in tx.spent_note_ids))
    refused(transfer, "invalid signature encoding length", signatures=tuple(
        SubBytes(signature) for signature in tx.signatures))
    first, *rest = tx.proof.conservation.response_z
    refused(transfer, "pinned shape", proof=replace(tx.proof, conservation=replace(
        tx.proof.conservation, response_z=(relabelled(first), *rest))))


@pytest.mark.parametrize("field", ["spent_note_ids", "created_notes", "signatures"])
@pytest.mark.parametrize("container", [dict.fromkeys, set, iter])
def test_the_encoder_refuses_parts_in_a_container_without_an_order(transfer, field, container):
    refused(transfer, "parts have the wrong type",
            **{field: container(getattr(transfer[1], field))})


@pytest.mark.parametrize("signatures", [None, {}, set()])
def test_the_unsigned_payload_refuses_signatures_that_are_not_a_sequence(transfer, signatures):
    from pqct.wire_codec import CodecError
    config, tx = transfer
    with pytest.raises(CodecError, match="parts have the wrong type"):
        replace(tx, signatures=signatures).authorization_payload(config)


@pytest.mark.parametrize("container", [list, iter, lambda vector: None])
def test_the_encoder_refuses_a_proof_vector_that_is_not_a_tuple(transfer, container):
    proof = transfer[1].proof
    refused(transfer, "pinned shape", proof=replace(proof, conservation=replace(
        proof.conservation, response_z=container(proof.conservation.response_z))))


# ---- a profile whose signs can wrap modulo q ------------------------------

def small_ring(pairs):
    """Profile parts over a modulus of 17, which carries at most 8 amounts."""
    ring = ToyParameters(n=8, q=17, k=1)
    signs = (1,) * pairs + (-1,) * pairs
    return signs, dict(
        key=generate_hmc_key(b"hostile-tx|small", ring, 1, K), p5=protocol5_params_for_lambdas(
            signs, p=2, w=4, k=K, B=1, m=1, d=8, phi2=PHI, phi3=PHI))


def test_the_profile_refuses_signs_that_can_wrap():
    signs, parts = small_ring(5)
    with pytest.raises(ValueError, match="profile lambda vector can wrap modulo q"):
        VerifierConfig(p1=P1, signs=signs, **parts)


def test_control_the_profile_takes_signs_exactly_at_the_limit():
    signs, parts = small_ring(4)
    assert VerifierConfig(p1=P1, signs=signs, **parts).signs == signs


def test_the_transaction_prover_refuses_signs_that_can_wrap_before_any_attempt():
    signs, parts = small_ring(5)
    with pytest.raises(TransactionProofError, match="^lambda vector can wrap modulo q$"):
        prove_transaction(**{**BASE, **parts, "amounts": tuple(
            SignedAmount(1, sign) for sign in signs)})


def test_control_the_transaction_prover_reads_signs_exactly_at_the_limit():
    """8 amounts at q = 17 pass the limit; whether an attempt succeeds is luck."""
    signs, parts = small_ring(4)
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**{**BASE, **parts, "p1_max_attempts": 1, "p5_max_attempts": 1,
                             "amounts": tuple(SignedAmount(1, sign) for sign in signs)})
    assert "wrap" not in str(caught.value)


def test_the_transaction_prover_names_an_integer_subclass_at_once():
    with pytest.raises(TransactionProofError, match="^bit width must be an integer$"):
        prove_transaction(**{**BASE, "bit_width": SubInt(K)})
    with pytest.raises(TransactionProofError, match="^phi2 and phi3 must equal the slack"):
        prove_transaction(**{**BASE, "phi2": SubInt(4)})

# ---- the ring modulus must be prime -----------------------------------------

COMPOSITE = ToyParameters(n=8, q=12321, k=1)  # 111 ** 2: 3 is a zero divisor
COMPOSITE_KEY = generate_hmc_key(b"hostile-tx|composite", COMPOSITE, 1, K)


def test_prove_transaction_refuses_a_composite_modulus() -> None:
    with pytest.raises(TransactionProofError) as caught:
        prove_transaction(**{**BASE, "key": COMPOSITE_KEY})
    assert str(caught.value) == "ring modulus q must be prime"


def test_the_profile_refuses_a_composite_modulus() -> None:
    with pytest.raises(ValueError) as caught:
        config(key=COMPOSITE_KEY)
    assert str(caught.value) == "profile ring modulus must be prime"


# ---- a masking width the sampler cannot build ---------------------------------

WIDE = Decimal(10 ** 9)


def test_prove_transaction_refuses_a_wide_phi_before_any_binary_proof(monkeypatch) -> None:
    """The conservation half used to build its table after every binary proof,
    and the table never finished. The refusal now comes first.

    Protocol 5's own prover refuses the same width, with the same message once
    wrapped, so only a binary prover that must not run tells the two apart.
    """
    import pqct.transaction_proof as transaction_proof

    def must_not_run(*_args, **_kwargs):
        pytest.fail("a binary proof was started before the width was refused")

    monkeypatch.setattr(transaction_proof, "prove_protocol1_ring_sampled", must_not_run)
    wide = protocol5_params_for_lambdas(
        SIGNS, p=2, w=4, k=K, B=1, m=1, d=8, phi2=WIDE, phi3=WIDE)
    with pytest.raises(TransactionProofError) as caught:
        bounded(5, lambda: prove_transaction(**{**BASE, "p5": wide, "phi2": WIDE, "phi3": WIDE}))
    message = str(caught.value)
    assert message.startswith("Protocol 5 conservation proof failed: ")
    assert "needs a masking tail of" in message


# ---- a bound too large for the profile id ------------------------------------

@pytest.mark.parametrize("value", ("1E+999999999999999999", "1E+200", "1E-200"))
@pytest.mark.parametrize("name", ("f_bound", "z_bound"))
def test_the_profile_refuses_a_bound_outside_its_printable_range(name, value) -> None:
    """The profile id of 1E+999999999999999999 raised decimal.Overflow, and so
    did decode_transaction, which builds the profile."""
    with pytest.raises(ValueError) as caught:
        config(**with_bound(name, Decimal(value))).profile_id
    assert str(caught.value) == "profile bounds must lie between 10**-100 and 10**100"


@pytest.mark.parametrize("name, value", (
    ("phi2", Decimal("1E+999999999999999999")), ("phi3", Decimal("1E+999999999999999999")),
    ("phi2", Decimal("1E-200")), ("p", 10 ** 5000),
), ids=("phi2-huge", "phi3-huge", "phi2-tiny", "p-long"))
def test_the_profile_refuses_any_printed_field_outside_that_range(name, value) -> None:
    """Not only the bounds: the profile id prints every field of both sets."""
    with pytest.raises(ValueError) as caught:
        config(p5=unchecked(P5, **{name: value})).profile_id
    assert str(caught.value) == (
        f"profile parameter {name} must lie between 10**-100 and 10**100")


def test_the_profile_refuses_a_binary_field_too_long_to_print() -> None:
    """challenge_weight passes its own constructor at any size."""
    with pytest.raises(ValueError) as caught:
        config(p1=unchecked(P1, challenge_weight=10 ** 5000)).profile_id
    assert str(caught.value) == (
        "profile parameter challenge_weight must lie between 10**-100 and 10**100")


# ---- RingProtocol1Parameters.max_vectors --------------------------------------

@pytest.mark.parametrize("value", (1.5, "2", None, True, 2.0),
                         ids=("half", "text", "none", "bool", "float"))
def test_binary_parameters_refuse_a_max_vectors_that_is_not_an_integer(value) -> None:
    """1.5 passed the range check; "2" and None left as TypeError."""
    with pytest.raises(RingProtocol1Error) as caught:
        replace(P1, max_vectors=value)
    assert str(caught.value) == "max_vectors must be an integer"


def test_control_max_vectors_one_and_two_are_still_accepted() -> None:
    assert replace(P1, max_vectors=1).max_vectors == 1
    assert replace(P1, max_vectors=2).max_vectors == 2
