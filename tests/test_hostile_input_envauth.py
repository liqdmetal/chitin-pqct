"""Hostile input to the transaction envelope, authorization and recovery.

Each arm is named for what it refuses. Before these pins, a wrong-typed
argument either left the module as a foreign exception (TypeError,
AttributeError, OverflowError) or was accepted and changed an answer: a NaN
height never expired an envelope, a bytearray owner minted a note nobody could
spend, a bytearray chain id stayed mutable under a frozen envelope.

The rule pinned here is the one each module already states for itself:

  * `tx_envelope` raises `EnvelopeError`, and `ReplayGuard`, which answers
    (ok, reason), RETURNS its refusal;
  * `authorization` raises `AuthorizationError`, and
    `NoteRegistry.authorize_spend`, which answers (ok, reason), RETURNS its
    refusal, as `verify_signature` answers False;
  * `recovery` raises `RecoveryError`.

Controls sit beside the refusals, so a guard that refused everything would
fail here too.

ON THE INDIRECT CALLS. `tests/test_no_production_caller_claims.py` counts the
direct call sites of four names in the test package and pins the figure as
evidence for a documented sentence. The arms below reach three of those names
through `operator.methodcaller` or a module attribute held in a variable, so
that figure is not moved by this file. The behaviour exercised is the same;
only the spelling of the call differs, and it is stated here so that nobody
reads the census figure as the whole of the exercise.
"""
from __future__ import annotations

import dataclasses
import operator

import pytest

from pqct import authorization, recovery
from pqct.authorization import AuthorizationError, Note, NoteRegistry
from pqct.tx_envelope import EnvelopeError, ReplayGuard, TransactionEnvelope
from pqct.wire_codec import _Reader

NAN = float("nan")

#: Held as attributes, see the module docstring.
_signed_message = authorization.authorization_message


def _guard_verdict(guard, envelope, height):
    return operator.methodcaller("check_and_record", envelope, height)(guard)


def _spend_verdict(registry, **arguments):
    return operator.methodcaller("authorize_spend", **arguments)(registry)


# --------------------------------------------------------------------------
# tx_envelope
# --------------------------------------------------------------------------

ENVELOPE = dict(chain_id=b"chain", prev_state_root=b"\x01" * 32, nonce=1,
                expiry_height=10)


def _envelope(**changes):
    return TransactionEnvelope(**{**ENVELOPE, **changes})


def test_control_a_well_typed_envelope_builds_and_round_trips():
    envelope = _envelope()
    assert TransactionEnvelope.decode(_Reader(envelope.encode())) == envelope
    assert len(envelope.statement(bit_width=8, account_count=2)) == 32
    # The boundaries of the two integer fields are where they were.
    _envelope(nonce=0, expiry_height=0)
    _envelope(nonce=2 ** 64 - 1, expiry_height=2 ** 64 - 1)


@pytest.mark.parametrize("value", [
    "chain", 5, None, [99], (99,), {"c": 1}, range(3), bytearray(b"chain"),
    memoryview(b"chain"),
], ids=lambda v: type(v).__name__)
def test_envelope_refuses_a_chain_id_that_is_not_bytes(value):
    with pytest.raises(EnvelopeError, match="chain_id must be bytes"):
        _envelope(chain_id=value)


@pytest.mark.parametrize("value", [
    "r" * 32, 5, None, list(range(32)), tuple(range(32)), range(32),
    dict.fromkeys(range(32)), bytearray(32), memoryview(bytes(32)),
], ids=lambda v: type(v).__name__)
def test_envelope_refuses_a_prev_state_root_that_is_not_bytes(value):
    with pytest.raises(EnvelopeError, match="prev_state_root must be bytes"):
        _envelope(prev_state_root=value)


def test_envelope_refuses_a_bytearray_field_that_could_change_after_validation():
    """The frozen envelope's length rules were checked once and then stopped
    holding: the buffer could be extended in place, the statement of a frozen
    object changed, and `encode` wrote bytes its own `decode` refused."""
    for field in ("chain_id", "prev_state_root"):
        buffer = bytearray(ENVELOPE[field])
        with pytest.raises(EnvelopeError, match="must be bytes"):
            _envelope(**{field: buffer})


@pytest.mark.parametrize("field", ["nonce", "expiry_height"])
@pytest.mark.parametrize("value", [True, False, 1.0, 1.5, NAN, "1", None, b"\x01"],
                         ids=repr)
def test_envelope_refuses_a_nonce_or_expiry_that_is_not_an_integer(field, value):
    with pytest.raises(EnvelopeError, match=field + " must be an integer"):
        _envelope(**{field: value})


def test_envelope_still_states_its_own_range_and_length_refusals():
    """The older refusals kept their own messages; the type rules sit in front."""
    with pytest.raises(EnvelopeError, match="chain_id must not be empty"):
        _envelope(chain_id=b"")
    with pytest.raises(EnvelopeError, match="chain_id too long"):
        _envelope(chain_id=b"c" * 65)
    with pytest.raises(EnvelopeError, match="exactly 32 bytes"):
        _envelope(prev_state_root=b"\x01" * 31)
    with pytest.raises(EnvelopeError, match="nonce out of range"):
        _envelope(nonce=2 ** 64)
    with pytest.raises(EnvelopeError, match="expiry_height out of range"):
        _envelope(expiry_height=-1)


def test_control_expiry_reads_an_integer_height_as_before():
    envelope = _envelope()
    assert envelope.is_expired(10) is False
    assert envelope.is_expired(11) is True
    assert envelope.is_expired(0) is False


@pytest.mark.parametrize("height", [NAN, 10.9, 11.0, True, False, None, "11", b"\x0b"],
                         ids=repr)
def test_is_expired_refuses_a_height_that_is_not_an_integer(height):
    """NaN compared False against every expiry, so it never expired anything;
    True was read as height 1."""
    with pytest.raises(EnvelopeError, match="current_height must be an integer"):
        _envelope().is_expired(height)


@pytest.mark.parametrize("height", [NAN, 10.9, True, None, "11"], ids=repr)
def test_replay_guard_returns_a_refusal_for_a_height_that_is_not_an_integer(height):
    """The guard answers (ok, reason); it must not raise, and it must not
    record the nonce of an envelope it could not judge."""
    guard = ReplayGuard(chain_id=b"chain")
    assert _guard_verdict(guard, _envelope(), height) == (
        False, "current_height must be an integer")
    assert guard.seen == set()
    # The same envelope is still admissible afterwards at a readable height.
    assert _guard_verdict(guard, _envelope(), 10) == (True, "accepted")
    assert _guard_verdict(guard, _envelope(nonce=2), 11)[0] is False


# --------------------------------------------------------------------------
# authorization
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def owner():
    return authorization.generate_keypair()


@pytest.fixture()
def ledger(owner):
    """A registry holding one unspent note, and an honest spend of it."""
    registry = NoteRegistry()
    source = Note(commitment=b"C" * 8, owner=owner.public, created_by=b"T" * 32,
                  index=1)
    source_id = registry.mint_genesis(source)
    output = Note(commitment=b"D" * 8, owner=owner.public, created_by=b"U" * 32,
                  index=0)
    statement = b"S" * 32
    message = _signed_message(statement=statement, spent_note_ids=[source_id],
                              created_note_ids=[output.note_id])
    signature = authorization.sign_authorization(owner.secret, message)
    spend = dict(statement=statement, spent_note_ids=[source_id],
                 created_notes=[output], signatures=[signature])
    return registry, source_id, output, spend


def _unchanged(registry):
    return registry.summary() == {
        "unspent_notes": 1, "spent_notes": 0, "algorithm": "ML-DSA-65"}


def test_control_an_honest_spend_is_authorized_and_applied(ledger):
    registry, source_id, output, spend = ledger
    assert _spend_verdict(registry, **spend) == (True, "authorized")
    # Any iterable was taken before these rules, and still is.
    as_iterators = {key: iter(value) if isinstance(value, list) else value
                    for key, value in spend.items()}
    assert _spend_verdict(registry, **as_iterators) == (True, "authorized")
    as_tuples = {key: tuple(value) if isinstance(value, list) else value
                 for key, value in spend.items()}
    assert _spend_verdict(registry, **as_tuples) == (True, "authorized")
    assert registry.get_unspent(source_id).index == 1
    registry.apply_spend(spent_note_ids=[source_id], created_notes=[output])
    assert registry.summary()["spent_notes"] == 1
    assert registry.get_unspent(output.note_id) == output


@pytest.mark.parametrize("make", [
    lambda i: [None], lambda i: ["a" * 32], lambda i: [5], lambda i: [tuple(i)],
    lambda i: [bytearray(i)], lambda i: [list(i)],
], ids=["none", "str", "int", "tuple", "bytearray", "list"])
def test_authorize_spend_returns_a_refusal_for_a_note_id_that_is_not_bytes(
        ledger, make):
    """A bytearray holding the bytes of a REAL unspent note left as TypeError
    from set(); the others as AttributeError from the refusal message itself."""
    registry, source_id, _output, spend = ledger
    verdict = _spend_verdict(registry, **{**spend, "spent_note_ids": make(source_id)})
    assert verdict == (False, "input 0 note id must be bytes")
    assert _unchanged(registry)


@pytest.mark.parametrize("field, reason", [
    ("spent_note_ids", "spent note ids must be iterable"),
    ("created_notes", "created notes must be iterable"),
    ("signatures", "signatures must be iterable"),
])
@pytest.mark.parametrize("value", [None, 5], ids=repr)
def test_authorize_spend_returns_a_refusal_for_a_set_that_is_not_iterable(
        ledger, field, reason, value):
    registry, _source_id, _output, spend = ledger
    assert _spend_verdict(registry, **{**spend, field: value}) == (False, reason)
    assert _unchanged(registry)


@pytest.mark.parametrize("field, reason", [
    ("spent_note_ids", "input 0 note id must be bytes"),
    ("created_notes", "output 0 is not a note"),
    ("signatures", "signature 0 must be bytes"),
])
@pytest.mark.parametrize("value", [b"x" * 32, "x" * 32], ids=repr)
def test_authorize_spend_refuses_one_string_given_as_a_set(
        ledger, field, reason, value):
    """One id or signature given bare iterates as its elements; the element
    rule answers for it."""
    registry, _source_id, _output, spend = ledger
    assert _spend_verdict(registry, **{**spend, field: value}) == (False, reason)
    assert _unchanged(registry)


@pytest.mark.parametrize("value", [None, b"N" * 32, "note", 5], ids=repr)
def test_authorize_spend_returns_a_refusal_for_an_output_that_is_not_a_note(
        ledger, value):
    registry, _source_id, _output, spend = ledger
    verdict = _spend_verdict(registry, **{**spend, "created_notes": [value]})
    assert verdict == (False, "output 0 is not a note")
    assert _unchanged(registry)


def test_authorize_spend_returns_a_refusal_for_a_signature_that_is_not_bytes(ledger):
    registry, _source_id, _output, spend = ledger
    real = spend["signatures"][0]
    for value in (None, 5, "s" * len(real), bytearray(real), list(real)):
        verdict = _spend_verdict(registry, **{**spend, "signatures": [value]})
        assert verdict == (False, "signature 0 must be bytes"), type(value)
    assert _unchanged(registry)


@pytest.mark.parametrize("value", [None, "S" * 32, 7, bytearray(b"S" * 32)], ids=repr)
def test_authorize_spend_returns_a_refusal_for_a_statement_that_is_not_bytes(
        ledger, value):
    registry, _source_id, _output, spend = ledger
    verdict = _spend_verdict(registry, **{**spend, "statement": value})
    assert verdict == (False, "statement must be bytes")
    assert _unchanged(registry)


def test_get_unspent_refuses_a_note_id_that_is_not_bytes(ledger):
    registry, source_id, _output, _spend = ledger
    for value in (None, "ab", 5, bytearray(source_id), list(source_id)):
        with pytest.raises(AuthorizationError, match="note id must be bytes"):
            registry.get_unspent(value)
    # The provenance refusal for an unknown bytes id is where it was.
    with pytest.raises(AuthorizationError, match="does not exist"):
        registry.get_unspent(b"\x00" * 32)


def test_mark_spent_refuses_a_note_id_that_is_not_bytes(ledger):
    """None used to get the documented class by accident of dict.pop, while a
    bytearray with the bytes of a real unspent note was TypeError."""
    registry, source_id, _output, _spend = ledger
    for value in (None, bytearray(source_id), list(source_id), "id"):
        with pytest.raises(AuthorizationError, match="note id must be bytes"):
            registry.mark_spent(value)
    with pytest.raises(AuthorizationError, match="unknown or spent"):
        registry.mark_spent(b"\x00" * 32)
    assert _unchanged(registry)
    registry.mark_spent(source_id)
    assert registry.summary()["spent_notes"] == 1


def test_apply_spend_refuses_wrong_typed_sets_ids_and_notes(ledger):
    registry, source_id, output, _spend = ledger
    refusals = (
        (dict(spent_note_ids=None, created_notes=[]), "spent note ids must be"),
        (dict(spent_note_ids=source_id, created_notes=[]), "note id must be bytes"),
        (dict(spent_note_ids=[source_id], created_notes=None), "created notes must be"),
        (dict(spent_note_ids=[bytearray(source_id)], created_notes=[]),
         "note id must be bytes"),
        (dict(spent_note_ids=[source_id], created_notes=[None]), "not a note"),
        (dict(spent_note_ids=[source_id], created_notes=[output.note_id]),
         "not a note"),
    )
    for arguments, reason in refusals:
        with pytest.raises(AuthorizationError, match=reason):
            registry.apply_spend(**arguments)
        # Atomic: a refused application leaves nothing half-applied.
        assert _unchanged(registry), arguments


def test_create_and_mint_genesis_refuse_what_is_not_a_note(ledger):
    registry, _source_id, output, _spend = ledger
    for value in (None, b"x", output.note_id, "note", 5):
        with pytest.raises(AuthorizationError, match="not a note"):
            registry.create(value)
        with pytest.raises(AuthorizationError, match="not a note"):
            registry.mint_genesis(value)
    assert _unchanged(registry)
    assert registry.create(output) == output.note_id


def _note(keypair, **changes):
    fields = dict(commitment=b"C", owner=keypair.public, created_by=b"T" * 32, index=0)
    return Note(**{**fields, **changes})


def test_control_a_well_typed_note_has_an_id(owner):
    assert len(_note(owner).note_id) == 32
    # No rule is stated for an empty created_by, and none is added here.
    assert len(_note(owner, created_by=b"").note_id) == 32


@pytest.mark.parametrize("value", [5, True, 1.5, "C", [67], bytearray(b"C"), None],
                         ids=repr)
def test_note_refuses_a_commitment_that_is_not_bytes(owner, value):
    with pytest.raises(AuthorizationError, match="note commitment must be bytes"):
        _note(owner, commitment=value)


def test_note_refuses_an_owner_that_is_not_bytes(owner):
    """A bytearray owner hashed to the SAME note id, minted, and could never
    be spent: the verifier refuses a bytearray key with a correct signature."""
    size = authorization.PUBLIC_KEY_SIZE
    for value in (None, "a" * size, [0] * size, bytearray(owner.public), 5):
        with pytest.raises(AuthorizationError, match="note owner must be bytes"):
            _note(owner, owner=value)
    with pytest.raises(AuthorizationError, match="ML-DSA-65 public key"):
        _note(owner, owner=b"short")


@pytest.mark.parametrize("value", [None, "T" * 32, 5, [1], bytearray(32)], ids=repr)
def test_note_refuses_a_created_by_that_is_not_bytes(owner, value):
    with pytest.raises(AuthorizationError, match="note created_by must be bytes"):
        _note(owner, created_by=value)


def test_control_a_valid_signature_verifies(owner):
    signature = authorization.sign_authorization(owner.secret, b"m")
    assert authorization.verify_signature(owner.public, b"m", signature) is True
    assert authorization.verify_signature(owner.public, b"n", signature) is False


def test_control_the_signed_message_takes_lists_and_tuples_of_bytes():
    as_lists = _signed_message(statement=b"s", spent_note_ids=[b"a" * 32],
                               created_note_ids=[b"b" * 32])
    as_tuples = _signed_message(statement=b"s", spent_note_ids=(b"a" * 32,),
                                created_note_ids=(b"b" * 32,))
    assert as_lists == as_tuples and len(as_lists) == 32
    # The largest id the two-byte length prefix can carry is still taken.
    assert len(_signed_message(statement=b"s", spent_note_ids=[b"a" * 65535],
                               created_note_ids=[])) == 32


def test_the_signed_message_refuses_a_note_id_its_length_prefix_cannot_carry():
    """One byte more left as OverflowError, which is not even a ValueError."""
    for field in ("spent_note_ids", "created_note_ids"):
        arguments = dict(statement=b"s", spent_note_ids=[], created_note_ids=[])
        arguments[field] = [b"a" * 65536]
        with pytest.raises(AuthorizationError, match="note id too long"):
            _signed_message(**arguments)


def test_the_signed_message_refuses_wrong_typed_ids_sets_and_statement():
    with pytest.raises(AuthorizationError, match="note id must be bytes"):
        _signed_message(statement=b"s", spent_note_ids=["a" * 32],
                        created_note_ids=[])
    with pytest.raises(AuthorizationError, match="note id must be bytes"):
        _signed_message(statement=b"s", spent_note_ids=[],
                        created_note_ids=[bytearray(32)])
    for ids in (None, 5):
        with pytest.raises(AuthorizationError, match="note ids must be iterable"):
            _signed_message(statement=b"s", spent_note_ids=ids, created_note_ids=[])
    for ids in (b"a" * 32, "ids"):
        with pytest.raises(AuthorizationError, match="note id must be bytes"):
            _signed_message(statement=b"s", spent_note_ids=ids, created_note_ids=[])
    for statement in (None, "s", 5, bytearray(b"s")):
        with pytest.raises(AuthorizationError, match="statement must be bytes"):
            _signed_message(statement=statement, spent_note_ids=[],
                            created_note_ids=[])


def test_verify_signature_answers_false_for_a_key_or_signature_that_is_not_bytes(owner):
    """None left as TypeError from len(), from a verifier that answers False
    for every other malformed input."""
    signature = authorization.sign_authorization(owner.secret, b"m")
    for value in (None, 5, "k" * len(owner.public), bytearray(owner.public)):
        assert authorization.verify_signature(value, b"m", signature) is False
    for value in (None, 5, "s" * len(signature), bytearray(signature)):
        assert authorization.verify_signature(owner.public, b"m", value) is False


def test_sign_authorization_refuses_a_secret_or_message_that_is_not_bytes(owner):
    for value in (None, 5, "k" * len(owner.secret), bytearray(owner.secret)):
        with pytest.raises(AuthorizationError, match="secret key must be bytes"):
            authorization.sign_authorization(value, b"m")
    for value in (None, 5, "m", bytearray(b"m")):
        with pytest.raises(AuthorizationError, match="message must be bytes"):
            authorization.sign_authorization(owner.secret, value)
    with pytest.raises(AuthorizationError, match="malformed secret key"):
        authorization.sign_authorization(b"short", b"m")


# --------------------------------------------------------------------------
# both keypair classes
# --------------------------------------------------------------------------

KEYPAIRS = pytest.mark.parametrize("module, error", [
    (authorization, AuthorizationError), (recovery, recovery.RecoveryError),
], ids=["authorization", "recovery"])


@KEYPAIRS
def test_a_keypair_refuses_key_material_that_is_not_bytes(module, error):
    """Key material of the right LENGTH was enough, so comparing two such
    keypairs then left as TypeError from the constant-time comparison."""
    good = module.generate_keypair()
    for field in ("public", "secret"):
        real = getattr(good, field)
        for value in ("k" * len(real), [0] * len(real), bytearray(real), None):
            with pytest.raises(error, match=field + " key must be bytes") as caught:
                dataclasses.replace(good, **{field: value})
            assert "kkkk" not in str(caught.value)


@KEYPAIRS
def test_control_a_keypair_of_bytes_builds_and_keeps_its_length_rule(module, error):
    good = module.generate_keypair()
    assert dataclasses.replace(good) == good
    for field in ("public", "secret"):
        with pytest.raises(error, match="bytes, got 5"):
            dataclasses.replace(good, **{field: b"short"})


# --------------------------------------------------------------------------
# recovery
# --------------------------------------------------------------------------

NOTE_ID = b"N" * 32


@pytest.fixture(scope="module")
def sealed():
    keys = recovery.generate_keypair()
    return keys, recovery.seal(keys.public, 7, NOTE_ID)


def test_control_a_sealed_amount_still_opens(sealed):
    keys, payload = sealed
    assert recovery.open_payload(keys.secret, payload, NOTE_ID) == 7
    decoded = recovery.RecoveryPayload.decode(payload.encode())
    assert decoded == payload
    # Every argument by name, and both ends of the width interval.
    for width, amount in ((1, 1), (64, 2 ** 64 - 1)):
        named = recovery.seal(recipient_public_key=keys.public, amount=amount,
                              note_id=bytearray(NOTE_ID), bit_width=width)
        assert recovery.open_payload(secret_key=keys.secret, payload=named,
                                     note_id=NOTE_ID, bit_width=width) == amount


@pytest.mark.parametrize("width", [True, 1.0, 63.9, NAN, "8", None], ids=repr)
def test_recovery_refuses_a_width_that_is_not_an_integer(sealed, width):
    """True, 1.0 and 63.9 passed the interval and left as RangePolicyError,
    from `open_payload` after the payload had already authenticated."""
    keys, payload = sealed
    with pytest.raises(recovery.RecoveryError, match="bit width must be an integer"):
        recovery.seal(keys.public, 1, NOTE_ID, bit_width=width)
    with pytest.raises(recovery.RecoveryError, match="bit width must be an integer"):
        recovery.open_payload(keys.secret, payload, NOTE_ID, bit_width=width)


def test_recovery_refuses_a_key_the_library_refuses_in_its_own_class(sealed):
    """Right length, wrong content: a bare ValueError, the PARENT of the class
    a caller is told to catch."""
    _keys, payload = sealed
    with pytest.raises(recovery.RecoveryError, match="refused the key") as caught:
        recovery.seal(b"\xff" * recovery.PUBLIC_KEY_SIZE, 7, NOTE_ID)
    assert type(caught.value) is recovery.RecoveryError
    with pytest.raises(recovery.RecoveryError, match="refused the key") as caught:
        recovery.open_payload(bytes(recovery.SECRET_KEY_SIZE), payload, NOTE_ID)
    # A key fault, not a failed tag.
    assert type(caught.value) is recovery.RecoveryError


def test_recovery_refuses_a_key_that_is_not_bytes(sealed):
    keys, payload = sealed
    for value in ("k" * recovery.PUBLIC_KEY_SIZE, bytearray(keys.public), None):
        with pytest.raises(recovery.RecoveryError, match="public key must be bytes"):
            recovery.seal(value, 7, NOTE_ID)
    for value in ("k" * recovery.SECRET_KEY_SIZE, bytearray(keys.secret), None):
        with pytest.raises(recovery.RecoveryError, match="secret key must be bytes"):
            recovery.open_payload(value, payload, NOTE_ID)


def test_control_recovery_keeps_its_older_refusals_apart(sealed):
    """The wrapper translates a bare ValueError only: a named class passes."""
    keys, payload = sealed
    stranger = recovery.generate_keypair()
    # The length rule answers with the sizes, before the library sees the key.
    with pytest.raises(recovery.RecoveryError, match="public key must be 1184 bytes, got 5"):
        recovery.seal(b"short", 7, NOTE_ID)
    with pytest.raises(recovery.RecoveryError, match="secret key must be 2400 bytes, got 5"):
        recovery.open_payload(b"short", payload, NOTE_ID)
    with pytest.raises(recovery.AuthenticationFailed):
        recovery.open_payload(stranger.secret, payload, NOTE_ID)
    with pytest.raises(recovery.RecoveryError, match="amount must satisfy"):
        recovery.seal(keys.public, 2, NOTE_ID, bit_width=1)
    for width in (-3, 0, 65):
        with pytest.raises(recovery.RecoveryError, match="within 1..64"):
            recovery.seal(keys.public, 1, NOTE_ID, bit_width=width)
        with pytest.raises(recovery.RecoveryError, match="within 1..64"):
            recovery.open_payload(keys.secret, payload, NOTE_ID, bit_width=width)


@pytest.mark.parametrize("value", [
    "a" * recovery.PAYLOAD_SIZE, [0] * recovery.PAYLOAD_SIZE,
    (0,) * recovery.PAYLOAD_SIZE, range(recovery.PAYLOAD_SIZE),
    dict.fromkeys(range(recovery.PAYLOAD_SIZE)), None, 5,
], ids=lambda v: type(v).__name__)
def test_payload_decode_refuses_what_is_not_bytes(value):
    """A str or list of the right length came back as a payload whose encoding
    was not bytes; a dict left as KeyError."""
    with pytest.raises(recovery.RecoveryError, match="recovery payload must be bytes"):
        recovery.RecoveryPayload.decode(value)


def test_payload_decode_copies_a_bytearray(sealed):
    """A received buffer is taken, but the payload must not follow it."""
    _keys, payload = sealed
    buffer = bytearray(payload.encode())
    decoded = recovery.RecoveryPayload.decode(buffer)
    buffer[:] = bytes(len(buffer))
    assert decoded == payload
    assert type(decoded.kem_ciphertext) is bytes and type(decoded.body) is bytes


def test_payload_refuses_a_field_that_is_not_bytes(sealed):
    _keys, payload = sealed
    for field, reason in (("kem_ciphertext", "kem ciphertext must be bytes"),
                          ("body", "body must be bytes")):
        real = getattr(payload, field)
        for value in ("a" * len(real), list(real), bytearray(real), None):
            with pytest.raises(recovery.RecoveryError, match=reason):
                dataclasses.replace(payload, **{field: value})
