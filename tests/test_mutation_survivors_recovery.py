"""The eight mutants the `recovery` campaign left alive, each now killed.

`tools/mutate_recovery.py` measured 2026-12-23: 25 mutants, 17 killed, 8
survived. The shipped module refuses everything below.

The one that matters most is `aad_ignored_on_both_sides`. The note id is bound
twice, in the key derivation and as AEAD associated data, so a payload moved
onto another note is refused by the derived key alone and a relocation test
cannot tell whether the associated data is there. It is checked here against an
opener built from the published recipe, which holds the right key either way.
"""
from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pqcrypto import ml_kem_768

import pqct.recovery as R

NOTE = bytes(range(32))


@pytest.fixture(scope="module")
def keypair() -> R.RecoveryKeypair:
    return R.generate_keypair()


def _cipher(keypair, payload):
    """The right key and nonce for `payload`, so only the AAD is in question."""
    shared = bytes(ml_kem_768.decaps(keypair.secret, payload.kem_ciphertext))
    return ChaCha20Poly1305(R._key_for(shared, NOTE)), R._nonce_for(shared, NOTE)


def test_seal_authenticates_the_note_id_as_associated_data(keypair) -> None:
    payload = R.seal(keypair.public, 500, NOTE)
    cipher, nonce = _cipher(keypair, payload)
    assert cipher.decrypt(nonce, payload.body, NOTE) == (500).to_bytes(8, "big")
    for wrong in (None, b"", bytes(32)):
        with pytest.raises(InvalidTag):
            cipher.decrypt(nonce, payload.body, wrong)


def test_open_requires_the_note_id_as_associated_data(keypair) -> None:
    sealed = R.seal(keypair.public, 500, NOTE)
    cipher, nonce = _cipher(keypair, sealed)
    amount = (500).to_bytes(8, "big")
    good = R.RecoveryPayload(sealed.kem_ciphertext, cipher.encrypt(nonce, amount, NOTE))
    assert R.open_payload(keypair.secret, good, NOTE) == 500
    bare = R.RecoveryPayload(sealed.kem_ciphertext, cipher.encrypt(nonce, amount, None))
    with pytest.raises(R.AuthenticationFailed):
        R.open_payload(keypair.secret, bare, NOTE)


# A list of 32 small ints has the right length and converts to the same bytes,
# so nothing after the type check would refuse it.
@pytest.mark.parametrize("note_id", [list(NOTE), tuple(NOTE), "n" * 32])
def test_a_note_id_that_is_not_bytes_is_refused_on_both_sides(keypair, note_id) -> None:
    with pytest.raises(R.RecoveryError, match="note id must be bytes"):
        R.seal(keypair.public, 1, note_id)
    payload = R.seal(keypair.public, 1, NOTE)
    with pytest.raises(R.RecoveryError, match="note id must be bytes"):
        R.open_payload(keypair.secret, payload, note_id)


@pytest.mark.parametrize("length", [0, 31, 33])
def test_open_reports_a_malformed_note_id_as_malformed(keypair, length: int) -> None:
    """AuthenticationFailed is a RecoveryError, so the base class is not enough."""
    payload = R.seal(keypair.public, 1, NOTE)
    with pytest.raises(R.RecoveryError, match="32-byte Note.note_id") as caught:
        R.open_payload(keypair.secret, payload, b"n" * length)
    assert not isinstance(caught.value, R.AuthenticationFailed)


def test_open_refuses_an_amount_past_the_stated_width(keypair) -> None:
    fits, over = (R.seal(keypair.public, a, NOTE) for a in (255, 256))
    assert R.open_payload(keypair.secret, fits, NOTE, bit_width=8) == 255
    with pytest.raises(R.RecoveryError, match="does not fit 8 bits"):
        R.open_payload(keypair.secret, over, NOTE, bit_width=8)


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_keypair_refuses_a_wrong_length_public_key(keypair, delta: int) -> None:
    with pytest.raises(R.RecoveryError, match="recovery public key must be"):
        R.RecoveryKeypair(bytes(R.PUBLIC_KEY_SIZE + delta), keypair.secret)


@pytest.mark.parametrize("delta", [-1, 1])
def test_a_payload_refuses_a_wrong_length_part(delta: int) -> None:
    kem, body = bytes(R.KEM_CIPHERTEXT_SIZE), bytes(R.AMOUNT_BYTES + R.TAG_SIZE)
    assert R.RecoveryPayload(kem, body).size == R.PAYLOAD_SIZE
    with pytest.raises(R.RecoveryError, match="KEM ciphertext must be"):
        R.RecoveryPayload(bytes(len(kem) + delta), body)
    with pytest.raises(R.RecoveryError, match="body must be"):
        R.RecoveryPayload(kem, bytes(len(body) + delta))
