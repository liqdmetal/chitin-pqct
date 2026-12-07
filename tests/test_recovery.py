"""Pins for the balance-recovery encryption layer.

WHAT THIS LAYER IS, AND WHY IT IS NOT A COMMITMENT
--------------------------------------------------
A commitment is opened by whoever holds the opening, which in a note-based scheme
is the SENDER. A receiver cannot open a commitment addressed to them, so without a
separate encryption layer they learn what they were paid only out-of-band --
exactly the state `pqct/authorization.py`'s docstring records. `pqct/recovery.py`
is that layer: ML-KEM-768 to the recipient's recovery key, ChaCha20-Poly1305 over
an 8-byte amount, bound to the note id.

Two traps are pinned here, because both produce a wrong answer silently rather
than an error:

1. ML-KEM decapsulation under the WRONG secret key SUCCEEDS. It returns 32
   pseudorandom bytes with no exception (FIPS 203 implicit rejection). A caller
   that reads "decaps returned" as "this is mine" believes every ciphertext on
   the chain belongs to them. Only the AEAD tag distinguishes.

2. The ML-DSA spending key is not an ML-KEM key -- 1,952 vs 1,184 bytes, and two
   different algorithms. Deriving one from the other would be a bespoke
   construction with no analysis.

Every measurement below runs against the installed libraries, not against a
monkeypatched stand-in, so a library upgrade that changes a size fails a test
rather than quietly redefining the wire format.

    python -m pytest tests/test_recovery.py -q
"""
import hashlib

import pytest
from pqcrypto import ml_dsa_65, ml_kem_768

from pqct import recovery as R
from pqct import range_policy
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.ring_commitment import ToyParameters

NOTE_ID = bytes(range(32))
OTHER_NOTE_ID = bytes(range(32, 64))


@pytest.fixture(scope="module")
def keypair():
    return R.generate_keypair()


# --------------------------------------------------------------- round trip ---

def test_amount_survives_the_round_trip(keypair):
    payload = R.seal(keypair.public, 12345, NOTE_ID)
    assert R.open_payload(keypair.secret, payload, NOTE_ID) == 12345


def test_zero_and_the_max_amount_both_round_trip(keypair):
    """The two boundary values, since an off-by-one lives at exactly these."""
    for amount, width in ((0, 64), ((1 << 64) - 1, 64), (1, 1), (1, 64)):
        payload = R.seal(keypair.public, amount, NOTE_ID, bit_width=width)
        assert R.open_payload(keypair.secret, payload, NOTE_ID,
                              bit_width=width) == amount


def test_payload_size_is_fixed(keypair):
    payload = R.seal(keypair.public, 1, NOTE_ID)
    assert payload.size == R.PAYLOAD_SIZE
    assert R.PAYLOAD_SIZE == R.KEM_CIPHERTEXT_SIZE + R.AMOUNT_BYTES + R.TAG_SIZE


# ---------------------------------------------- trap 1: implicit rejection ---

def test_decaps_under_the_wrong_key_raises_nothing():
    """The measured trap: ML-KEM gives NO failure signal. Pinned so nobody
    'optimises' the AEAD away on the belief that decaps can validate."""
    a = R.generate_keypair()
    b = R.generate_keypair()
    ciphertext, shared = ml_kem_768.encaps(a.public)
    wrong = bytes(ml_kem_768.decaps(b.secret, ciphertext))
    assert len(wrong) == R.SHARED_SECRET_SIZE      # returned, not raised
    assert wrong != bytes(shared)                  # and it is NOT the secret


def test_wrong_recovery_key_is_an_authentication_failure(keypair):
    """CONTROL for the trap: the failure surfaces at the AEAD, as a named error.

    If this passed silently the module would hand out a plausible wrong number.
    """
    stranger = R.generate_keypair()
    payload = R.seal(keypair.public, 999, NOTE_ID)
    with pytest.raises(R.AuthenticationFailed):
        R.open_payload(stranger.secret, payload, NOTE_ID)


def test_authentication_failure_is_not_reported_as_malformed(keypair):
    """A wrong key and a malformed payload are different failures. Collapsing
    them would tell an attacker which one they achieved."""
    stranger = R.generate_keypair()
    payload = R.seal(keypair.public, 999, NOTE_ID)
    with pytest.raises(R.AuthenticationFailed) as caught:
        R.open_payload(stranger.secret, payload, NOTE_ID)
    assert isinstance(caught.value, R.RecoveryError)   # still a RecoveryError
    with pytest.raises(R.RecoveryError) as other:
        R.RecoveryPayload.decode(b"short")
    assert not isinstance(other.value, R.AuthenticationFailed)


# ------------------------------------------ re-pointing: the note id binds ---

def test_payload_cannot_be_moved_onto_a_different_note(keypair):
    """The AAD is the note id. Re-pointing must fail, or a receiver could be
    handed the amount of a different note and never know."""
    payload = R.seal(keypair.public, 500, NOTE_ID)
    with pytest.raises(R.AuthenticationFailed):
        R.open_payload(keypair.secret, payload, OTHER_NOTE_ID)


def test_two_notes_get_different_keys_from_the_same_kem_secret():
    """The note id is in the KDF as well as the AAD, so even an identical KEM
    secret derives two different keys."""
    shared = b"\x07" * R.SHARED_SECRET_SIZE
    assert R._key_for(shared, NOTE_ID) != R._key_for(shared, OTHER_NOTE_ID)
    assert R._nonce_for(shared, NOTE_ID) != R._nonce_for(shared, OTHER_NOTE_ID)


def test_ciphertext_body_is_not_reusable_across_notes(keypair):
    """Takes the BODY of one note's payload and offers it under another note.
    Distinct from the re-pointing test above, which moves the whole payload."""
    payload = R.seal(keypair.public, 500, NOTE_ID)
    moved = R.RecoveryPayload(kem_ciphertext=payload.kem_ciphertext,
                              body=payload.body)
    with pytest.raises(R.AuthenticationFailed):
        R.open_payload(keypair.secret, moved, OTHER_NOTE_ID)


# --------------------------------------- trap 2: the signing key is not a KEM ---

def test_ml_dsa_public_key_is_refused_as_a_recovery_key():
    """CONTROL: the sizes differ, so this cannot be satisfied by aliasing."""
    public, _ = ml_dsa_65.keygen()
    assert len(public) == ml_dsa_65.PUBLIC_KEY_SIZE
    assert ml_dsa_65.PUBLIC_KEY_SIZE != ml_kem_768.PUBLIC_KEY_SIZE
    with pytest.raises(R.RecoveryError):
        R.seal(bytes(public), 1, NOTE_ID)


def test_keypair_refuses_an_ml_dsa_shaped_secret():
    with pytest.raises(R.RecoveryError):
        R.RecoveryKeypair(public=b"\x00" * R.PUBLIC_KEY_SIZE,
                          secret=b"\x00" * ml_dsa_65.SECRET_KEY_SIZE)


def test_secret_key_is_not_in_the_repr(keypair):
    """A key that prints itself ends up in a log.

    `repr=False` on the field drops it ENTIRELY, so the name does not appear
    either -- an earlier version of this test asserted `'secret' in repr(...)`
    and failed, correctly. What matters is that no byte of the key is printed,
    so that is what is pinned.
    """
    printed = repr(keypair)
    assert repr(keypair.secret) not in printed
    # CONTROL: the PUBLIC key does print, so "not in printed" above is a real
    # absence and not an artefact of the repr being short. (An earlier version
    # compared `.hex()` against a repr that renders `\xNN` escapes -- two
    # different renderings of the same bytes, so the control could not pass.)
    assert repr(keypair.public) in printed
    assert len(printed) < len(repr(keypair.secret))


# ------------------------------------------------------ malformed input ---

def test_payload_decode_refuses_any_other_length():
    """A truncated artifact must not read as a valid one."""
    payload = R.seal(R.generate_keypair().public, 1, NOTE_ID)
    raw = payload.encode()
    assert len(raw) == R.PAYLOAD_SIZE
    for bad in (raw[:-1], raw + b"\x00", b"", raw[:16]):
        with pytest.raises(R.RecoveryError):
            R.RecoveryPayload.decode(bad)


def test_encode_decode_round_trips(keypair):
    payload = R.seal(keypair.public, 42, NOTE_ID)
    assert R.RecoveryPayload.decode(payload.encode()).encode() == payload.encode()


def test_amount_outside_the_range_policy_is_refused(keypair):
    with pytest.raises(R.RecoveryError):
        R.seal(keypair.public, -1, NOTE_ID)
    with pytest.raises(R.RecoveryError):
        R.seal(keypair.public, 1 << 64, NOTE_ID)
    with pytest.raises(R.RecoveryError):
        R.seal(keypair.public, 4, NOTE_ID, bit_width=2)


def test_empty_note_id_is_refused(keypair):
    """An empty AAD still authenticates, so an empty note id would silently
    un-bind the payload from any note."""
    with pytest.raises(R.RecoveryError):
        R.seal(keypair.public, 1, b"")


def test_wrong_length_secret_key_is_refused(keypair):
    payload = R.seal(keypair.public, 1, NOTE_ID)
    with pytest.raises(R.RecoveryError):
        R.open_payload(b"\x00" * 32, payload, NOTE_ID)


# ----------------------------------- the gap this layer deliberately leaves ---

def _commitment_for(amount_bits):
    """An HMC commitment to two tiny message coefficients, over the toy ring.

    `bounded_ring_element` takes a coefficient VECTOR, so each argument must be
    a 4-tuple: an earlier version of this helper passed the bare integer and
    raised TypeError, which the test caught rather than the library.
    """
    params = ToyParameters(n=4, q=17, k=2)
    r = lambda values: bounded_ring_element(values, params)
    key = HMCKey(
        G_r=((r((1, 0, 1, 0)), r((0, 1, 0, 1))), (r((2, 1, 0, 0)), r((0, 0, 1, 2)))),
        G_m=((r((1, 1, 0, 0)), r((0, 1, 1, 0))), (r((1, 0, 0, 1)), r((2, 0, 1, 0)))),
        params=params,
    )
    message = (r((amount_bits[0], 0, 0, 0)), r((0, amount_bits[1], 0, 0)))
    randomness = (r((2, 0, 1, 0)), r((0, 1, 0, 2)))
    return key, message, randomness, key.commit(message, randomness)


def test_the_commitment_helper_really_commits_the_bits_it_is_given():
    """CONTROL for the gap pin below: the helper must be a working commitment,
    or 'both checks pass' would prove nothing about the link being absent."""
    key, message, randomness, commitment = _commitment_for((1, 0))
    from pqct.hmc import verify_opening
    assert verify_opening(key, commitment, message, randomness) is True
    # ... and a different message does NOT verify against the same commitment.
    other = _commitment_for((0, 1))[1]
    assert verify_opening(key, commitment, other, randomness) is False


def test_plaintext_and_commitment_are_not_linked(keypair):
    """THE HONEST GAP, PINNED. A sender may commit one amount and encrypt
    another, and BOTH checks below pass: the commitment verifies against its own
    message and the payload opens to the other amount.

    Nothing in this tree relates the two. That is a proof-layer change (bind the
    ciphertext to the commitment in the circuit), not something this module can
    check -- a checker here would only compare a value against itself. Pinned so
    the module is never mistaken for a fix.
    """
    committed_bits = (1, 0)      # commits a small value
    key, message, randomness, commitment = _commitment_for(committed_bits)

    from pqct.hmc import verify_opening
    assert verify_opening(key, commitment, message, randomness) is True

    # ... and the recovery payload for the SAME note claims a different amount.
    payload = R.seal(keypair.public, 1_000_000, NOTE_ID)
    assert R.open_payload(keypair.secret, payload, NOTE_ID) == 1_000_000
    # Both accepted. There is no cross-check, and this test asserts its absence.


def test_range_policy_is_the_same_policy_the_rest_of_the_tree_uses(keypair):
    """The recovery layer must not invent its own bit width."""
    width = range_policy.MAX_BIT_WIDTH
    assert R.seal(keypair.public, range_policy.amount_upper_bound(width) - 1,
                  NOTE_ID, bit_width=width)
    with pytest.raises(R.RecoveryError):
        R.seal(keypair.public, range_policy.amount_upper_bound(width),
               NOTE_ID, bit_width=width)


# ------------------------------------------- describe() agrees with reality ---

def test_describe_matches_the_library(keypair):
    """A second implementation is built from describe(); it must not be prose."""
    described = R.describe()
    assert described["public_key_bytes"] == ml_kem_768.PUBLIC_KEY_SIZE
    assert described["secret_key_bytes"] == ml_kem_768.SECRET_KEY_SIZE
    assert described["kem_ciphertext_bytes"] == ml_kem_768.CIPHERTEXT_SIZE
    assert described["shared_secret_bytes"] == ml_kem_768.SHARED_SECRET_SIZE
    assert described["payload_bytes"] == (
        ml_kem_768.CIPHERTEXT_SIZE + 8 + 16)
    assert described["nonce_transmitted"] is False


def test_the_derived_nonce_is_actually_derived(keypair):
    """If the nonce were random-but-untransmitted the payload could never open.
    If it were constant, every note would share a nonce, which is only safe
    because the key is fresh -- pinned rather than assumed."""
    a = R.seal(keypair.public, 1, NOTE_ID)
    b = R.seal(keypair.public, 1, NOTE_ID)
    assert a.kem_ciphertext != b.kem_ciphertext   # fresh KEM ciphertext each time
    s1 = bytes(ml_kem_768.decaps(keypair.secret, a.kem_ciphertext))
    s2 = bytes(ml_kem_768.decaps(keypair.secret, b.kem_ciphertext))
    assert s1 != s2                               # so a fresh shared secret
    assert R._key_for(s1, NOTE_ID) != R._key_for(s2, NOTE_ID)
