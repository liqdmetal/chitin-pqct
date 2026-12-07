"""The sizes a second implementation is built from were three-quarters unpinned.

`pqct/recovery.py::describe()` opens with this promise:

    "Every number here is measured in this environment, not quoted from a spec
     document: `tests/test_recovery.py` re-derives them from the library at test
     time and fails if they drift."

MEASURED at HEAD 7d70c81, counting pins per field across `tests/`:

    public_key_bytes        1      payload_bytes         1
    secret_key_bytes        1      nonce_transmitted     1
    kem_ciphertext_bytes    1      shared_secret_bytes   1
    amount_bytes            0   <- no pin anywhere
    tag_bytes               0   <- no pin anywhere
    nonce_bytes             0   <- no pin anywhere

So the docstring's "every number" was false for three of nine, and those three
are exactly the ones that define the AEAD body: the amount field width, the tag
width, and the nonce width. `payload_bytes` is the only one of the three that is
indirectly caught, and only by accident of arithmetic -- `PAYLOAD_SIZE` is built
from `AMOUNT_BYTES`, so changing the constant moves both and the existing pin
sees it. Change the FIELD without the constant, or change `tag_bytes` or
`nonce_bytes`, and the suite stays green while `describe()` -- the thing the
module says a second implementation is built from -- states a wire format that
does not exist. That is the same defect shape this repo keeps meeting: a figure
with no instrument is one refactor from false.

WHY THIS IS A COVERAGE COMMIT AND NOT A GUARD-RED-FIX
-----------------------------------------------------
The field values at HEAD are CORRECT; what is missing is the instrument that
would notice if they stopped being correct. A test that merely asserts them
would pass on the pre-change tree by definition, which is a control wearing a
guard's name -- the error class caught five times already on this lane. So the
proving arm here is a MUTANT SWEEP run inside the suite: the checker is handed a
describe() payload with one field drifted and must reject it, for every size
field in turn. A checker that ignores a field fails its own mutant arm, so no
field can silently escape coverage again.

The achieved-precision claim is therefore narrow and true: at HEAD every size
field is compared against a value re-derived from the installed library (not
from this module's own constants, which would compare the module to itself), and
the comparison is proven to fail when a field drifts.
"""
import re
from pathlib import Path

import pytest
from pqcrypto import ml_kem_768

from pqct import recovery as R

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "BALANCE_RECOVERY.md"

NOTE_ID = bytes(range(32))

#: The size fields of describe(), each with the value the INSTALLED LIBRARY and
#: the stated construction imply. Deliberately not read from `R.*` for the
#: library-owned ones: comparing the module's constant to the module's constant
#: proves nothing about the library.
def _library_truth():
    return {
        "public_key_bytes": ml_kem_768.PUBLIC_KEY_SIZE,
        "secret_key_bytes": ml_kem_768.SECRET_KEY_SIZE,
        "kem_ciphertext_bytes": ml_kem_768.CIPHERTEXT_SIZE,
        "shared_secret_bytes": ml_kem_768.SHARED_SECRET_SIZE,
        # The construction, from docs/BALANCE_RECOVERY.md: u64be(amount) body,
        # a ChaCha20-Poly1305 tag, and a 12-byte DERIVED (never transmitted)
        # nonce. These three are the unpinned ones this file exists for.
        "amount_bytes": 8,
        "tag_bytes": 16,
        "nonce_bytes": 12,
        # The note identity this module binds to. A construction
        # constant, not a library one: 32 is what
        # `authorization.Note.note_id` produces (digest(32)), and
        # `recovery` now refuses any other length -- a payload sealed on
        # one round-trips for its sender and can never be opened by the
        # note's holder.
        "note_id_bytes": 32,
        "payload_bytes": ml_kem_768.CIPHERTEXT_SIZE + 8 + 16,
    }


def check_sizes(described):
    """Raise unless every size field matches the library. Returns the dict.

    This is the checker the mutant sweep exercises. It is written to reject by
    NAME, so a failure says which field drifted rather than only that something
    did.
    """
    truth = _library_truth()
    for field_name, expected in truth.items():
        assert field_name in described, (
            "describe() no longer states %r -- a field that vanished is not a "
            "field that agreed" % (field_name,))
        got = described[field_name]
        assert got == expected, (
            "describe() states %s = %r, the library implies %r"
            % (field_name, got, expected))
    return described


# ------------------------------------------------------------- the guards ---

def test_describe_matches_the_library_in_every_size_field():
    """The promise in describe()'s own docstring, for all eight size fields."""
    check_sizes(R.describe())


@pytest.mark.parametrize("field_name", sorted(_library_truth()))
def test_the_checker_rejects_a_field_that_drifts(field_name):
    """PROVING ARM: no size field may escape coverage.

    Every field is drifted in turn and the checker must reject each one. If a
    field is added to describe() and left out of the checker, this sweep has no
    arm for it -- which is why the parametrisation is derived from the truth
    table rather than hand-listed.
    """
    described = dict(R.describe())
    described[field_name] = described[field_name] + 1
    with pytest.raises(AssertionError) as excinfo:
        check_sizes(described)
    assert field_name in str(excinfo.value), (
        "the checker rejected a drifted %r but did not name it" % (field_name,))


def test_a_missing_size_field_is_not_an_agreeing_one():
    """A field deleted from describe() must not read as agreement."""
    described = dict(R.describe())
    del described["amount_bytes"]
    with pytest.raises(AssertionError) as excinfo:
        check_sizes(described)
    assert "amount_bytes" in str(excinfo.value)


def test_payload_size_is_the_size_of_a_real_seal():
    """The wire figure must equal the object, not arithmetic about the object.

    `describe()` reports payload_bytes; `RecoveryPayload` is what actually
    crosses the wire. A second implementation built from the stated 1,112 and
    handed a payload of another length has been misled by the number it was
    told to trust.
    """
    keypair = R.generate_keypair()
    payload = R.seal(keypair.public, 1, NOTE_ID)
    actual = len(payload.kem_ciphertext) + len(payload.body)
    described = R.describe()
    assert actual == described["payload_bytes"], (
        "a real seal produced %d bytes; describe() states payload_bytes = %r"
        % (actual, described["payload_bytes"]))
    assert len(payload.kem_ciphertext) == described["kem_ciphertext_bytes"]
    assert actual == R.PAYLOAD_SIZE


def test_the_stated_nonce_width_is_the_nonce_the_kdf_actually_derives():
    """12 is a claim about `_nonce_for`, not a number copied from a table."""
    keypair = R.generate_keypair()
    payload = R.seal(keypair.public, 1, NOTE_ID)
    shared_secret = bytes(ml_kem_768.decaps(keypair.secret, payload.kem_ciphertext))
    nonce = R._nonce_for(shared_secret, NOTE_ID)
    assert len(nonce) == R.describe()["nonce_bytes"], (
        "describe() states nonce_bytes = %r; the derived nonce is %d bytes"
        % (R.describe()["nonce_bytes"], len(nonce)))


def test_the_documented_size_table_matches_the_library():
    """docs/BALANCE_RECOVERY.md states these too, and a doc figure is a claim."""
    text = DOC.read_text(encoding="utf-8")
    truth = _library_truth()
    wanted = {
        "ML-KEM-768 public key": truth["public_key_bytes"],
        "ML-KEM-768 secret key": truth["secret_key_bytes"],
        "ML-KEM-768 ciphertext": truth["kem_ciphertext_bytes"],
        "shared secret": truth["shared_secret_bytes"],
        "amount plaintext (u64)": truth["amount_bytes"],
        "ChaCha20-Poly1305 tag": truth["tag_bytes"],
    }
    for label, expected in wanted.items():
        pattern = r"^\|\s*%s\s*\|\s*([\d,]+)\s*\|" % re.escape(label)
        found = re.search(pattern, text, re.MULTILINE)
        assert found, "docs/BALANCE_RECOVERY.md no longer has a row for %r" % (label,)
        stated = int(found.group(1).replace(",", ""))
        assert stated == expected, (
            "the doc states %s = %d, the library implies %d"
            % (label, stated, expected))
    # The payload total, bolded in the table, and stated again in Construction.
    total = re.search(r"\|\s*\*\*payload per note\*\*\s*\|\s*\*\*([\d,]+)\*\*\s*\|",
                      text)
    assert total, "the doc no longer states a payload-per-note total"
    assert int(total.group(1).replace(",", "")) == truth["payload_bytes"]
    # The nonce row carries prose after the number ("12, **not transmitted**").
    nonce = re.search(r"^\|\s*nonce\s*\|\s*(\d+)", text, re.MULTILINE)
    assert nonce, "the doc no longer states a nonce width"
    assert int(nonce.group(1)) == truth["nonce_bytes"]


# ----------------------------------------------------------- the controls ---

def test_a_real_seal_and_open_still_round_trips():
    """CONTROL: the fixtures above are working crypto, not a broken harness."""
    keypair = R.generate_keypair()
    payload = R.seal(keypair.public, 424242, NOTE_ID)
    assert R.open_payload(keypair.secret, payload, NOTE_ID) == 424242


def test_an_exact_describe_payload_is_accepted():
    """CONTROL: the checker is not a reject-everything instrument."""
    check_sizes(dict(R.describe()))


def test_the_field_names_the_checker_covers_are_all_of_describe_sizes():
    """CONTROL: no size-like field in describe() is left outside the truth table.

    A field whose name ends in `_bytes` is a size claim by construction, so the
    truth table must cover it. This is the arm that catches the next field
    arriving unpinned -- the exact defect this file was written for.
    """
    described = R.describe()
    size_fields = {k for k in described if k.endswith("_bytes")}
    covered = set(_library_truth())
    missing = size_fields - covered
    assert not missing, (
        "describe() states size field(s) %s that the truth table does not "
        "cover, so they would drift unpinned" % (sorted(missing),))
