"""A note id that is not a Note.note_id seals a payload nobody can open.

THE DEFECT, MEASURED 2026-12-22 at blob f04fce2d, through the real functions:

    note_id length       seal()          real note holder can open?
    0                    RecoveryError   --
    1, 5, 13, 20, 31     ACCEPTED        NO -- AuthenticationFailed
    32                   ACCEPTED        yes
    33, 64, 200          ACCEPTED        NO -- AuthenticationFailed

`authorization.Note.note_id` is `hasher.digest(32)` and nothing else
(authorization.py:186), and `public_transaction.py:205` already refuses any
other length on the SAME identity -- "input note ID must be 32 bytes". So a
note_id of another length is not a note id at all.

`recovery.seal`'s docstring states the precondition -- "`note_id` must be
`pqct.authorization.Note.note_id`" -- and the code checked only
"non-empty bytes". The consequence is silent and ONE-SIDED: the payload does
not carry the note id (1,112 bytes = 1,088 ct + 8 amount + 16 tag), so the
receiver recomputes it from the note it holds. A seal on a 13-byte id therefore
round-trips perfectly for its own sender and fails for the person who owns the
note, so nothing in a sender's own test can see the mistake. The failure
surfaces only when a holder tries to recover funds, and it surfaces as
`AuthenticationFailed` -- the error this module documents as "wrong recovery
key, different note, or a tampered body" -- which names three causes and not
this one.

NOT CLAIMED: that any live path does this. `recovery.seal` has no production
caller in this tree today (grep over `pqct/` and `tools/` outside the module:
zero). It is fixed because the docstring already promised it and because the
natural caller writes `seal(pk, amount, note.note_id)` -- correct -- while a
test fixture or a second implementation writing `b"note-identity"` gets a
payload that silently cannot be opened. The wire codec refuses the same input
one layer over, so the two modules disagreed about one identity.
"""

import ast
import pathlib
import subprocess
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pqct.authorization as authorization  # noqa: E402
import pqct.recovery as recovery  # noqa: E402

#: pqct/recovery.py as it stood before this fix. A literal BLOB id, never
#: `HEAD~1`: a revision expression moves and this control would then measure a
#: different file.
PRE_FIX_BLOB = "f04fce2dee35e6aa0f233b17f0d908f4fba6a8a7"


def _real_note_id():
    """The note id of a real Note, which is what the docstring demands."""
    dsa = authorization.generate_keypair()
    note = authorization.Note(
        commitment=b"\x11" * 32,
        owner=dsa.public,
        created_by=b"\x33" * 32,
        index=0,
    )
    return note.note_id


def _load_pre_fix():
    """Execute the pre-fix blob inside the real `pqct` package namespace."""
    raw = subprocess.run(["git", "cat-file", "blob", PRE_FIX_BLOB],
                         cwd=str(ROOT), capture_output=True, check=True).stdout
    source = raw.decode("utf-8")
    # Guard the pin itself: it must be the PRE-fix spelling, or the control
    # silently starts measuring the fixed tree.
    assert "NOTE_ID_SIZE" not in source, (
        "the pinned blob already carries the fix, so it cannot be a control")
    assert 'raise RecoveryError("note id must be non-empty bytes")' in source
    module = types.ModuleType("pqct._recovery_noteid_prefix")
    module.__file__ = str(ROOT / "pqct" / "recovery.py")
    module.__package__ = "pqct"
    sys.modules["pqct._recovery_noteid_prefix"] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


@pytest.fixture(scope="module")
def keypair():
    return recovery.generate_keypair()


# ---------------------------------------------------------------------------
# GUARDS
# ---------------------------------------------------------------------------


def test_the_stated_size_matches_what_a_note_id_actually_is():
    """The constant must be the length Note.note_id really produces."""
    assert recovery.NOTE_ID_SIZE == 32
    assert len(_real_note_id()) == recovery.NOTE_ID_SIZE, (
        "NOTE_ID_SIZE does not match authorization.Note.note_id, so the guard "
        "refuses the only value that can ever work")


@pytest.mark.parametrize("length", [1, 5, 13, 20, 31, 33, 64, 200])
def test_seal_refuses_a_note_id_that_is_not_a_note_id(keypair, length):
    with pytest.raises(recovery.RecoveryError):
        recovery.seal(keypair.public, 12345, b"x" * length, bit_width=64)


@pytest.mark.parametrize("length", [1, 13, 33])
def test_open_payload_refuses_the_same_lengths_the_same_way(keypair, length):
    """The two entry points answer ONE question, so they must agree here too."""
    payload = recovery.RecoveryPayload(
        bytes(recovery.KEM_CIPHERTEXT_SIZE),
        bytes(recovery.AMOUNT_BYTES + recovery.TAG_SIZE))
    with pytest.raises(recovery.RecoveryError):
        recovery.open_payload(keypair.secret, payload, b"x" * length,
                              bit_width=64)


def test_the_refusal_names_the_note_id_and_not_something_else(keypair):
    """A refusal that names the wrong subject sends the caller hunting."""
    with pytest.raises(recovery.RecoveryError) as caught:
        recovery.seal(keypair.public, 12345, b"note-identity", bit_width=64)
    words = str(caught.value)
    assert "note id" in words, words
    assert str(recovery.NOTE_ID_SIZE) in words, (
        "the refusal does not state the size it requires: %r" % (words,))
    assert str(len(b"note-identity")) in words, (
        "the refusal does not state the size it was given: %r" % (words,))


def test_a_real_note_id_still_seals_and_round_trips(keypair):
    """The counter-arm: the guard must not refuse the only usable value."""
    note_id = _real_note_id()
    payload = recovery.seal(keypair.public, 12345, note_id, bit_width=64)
    assert recovery.open_payload(keypair.secret, payload, note_id,
                                 bit_width=64) == 12345


def test_the_wire_codec_and_this_module_now_agree_on_the_same_identity():
    """One identity, two modules: `public_transaction` already enforced 32."""
    source = (ROOT / "pqct" / "public_transaction.py").read_text(
        encoding="utf-8")
    assert "len(note_id) != 32" in source, (
        "the wire codec no longer enforces the note-id length, so this pin's "
        "premise (two modules, one identity) has changed")
    note_id = _real_note_id()
    payload = recovery.seal(recovery.generate_keypair().public, 1, note_id,
                            bit_width=8)
    assert payload.size == recovery.PAYLOAD_SIZE


# ---------------------------------------------------------------------------
# NEGATIVE CONTROL: the pinned pre-fix blob, by value
# ---------------------------------------------------------------------------


def test_control_the_pre_fix_blob_seals_what_nobody_can_open(keypair):
    """The pre-fix module accepts a wrong id AND produces an unopenable payload.

    Both halves are asserted: that it accepted, and that the consequence was
    the one this pin describes. A control that only asserted the acceptance
    would pass on a tree where the payload happened to still open.
    """
    pre = _load_pre_fix()
    note_id = _real_note_id()

    # (1) it ACCEPTED the wrong lengths -- no refusal, at all.
    accepted = []
    for length in (1, 13, 33):
        p = pre.seal(keypair.public, 12345, b"x" * length, bit_width=64)
        accepted.append((length, p.size))
    assert [a for a, _ in accepted] == [1, 13, 33], (
        "the pre-fix blob refused a wrong note id, so it is not the pre-fix "
        "source")

    # (2) and the payload it produced could not be opened by the real holder,
    #     while its own sender's round-trip was GREEN -- the one-sided silence.
    p13 = pre.seal(keypair.public, 12345, b"x" * 13, bit_width=64)
    assert pre.open_payload(keypair.secret, p13, b"x" * 13, bit_width=64) == 12345
    with pytest.raises(pre.AuthenticationFailed):
        pre.open_payload(keypair.secret, p13, note_id, bit_width=64)
