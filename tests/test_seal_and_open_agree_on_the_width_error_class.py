"""One module answered one question about the width in two error vocabularies.

THE DEFECT, MEASURED 2026-12-22 at blob 5a819cca, through the real functions:

    bit_width   seal() raises        open_payload() raises
    0           RangePolicyError     RecoveryError
    65          RangePolicyError     RecoveryError
    -3          RangePolicyError     RecoveryError

`seal` never checked the width itself. It handed it to `amount_fits`, which
reaches `range_policy.amount_upper_bound`, which raises `RangePolicyError`.
`open_payload` has guarded the same interval against the same module's
`MIN_BIT_WIDTH`/`MAX_BIT_WIDTH` since it existed, and raises `RecoveryError`.

WHY THAT IS NOT COSMETIC. `RangePolicyError` and `RecoveryError` are siblings:
both subclass `ValueError`, and NEITHER is the other's parent (measured,
`issubclass` False in both directions). So the natural handler a caller writes
against this module's documented class

    try:
        payload = recovery.seal(pub, amount, note_id, bit_width=k)
    except recovery.RecoveryError:
        ...

does NOT catch a bad width on the sealing side, while the identical handler on
the opening side does. Measured directly: k=0 and k=65 escape `seal` as
`RangePolicyError` past a `except RecoveryError` arm.

This is the repository's recorded "two layers, one question, two answers" class
(`relations.decompose_unsigned` against the policy layer, closed for the width
ceiling), one module against itself. The repair is at the intercept rather than
by wrapping the callee: a function's own precondition should not be delegated to
something that answers in another module's error vocabulary.

THE FIX ADDS A GUARD AND REMOVES NOTHING. `amount_fits` still judges the VALUE
and still returns False rather than raising, so the `amount must satisfy
0 <= amount < 2^k` refusal below it is unchanged and stated exactly where it
was. Only the WIDTH refusal moves into this module's own vocabulary.

WHAT IS DELIBERATELY NOT PINNED: that `decompose_unsigned` should also raise
`RecoveryError`. It is a different layer with its own callers, and its `TypeError`
for a non-integer and `ValueError` for an out-of-range value are its own stated
contract. The claim here is narrower and is about `seal` and `open_payload`
answering the SAME question one way.

THE CONTROL IS BY VALUE on the pre-fix blob, executed inside the real package
namespace, and is REQUIRED to leak `RangePolicyError` past an `except
RecoveryError` arm. A control that died of an import error would measure
nothing, so its assertions run only after the module executes.
"""

from __future__ import annotations

import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pqct.range_policy as range_policy  # noqa: E402
import pqct.recovery as recovery  # noqa: E402

#: pqct/recovery.py as it stood before this fix. A literal BLOB id, never
#: `HEAD~1`: a revision expression moves and the control would then measure a
#: different file.
PRE_FIX_BLOB = "5a819cca6a33c0526971b4146f787cf64bcc47fe"

# A REAL note identity: `Note.note_id` is always `digest(32)`, and
# `recovery.seal` refuses any other length. Every arm in this file is
# about the WIDTH, so the note id must not be the thing that refuses --
# before this fixture was repaired, a 13-byte id would have made each
# arm pass on the note-id refusal instead, which is a green that
# measured nothing.
NOTE_ID = bytes(range(32))

BAD_WIDTHS = (0, 65, -3, 100_000)


def _payload():
    """A payload-shaped object, so open_payload reaches its width guard.

    Deliberately NOT a sealed payload: these arms must reach the guard BEFORE
    any KEM work, and a real seal would make the arm depend on a decapsulation
    it is not testing.
    """
    return recovery.RecoveryPayload(bytes(recovery.KEM_CIPHERTEXT_SIZE),
                                    bytes(recovery.AMOUNT_BYTES
                                           + recovery.TAG_SIZE))


@pytest.fixture(scope="module")
def keypair():
    return recovery.generate_keypair()


def _load_pre_fix(blob: str):
    """Execute the pre-fix blob inside the real `pqct` package namespace."""
    raw = subprocess.run(["git", "cat-file", "blob", blob], cwd=str(ROOT),
                         capture_output=True, check=True).stdout
    source = raw.decode("utf-8")
    module = types.ModuleType("pqct._recovery_prefix")
    module.__file__ = str(ROOT / "pqct" / "recovery.py")
    module.__package__ = "pqct"
    sys.modules["pqct._recovery_prefix"] = module
    try:
        exec(compile(source, module.__file__, "exec"), module.__dict__)
    finally:
        sys.modules.pop("pqct._recovery_prefix", None)
    return module


# --------------------------------------------------------------------------
# the fix: both entry points answer a bad width in the module's own class
# --------------------------------------------------------------------------

@pytest.mark.parametrize("width", BAD_WIDTHS)
def test_seal_refuses_a_bad_width_in_this_modules_own_class(keypair, width):
    with pytest.raises(recovery.RecoveryError):
        recovery.seal(keypair.public, 1, NOTE_ID, bit_width=width)


@pytest.mark.parametrize("width", BAD_WIDTHS)
def test_open_payload_refuses_a_bad_width_in_the_same_class(width):
    with pytest.raises(recovery.RecoveryError):
        recovery.open_payload(keypair_secret(), _payload(), NOTE_ID,
                              bit_width=width)


def keypair_secret():
    """A well-sized secret key; open_payload checks its length first."""
    return bytes(recovery.SECRET_KEY_SIZE)


def test_the_two_entry_points_agree_on_every_bad_width(keypair):
    """The claim in one assertion: same question, same class, both sides."""
    for width in BAD_WIDTHS:
        seal_class = _class_of(lambda w=width: recovery.seal(
            keypair.public, 1, NOTE_ID, bit_width=w))
        open_class = _class_of(lambda w=width: recovery.open_payload(
            keypair_secret(), _payload(), NOTE_ID, bit_width=w))
        assert seal_class is open_class, (
            f"bit_width={width}: seal raised {seal_class.__name__} and "
            f"open_payload raised {open_class.__name__}; a caller cannot write "
            f"one handler for one rule")


def _class_of(fn):
    try:
        fn()
    except BaseException as exc:  # noqa: BLE001 - the class IS the subject
        return type(exc)
    raise AssertionError("the call was ACCEPTED, so there is no class to compare")


def test_the_range_policy_class_is_not_a_recovery_error():
    """The reason the two-vocabulary split matters, asserted rather than said.

    If these ever became related, the defect would be cosmetically invisible
    and this file's premise would be false — so the relation is pinned in BOTH
    directions, and both are pinned as the `ValueError` siblings they are.
    """
    assert not issubclass(range_policy.RangePolicyError, recovery.RecoveryError)
    assert not issubclass(recovery.RecoveryError, range_policy.RangePolicyError)
    assert issubclass(range_policy.RangePolicyError, ValueError)
    assert issubclass(recovery.RecoveryError, ValueError)


def test_a_caller_catching_recovery_error_catches_the_width_refusal(keypair):
    """The natural handler, written the way a caller would write it."""
    caught = False
    try:
        recovery.seal(keypair.public, 1, NOTE_ID, bit_width=0)
    except recovery.RecoveryError:
        caught = True
    assert caught, (
        "a bad width on seal escaped the module's own documented error class")


# ---------------------------------------------------------------- not relaxed

def test_the_value_bound_is_still_judged_by_amount_fits(keypair):
    """The fix adds a WIDTH guard and must not take over the VALUE guard.

    `amount_fits` returns False rather than raising for an unfitting amount, so
    the amount refusal below it must keep its own message. A fix that swallowed
    that into the width check would pass every arm above and lose the boundary
    the roadmap states.
    """
    width = 8
    with pytest.raises(recovery.RecoveryError) as caught:
        recovery.seal(keypair.public, 1 << width, NOTE_ID,
                      bit_width=width)
    assert "amount must satisfy" in str(caught.value), (
        "an over-width AMOUNT was refused by the wrong guard: "
        f"{caught.value}")


def test_a_legal_width_still_seals_and_opens(keypair):
    """The guard must not refuse an honest call, including at both endpoints."""
    for width in (range_policy.MIN_BIT_WIDTH, range_policy.MAX_BIT_WIDTH):
        payload = recovery.seal(keypair.public, 0, NOTE_ID,
                                bit_width=width)
        assert recovery.open_payload(keypair.secret, payload, NOTE_ID,
                                     bit_width=width) == 0


# --------------------------------------------------------------------------
# the negative control: by value, on the pre-fix blob
# --------------------------------------------------------------------------

def test_the_pre_fix_seal_leaked_a_foreign_error_class(keypair):
    """NEGATIVE CONTROL. The pre-fix module must fail the arms above.

    Four facts, so this arm cannot pass on a module that read nothing: the blob
    refuses the bad width at all (so it is the sealing path), it refuses it in a
    DIFFERENT class (so the defect is the vocabulary, not a missing check), the
    two classes are unrelated (so a caller's handler really does miss it), and
    the same blob's `open_payload` already raised `RecoveryError` (so the split
    is internal to one module rather than a tree-wide convention).
    """
    old = _load_pre_fix(PRE_FIX_BLOB)

    leaked = _class_of(lambda: old.seal(keypair.public, 1, NOTE_ID,
                                        bit_width=0))
    assert leaked is not old.RecoveryError, (
        "the pre-fix blob already raised its own RecoveryError for a bad "
        "width, so this control measures nothing")
    assert leaked is range_policy.RangePolicyError, (
        f"the pre-fix blob refused a bad width as {leaked.__name__}, not the "
        f"range policy class this pin is about")
    assert not issubclass(leaked, old.RecoveryError), (
        "the foreign class is a subclass of RecoveryError after all, so a "
        "caller's handler would catch it and there is no defect to pin")

    # ...and the SAME blob's other entry point was already correct, which is
    # what makes this one module disagreeing with itself.
    opened = _class_of(lambda: old.open_payload(keypair_secret(), _payload(),
                                                NOTE_ID, bit_width=0))
    assert opened is old.RecoveryError, (
        f"the pre-fix blob's open_payload raised {opened.__name__}, so the two "
        f"entry points were consistent and this pin is aimed at nothing")

    # The natural handler, on the pre-fix tree, MISSES the refusal. That is the
    # defect stated as the caller experiences it.
    escaped = False
    try:
        old.seal(keypair.public, 1, NOTE_ID, bit_width=0)
    except old.RecoveryError:
        pass
    except BaseException:  # noqa: BLE001 - the escape IS the measurement
        escaped = True
    assert escaped, (
        "a bad width did not escape a RecoveryError handler on the pre-fix "
        "tree, so the defect never existed")
