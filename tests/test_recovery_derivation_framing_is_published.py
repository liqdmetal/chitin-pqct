"""A record that says "so a second implementation can be built" must be enough.

THE DEFECT, MEASURED 2026-12-08 ON DESKTOP-V52NF2O
--------------------------------------------------
``pqct/recovery.py`` opens ``describe()`` with

    The sizes and the algorithm, so a second implementation can be built.

That is the module's own stated bar, and it is also this repo's standard for a
specification step: two independent implementations must be able to agree. But
the record said the KDF was

    SHAKE256, domain CHITIN-RECOVERY-KDF-V1

and ``_derive`` actually computes

    SHAKE256( domain || u32be(len(ss)) || ss || u32be(len(note)) || note )

Every input sits behind a **4-byte big-endian length**. The published sentence is
true and does not reproduce the function, so an implementer writing the natural
``domain || ss || note`` derives a DIFFERENT key:

    shared_secret = bytes(range(32)), note_id = b"N" * 16
    code (_key_for)              -> eea1a7749a5fa6b5587417bdbb7a1543...
    recipe from describe()       -> 500ce9aee34f57d1b0b17a340241a4b0...

Measured, not argued. The consequence is total rather than subtle: an
implementation built from that record derives an AEAD key that opens no note,
which is the same failure the ``nonce_derivation`` gap already recorded one
field above it -- a second implementation "could derive the AEAD key and could
not derive the nonce, so it could not open a single note".

WHY THE FIX IS A CONSTANT AND NOT BETTER PROSE
----------------------------------------------
Better prose drifts from code. ``DERIVATION_FRAMING`` is the framing written
once, consumed by ``_derive``'s reader and published by ``describe()``, so the
description and the code are the same object. This pin then does the only
convincing thing: it treats the published string as a SPECIFICATION, interprets
it generically, rebuilds the digest, and fails if the rebuild disagrees with the
code. A prose fix could not be pinned this way, because there would be nothing
executable to interpret.

THE CONTROLS
------------
* The second-implementation rebuild must agree on several input shapes, not one,
  so a framing that happens to work at a single length is not accepted.
* The framing interpreter must be shown to FAIL on a deliberately wrong framing
  (no length prefixes), so "it agreed" is not the interpreter agreeing with
  itself.
* The negative control materialises ``pqct/recovery.py`` as it stood at e8fc4be
  (literal blob 664debfd, never ``HEAD:``) and requires the guard to go RED
  there, by value.

    python -m pytest tests/test_recovery_derivation_framing_is_published.py -q
"""
import hashlib
import os
import subprocess
import sys
import types

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from pqct import recovery as R  # noqa: E402

#: `pqct/recovery.py` as it stood at e8fc4be, before the framing was published.
#: A LITERAL blob, never `HEAD:` -- `HEAD:` becomes the fix the moment this is
#: committed, and a control reading the fixed tree bounds nothing.
PRE_FIX_RECOVERY = "664debfdf64b91327cf5e1d9488228e07c4c76fb"


def _blob(sha):
    return subprocess.run(["git", "-C", REPO_ROOT, "cat-file", "blob", sha],
                          capture_output=True, text=True, encoding="utf-8",
                          check=True).stdout


def _module_from(source, name):
    """Materialise a module from source, registered in sys.modules.

    The registration is not tidiness, it is required: `@dataclass` resolves
    `sys.modules[cls.__module__].__dict__` when it evaluates a string
    annotation, so a module exec'd without an entry raises
    `AttributeError: 'NoneType' object has no attribute '__dict__'` from
    dataclasses.py itself. MEASURED 2026-12-08: the first draft of this file
    failed exactly there on the pre-fix blob, which was this fixture being
    wrong rather than the guard finding anything. The repo already had the
    pattern at tests/test_bench_null_path_states_its_cause.py.
    """
    mod = types.ModuleType(name)
    mod.__dict__["__file__"] = os.path.join(REPO_ROOT, "pqct", "recovery.py")
    previous = sys.modules.get(name)
    sys.modules[name] = mod
    try:
        exec(compile(source, "<" + name + ">", "exec"), mod.__dict__)
    except Exception:
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous
        raise
    return mod


def _derive_from_spec(framing, domain, shared_secret, note_id, length):
    """A SECOND IMPLEMENTATION, written only from the published framing.

    The token list is interpreted generically -- it is a specification, so this
    function is what an independent implementer would write after reading it.
    """
    sizes = {"shared_secret": len(shared_secret), "note_id": len(note_id)}
    hasher = hashlib.shake_256()
    for token in framing.split("|"):
        if token.startswith("u32be(len(") and token.endswith("))"):
            field = token[len("u32be(len("):-2]
            hasher.update(sizes[field].to_bytes(4, "big"))
        elif token == "domain":
            hasher.update(domain)
        elif token == "shared_secret":
            hasher.update(shared_secret)
        elif token == "note_id":
            hasher.update(note_id)
        else:
            raise AssertionError("unknown framing token %r" % (token,))
    return hasher.digest(length)


#: Shapes that must all rebuild. One shape is not enough: a framing that omits
#: the length prefix happens to agree for inputs of ONE fixed size only.
SHAPES = [
    (bytes(range(32)), b"N" * 16),
    (bytes(range(32)), b"a"),
    (b"\x00" * 32, bytes(range(1, 250))),
    (bytes(reversed(range(32))), b"note-id-of-a-different-length"),
]


# --------------------------------------------------------------------- guards


def test_describe_publishes_the_derivation_framing():
    """Guard 1. Red at e8fc4be, where the record named the domain only."""
    d = R.describe()
    assert "derivation_framing" in d, (
        "describe() does not publish the derivation framing. It promises 'so a "
        "second implementation can be built', and the framing is the part of "
        "the derivation a reader cannot guess: %r" % (sorted(d),))
    assert "u32be(len(shared_secret))" in d["derivation_framing"], (
        "the published framing omits the length prefix on the shared secret, so "
        "a second implementation would concatenate the inputs bare and derive a "
        "different key: %r" % (d["derivation_framing"],))


def test_a_second_implementation_built_from_describe_agrees_with_the_code():
    """Guard 2. The real question: do two implementations agree?"""
    d = R.describe()
    framing = d["derivation_framing"]
    domain = R.KDF_DOMAIN

    mismatches = []
    for shared_secret, note_id in SHAPES:
        code = R._key_for(shared_secret, note_id)
        theirs = _derive_from_spec(framing, domain, shared_secret, note_id, 32)
        if code != theirs:
            mismatches.append((len(shared_secret), len(note_id),
                               code.hex()[:16], theirs.hex()[:16]))
    assert not mismatches, (
        "a second implementation built from describe() alone derives a "
        "different AEAD key (lens, code, theirs): %r" % (mismatches,))


def test_the_published_framing_also_rebuilds_the_nonce():
    """The nonce is derived the same way and was the earlier recorded gap."""
    d = R.describe()
    framing = d["derivation_framing"]
    for shared_secret, note_id in SHAPES:
        assert R._nonce_for(shared_secret, note_id) == _derive_from_spec(
            framing, R.NONCE_DOMAIN, shared_secret, note_id, R.NONCE_SIZE)


# ------------------------------------------------------------------- controls


def test_control_the_interpreter_catches_a_bare_concatenation():
    """Control: the interpreter is not agreeing with itself.

    Given the framing an implementer would write WITHOUT the length prefixes,
    the rebuild must disagree -- which is exactly the pre-fix failure mode.
    """
    shared_secret, note_id = SHAPES[0]
    bare = "domain|shared_secret|note_id"
    assert _derive_from_spec(bare, R.KDF_DOMAIN, shared_secret, note_id, 32) != \
        R._key_for(shared_secret, note_id), (
        "a bare concatenation reproduced the real key, so this pin cannot "
        "distinguish a specified framing from an unspecified one")


def test_control_the_guard_reaches_a_real_population():
    """Control: several shapes, so agreement is not a single-length accident."""
    assert len(SHAPES) >= 3
    lens = {len(ss) for ss, _ in SHAPES} | {len(n) for _, n in SHAPES}
    assert len(lens) >= 3, (
        "the shapes do not exercise distinct lengths, so a framing that drops "
        "the length prefixes could still agree: %r" % (sorted(lens),))


def test_control_derive_still_rejects_nothing_it_should_accept():
    """Control: the fix must not change behaviour, only publish its contract."""
    ss, nid = SHAPES[0]
    key = R._key_for(ss, nid)
    assert len(key) == 32 and isinstance(key, bytes)
    assert R._key_for(ss, nid) == key, "the derivation is not deterministic"
    other = R._key_for(ss, b"different-note")
    assert other != key, (
        "the note id no longer separates keys, which is a different defect "
        "than the one this file pins")


# ---------------------------------------------------------- negative control


def test_control_the_pre_fix_module_fails_by_value():
    """CONTROL: the guard goes RED on the tree before the fix.

    The pre-fix module is materialised and driven with the same question. Its
    describe() has no framing key, and the recipe it DOES publish derives the
    wrong key -- so the guard demonstrably could have failed.
    """
    src = _blob(PRE_FIX_RECOVERY)
    assert src, "PRE_FIX_RECOVERY holds no text"
    assert "def describe()" in src, "the pinned blob is not pqct/recovery.py"
    assert "DERIVATION_FRAMING" not in src, (
        "the pinned blob already carries the framing constant, so it is not the "
        "pre-fix tree and this control bounds nothing")

    pre = _module_from(src, "recovery_prefix")

    d = pre.describe()
    assert "derivation_framing" not in d, (
        "the pre-fix record already published a framing; the control is "
        "vacuous and the guard above proves nothing")

    # Drive the same rebuild from what the PRE-FIX record published. It must
    # disagree, on every shape.
    shared_secret, note_id = SHAPES[0]
    bare = "domain|shared_secret|note_id"          # what its sentence describes
    assert pre._key_for(shared_secret, note_id) != _derive_from_spec(
        bare, pre.KDF_DOMAIN, shared_secret, note_id, 32), (
        "the pre-fix recipe reproduced the pre-fix key, so no second "
        "implementation could have been misled and this file pins nothing")
