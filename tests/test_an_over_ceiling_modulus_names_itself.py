"""THE THIRD BOUND NAMED NOTHING, WHILE THE FIRST TWO NAMED THEIR PARAMETER.

MEASURED 2026-12-08 on DESKTOP-V52NF2O against `pqct/encoding.py`, which the
roadmap's P4 census names among the modules with NO mutation campaign at all.

`ring_parameters` bounds three things. Its own docstring states the contract
those messages must meet:

    "The parameter is what is wrong, so the parameter is what the message must
     name."

Two of the three bounds meet it. The third did not, because it was not a bound
of this function at all — it lived one call down inside `bigint`, so the
refusal was about an INTEGER rather than about a ring PARAMETER:

    ring_parameters(8, 4097, 2)         -> ring degree n=4097 is outside 1..4096
    ring_parameters(8, 12289, 65)       -> ring rows k=65 is outside 1..64
    ring_parameters(8, <520-bit q>, 2)  -> integer outside bounded encoding

The third line names no field and no limit. An operator hand-building a
profile is told that some integer, somewhere, is outside some bounds.

IT IS REACHABLE, NOT A BOUNDARY REFUSAL. The shipped constructor does not bound
q against `MAX_MODULUS_BITS`, so the object exists and the encoder is the first
thing to object:

    ToyParameters(n=8, q=<520-bit, = 1 mod 16>, k=2)   -> ACCEPTED
    wire_codec.encode_params(<that params>)            -> CodecError

`encode_params` re-raises the ValueError, so the codec's own refusal carried the
unnamed message out to the operator.

WHY THE WORDING MATTERS RATHER THAN BEING TIDINESS. Both messages refuse the
same input; only the cause differs. A message naming no field cannot tell a
caller whether to shrink q, shrink k, or stop using this ring at all — and the
one thing this file already records twice is that this repository keeps finding
surfaces that state a fact without stating its subject.

WHAT THIS DOES NOT CLAIM. The bound is unchanged — `bigint` accepts
`0 <= value < 1 << MAX_MODULUS_BITS`, and the new guard refuses exactly
`q >= 1 << MAX_MODULUS_BITS`, i.e. the same set, so `q = 2**512 - 1` still
round-trips. No new limit is invented here; only the sentence changes.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct import encoding as E  # noqa: E402

#: `pqct/encoding.py` at HEAD before this fix, i.e. the tree whose q ceiling was
#: enforced only by `bigint` one call down. Pinned by BLOB, never `HEAD:`.
PRE_FIX_BLOB = "c56e4c4afa991f30bf0ce454c67a7596500287a5"


def _load_pre_fix(blob: str):
    """The pre-fix module, exec'd by value from the pinned blob."""
    proc = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", blob], capture_output=True
    )
    if proc.returncode != 0:
        pytest.fail(
            "cannot read pinned pre-fix blob %s: %s"
            % (blob, proc.stderr.decode("utf-8", "replace")[:200])
        )
    raw = proc.stdout
    assert raw, "git returned no bytes for the recorded pre-fix blob"
    text = raw.decode("utf-8")

    # The blob must still be PRE-fix, or every control below measures the fix
    # against itself and passes for the wrong reason.
    if "outside the " in text and "bounded encoding" in text and "bit_length" in text:
        pytest.fail(
            "the pinned blob already carries the named q ceiling, so it is not "
            "the pre-fix source. blob=%s" % blob
        )
    if "return uint(n, 4) + bigint(q) + uint(k, 4)" not in text:
        pytest.fail(
            "the pinned blob does not end ring_parameters the way the pre-fix "
            "source did, so it is not the tree this pin is about. blob=%s" % blob
        )

    # Materialised in a TEMP dir, never inside the repo tree.
    tmp = Path(tempfile.mkdtemp(prefix="chitin-encoding-q-"))
    try:
        dest = tmp / "_encoding_q_prefix.py"
        dest.write_bytes(raw)
        spec = importlib.util.spec_from_file_location("pqct._encoding_q_prefix", dest)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["pqct._encoding_q_prefix"] = mod
        spec.loader.exec_module(mod)
    finally:
        # The module lives on in memory; the file is only read by exec_module.
        shutil.rmtree(tmp, ignore_errors=True)
    return mod


def _legal_ceiling_q(bits: int) -> int:
    """Largest q below 2**bits with q = 1 mod 16 (n=8), so only the ceiling is at issue."""
    q = (1 << bits) - 1
    return q - ((q - 1) % 16)


# ---------------------------------------------------------------- premises ---


def test_premise_legal_parameters_still_encode_byte_identically():
    """Without this the guards could be satisfied by refusing every modulus."""
    assert E.ring_parameters(8, 12289, 2) == (
        b"\x00\x00\x00\x08" + b"\x02\x30\x01" + b"\x00\x00\x00\x02"
    ), E.ring_parameters(8, 12289, 2)
    # The boundary the fix must NOT narrow: bigint accepts value < 2**512, so
    # 2**512 - 1 is the largest legal modulus and must round-trip. The length
    # prefix is one byte (64) and the body is exactly 64 bytes of 0xff, because
    # (512 + 7) // 8 == 64.
    assert E.bigint((1 << 512) - 1) == b"\x40" + b"\xff" * 64
    assert E.ring_parameters(1, (1 << 512) - 1, 1) == (
        b"\x00\x00\x00\x01" + b"\x40" + b"\xff" * 64 + b"\x00\x00\x00\x01"
    )


def test_premise_the_pinned_blob_is_pre_fix():
    """Stated so a reader knows the control below measures history, not a story."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    with pytest.raises(ValueError) as excinfo:
        pre.ring_parameters(8, _legal_ceiling_q(E.MAX_MODULUS_BITS + 8), 2)
    assert "bounded encoding" in str(excinfo.value), (
        "the pinned blob no longer refuses an over-ceiling modulus the way the "
        "pre-fix tree did: %s" % excinfo.value
    )


# ------------------------------------------------------------------ guards ---


def test_an_over_ceiling_modulus_names_the_modulus():
    """The guard. The refusal must say q, not 'an integer'."""
    q = _legal_ceiling_q(E.MAX_MODULUS_BITS + 8)
    with pytest.raises(ValueError) as excinfo:
        E.ring_parameters(8, q, 2)
    message = str(excinfo.value)
    assert "modulus" in message.lower(), (
        "the refusal does not name the modulus, so the caller cannot tell which "
        "of the three parameters to change: %r" % message
    )
    assert "q" in message, (
        "the refusal does not name the parameter q: %r" % message
    )


def test_an_over_ceiling_modulus_names_its_bound():
    """Naming the field without a limit still leaves the operator guessing."""
    q = _legal_ceiling_q(E.MAX_MODULUS_BITS + 8)
    with pytest.raises(ValueError) as excinfo:
        E.ring_parameters(8, q, 2)
    message = str(excinfo.value)
    assert str(E.MAX_MODULUS_BITS) in message, (
        "the refusal does not state the %d-bit bound it enforced, so the "
        "operator has no number to move q under: %r" % (E.MAX_MODULUS_BITS, message)
    )
    assert str(q.bit_length()) in message, (
        "the refusal does not state the size it was given, so the operator "
        "cannot see how far over the bound q sits: %r" % message
    )


def test_the_named_refusal_reaches_the_shipped_codec():
    """A correct message on an unreachable path fixes nothing.

    `ToyParameters` does not bound q against MAX_MODULUS_BITS, so this object
    exists and `encode_params` is the first thing to object. The codec's own
    refusal is what an operator actually reads.
    """
    from pqct.ring_commitment import ToyParameters
    from pqct.wire_codec import CodecError, encode_params

    q = _legal_ceiling_q(E.MAX_MODULUS_BITS + 8)
    params = ToyParameters(n=8, q=q, k=2)
    assert params.q == q, "the constructor rejected the over-ceiling q, so the "
    " " "codec path is not reachable and this arm measures nothing"
    with pytest.raises(CodecError) as excinfo:
        encode_params(params)
    message = str(excinfo.value)
    assert "modulus" in message.lower() and str(E.MAX_MODULUS_BITS) in message, (
        "the codec's refusal did not carry the named cause to the operator: %r"
        % message
    )


# ---------------------------------------------------------------- controls ---


def test_control_the_pre_fix_message_named_neither_field_nor_bound():
    """BY VALUE. On the pinned blob the same input produced a message naming
    no parameter and no limit, which is the defect this pin is about."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    q = _legal_ceiling_q(E.MAX_MODULUS_BITS + 8)
    with pytest.raises(ValueError) as excinfo:
        pre.ring_parameters(8, q, 2)
    old = str(excinfo.value)
    assert old == "integer outside bounded encoding", (
        "the pinned blob's message changed, so this control no longer measures "
        "the recorded defect: %r" % old
    )
    assert "q" not in old and "modulus" not in old.lower(), (
        "the pinned blob already named the field: %r" % old
    )
    assert str(E.MAX_MODULUS_BITS) not in old, (
        "the pinned blob already named the bound: %r" % old
    )


def test_control_the_other_two_bounds_still_name_theirs():
    """So this is a repair of one message, not a rewrite of three."""
    for args, field, bound in (
        ((E.MAX_RING_DEGREE + 1, 12289, 2), "n", E.MAX_RING_DEGREE),
        ((8, 12289, E.MAX_RING_ROWS + 1), "k", E.MAX_RING_ROWS),
    ):
        with pytest.raises(ValueError) as excinfo:
            E.ring_parameters(*args)
        message = str(excinfo.value)
        assert field in message and str(bound) in message, (
            "a bound that already named its parameter and limit stopped doing "
            "so: %r" % message
        )


def test_control_the_bound_is_the_same_set_bigint_enforced():
    """No new limit was invented: the refused set is unchanged.

    The pre-fix tree refused exactly `q >= 2**MAX_MODULUS_BITS` because that is
    bigint's rule. The fix must refuse the same set and only change the words.
    """
    pre = _load_pre_fix(PRE_FIX_BLOB)
    for bits in (E.MAX_MODULUS_BITS - 1, E.MAX_MODULUS_BITS, E.MAX_MODULUS_BITS + 1):
        q = _legal_ceiling_q(bits)
        def refuses(module):
            try:
                module.ring_parameters(8, q, 2)
                return False
            except ValueError:
                return True
        assert refuses(pre) == refuses(E), (
            "the fix changed WHICH moduli are refused, not only the wording: "
            "q with %d bits -> pre_fix refuses=%s, shipped refuses=%s"
            % (q.bit_length(), refuses(pre), refuses(E))
        )
