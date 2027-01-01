"""THE WRITER EMITTED A RING HEADER ITS OWN READER REFUSES.

MEASURED 2026-12-08 on DESKTOP-V52NF2O against `pqct/encoding.py`, at blob
`cfe3bba8fe52957dd6bcdb17c2f7d8294e1f5ed3`, which the roadmap's P4 census names
among the modules with NO mutation campaign at all.

This is the class the repository already records one layer up, at `28fdfd3`:
"the seed generator could build a key its own decoder refuses". The same
question, one module over. The WRITER is `encoding.ring_parameters`. The READER
that consumes its bytes is `wire_codec.decode_params`, which rebuilds a
`ToyParameters` and therefore inherits `__post_init__`'s power-of-two rule.

AT THE PRE-FIX BLOB the writer bounded the degree only by `1..MAX_RING_DEGREE`:

    ring_parameters(8,   12289, 2)  -> 14 bytes   decode_params: OK
    ring_parameters(5,   12289, 2)  -> 14 bytes   decode_params: CodecError
                                                  "n must be a positive power
                                                   of two"
    ring_parameters(6,   12289, 2)  -> 14 bytes   the same refusal
    ring_parameters(3,   12289, 2)  -> 14 bytes   the same refusal
    ring_parameters(7,   12289, 2)  -> 14 bytes   the same refusal
    ring_parameters(9,   12289, 2)  -> 14 bytes   the same refusal
    ring_parameters(12,  12289, 2)  -> 14 bytes   the same refusal
    ring_parameters(100, 12289, 2)  -> 14 bytes   the same refusal

Seven non-powers, every one of them writing a header the reader refuses. Two
independent implementations that disagree about their accepted set produce
silently unreadable data at the seam, and `encoding`'s own module docstring
claims "bounded CANONICAL integer/parameter encoding" -- a canonical encoding
is one where the writer's accepted set IS the reader's accepted set.

WHY THE WRITER AND NOT THE READER. A reader must never guess. `decode_params`
refuses because the ring arithmetic needs the degree it is handed to be a power
of two (the negacyclic wrap of Z_q[x]/(x^n+1) is defined by it), and
`ToyParameters.__post_init__` enforces exactly that rule. The writer was the
one half missing it, so the writer is where it is added.

REACHABILITY IS STATED, NOT IMPLIED, and it is the honest caveat: every
production call site passes `params.n` from a `ToyParameters`, whose
`__post_init__` already refuses a non-power-of-two, so NO current caller can
reach this. It is fixed because the two halves of one format must agree before
a second implementation of either half exists -- and because a header produced
here is a permanent artifact, not a transient value.

NOTHING LEGAL MOVED. `n=1` IS a power of two (`1 & 0 == 0`) and still encodes,
as do 2, 4, 8 and 16; the bound is `__post_init__`'s, not a new one.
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
from pqct import wire_codec as W  # noqa: E402

#: `pqct/encoding.py` at HEAD before this fix, i.e. the writer that bounded the
#: degree only by `1..MAX_RING_DEGREE`. Pinned by BLOB, never `HEAD:`.
PRE_FIX_BLOB = "cfe3bba8fe52957dd6bcdb17c2f7d8294e1f5ed3"

#: Degrees that are legal integers in the bounded range but NOT powers of two.
NON_POWERS = (3, 5, 6, 7, 9, 12, 100)

#: Degrees that ARE powers of two and are inside `1..MAX_RING_DEGREE`.
POWERS = (1, 2, 4, 8, 16, 4096)



def legal_q(n: int) -> int:
    """A modulus legal for this degree on BOTH axes the reader enforces.

    `16*n + 1` is `1 mod 2n` by construction and exceeds 2 for n >= 1, so it
    satisfies `q > 2` and `q % (2 * n) == 1` together. Used instead of a single
    hardcoded 12289 because 12289 is only legal up to n=2048 -- at n=4096 it is
    4097 mod 8192, which the reader refuses, and a fixture that assumes one
    modulus for every degree would be testing the fixture's own bug.
    """
    return 16 * n + 1


#: `(n, q)` pairs the writer emitted and the reader refused, one per axis and
#: one showing the tree's OWN default modulus going illegal as the degree
#: scales up.
UNREADABLE = (
    (8, 12290),      # pow2 n, q = 2 mod 16
    (4, 19),         # pow2 n, q = 3 mod 8
    (4096, 12289),   # the tree's default modulus at a legal MAX degree
)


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
    if "power of two" in text:
        pytest.fail(
            "the pinned blob already carries the power-of-two refusal, so it is "
            "not the pre-fix source. blob=%s" % blob
        )
    if "return uint(n, 4) + bigint(q) + uint(k, 4)" not in text:
        pytest.fail(
            "the pinned blob does not end ring_parameters the way the pre-fix "
            "source did, so it is not the tree this pin is about. blob=%s" % blob
        )

    tmp = Path(tempfile.mkdtemp(prefix="chitin-encoding-pow2-"))
    try:
        dest = tmp / "_encoding_pow2_prefix.py"
        dest.write_bytes(raw)
        spec = importlib.util.spec_from_file_location(
            "pqct._encoding_pow2_prefix", dest
        )
        mod = importlib.util.module_from_spec(spec)
        sys.modules["pqct._encoding_pow2_prefix"] = mod
        spec.loader.exec_module(mod)
    finally:
        # The module lives on in memory; the file is only read by exec_module.
        shutil.rmtree(tmp, ignore_errors=True)
    return mod


# ---------------------------------------------------------------- premises ---

def test_premise_the_reader_refuses_a_non_power_of_two_degree():
    """The rule the writer must agree with exists on the reader side."""
    from pqct.ring_commitment import ToyParameters

    for n in NON_POWERS:
        with pytest.raises(ValueError) as excinfo:
            ToyParameters(n=n, q=12289, k=2)
        assert "power of two" in str(excinfo.value), (
            "the reader-side rule moved: ToyParameters(n=%d) refused with %r, "
            "which does not name a power-of-two rule" % (n, str(excinfo.value))
        )


def test_premise_a_legal_ring_still_constructs():
    """CONTROL for the arm above: a power-of-two degree is still accepted, so
    the premise is not 'everything raises'."""
    from pqct.ring_commitment import ToyParameters

    for n in (1, 2, 4, 8, 16):
        params = ToyParameters(n=n, q=12289, k=2)
        assert params.n == n


# ------------------------------------------------------------------ guards ---

def test_the_writer_refuses_a_degree_the_ring_cannot_use():
    """GUARD. Every non-power-of-two degree is refused, and the message names
    the parameter, the rule, and the reason."""
    for n in NON_POWERS:
        with pytest.raises(ValueError) as excinfo:
            E.ring_parameters(n, 12289, 2)
        message = str(excinfo.value)
        assert "power of two" in message, (
            "ring_parameters(n=%d) refused with %r, which does not name the "
            "power-of-two rule; a caller cannot act on a refusal that does not "
            "name its subject" % (n, message)
        )
        assert ("n=%d" % n) in message, (
            "ring_parameters(n=%d) refusal does not name the value: %r"
            % (n, message)
        )


def test_the_writers_accepted_set_is_the_readers_accepted_set():
    """GUARD. The property this pin exists for, asserted directly: for every
    degree the writer accepts, the reader accepts the bytes it wrote, and vice
    versa -- no header is emitted that cannot be read back."""
    for n in NON_POWERS + POWERS:
        writer_ok = True
        raw = b""
        try:
            raw = E.ring_parameters(n, 12289, 2)
        except ValueError:
            writer_ok = False

        reader_ok = False
        reader_error = ""
        if writer_ok:
            try:
                W.decode_params(W._Reader(raw))
                reader_ok = True
            except Exception as exc:  # noqa: BLE001 - the class is the finding
                reader_error = "%s: %s" % (type(exc).__name__, exc)

        assert writer_ok == reader_ok, (
            "degree n=%d: writer %s but reader %s (%s). A header emitted by one "
            "half of this format and refused by the other is data no second "
            "implementation can read -- the seam is the defect, whichever side "
            "moved. raw=%s"
            % (
                n,
                "ACCEPTED" if writer_ok else "REFUSED",
                "ACCEPTED" if reader_ok else "REFUSED",
                reader_error or "no error",
                raw.hex() or "(no bytes written)",
            )
        )


def test_the_writer_refuses_a_modulus_the_ring_cannot_use():
    """GUARD, SECOND AXIS. The reader also refuses `q % (2n) != 1`, so the
    writer must, or the seam is still open on the modulus."""
    for n, q in UNREADABLE:
        with pytest.raises(ValueError) as excinfo:
            E.ring_parameters(n, q, 2)
        message = str(excinfo.value)
        assert "1 mod 2n" in message, (
            "ring_parameters(n=%d, q=%d) refused with %r, which does not name "
            "the q = 1 mod 2n rule" % (n, q, message)
        )
        assert ("q=%d" % q) in message, (
            "the refusal does not name the modulus: %r" % message
        )


def test_every_legal_degree_still_round_trips():
    """GUARD. The repair removed nothing: each power-of-two degree in range
    still encodes and decodes to the same parameters, at a modulus legal for
    that degree."""
    for n in POWERS:
        q = legal_q(n)
        raw = E.ring_parameters(n, q, 2)
        params = W.decode_params(W._Reader(raw))
        assert (params.n, params.q, params.k) == (n, q, 2), (
            "n=%d q=%d round-tripped to %r" % (n, q, (params.n, params.q, params.k))
        )


def test_the_refusal_is_a_valueerror_not_a_foreign_class():
    """GUARD. `wire_codec.encode_params` catches ValueError and re-raises
    CodecError, so a refusal of any other class escapes the codec as an
    unhandled traceback."""
    for n in NON_POWERS:
        with pytest.raises(ValueError):
            E.ring_parameters(n, 12289, 2)


# ---------------------------------------------------------------- controls ---

def test_control_the_pre_fix_blob_wrote_an_unreadable_header():
    """CONTROL BY VALUE. At the pinned blob the writer ACCEPTED every
    non-power-of-two degree and emitted bytes the reader then refused. This is
    the defect, measured on the code that shipped it -- so the guards above are
    not vacuous."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    emitted = 0
    refused_by_reader = 0
    for n in NON_POWERS:
        raw = pre.ring_parameters(n, 12289, 2)
        emitted += 1
        with pytest.raises(Exception) as excinfo:
            W.decode_params(W._Reader(raw))
        assert "power of two" in str(excinfo.value), (
            "the reader refused n=%d for a different reason than the pin "
            "records: %r" % (n, str(excinfo.value))
        )
        refused_by_reader += 1
    assert emitted == len(NON_POWERS), (
        "the pre-fix blob refused some non-power degrees, so it is not the "
        "source this pin describes: emitted %d of %d"
        % (emitted, len(NON_POWERS))
    )
    assert refused_by_reader == emitted, (
        "only %d of %d pre-fix headers were refused by the reader"
        % (refused_by_reader, emitted)
    )


def test_control_the_pre_fix_blob_still_accepted_every_legal_degree():
    """CONTROL. The pre-fix writer was not refusing everything -- it accepted
    the same legal degrees the fixed writer accepts, so the defect is the
    DISAGREEMENT and not a blanket refusal."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    for n in POWERS:
        q = legal_q(n)
        raw_pre = pre.ring_parameters(n, q, 2)
        raw_now = E.ring_parameters(n, q, 2)
        assert raw_pre == raw_now, (
            "n=%d q=%d: the fix changed the bytes a legal degree encodes to, "
            "which would move every shipped vector" % (n, q)
        )


def test_control_the_guard_is_not_a_blanket_refusal():
    """CONTROL. A guard that refuses every degree would satisfy 'the writer
    never emits an unreadable header' while breaking the format. The fixed
    writer must still accept every legal degree and produce the SAME bytes the
    pre-fix writer produced for them."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    for n in POWERS:
        q = legal_q(n)
        assert E.ring_parameters(n, q, 2) == pre.ring_parameters(n, q, 2)


def test_control_the_pre_fix_blob_wrote_an_unreadable_modulus():
    """CONTROL BY VALUE, SECOND AXIS. At the pinned blob the writer emitted
    moduli the reader refused, including the tree's own default 12289 at a
    legal MAX degree. Without this arm the q guard above could be vacuous."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    for n, q in UNREADABLE:
        raw = pre.ring_parameters(n, q, 2)
        with pytest.raises(Exception) as excinfo:
            W.decode_params(W._Reader(raw))
        assert "1 mod 2n" in str(excinfo.value), (
            "the reader refused n=%d q=%d for a different reason than the pin "
            "records: %r" % (n, q, str(excinfo.value))
        )
