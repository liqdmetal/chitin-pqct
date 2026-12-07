"""The reader half of the width rule: a zero-width field reads nothing and says 0.

THE DEFECT
----------
`pqct.encoding.uint` refuses a width that is not a positive `int`, and it states
why in the refusal it raises:

    a field of width 0 encodes to no bytes and is indistinguishable from an
    absent field

`pqct.wire_codec._Reader.uint` is the other end of that same boundary and checked
NONE of it:

    def uint(self, width: int) -> int:
        return int.from_bytes(self.take(width), "big")

MEASURED 2026-12-06 on DESKTOP-V52NF2O, driving both halves with the same widths
over a 6-byte buffer:

    width   encoding.uint (writer)   _Reader.uint (reader)
    0       ValueError, named        0, and pos UNCHANGED (no bytes read)
    -1      ValueError, named        CodecError "negative read length"
    True    ValueError, named        0 read from 1 byte (bool is an int)
    1.0     ValueError, named        *** TypeError from a slice index
    '1'     ValueError, named        *** TypeError from '<'

Two widths the writer calls REFUSED-NOT-A-FIELD were ACCEPTED by the reader.
Width 0 is the interesting one: it consumed nothing and returned zero, which is
precisely the absent-as-zero shape the writer's guard was added to prevent, one
function over. And two foreign types escaped as raw `TypeError` out of a codec
whose every other refusal is `CodecError`.

WHY THE TYPE HALF IS NOT PEDANTRY
---------------------------------
This repository already records the identical defect one module over.
`encoding.ring_parameters` let a non-int parameter escape as a `TypeError`
because the chained comparison raised before any type check, so
`wire_codec.encode_params` — which catches `ValueError` and re-raises
`CodecError` — handed the caller an unhandled traceback instead of a codec
refusal. The reader is the other end of that boundary and had none of it.

REACHABILITY IS NOT CLAIMED
---------------------------
Every shipped call site passes a literal 1/2/4/8 or `_coeff_width(params.q)`, and
`_coeff_width` is at least 1 for every legal `ToyParameters`: `__post_init__`
enforces `q > 2` and `q % (2n) == 1`, so the smallest legal q for n=8 is 17 and
the width is 1. No current caller can reach these arguments. What the absence
guarantees is that a FUTURE caller computing a width — the natural way, from
`value.bit_length()` or from a decoded length — gets a silent zero instead of a
refusal.

THE FIX
-------
`_Reader.uint` applies the writer's rule, in the reader's own vocabulary: a width
that is not a positive `int` raises `CodecError` naming the reason, not
`ValueError` (this module's refusal type) and not a leaked `TypeError`.

NEGATIVE CONTROL, BY VALUE. The control loads the pinned pre-fix source from its
git blob and requires it to ACCEPT width 0 — returning 0 with the cursor
unmoved — and to leak `TypeError` for a float width. A control that only lacked
the new message would prove nothing about the behaviour.
"""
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

#: `pqct/wire_codec.py` before this fix. A literal sha, never `HEAD:`, which
#: becomes the fix the moment this commits.
PRE_FIX_BLOB = "61a1a4eaf106e0bd2e580d618c5ca420a4383c4e"

from pqct import encoding as E  # noqa: E402
from pqct.wire_codec import CodecError, _Reader  # noqa: E402


def _load_pre_fix():
    """The pinned pre-fix module inside the real package, from a TEMP dir."""
    import pqct  # noqa: F401  (registers the real parent package)

    proc = subprocess.run(["git", "cat-file", "blob", PRE_FIX_BLOB],
                          cwd=str(REPO), capture_output=True)
    if proc.returncode != 0:
        pytest.fail("cannot read pinned pre-fix blob %s from %s: %s"
                    % (PRE_FIX_BLOB, REPO,
                       proc.stderr.decode("utf-8", "replace")[:200]))
    raw = proc.stdout
    assert raw, "git returned no bytes for the recorded pre-fix blob"
    tmp = Path(tempfile.mkdtemp(prefix="pqct-reader-width-prefix-"))
    dest = tmp / "_wire_codec_width_prefix.py"
    dest.write_bytes(raw)
    try:
        spec = importlib.util.spec_from_file_location(
            "pqct._wire_codec_width_prefix", dest)
        module = importlib.util.module_from_spec(spec)
        sys.modules["pqct._wire_codec_width_prefix"] = module
        spec.loader.exec_module(module)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return module


# ------------------------------------------------------------------ guards ---

def test_a_zero_width_read_is_refused_not_answered_with_zero():
    """THE GUARD. Pre-fix this returned 0 and moved the cursor by nothing."""
    reader = _Reader(b"\xaa\xbb")
    with pytest.raises(CodecError) as caught:
        reader.uint(0)
    message = str(caught.value)
    assert "width" in message, (
        "the refusal must name the WIDTH as the thing that is wrong, because "
        "the caller's next move is to fix how it computed it: %r" % (message,))
    assert reader.pos == 0, (
        "a refused read must not consume bytes; pos is %d" % (reader.pos,))


def test_the_two_halves_of_the_width_rule_agree():
    """THE PROPERTY, not five examples: whatever the writer refuses, the reader
    must refuse too, so one rule cannot drift into two.

    Compared on the VERDICT each half reaches for the same width.
    """
    widths = [0, -1, -8, True, 1.0, "1", None, 1, 2, 4, 8]
    disagreements = []
    for width in widths:
        try:
            E.uint(0, width)
            writer_refused = False
        except ValueError:
            writer_refused = True
        except TypeError:
            writer_refused = False        # a leak is not a refusal
        try:
            _Reader(b"\x00" * 16).uint(width)
            reader_refused = False
        except CodecError:
            reader_refused = True
        except TypeError:
            reader_refused = False        # a leak is not a refusal
        if writer_refused != reader_refused:
            disagreements.append(width)
    assert disagreements == [], (
        "the writer and the reader disagree about these widths: %r"
        % (disagreements,))


def test_a_foreign_width_type_raises_the_codecs_own_refusal():
    """A leaked TypeError is not a codec refusal: senders catch CodecError."""
    for width in (1.0, "1", None, 1.5):
        with pytest.raises(CodecError):
            _Reader(b"\x00" * 4).uint(width)


def test_a_bool_width_is_not_accepted_as_one():
    """`True` is an int, so it would read a byte and return 0 -- the same
    silent zero one width over."""
    with pytest.raises(CodecError):
        _Reader(b"\x00\x01").uint(True)


# ---------------------------------------------------------------- controls ---

def test_a_legal_width_still_reads_the_same_number():
    """CONTROL. The rule must not narrow what the codec accepts."""
    assert _Reader(b"\x00\x00\x00\x08").uint(4) == 8
    assert _Reader(b"\x00").uint(1) == 0
    assert _Reader(b"\xff").uint(1) == 255
    assert _Reader(b"\x30\x01").uint(2) == 12289


def test_a_truncated_read_still_names_truncation():
    """CONTROL for the other refusal on this path: bounds, not width."""
    with pytest.raises(CodecError) as caught:
        _Reader(b"\x00").uint(4)
    assert "truncated" in str(caught.value)


def test_a_negative_width_is_refused_the_same_way_the_writer_refuses_it():
    """NARROWED CLAIM. My first draft of this arm asserted take()'s "negative
    read length" message survived for width -1. It does not, and that is
    correct: the writer refuses -1 with its width rule (`got -1`), so a reader
    that mirrored only the zero case would put the two halves back out of step
    for every negative width.

    What matters is that the refusal is the codec's own and names the width.
    """
    with pytest.raises(CodecError) as caught:
        _Reader(b"\x00").uint(-1)
    assert "width" in str(caught.value), (
        "a negative width must be refused by the same rule as zero, naming the "
        "width, exactly as pqct.encoding.uint does: %r" % (str(caught.value),))
    # take() keeps its own refusal for its own callers, unchanged:
    with pytest.raises(CodecError) as direct:
        _Reader(b"\x00").take(-1)
    assert "negative" in str(direct.value), (
        "take() is a public read path too and must keep naming a negative "
        "LENGTH for the callers that pass a count rather than a width: %r"
        % (str(direct.value),))


# -------------------------------------------------------- negative control ---

def test_pre_fix_reader_answers_zero_for_a_zero_width_field():
    """NEGATIVE CONTROL BY VALUE on the pinned pre-fix blob.

    It must ACCEPT width 0 and return 0 with the cursor unmoved, and leak a
    TypeError for a float -- proving the guards above fail on the defect rather
    than on a new message.
    """
    pre = _load_pre_fix()

    reader = pre._Reader(b"\xaa\xbb")
    assert reader.uint(0) == 0, (
        "the pre-fix blob refused width 0, which is not what it did when this "
        "defect was measured")
    assert reader.pos == 0, (
        "the pre-fix blob consumed bytes for a zero-width field, so this "
        "control no longer reproduces the silent zero")

    with pytest.raises(TypeError):
        pre._Reader(b"\x00" * 4).uint(1.0)
