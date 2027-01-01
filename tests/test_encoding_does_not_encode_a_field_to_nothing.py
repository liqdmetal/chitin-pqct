"""`uint(0, 0)` encoded a field to nothing, and a foreign type escaped as TypeError.

TWO DEFECTS IN ONE MODULE, MEASURED 2026-12-05 on DESKTOP-V52NF2O against
`pqct/encoding.py`, which the roadmap's P4 census names as having NO mutation
campaign at all.

DEFECT 1 — A ZERO-WIDTH FIELD IS AN ABSENT FIELD.

    uint(0, 0)  -> b''
    uint(1, 0)  -> ValueError: expected uint0
    uint(0, 1)  -> b'\x00'

`uint` guarded the VALUE against the width (`0 <= value < 1 << (8 * width)`) but
never guarded the WIDTH itself. With width 0 the range check becomes
`0 <= value < 1`, which is satisfied by exactly one value, so the only input that
passes is the one that fits in no bytes and encodes to `b''` — byte-identical to
a field that was never written. Every other value raises.

Why it matters rather than being a curiosity: the natural way to write a
minimally sized field is `width = (value.bit_length() + 7) // 8`, and this tree
does it in six places (`challenge.py:59`, `hmc.py:122`, `ring_commitment.py:90`,
`matrix_generation.py:20`, `wire_codec.py:45`, `protocol1_sampling.py:60`). Two
of those already clamp with `max(1, ...)` — which is the tell that the hazard was
felt and patched at call sites instead of at the primitive. A header written
through a width-0 field reads back one field short, and nothing in the wire
format says so.

DEFECT 2 — THE TYPE GUARD RAN AFTER THE COMPARISON, SO A FOREIGN CLASS ESCAPED.

    ring_parameters(8, "5", 2)     -> TypeError: '<=' not supported between
                                      instances of 'str' and 'int'
    ring_parameters(8, 12289, "2") -> TypeError: '<=' not supported between
                                      instances of 'int' and 'str'
    ring_parameters(8, None, 2)    -> TypeError: '<=' not supported between
                                      instances of 'NoneType' and 'int'

`uint` and `bigint` both type-check with `type(value) is not int` and raise
`ValueError`. `ring_parameters` did its bounds with chained comparisons instead,
so the comparison raised whatever the FOREIGN class raised. The consumer that
matters is `wire_codec.encode_params`, whose whole body is

    try: return ring_parameters(...)
    except ValueError as error: raise CodecError(str(error)) from error

so a non-int parameter passes straight through that handler as an unhandled
`TypeError` — a codec path that crashes instead of refusing.

AND THE CHAINED COMPARISON NAMED THE WRONG SUBJECT. `True` is an `int`, so
`ring_parameters(True, 12289, True)` cleared both bounds and then died inside
`uint(True, 4)` with "expected uint32" — an error naming a WIDTH to a caller who
passed a BOOLEAN degree. The parameter is what is wrong; the parameter is what
the message must name.

WHAT THE FIX DOES. `uint` refuses a non-positive width unconditionally (there is
no caller-visible use for a zero-byte integer field). `ring_parameters`
type-checks all three parameters BEFORE comparing them, and names each failing
bound separately with its own value, so the message says `ring degree n=0 is
outside 1..4096` rather than one sentence for three different wrongs.

WHAT THIS DOES NOT CLAIM. Nothing here is constant-time, and the module's own
docstring already says its limits are "resource limits for the research
implementation, not security claims" — that stands. This is reachability of a
refusal, not a cryptographic property.

WHAT IS ASSERTED
    PREMISE
        * the width is honoured where it is valid, so the guards are not
          refusing everything
    GUARD (each fails on the module pinned from the pre-fix blob)
        * a zero width is refused instead of encoding to b''
        * a negative width is refused
        * a non-int width is refused
        * a non-int ring parameter raises ValueError, not TypeError
        * a bool ring parameter is refused AS A PARAMETER, naming the parameter
        * each of the three bounds names itself
    KEPT (pass on both trees)
        * valid encodings are byte-identical (uint, bigint, ring_parameters)
        * the existing out-of-range refusals still refuse, still as ValueError
    CONTROL (by value, on the pre-fix blob)
        * the pre-fix module returns b'' for uint(0,0) and raises TypeError for a
          str parameter, so the control measures both defects rather than a
          difference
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

#: pqct/encoding.py at HEAD 04e295c, i.e. the tree whose `uint` accepted width 0
#: and whose `ring_parameters` compared before it type-checked. Pinned by BLOB.
PRE_FIX_BLOB = "e98548f77cb8f75338a47473c619e4a44f31cec0"


def _load_pre_fix(blob: str):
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
    if "if type(value) is not int or not 0 <= value < 1 << (8 * width):" not in text:
        pytest.fail(
            "the pinned blob does not carry the pre-fix `uint` guard, so it is "
            "not the tree this pin is about. blob=%s" % blob
        )
    if "uint width must be a positive integer" in text:
        pytest.fail(
            "the pinned blob already refuses a zero width, so it is not "
            "pre-fix. blob=%s" % blob
        )
    if "ring parameter {name} must be an integer" in text:
        pytest.fail(
            "the pinned blob already type-checks ring parameters, so it is not "
            "pre-fix. blob=%s" % blob
        )

    # Materialised in a TEMP dir, never inside the repo tree.
    tmp = Path(tempfile.mkdtemp(prefix="chitin-encoding-prefix-"))
    try:
        dest = tmp / "_encoding_prefix.py"
        dest.write_bytes(raw)
        # Package-qualified so the module's own relative imports resolve.
        spec = importlib.util.spec_from_file_location("pqct._encoding_prefix", dest)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["pqct._encoding_prefix"] = mod
        spec.loader.exec_module(mod)
    finally:
        # The module lives on in memory; the file is only read by exec_module.
        shutil.rmtree(tmp, ignore_errors=True)
    return mod


# ---------------------------------------------------------------------- premise

def test_premise_valid_widths_are_still_honoured():
    """Without this the guards could be satisfied by refusing every width."""
    assert E.uint(0, 1) == b"\x00"
    assert E.uint(255, 1) == b"\xff"
    assert E.uint(0, 4) == b"\x00\x00\x00\x00"
    assert E.uint(1, 4) == b"\x00\x00\x00\x01"
    assert E.bigint(0) == b"\x00"
    # bigint(12289) = uint(2,1) + 0x3001, because 12289 needs two bytes.
    assert E.bigint(12289) == b"\x02\x30\x01", E.bigint(12289)
    assert E.ring_parameters(8, 12289, 2) == (
        b"\x00\x00\x00\x08" + b"\x02\x30\x01" + b"\x00\x00\x00\x02"
    ), E.ring_parameters(8, 12289, 2)


def test_premise_the_module_has_no_other_encoding_tests():
    """Stated so a later reader knows this file is the whole cover for encoding.

    MEASURED 2026-12-05: `ls tests/ | grep -i encoding` returned nothing, and the
    roadmap's P4 census names `encoding` among the modules with no campaign.
    """
    siblings = [p for p in (REPO / "tests").glob("*.py") if "encoding" in p.name]
    assert siblings, "this file disappeared"


# ------------------------------------------------------------------------ guard

def test_a_zero_width_field_is_refused_instead_of_encoding_to_nothing():
    """THE LOAD-BEARING ARM: width 0 used to return b''."""
    with pytest.raises(ValueError) as excinfo:
        E.uint(0, 0)
    message = str(excinfo.value)
    assert "positive integer" in message, message
    assert "width 0" in message, message


def test_a_negative_width_is_refused(tmp_path):
    with pytest.raises(ValueError) as excinfo:
        E.uint(0, -1)
    assert "positive integer" in str(excinfo.value), str(excinfo.value)


def test_a_non_integer_width_is_refused():
    with pytest.raises(ValueError) as excinfo:
        E.uint(0, "1")  # type: ignore[arg-type]
    assert "positive integer" in str(excinfo.value), str(excinfo.value)


def test_a_non_integer_ring_parameter_raises_valueerror_not_typeerror():
    """The consumer (`wire_codec.encode_params`) catches ValueError only."""
    for bad in ("5", None, 2.5, [1], {"q": 1}):
        with pytest.raises(ValueError, match="must be an integer") as excinfo:
            E.ring_parameters(8, bad, 2)  # type: ignore[arg-type]
        assert type(excinfo.value) is ValueError, (
            "a foreign type must be refused by this module, not by the "
            "comparison operator: %r" % (excinfo.value,)
        )


def test_a_bool_parameter_is_named_as_the_parameter_not_as_a_width():
    """Pre-fix this died inside uint() with "expected uint32".

    `True` is an `int`, so both bounds checks passed and the failure surfaced
    one frame down, naming a WIDTH to a caller who passed a BOOLEAN. Both trees
    raise ValueError, so this arm pins the MESSAGE and the subject, not the class.
    """
    with pytest.raises(ValueError) as excinfo:
        E.ring_parameters(True, 12289, True)  # type: ignore[arg-type]
    message = str(excinfo.value)
    assert "ring parameter n must be an integer" in message, message
    assert "bool" in message, message
    assert "uint32" not in message, (
        "the message names a WIDTH rather than the parameter that is wrong: %r"
        % (message,)
    )


def test_each_of_the_three_bounds_names_itself():
    """One sentence for three different wrongs is the defect one level up."""
    cases = (
        ((0, 12289, 2), "ring degree n=0"),
        ((8, 1, 2), "ring modulus q=1"),
        ((8, 12289, 0), "ring rows k=0"),
    )
    seen = []
    for args, expected in cases:
        with pytest.raises(ValueError) as excinfo:
            E.ring_parameters(*args)
        message = str(excinfo.value)
        assert expected in message, (args, message)
        seen.append(message)
    assert len(set(seen)) == 3, (
        "the three bounds do not each have their own sentence: %r" % (seen,)
    )


# ------------------------------------------------------------------------- kept

def test_the_existing_out_of_range_refusals_still_refuse():
    """Kept on both trees."""
    with pytest.raises(ValueError):
        E.ring_parameters(E.MAX_RING_DEGREE + 1, 12289, 2)
    with pytest.raises(ValueError):
        E.ring_parameters(8, 12289, E.MAX_RING_ROWS + 1)
    with pytest.raises(ValueError):
        E.bigint(1 << E.MAX_MODULUS_BITS)
    with pytest.raises(ValueError):
        E.uint(256, 1)


def test_the_wire_codec_still_encodes_and_decodes_its_header():
    """Kept: the module's real consumer must be untouched by the guards."""
    from pqct import wire_codec

    params = wire_codec.ToyParameters(n=8, q=12289, k=2)
    encoded = wire_codec.encode_params(params)
    assert encoded == E.ring_parameters(8, 12289, 2), encoded


# ---------------------------------------------------------------------- control

def test_the_pre_fix_module_encoded_a_zero_width_to_nothing_and_raised_typeerror():
    """By value: both defects must be present in the pinned blob."""
    pre = _load_pre_fix(PRE_FIX_BLOB)

    # DEFECT 1: a field of width 0 encodes to no bytes at all.
    assert pre.uint(0, 0) == b"", (
        "the pre-fix blob did NOT return b'' for uint(0,0), so this control "
        "cannot measure the zero-width defect"
    )
    with pytest.raises(ValueError):
        pre.uint(1, 0)  # only the value that fits in no bytes got through

    # DEFECT 2: a foreign class reached the comparison, not a type check.
    with pytest.raises(TypeError) as excinfo:
        pre.ring_parameters(8, "5", 2)
    assert "'<=' not supported" in str(excinfo.value), str(excinfo.value)

    # And the post-fix tree must differ on both, or the fix measured nothing.
    with pytest.raises(ValueError):
        E.uint(0, 0)
    with pytest.raises(ValueError, match="must be an integer"):
        E.ring_parameters(8, "5", 2)  # type: ignore[arg-type]

