"""The four `wire_codec` campaign survivors, each CLASSIFIED by measurement.

WHERE THIS CAME FROM
--------------------
`docs/ROADMAP.md` P4 recorded the eighth campaign as **VOID, NOT MEASURED**: its
first run printed "11 applied 11 killed 11 survived 0 score 1.000" with its
CONTROL FAILED, which is the dangerous direction -- a perfect score from a broken
instrument -- so no count was claimed for it.

Measured on this tree with the control GREEN, that void is gone and the real
number is much worse than 1.000:

    slice: 17 files, unmutated copy 179 passed / 28 subtests green in 29.39 s
    11 mutants applied, 7 killed, 4 survived, 0 not applicable, SCORE 0.636

THE FOUR SURVIVORS SPLIT THREE WAYS, and only one is a hole. The other three are
recorded as what they measurably are, because this repository has twice paid for
calling a survivor a bug without measuring the code first.

  1. `coefficient_width_one_byte_too_wide` -- REAL HOLE, and the worst shape:
     the wire format's width rule is defended by NOTHING. See arm 1.

  2. `encode_coefficient_above_q_accepted` -- a BOUNDARY refusal, not reachable
     through the public API: `RingElement.__post_init__` refuses a non-canonical
     coefficient before the encoder ever sees one. Reaching the guard needs a
     hand-built object, and there the shipped encoder does refuse. See arm 3.

  3. `bigint_modulus_bound_removed` and 4. `params_validity_removed` -- REDUNDANT,
     MEASURED rather than argued: each still refuses through its only production
     caller, because `pqct.encoding.ring_parameters` catches the same input one
     frame down and raises. What changes is the MESSAGE, not the verdict -- which
     is why no arm here asserts merely "it still raises". See arms 4 and 5.

WHY THESE ARMS ARE NOT CAMPAIGN RUNNERS
---------------------------------------
Re-running the campaign here would cost 29 s per arm and would re-test the
harness, not the module. Each arm below applies the campaign's OWN anchor to the
real source in memory and drives one input that separates shipped from mutant.
Every discriminating arm is paired with the premise it rests on, so a wrong
premise reddens the arm instead of passing it.
"""
from __future__ import annotations

import types
from pathlib import Path

import pytest

from pqct.wire_codec import (
    MAX_MODULUS_BITS,
    CodecError,
    _Reader,
    _coeff_width,
    decode_element,
    decode_params,
    encode_element,
)
from pqct.ring_commitment import RingElement, ToyParameters

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "pqct" / "wire_codec.py"
SOURCE = TARGET.read_bytes().decode("utf-8").replace("\r\n", "\n")

from tools.mutate_wire_codec import MUTANTS  # noqa: E402

ANCHORS = {name: (old, new) for name, old, new, _claim in MUTANTS}


def _mutant(name: str):
    """The campaign's own replacement applied to the REAL source, in memory."""
    old, new = ANCHORS[name]
    assert SOURCE.count(old) == 1, (
        "anchor for %r occurs %d times in the shipped source; a stale anchor "
        "measures nothing" % (name, SOURCE.count(old))
    )
    module = types.ModuleType("pqct.wire_codec_" + name)
    module.__package__ = "pqct"
    module.__file__ = str(TARGET)
    exec(compile(SOURCE.replace(old, new, 1), str(TARGET), "exec"), module.__dict__)
    return module


def _verdict(fn):
    try:
        return ("ACCEPT", fn())
    except Exception as error:  # noqa: BLE001 - the class is the measurement
        return (type(error).__name__, str(error))


def _header(n: int, q: int, k: int) -> bytes:
    raw = q.to_bytes(max(1, (q.bit_length() + 7) // 8), "big")
    return n.to_bytes(4, "big") + bytes([len(raw)]) + raw + k.to_bytes(4, "big")


# ---------------------------------------------------------------- arm 1 ----


def test_the_wire_format_width_rule_is_defended_by_no_test():
    """REAL HOLE. Nothing in this tree calls the module's own `_coeff_width`.

    MEASURED: every `tests/*.py` file other than this one that mentions both
    `wire_codec` and `_coeff_width` -- there are none. `tests/test_v2_document_
    vectors.py` asserts the width rule against its OWN local copy of the
    function (its line 84 defines one), so a change to the shipped formula is
    invisible to it: a copy in a test defends nothing.

    What the tree does pin is literal byte vectors, at q=257 and q=17. Their bit
    lengths are 9 and 5, and that is exactly why they cannot catch this mutant:
    the two formulas agree everywhere except where `q.bit_length() % 8 == 0`,
    measured over q in 3..4096 as 128 disagreeing moduli (128..255, all of them
    bit length 8). No vector in the tree uses a modulus in that class.
    """
    boundary = [q for q in range(128, 256) if q.bit_length() == 8]
    assert len(boundary) == 128

    # The module agrees with the ceiling rule across the class it is untested on.
    for q in (128, 129, 241, 255, 256):
        assert _coeff_width(q) == (q.bit_length() + 7) // 8, q
    assert _coeff_width(241) == 1  # 8 bits of modulus fit in one byte
    assert _coeff_width(256) == 2  # 9 bits do not

    # No test in the tree asks the MODULE what the width is. Two files mention
    # the name and neither reads the shipped function: one only in prose, one
    # through a LOCAL copy a change to the module cannot move.
    importers = []
    for path in sorted((ROOT / "tests").glob("*.py")):
        if path.name == Path(__file__).name:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "wire_codec._coeff_width" in text:
            importers.append(path.name)
        for line in text.splitlines():
            stripped = line.lstrip()
            if "_coeff_width" in line and stripped.startswith(("from ", "import ")):
                importers.append(path.name)
    assert importers == [], (
        "a test now imports the module's width rule directly -- good, but this "
        "arm measures the gap and must be narrowed rather than deleted if the "
        "gap closes: %r" % importers
    )

    # PREMISE for that gap, and it is the sharper half: the file that DOES
    # assert the width rule never reads the module at all.
    vector_test = (ROOT / "tests" / "test_v2_document_vectors.py").read_text(
        encoding="utf-8"
    )
    assert "def _coeff_width(q: int) -> int:" in vector_test
    assert "wire_codec" not in vector_test, (
        "test_v2_document_vectors.py now references wire_codec; if it reads the "
        "shipped width function this arm's premise is gone and the real hole "
        "is closed"
    )


def test_the_untested_width_class_really_separates_the_two_formulas():
    """The mutant disagrees ONLY on the class no vector covers -- measured.

    At q=241 (legal for n=8: 241 = 1 mod 16) the shipped codec emits one byte
    per coefficient and the mutant emits two. Both round-trip against their own
    decoder, so no equality-based round-trip arm in this tree can separate them;
    the separation is the byte count.
    """
    mutant = _mutant("coefficient_width_one_byte_too_wide")
    assert _coeff_width(241) == 1
    assert mutant._coeff_width(241) == 2

    params = ToyParameters(n=8, q=241, k=2)
    element = RingElement.from_coeffs((240, 1, 2, 3, 4, 5, 6, 7), params)

    shipped_bytes = encode_element(element)
    mutant_bytes = mutant.encode_element(element)
    assert len(shipped_bytes) == 8
    assert len(mutant_bytes) == 16

    # Both are SELF-consistent -- which is why only a cross-measurement sees it.
    assert decode_element(_Reader(shipped_bytes), params).coeffs == element.coeffs
    assert (
        mutant.decode_element(mutant._Reader(mutant_bytes), params).coeffs
        == element.coeffs
    )

    # And they are NOT interchangeable: the one-byte format read as the two-byte
    # one splits every coefficient in half and leaves half the buffer unconsumed.
    reader = _Reader(mutant_bytes)
    splintered = decode_element(reader, params)
    assert splintered.coeffs == (0, 240, 0, 1, 0, 2, 0, 3)
    assert len(mutant_bytes) - reader.pos == 8

    # The disagreement set is exactly the multiple-of-8 bit-length class.
    disagree = [
        q
        for q in range(3, 4097)
        if (q.bit_length() + 7) // 8 != (q.bit_length() + 8) // 8
    ]
    assert len(disagree) == 128
    assert all(q.bit_length() % 8 == 0 for q in disagree)
    assert 241 in disagree and 257 not in disagree


# ---------------------------------------------------------------- arm 3 ----


def test_the_encode_side_guard_is_unreachable_without_a_hand_built_element():
    """A BOUNDARY refusal, and the constructor is what makes it one.

    `RingElement.__post_init__` refuses a non-canonical coefficient, so every
    element the public API can build is encodable. Reaching the encoder's own
    guard needs `object.__new__`, and at that boundary the shipped encoder does
    refuse while the mutant accepts and emits bytes the shipped decoder rejects.
    """
    params = ToyParameters(n=8, q=12289, k=2)

    # PREMISE: the public constructor is the wall.
    verdict = _verdict(lambda: RingElement(coeffs=(12289,) + (0,) * 7, params=params))
    assert verdict[0] == "EncodingError", verdict

    # Bound the wall to one object, the way a hostile caller would.
    hostile = object.__new__(RingElement)
    object.__setattr__(hostile, "coeffs", (12289,) + (0,) * 7)
    object.__setattr__(hostile, "params", params)

    assert _verdict(lambda: encode_element(hostile))[0] == "CodecError"
    mutant = _mutant("encode_coefficient_above_q_accepted")
    kind, payload = _verdict(lambda: mutant.encode_element(hostile))
    assert kind == "ACCEPT"
    assert isinstance(payload, bytes) and len(payload) == 16

    # The bytes the mutant emits are the malleability the docstring denies: the
    # shipped decoder refuses them, so the encoder and decoder disagree about
    # what a canonical element is.
    assert _verdict(lambda: decode_element(_Reader(payload), params))[0] == "CodecError"


# ---------------------------------------------------------------- arm 4 ----


def test_the_bigint_ceiling_is_backstopped_by_the_ring_parameter_check():
    """REDUNDANT, measured: the raw reader separates, the production path does not.

    `_Reader.bigint` has exactly ONE production caller -- `decode_params`. The
    campaign's mutant removes the ceiling and the raw reader accepts a 65-byte
    integer, but the SAME header still fails one frame down in
    `pqct.encoding.ring_parameters`, which enforces the same 512-bit bound and
    whose `ValueError` `decode_params` re-raises as `CodecError`.
    """
    cap = MAX_MODULUS_BITS // 8
    assert cap == 64
    over = 1 << (8 * (cap + 1) - 1)
    raw = over.to_bytes((over.bit_length() + 7) // 8, "big")
    assert len(raw) == cap + 1 and raw[0] != 0
    blob = bytes([len(raw)]) + raw

    assert _verdict(lambda: _Reader(blob).bigint())[0] == "CodecError"

    mutant = _mutant("bigint_modulus_bound_removed")
    kind, value = _verdict(lambda: mutant._Reader(blob).bigint())
    assert kind == "ACCEPT" and value == over

    # The production path refuses in BOTH trees, and the reason names the bound.
    shipped_path = _verdict(lambda: decode_params(_Reader(_header(8, over, 2))))
    mutant_path = _verdict(lambda: mutant.decode_params(mutant._Reader(_header(8, over, 2))))
    assert shipped_path[0] == "CodecError"
    assert mutant_path[0] == "CodecError"
    assert "bounded encoding" in mutant_path[1]

    # And the backstop is the ONLY caller: if a second one appears, this arm
    # must be re-measured rather than assumed still redundant.
    callers = sorted(
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "pqct").glob("*.py")
        if ".bigint()" in p.read_text(encoding="utf-8")
    )
    assert callers == ["pqct/wire_codec.py"], callers


# ---------------------------------------------------------------- arm 5 ----


def test_the_parameter_sanity_check_is_backstopped_and_only_the_message_moves():
    """REDUNDANT, measured on all three fields, with the MESSAGE as the finding.

    The shipped guard says "invalid ring parameters"; the mutant says which
    parameter is wrong and why. Both refuse, so a battery asserting only "it
    raises" cannot tell them apart -- the distinction is that the shipped
    refusal is the LESS informative one, and the backstop one frame down is the
    one that actually names the fault.
    """
    mutant = _mutant("params_validity_removed")

    cases = {
        "q=1": (8, 1, 2),
        "k=0": (8, 12289, 0),
        "n=0": (0, 12289, 2),
    }
    for label, (n, q, k) in cases.items():
        shipped = _verdict(lambda n=n, q=q, k=k: decode_params(_Reader(_header(n, q, k))))
        under = _verdict(lambda n=n, q=q, k=k, m=mutant: m.decode_params(m._Reader(_header(n, q, k))))
        assert shipped[0] == "CodecError", (label, shipped)
        assert under[0] == "CodecError", (label, under)
        assert shipped[1] == "invalid ring parameters", (label, shipped)
        # The mutant's message is the downstream one, which names the field.
        assert under[1] != shipped[1], (label, under)
        assert ("ring modulus q=" in under[1]) or ("ring rows k=" in under[1]) or (
            "ring degree n=" in under[1]
        ), (label, under)


# ---------------------------------------------------------------- arm 6 ----


def test_the_roadmap_states_this_score_instead_of_a_void():
    """The item may not still read as unmeasured, and may not round the score.

    A VOID was the honest state while the control failed. Once the control is
    green the number exists, and leaving the void in place is the same stale-
    open-item defect this item records for `protocol5` and for the P4 ticks.
    """
    roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
    start = roadmap.index("THE EIGHTH CAMPAIGN")
    end = roadmap.index("THE NINTH CAMPAIGN")
    paragraph = roadmap[start:end]

    assert "7 killed" in paragraph, paragraph[:400]
    assert "4 survived" in paragraph, paragraph[:400]
    assert "0.636" in paragraph or "7 of 11" in paragraph

    # The void is KEPT as history, because it is the reason the number was
    # missing -- but not as the campaign's current score.
    assert "EXISTS AND ITS SCORE IS **VOID" not in paragraph
    assert "was **VOID, NOT MEASURED**" in paragraph  # history, still stated
    assert "CONTROL FAILED" in paragraph  # and why the void happened
