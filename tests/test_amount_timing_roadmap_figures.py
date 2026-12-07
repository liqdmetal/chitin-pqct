"""Pins that the roadmap bullet binds each ARM to its own figure, not just a word.

WHY THIS EXISTS
---------------
`tests/test_amount_timing_instrument.py` pins the instrument and pins that the
roadmap carries a measurement rather than denying one. Its roadmap guard read:

    assert "no cache-timing measurement was made" not in roadmap
    assert "measure_amount_timing" in roadmap

Both statements are about PRESENCE. Neither says which arm the recorded figures
belong to, and the bullet is 826 characters wide, so a figure can move to the
wrong arm -- or vanish -- while both assertions stay green.

MEASURED 2026-12-05 against five mutant copies of that bullet, each still naming
the instrument and still free of the denial sentence:

    mutant                              prefix guard    this guard
    swap the two arms' ratios           PASSES (defect)  fails by value
    claim BOTH arms flat                PASSES (defect)  fails by value
    int.to_bytes ratio deleted           PASSES (defect)  fails by value
    int.from_bytes ratio deleted         PASSES (defect)  fails by value
    arm names removed                    PASSES (defect)  fails by value

The swapped arm is the one that matters: the recorded measurement is that the
decode path is FLAT and the encode path MOVES, so exchanging x1.033 and x1.145
tells the next reader the exact opposite of what was measured while the doc
still "carries numbers and names the instrument".

WHAT IS PINNED, AND WHAT IS DELIBERATELY NOT
--------------------------------------------
NOT pinned: the ratios themselves. The roadmap says, in its own words, "re-run
the instrument rather than trusting this sentence", and a guard that freezes
1.033 would turn an honest re-run into a red suite. A pinned digit is not the
same thing as a pinned claim.

PINNED here: that each named arm carries a figure, that each arm's QUALIFIER
(flat vs moving) matches the recorded result, and that the arithmetic of the
sentence holds -- the flat arm's spread is below the moving arm's, and the
control used as the noise floor is below the moving arm too. Direction is what
survives a re-run; the digits are what do not.
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ROADMAP = ROOT / "docs" / "ROADMAP.md"

# The blob of tests/test_amount_timing_instrument.py BEFORE this guard existed.
# A literal sha, never `HEAD:` -- HEAD moves past the fix the moment it is
# committed, and a pin loaded from HEAD: becomes the fix.
PREFIX_SHA = "4fecd53f5bf3bc2a251659dd25b7e45b19fe179c"
PREFIX_REL = "tests/test_amount_timing_instrument.py"

# The whole object must be read from one string: the bullet is line-wrapped in
# the file, so a regex over raw text matches nothing once a phrase straddles a
# newline. Normalising whitespace is the difference between a guard that reads
# the sentence and one that reads the file's formatting.
_LEAD = "NOT COVERED, and this is most of the item"
_TAIL = "Pinned by `tests/test_amount_timing_instrument.py`"


def _bullet(text: str) -> str:
    """The 826-char bullet that carries the amount-timing figures."""
    try:
        start = text.index(_LEAD)
    except ValueError:  # pragma: no cover - guards the guard's own anchor
        raise AssertionError(
            "the roadmap no longer carries the amount-timing NOT-COVERED slice "
            "(anchor %r absent); this guard would read nothing" % _LEAD)
    try:
        end = text.index(_TAIL, start)
    except ValueError:  # pragma: no cover
        raise AssertionError(
            "the amount-timing bullet no longer ends with its pin line; the "
            "figure search below would run past the bullet into unrelated prose")
    return re.sub(r"\s+", " ", text[start:end])


def _arm_segment(bullet: str, arm: str) -> str:
    """The text that belongs to one arm, cut before the next arm or control.

    A plain search for a ratio after the arm name CROSSES SENTENCES, so an arm
    whose figure was deleted borrows its neighbour's and the guard goes green on
    the defect it exists to catch. Measured 2026-12-05 on the 'int.from_bytes
    ratio deleted' mutant: the unbounded regex walked into the encode arm's
    x1.145 and reported the decode path as moving. Each segment therefore ends
    at the next arm name or at the control.
    """
    found = None
    for m in re.finditer(r"int\." + arm + r"`?", bullet):
        seg = bullet[m.end():]
        for stop in (r"int\.from_bytes", r"int\.to_bytes",
                     r"hmac\.compare_digest"):
            cut = re.search(stop, seg)
            if cut is not None:
                seg = seg[:cut.start()]
        # The bullet QUOTES the historical claim ("the `int.from_bytes`/
        # `to_bytes` amount paths ... no cache-timing measurement was made")
        # before it records the measurement, so the first occurrence is not the
        # measured one. A segment only counts if it carries a figure.
        if re.search(r"\*\*x[0-9]+\.[0-9]+\*\*", seg):
            found = seg
    assert found is not None, (
        "the roadmap names int.%s but no figure follows it on the same clause; "
        "an arm with no number is the state this guard exists to refuse, and a "
        "figure that moved to another sentence reads exactly the same way" % arm)
    return found


def _figure(bullet: str, arm: str) -> tuple[str, float]:
    """The qualifier and ratio that belong to `int.<arm>`."""
    seg = _arm_segment(bullet, arm)
    m = re.search(r"\*\*x([0-9]+\.[0-9]+)\*\*", seg)
    assert m is not None, (
        "int.%s segment carries no figure: %r" % (arm, seg))
    return seg[:m.start()], float(m.group(1))


def _control_ratio(bullet: str) -> float:
    m = re.search(r"hmac\.compare_digest`.*?\*\*x([0-9]+\.[0-9]+)\*\*", bullet)
    assert m is not None, (
        "the bullet no longer records the hmac.compare_digest control's spread, "
        "so the flat arm has nothing to be flat RELATIVE TO and a reader cannot "
        "tell a measured floor from a claimed one")
    return float(m.group(1))


def check(text: str) -> None:
    """Raise AssertionError if the bullet's figures do not describe what moved.

    Kept as a plain function over the document TEXT so the negative control can
    run it against a mutant without touching the file on disk.
    """
    bullet = _bullet(text)
    flat_q, flat_r = _figure(bullet, "from_bytes")
    move_q, move_r = _figure(bullet, "to_bytes")
    ctrl_r = _control_ratio(bullet)

    assert "flat" in flat_q.lower(), (
        "int.from_bytes is described as %r, but the recorded measurement is that "
        "the DECODE path is FLAT (x%.3f) and the encode path moves; an arm "
        "labelled as moving sends the reader to the wrong path" % (flat_q, flat_r))

    assert "moves" in move_q.lower(), (
        "int.to_bytes is described as %r, but the recorded measurement is that "
        "the ENCODE path moves with magnitude; a doc that calls both arms flat "
        "denies the only effect it measured" % (move_q,))

    assert flat_r < move_r, (
        "the decode arm reads x%.3f and the encode arm x%.3f, so the arm the doc "
        "calls flat is NOT the smaller one -- the two figures have been "
        "exchanged, which states the opposite of the measurement while still "
        "carrying numbers" % (flat_r, move_r))

    assert ctrl_r < move_r, (
        "the hmac.compare_digest control reads x%.3f against the moving arm's "
        "x%.3f, so the control no longer establishes the noise floor the flat "
        "arm is measured against" % (ctrl_r, move_r))


# --------------------------------------------------------------------------
# Guards
# --------------------------------------------------------------------------

def test_the_roadmap_binds_each_arm_to_its_own_figure():
    """The sentence that records the amount-timing measurement."""
    check(ROADMAP.read_text(encoding="utf-8"))


def test_the_flat_arm_is_the_smaller_of_the_two_ratios():
    """Direction alone, so an honest re-run of the instrument keeps this green."""
    bullet = _bullet(ROADMAP.read_text(encoding="utf-8"))
    _, flat_r = _figure(bullet, "from_bytes")
    _, move_r = _figure(bullet, "to_bytes")
    assert flat_r < move_r, (
        "decode x%.3f is not below encode x%.3f; the recorded result is that "
        "only the encode path follows the magnitude" % (flat_r, move_r))


def test_the_control_is_recorded_as_the_floor():
    bullet = _bullet(ROADMAP.read_text(encoding="utf-8"))
    _, move_r = _figure(bullet, "to_bytes")
    ctrl_r = _control_ratio(bullet)
    assert ctrl_r < move_r, (
        "the control x%.3f is not below the moving arm x%.3f" % (ctrl_r, move_r))


# --------------------------------------------------------------------------
# Negative control: the pinned pre-fix guard, measured against the mutants
# --------------------------------------------------------------------------

_MUTANTS = [
    "swap the two arms' ratios",
    "claim BOTH arms flat",
    "int.to_bytes ratio deleted",
    "int.from_bytes ratio deleted",
    "arm names removed",
]


def _mutate(text: str, name: str) -> str:
    """Apply one named mutation to the bullet, leaving every anchor intact."""
    out = text
    if name == "swap the two arms' ratios":
        out = out.replace("**x1.033**", "**@TMP@**").replace(
            "**x1.145**", "**x1.033**").replace("**@TMP@**", "**x1.145**")
    elif name == "claim BOTH arms flat":
        out = out.replace("moves with magnitude at", "is FLAT at")
    elif name == "int.to_bytes ratio deleted":
        out = re.sub(r"moves with magnitude at \*\*x[0-9.]+\*\*",
                     "moves with magnitude (unmeasured)", out)
    elif name == "int.from_bytes ratio deleted":
        out = re.sub(r"is FLAT at \*\*x[0-9.]+\*\*", "is flat (unmeasured)", out)
    elif name == "arm names removed":
        out = out.replace("int.from_bytes", "the decode path").replace(
            "int.to_bytes", "the encode path")
    else:  # pragma: no cover
        raise AssertionError("unknown mutant %r" % (name,))
    assert out != text, (
        "the mutation %r changed nothing, so the arm below would measure the "
        "unmodified document and report a false negative" % (name,))
    return out


def _prefix_guard(tmp: pathlib.Path):
    """Materialise the PRE-FIX test module so its roadmap guard really runs.

    It reads `ROOT / "docs" / "ROADMAP.md"`, so the module is written under a
    temp directory whose own `docs/ROADMAP.md` holds the mutant. That way the
    old guard measures the mutant instead of this tree's document.
    """
    # PREFIX_SHA is a BLOB id, so it must be read with cat-file: `git show
    # <blob>:<path>` is a TREE lookup and dies "bad object".
    src = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "blob", PREFIX_SHA],
        capture_output=True, text=True, encoding="utf-8", check=True).stdout
    assert "measure_amount_timing" in src, (
        "PREFIX_SHA %s is not the pre-fix test module -- the control would pin "
        "something other than the guard under test" % PREFIX_SHA[:12])
    assert "binds each arm" not in src, (
        "PREFIX_SHA %s already carries this file's guard, so it is not the "
        "pre-fix tree and the control bounds nothing" % PREFIX_SHA[:12])

    target = tmp / "tests" / "test_prefix_amount_timing.py"
    target.write_text(src, encoding="utf-8", newline="")

    spec = importlib.util.spec_from_file_location(
        "prefix_amount_timing_instrument", target)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("name", _MUTANTS)
def test_negative_control_prefix_guard_accepts_a_mutated_bullet(name):
    """Red here, green on the pinned pre-fix tree -- by VALUE, not by absence.

    The pre-fix guard PASSES every one of these mutants while this guard refuses
    them, so "the mutants are harmless" cannot hold: the defect is measured as
    two verdicts disagreeing about the same document.
    """
    real = ROADMAP.read_text(encoding="utf-8")
    mutant = _mutate(real, name)

    with tempfile.TemporaryDirectory(prefix="amount-timing-prefix-") as d:
        tmp = pathlib.Path(d)
        (tmp / "docs").mkdir()
        (tmp / "tests").mkdir()
        # The mutant is written BEFORE the module loads, because the pre-fix
        # guard derives its ROOT from its own __file__ at import time.
        (tmp / "docs" / "ROADMAP.md").write_text(
            mutant, encoding="utf-8", newline="")
        pre = _prefix_guard(tmp)

        # The defect, measured: the pre-fix guard accepts the mutant in silence.
        # This MUST run inside the block -- the pre-fix guard reads its own
        # ROOT/docs/ROADMAP.md at call time, so calling it after the temporary
        # directory is gone raises FileNotFoundError and the control would be
        # measuring my harness instead of the guard.
        pre.test_the_roadmap_records_the_measurement_instead_of_denying_one()

    # Far arm: the guard in THIS file refuses the same document, so "the pre-fix
    # guard passed" cannot be true because the mutant was harmless.
    with pytest.raises(AssertionError):
        check(mutant)
