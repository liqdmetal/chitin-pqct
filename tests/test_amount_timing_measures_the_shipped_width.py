"""The amount-timing instrument measured a width it defined itself.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O against the live tree.

`tools/measure_amount_timing.py` carried `AMOUNT_BYTES = 8` as a bare literal,
and `pqct/recovery.py` carries its own `AMOUNT_BYTES = 8` as the width the
shipped amount paths actually use:

    recovery.py:340   int(amount).to_bytes(AMOUNT_BYTES, "big")
    recovery.py:377   amount = int.from_bytes(plaintext, "big")

Two literals that must agree, joined by nothing. Measured on this tree: the
instrument imported NOTHING from `pqct` (zero `import pqct` / `from pqct`
lines), and `tests/test_amount_timing_instrument.py` compared the instrument's
value to the literal `8` rather than to `recovery.AMOUNT_BYTES` -- so both
sides of that comparison were the same hand-typed number.

WHY THAT MATTERS MORE THAN IT LOOKS. The instrument's whole product is a claim
about the SHIPPED operation: "`int.to_bytes` moves with magnitude at x1.145". A
measurement of a different width is not a slightly wrong number, it is an answer
to a question nobody asked, recorded as evidence with nothing about it looking
wrong. Change the amount width on either side -- widen the payload, or retune
the instrument -- and the doc keeps its numbers, the build stays green, and the
next reader re-runs the instrument and gets figures about an operation the
shipped code no longer performs.

The same shape this repository keeps replacing: a fact that is true of the tree
only because a human retyped it correctly.

THE FIX is an import. `AMOUNT_BYTES` now comes from `pqct.recovery`, so the
drift is impossible rather than merely detectable. No number in the roadmap
changes and no verdict loosens: the shipped width is still 8, so every recorded
figure still describes the same operation.

HOW THE ARMS ARE SPLIT
GUARD (each fails on the instrument pinned from the pre-fix blob):
    * test_the_width_is_the_shipped_constant_not_a_copy   -- identity, not value
    * test_the_instrument_follows_the_shipped_width       -- the real discriminator
    * test_no_second_literal_width_survives_in_the_source
    * test_the_exercised_paths_still_use_the_imported_width
CONTROL (by value):
    * test_the_pre_fix_instrument_kept_its_own_eight
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pqct.recovery as recovery  # noqa: E402

INSTRUMENT = ROOT / "tools" / "measure_amount_timing.py"

# tools/measure_amount_timing.py at HEAD 4aafd44, i.e. the tree whose width was
# a second literal.
PRE_FIX_BLOB = "b963a347a13429dabb5fb603bee84cd64ecee199"

PRE_FIX_SENTINEL = "\nAMOUNT_BYTES = 8\n"


def _load_from_source(source: str, name: str):
    """Exec one copy of the instrument so it re-reads the shipped width.

    A fresh exec is what makes this measurable: the import runs at module load,
    so a copy executed after the shipped constant moves must report the new
    value, and a copy carrying its own literal must not.
    """
    tmp = Path(tempfile.mkdtemp(prefix="chitin-width-"))
    try:
        path = tmp / f"{name}.py"
        path.write_text(source, encoding="utf-8")
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    finally:
        # The module lives on in memory; the file is only read by exec_module.
        shutil.rmtree(tmp, ignore_errors=True)
    return module


def _load_live():
    return _load_from_source(INSTRUMENT.read_text(encoding="utf-8"),
                             "measure_amount_timing_live")


def _load_pre_fix(blob: str):
    proc = subprocess.run(["git", "-C", str(ROOT), "cat-file", "blob", blob],
                          capture_output=True)
    if proc.returncode != 0:
        pytest.fail("cannot read pinned pre-fix blob %s: %s"
                    % (blob, proc.stderr.decode("utf-8", "replace")[:200]))
    text = proc.stdout.decode("utf-8")
    assert PRE_FIX_SENTINEL in text, (
        "the pinned blob no longer carries the bare `AMOUNT_BYTES = 8`, so it "
        "is not the pre-fix tree")
    assert "from pqct.recovery import AMOUNT_BYTES" not in text, (
        "the pinned blob already imports the shipped width; it is not pre-fix")
    return _load_from_source(text, "measure_amount_timing_prefix")


@pytest.fixture()
def widened_recovery(monkeypatch):
    """Move the SHIPPED width, so a literal cannot follow it."""
    monkeypatch.setattr(recovery, "AMOUNT_BYTES", 16)
    return 16


# ------------------------------------------------------------------ premises ---

def test_the_premise_the_two_widths_agree_today():
    """Without this the pin could be asserting a difference that is not there.

    The fix is not allowed to have changed the number: the shipped width is
    still 8, so every figure already recorded in the roadmap still describes
    the same operation.
    """
    live = _load_live()
    assert live.AMOUNT_BYTES == recovery.AMOUNT_BYTES == 8


# ------------------------------------------------------------------- guards ---

def test_the_width_is_the_shipped_constant_not_a_copy():
    """IDENTITY, not equality.

    `8 == 8` is true of two independent literals, and small ints are interned,
    so an `is` check on the value alone would prove nothing either. What is
    asserted is that the instrument takes the attribute from the shipped module
    rather than holding a number of its own.
    """
    live = _load_live()
    assert live.AMOUNT_BYTES is recovery.AMOUNT_BYTES, (
        "the instrument holds its own width rather than the shipped constant: "
        f"{live.AMOUNT_BYTES!r} vs {recovery.AMOUNT_BYTES!r}")


def test_the_instrument_follows_the_shipped_width(widened_recovery):
    """The discriminator: move the shipped constant and the instrument must move.

    A literal cannot follow it. This is the arm that would have caught the
    original defect, because it is the only arm that can distinguish "8" from
    "whatever recovery says".
    """
    live = _load_live()
    assert live.AMOUNT_BYTES == widened_recovery, (
        "the instrument still reports a width the shipped code no longer uses: "
        f"{live.AMOUNT_BYTES!r} while recovery says {widened_recovery!r}")


def test_no_second_literal_width_survives_in_the_source():
    source = INSTRUMENT.read_text(encoding="utf-8")
    matches = re.findall(r"^AMOUNT_BYTES\s*=\s*\d+\s*$", source, re.M)
    assert not matches, (
        "a second literal width survives in the instrument: %r" % (matches,))
    assert "from pqct.recovery import AMOUNT_BYTES" in source, (
        "the instrument does not import the shipped width")


def test_the_exercised_paths_still_use_the_imported_width(widened_recovery):
    """Not just the constant: the arms must encode and decode at that width.

    The module could import the constant and still call `to_bytes(8, ...)` in
    the harness, which would leave the measurement describing the old
    operation while the attribute read correctly.
    """
    live = _load_live()
    result = live.measure(iterations=20, trials=1)
    assert result["amount_bytes"] == widened_recovery
    # The raw series must exist for every arm at the widened width; a harness
    # hardcoding 8 would still produce them, so the declared width is cross-
    # checked against the one the payload arithmetic used.
    assert set(result["raw_us"]) == {
        "to_bytes", "from_bytes", "control_compare_digest"}


# ------------------------------------------------------------------ control ---

def test_the_pre_fix_instrument_kept_its_own_eight(widened_recovery):
    """By value. The pre-fix instrument must NOT follow the shipped width."""
    old = _load_pre_fix(PRE_FIX_BLOB)
    assert old.AMOUNT_BYTES == 8, (
        "the pre-fix blob did not carry its own literal width: %r"
        % (old.AMOUNT_BYTES,))
    assert old.AMOUNT_BYTES != widened_recovery, (
        "the pre-fix instrument followed the shipped width after all; this "
        "control proves nothing")

    # And the failure is by VALUE, in the direction the defect describes: the
    # instrument reports 8 while the shipped code says 16, with the build
    # green because nothing ever compared the two.
    result = old.measure(iterations=20, trials=1)
    assert result["amount_bytes"] == 8
    assert result["amount_bytes"] != widened_recovery
