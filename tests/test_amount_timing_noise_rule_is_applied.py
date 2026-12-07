"""THE INSTRUMENT STATED A NOISE RULE IN PROSE THAT NO CODE APPLIED.

THE DEFECT
----------
`tools/measure_amount_timing.py` documents its own decision procedure in its
METHOD section:

    "A control arm -- `hmac.compare_digest` over a fixed 8-byte buffer, whose
     input to the comparison is constant -- establishes what "flat" looks like
     in this harness on this machine. Any spread at or below the control's is
     noise."

`measure()` computed three spread ratios and stopped. Nothing compared an arm to
the control, so the comparison happened in a human's head and was written into
`docs/ROADMAP.md` as a verdict the tool never produced.

MEASURED 2026-12-06 on DESKTOP-V52NF2O, four consecutive default runs of the
shipped instrument, the control arm's own spread:

    x1.273    x1.522    x1.254    x1.620

against the **x1.021** that `docs/ROADMAP.md` records for that same control, with
`int.from_bytes` recorded as "FLAT at **x1.033**, indistinguishable from the
`hmac.compare_digest` control's **x1.021**". On this loaded desktop -- 94% GPU,
395 processes -- every control run cleared the arm's own recorded figure, so
"indistinguishable from the control" is no longer true of the numbers the
instrument prints. A RECORDED verdict had drifted off its own instrument and
nothing in the tree could notice, because nothing compared the two.

That is this repository's standing class on the INSTRUMENT axis: a conclusion
that no measurement produced, sitting in a document as if one had.

WHAT WAS CHANGED
----------------
`judge(summary)` applies the documented rule per arm and `measure()` publishes
its result as `verdicts`; `main()` prints it. Three outcomes, kept apart:

    "at_or_below_control"  the arm's spread is within this harness's noise
    "above_control"        the arm moved more than the noise floor, with
                           `exceeds_by` stating the margin
    "unjudged"             the control produced no usable spread, so this
                           harness has NO noise floor today

`unjudged` exists because defaulting an absent control to 1.0 would manufacture
a floor nobody measured -- the same absent-as-zero collapse this repository keeps
finding, one module over.

This is a fact about the INSTRUMENT, never a leak claim: an arm above the control
is where a value-dependent effect WOULD show, and an arm at or below it means
this harness cannot separate that arm from noise today. What a remote observer
can see is still not claimed by the file, exactly as before.

WHAT IS PINNED
    PREMISE
        * the pinned pre-fix blob really is pre-fix (no `judge`, no `verdicts`)
        * the shipped instrument still exposes `judge` and its `measure()` still
          publishes `verdicts`, so the arms below cannot pass over a missing
          function
    GUARD (each fails on the behaviour above)
        * an arm whose spread exceeds the control is reported `above_control`
        * an arm at or below the control is reported `at_or_below_control`
        * the verdict carries the margin, so a reader is not asked to divide
        * a control that produced no usable spread yields `unjudged`, never a
          manufactured floor
        * `measure()` publishes the verdicts, so `judge` is not a function
          nothing calls
    CONTROL
        * the pre-fix source, exec'd by value from the pinned blob, must have no
          `judge` and must publish no `verdicts` in `measure()`'s payload.
          Without this the guards could be vacuous.

DELIBERATELY NOT PINNED
    A timing bound. A flaky timing assertion is a broken instrument -- this
    repository settled that in `tests/test_constant_time_secret_comparison.py`
    and again in `tests/test_amount_timing_instrument.py`. So the arms below feed
    `judge()` synthetic summaries whose ratios are exact, and never time anything.
"""
from __future__ import annotations

import importlib.util
import math
import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTRUMENT = ROOT / "tools" / "measure_amount_timing.py"

#: `tools/measure_amount_timing.py` before the noise rule was applied in code,
#: pinned as a literal blob sha. Never `HEAD:` -- that becomes the fix the
#: moment this commits.
PRE_FIX_BLOB = "a3695917ff88b7ef20df017b563b853859aa35a3"


def _load_instrument():
    """Import tools/measure_amount_timing.py by path (tools/ is not a package)."""
    spec = importlib.util.spec_from_file_location("measure_amount_timing", INSTRUMENT)
    assert spec is not None and spec.loader is not None, (
        f"cannot load the instrument at {INSTRUMENT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def instrument():
    return _load_instrument()


def _summary(control: float | None, to_bytes: float, from_bytes: float) -> dict:
    """A synthetic summary whose ratios are exact, so no timing is asserted."""
    def arm(ratio: float, low: float = 1.0) -> dict:
        return {"min_us": low, "max_us": low * ratio,
                "spread_ratio": ratio, "abs_delta_us": low * ratio - low}
    return {"to_bytes": arm(to_bytes), "from_bytes": arm(from_bytes),
            "control_compare_digest": arm(control if control is not None
                                          else float("nan"))}


def _pre_fix_module():
    """The pre-fix module, exec'd by value from the pinned blob."""
    result = subprocess.run(["git", "cat-file", "-p", PRE_FIX_BLOB],
                            cwd=str(ROOT), capture_output=True)
    assert result.returncode == 0, (
        "cannot read the pinned pre-fix blob %s: %s"
        % (PRE_FIX_BLOB, result.stderr.decode("utf-8", "replace")[:200]))
    source = result.stdout.decode("utf-8", "replace")
    # Must still be PRE-fix, or every control below measures the fix against
    # itself and passes for the wrong reason.
    assert "def judge(" not in source, (
        "the pinned blob %s already defines judge(); it is not the pre-fix "
        "source" % PRE_FIX_BLOB)
    assert '"verdicts"' not in source, (
        "the pinned blob %s already publishes verdicts; it is not the pre-fix "
        "source" % PRE_FIX_BLOB)
    module = types.ModuleType("measure_amount_timing_pre_fix")
    module.__file__ = str(INSTRUMENT)
    sys.modules["measure_amount_timing_pre_fix"] = module
    exec(compile(source, str(INSTRUMENT), "exec"), module.__dict__)
    return module


# --------------------------------------------------------------------------
# PREMISE
# --------------------------------------------------------------------------

def test_the_pinned_blob_is_really_pre_fix():
    """The control is worthless if the blob already carries the fix."""
    source = subprocess.run(["git", "cat-file", "-p", PRE_FIX_BLOB],
                            cwd=str(ROOT), capture_output=True
                            ).stdout.decode("utf-8", "replace")
    assert "def judge(" not in source
    assert '"verdicts"' not in source


def test_the_shipped_instrument_exposes_judge(instrument):
    """The guards below need the function; a missing one must not pass them."""
    assert hasattr(instrument, "judge"), (
        "the instrument no longer defines judge(), so the noise rule is back "
        "to being prose nothing applies")
    verdicts = instrument.judge(_summary(control=1.3, to_bytes=1.1,
                                        from_bytes=1.9))
    assert set(verdicts) == {"to_bytes", "from_bytes"}, (
        f"judge() must answer per arm, got {sorted(verdicts)}")


# --------------------------------------------------------------------------
# GUARD
# --------------------------------------------------------------------------

def test_an_arm_above_the_control_is_named_as_such(instrument):
    """GUARD. The whole point: the comparison nobody made."""
    verdicts = instrument.judge(_summary(control=1.30, to_bytes=1.10,
                                        from_bytes=1.90))
    assert verdicts["from_bytes"]["verdict"] == "above_control", (
        "an arm whose spread exceeds the control's was not reported as "
        "above it: %r" % (verdicts["from_bytes"],))
    assert verdicts["to_bytes"]["verdict"] == "at_or_below_control", (
        "an arm within the noise floor was reported as above it: %r"
        % (verdicts["to_bytes"],))


def test_the_verdict_carries_the_margin(instrument):
    """GUARD. A verdict that makes the reader re-derive the gap is the defect."""
    verdicts = instrument.judge(_summary(control=1.30, to_bytes=1.10,
                                        from_bytes=1.90))
    assert verdicts["from_bytes"]["exceeds_by"] == pytest.approx(0.60), (
        "exceeds_by must state the margin over the control: %r"
        % (verdicts["from_bytes"],))
    assert verdicts["from_bytes"]["control_ratio"] == pytest.approx(1.30), (
        "the verdict must record WHICH floor it was judged against, or it "
        "cannot be re-read after the next run")


def test_the_boundary_is_at_or_below_control(instrument):
    """GUARD. The documented rule says AT or below, so equality is noise."""
    verdicts = instrument.judge(_summary(control=1.40, to_bytes=1.40,
                                        from_bytes=1.40))
    for arm in ("to_bytes", "from_bytes"):
        assert verdicts[arm]["verdict"] == "at_or_below_control", (
            "the documented rule is 'at or below the control is noise', so an "
            "arm equal to the control must not be called above it: %r"
            % (verdicts[arm],))


def test_a_missing_control_is_unjudged_not_a_manufactured_floor(instrument):
    """GUARD. No control is not a control of 1.0."""
    verdicts = instrument.judge(_summary(control=None, to_bytes=1.10,
                                        from_bytes=1.20))
    for arm in ("to_bytes", "from_bytes"):
        assert verdicts[arm]["verdict"] == "unjudged", (
            "with no usable control the arm must be UNJUDGED, not compared "
            "against an invented 1.0: %r" % (verdicts[arm],))
        assert verdicts[arm]["why"], (
            "an unjudged arm must say why, so an operator knows the harness "
            "had no floor rather than that the arm was clean")
        assert verdicts[arm]["control_ratio"] is None


def test_measure_publishes_the_verdicts(instrument):
    """GUARD. `judge` that nothing calls is the same defect one step over."""
    # No timing is asserted here: a tiny sweep exists only to prove the wiring.
    payload = instrument.measure(iterations=20, trials=1)
    assert "verdicts" in payload, (
        "measure() does not publish verdicts, so the noise rule is applied by "
        "a function no caller reaches")
    assert set(payload["verdicts"]) == {"to_bytes", "from_bytes"}, (
        f"verdicts must cover both arms, got {sorted(payload['verdicts'])}")
    for arm, verdict in payload["verdicts"].items():
        assert verdict["verdict"] in ("above_control", "at_or_below_control",
                                      "unjudged"), (
            f"{arm} carries an unknown verdict {verdict['verdict']!r}")


# --------------------------------------------------------------------------
# CONTROL
# --------------------------------------------------------------------------

def test_control_the_pre_fix_module_has_no_noise_rule():
    """CONTROL. The pinned pre-fix source must fail the guards BY VALUE."""
    pre = _pre_fix_module()
    assert not hasattr(pre, "judge"), (
        "the pre-fix module already defines judge(), so the guards above do "
        "not distinguish the two trees")
    payload = pre.measure(iterations=20, trials=1)
    assert "verdicts" not in payload, (
        "the pre-fix module already publishes verdicts, so the wiring arm "
        "passes on both trees")
    # And the payload it DID publish is exactly the three ratios, which is why
    # a reader had to compare them by hand.
    assert set(payload) >= {"summary", "raw_us"}
    ratios = payload["summary"]
    assert set(ratios) == {"to_bytes", "from_bytes", "control_compare_digest"}
