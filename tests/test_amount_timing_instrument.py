"""Pins the amount-timing INSTRUMENT, so a measurement cannot be vacuous.

WHY THIS EXISTS
---------------
`docs/ROADMAP.md` P3's side-channel item carried this named NOT-COVERED slice:

    "the `int.from_bytes`/`to_bytes` amount paths in `recovery.py` branch on
     value length only, but no cache-timing measurement was made"

Measuring it is easy to do badly. The failure mode this file exists to prevent is
an instrument that reports "flat" because it measured nothing, or reports a ratio
because the harness -- not the subject -- produced it. A timing claim is a claim
like any other, and its instrument needs the same negative control as any guard.

WHAT IS PINNED, AND WHAT IS DELIBERATELY NOT
--------------------------------------------
NOT pinned: a bound on the real amount paths. A timing assertion on the shipped
code would be flaky on a desktop under load, and this repository's own precedent
(tests/test_constant_time_secret_comparison.py) replaced a 1.43x timing bound
with a deterministic discriminator for exactly that reason. The real measurement
is recorded in the roadmap, with the numbers and the instrument that produced
them, so the next reader re-runs it instead of trusting a sentence.

PINNED here: that the instrument can distinguish. Two synthetic subjects go
through the SAME `best_us` harness as the real measurement:

  - a FLAT subject, whose work is identical at every magnitude, must report a
    spread close to 1.0 -- otherwise every future ratio is harness noise;
  - a STRONG subject, whose work scales by ~50x across the magnitude range, must
    report a spread well above the flat one -- otherwise the instrument cannot
    see an effect that is unambiguously there, and a "flat" verdict on the real
    code would mean nothing.

The strong effect is 50x rather than 1.1x on purpose: this test must not be
flaky, so it asserts only an effect far larger than any plausible scheduler
noise. A guard that fails intermittently is worse than no guard, because it
teaches the next reader to ignore it.

The instrument must also be complete: every magnitude must appear in every arm.
An arm that silently measured 6 of 7 magnitudes would report a smaller spread
than the truth.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTRUMENT = ROOT / "tools" / "measure_amount_timing.py"


def _load_instrument():
    """Import tools/measure_amount_timing.py by path (tools/ is not a package)."""
    spec = importlib.util.spec_from_file_location("measure_amount_timing", INSTRUMENT)
    assert spec is not None and spec.loader is not None, (
        f"cannot load the instrument at {INSTRUMENT}"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def instrument():
    return _load_instrument()


# --------------------------------------------------------------------------
# Guard 1: the instrument exists and is importable at all.
# --------------------------------------------------------------------------

def test_the_instrument_exists_and_exposes_its_harness():
    assert INSTRUMENT.is_file(), (
        f"the amount-timing instrument is missing at {INSTRUMENT} -- the roadmap "
        f"records a measurement whose producer no longer exists"
    )
    module = _load_instrument()
    for name in ("best_us", "measure", "MAGNITUDES", "AMOUNT_BYTES"):
        assert hasattr(module, name), (
            f"the instrument no longer exposes {name!r}; the arms below measure "
            f"nothing if the harness changed shape"
        )
    # Anti-vacuity: a magnitude sweep of fewer than three points cannot show a
    # trend, and an AMOUNT_BYTES that is not 8 contradicts the recorded payload
    # (8-byte amount) in docs/BALANCE_RECOVERY.md.
    assert len(module.MAGNITUDES) >= 3, (
        f"only {len(module.MAGNITUDES)} magnitudes; a sweep that narrow cannot "
        f"distinguish a trend from a single outlier"
    )
    assert module.AMOUNT_BYTES == 8


# --------------------------------------------------------------------------
# Guard 2: the instrument reports FLAT on a subject that is flat.
# --------------------------------------------------------------------------

def test_a_flat_subject_reports_a_spread_near_one(instrument):
    """Identical work at every magnitude must not produce a ratio.

    If this fails, every ratio the instrument prints for the real code is
    suspect, because the harness itself is manufacturing spread.
    """
    def constant_work() -> int:
        total = 0
        for i in range(64):
            total += i * i
        return total

    samples = [
        instrument.best_us(constant_work, iterations=2000, trials=5)
        for _ in range(4)
    ]
    spread = max(samples) / min(samples)
    # Generous on purpose: this arm asserts the absence of a LARGE artefact,
    # not the presence of a small one.
    assert spread < 2.0, (
        f"flat subject reported spread x{spread:.3f} -- the harness is producing "
        f"spread on subject-independent work, so no ratio it prints is "
        f"attributable to the subject"
    )


# --------------------------------------------------------------------------
# Guard 3: the instrument DOES see a subject whose work varies with magnitude.
# This is the negative control for the flat arm above.
# --------------------------------------------------------------------------

def test_the_harness_detects_a_subject_that_varies_with_magnitude(instrument):
    """~50x fewer iterations of equal work must show up as a large ratio.

    This is the arm that proves the previous guard is not vacuous: an instrument
    that reported ~1.0 for EVERYTHING would pass the flat arm and be useless.
    """
    def variable_work(scale: int) -> int:
        total = 0
        for i in range(scale * 40):
            total += i * i
        return total

    low = instrument.best_us(lambda: variable_work(1), iterations=400, trials=5)
    high = instrument.best_us(lambda: variable_work(50), iterations=400, trials=5)
    spread = high / low
    assert spread > 5.0, (
        f"a subject doing ~50x the work reported spread x{spread:.3f} -- the "
        f"instrument cannot see an effect far larger than anything the real "
        f"code could produce, so its 'flat' verdicts would be meaningless"
    )


# --------------------------------------------------------------------------
# Guard 4: measure() is complete -- every magnitude in every arm.
# --------------------------------------------------------------------------

def test_measure_reports_every_magnitude_in_every_arm(instrument):
    """An arm that dropped a magnitude would report a spread that is too small."""
    result = instrument.measure(iterations=200, trials=2)

    expected = {str(v) for v in instrument.MAGNITUDES}
    raw = result["raw_us"]
    assert set(raw) == {"to_bytes", "from_bytes", "control_compare_digest"}, (
        f"arms changed shape: {sorted(raw)}"
    )
    for arm, series in raw.items():
        assert set(series) == expected, (
            f"arm {arm!r} measured {sorted(series)} but the sweep names "
            f"{sorted(expected)} -- a missing magnitude shrinks the reported spread"
        )
        for key, value in series.items():
            assert value > 0, f"arm {arm!r} magnitude {key} reported {value}"

    assert set(result["summary"]) == set(raw), (
        "every arm must get a summary, or a flat arm could go unreported"
    )
    for arm, stats in result["summary"].items():
        assert stats["spread_ratio"] >= 1.0, (
            f"arm {arm!r} reports spread x{stats['spread_ratio']:.3f}; a maximum "
            f"over a minimum cannot be below 1, so the statistic is broken"
        )


# --------------------------------------------------------------------------
# Guard 5: the recorded measurement must match what the instrument now says
# about WHERE the effect is -- i.e. the roadmap must not claim flatness on the
# path that moves.
# --------------------------------------------------------------------------

def test_the_roadmap_records_the_measurement_instead_of_denying_one():
    """The roadmap's NOT-COVERED sentence must be gone, and replaced by numbers.

    This pins the deliverable rather than the timing: the open item asked for a
    measurement, so the doc must carry one. A roadmap that still says "no
    cache-timing measurement was made" after the measurement exists is a stale
    claim -- the exact defect class this repository keeps finding.
    """
    roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
    assert "no cache-timing measurement was made" not in roadmap, (
        "the roadmap still says no cache-timing measurement was made, but "
        "tools/measure_amount_timing.py exists and its numbers are recorded"
    )
    assert "measure_amount_timing" in roadmap, (
        "the roadmap does not name the instrument that produced its timing "
        "numbers, so the next reader cannot re-run them"
    )
