"""Pins the lattice-sampling leak instrument, so the measurement is not vacuous.

WHY THIS EXISTS
---------------
`docs/ROADMAP.md` line 236 keeps its side-channel item open, and its named
NOT-COVERED slice said:

    "no side-channel review exists for the lattice sampling paths under
     `protocol1_*.py`/`gaussian.py`. Those need their own measurement, not a
     docstring."

Both module docstrings already disclose "not constant-time". A disclosure is
not a measurement: it does not say WHICH value leaks, or by how much, and it
cannot be re-checked. `tools/measure_sampling_leak.py` measures the three
samplers by counting operations, and this file pins that instrument.

WHY OPERATION COUNTS AND NOT TIMING
-----------------------------------
This repository has been bitten by a flaky timing assertion before
(`tests/test_constant_time_secret_comparison.py` replaced a 1.43x timing bound
with a deterministic discriminator). The samplers here leak in a way that is
far cleaner to measure than a stopwatch allows: `sample_truncated` iterates its
support, so its ITERATION COUNT is a function of the returned value. That count
is exact, reproducible and needs no timing.

WHAT IS PINNED
--------------
Guard 1  the instrument exists and exposes the four arms.
Guard 2  the linear scan's iteration count is one-to-one with the value. This is
         the leak itself: a count that names the value means a local observer
         with a cache trace recovers the sample exactly.
Guard 3  the bisect sampler's probe count varies across the support, and its
         spread is smaller than the linear scan's. Both halves matter: if the
         bisect spread collapsed to 1, the sampler would have become
         value-independent and the recorded number would be stale; if it grew
         to the linear scan's, the two samplers would have been conflated.
Guard 4  the rejection sampler's draw count varies with the bound, so
         `_uniform_bounded` is measured rather than assumed.
Guard 5  the roadmap RECORDS the numbers rather than denying a measurement
         exists -- the defect this repo keeps re-finding is a doc sentence that
         outlived its code.

CONTROLS (must pass on any tree)
Control A  `_uniform_unit` reads exactly 32 bytes once per call: what constant
           work looks like. Without this, "the sampler leaks" could be a
           property of the byte source rather than of the sampler.
Control B  the linear-scan arm does exactly one byte-source read per draw, so
           its iteration count comes from the support walk and not from
           re-seeding.
Control C  the instrument's support size matches the profile it was built from,
           so an arm that silently measured 3 of 13 values cannot report a
           smaller spread than the truth.

NOT claimed here: what a remote observer sees, any cache model, the third-party
`pqcrypto` KEM/signature internals, or a bound on the sampling paths. The
samplers are research reference code and both docstrings say so; this file
measures them, it does not certify them.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTRUMENT = ROOT / "tools" / "measure_sampling_leak.py"
ROADMAP = ROOT / "docs" / "ROADMAP.md"


def _load_instrument():
    """Import tools/measure_sampling_leak.py by path (tools/ is not a package)."""
    spec = importlib.util.spec_from_file_location("measure_sampling_leak", INSTRUMENT)
    assert spec is not None and spec.loader is not None, (
        f"cannot load the instrument at {INSTRUMENT}"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _roadmap_side_channel_line() -> str:
    text = ROADMAP.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        if "side-channel" in line.lower() and "constant-time" in line.lower():
            return line
    raise AssertionError(
        "no roadmap line mentions both side-channel and constant-time; the "
        "recorded measurement this file pins has been detached from its item"
    )


# ---------------------------------------------------------------------------
# Guard 1: the instrument exists and exposes its arms.
# ---------------------------------------------------------------------------

def test_the_instrument_exists_and_exposes_all_four_arms():
    assert INSTRUMENT.is_file(), (
        f"the sampling-leak instrument is missing at {INSTRUMENT} -- the roadmap "
        f"records a measurement whose producer no longer exists"
    )
    module = _load_instrument()
    for name in (
        "measure_linear_scan",
        "measure_bisect",
        "measure_rejection",
        "measure_control",
    ):
        assert hasattr(module, name), (
            f"the instrument no longer exposes {name!r}; the arms below measure "
            f"nothing if the harness changed shape"
        )


# ---------------------------------------------------------------------------
# Guard 2: the linear scan's iteration count names the sampled value.
# ---------------------------------------------------------------------------

def test_linear_scan_iteration_count_is_one_to_one_with_the_value():
    """The leak: work in the walk identifies the sample exactly.

    `sample_truncated` walks `zip(profile.support, profile.weights)` and returns
    at the first cell whose running weight exceeds the target, so the number of
    iterations IS index+1. Distinct counts for every value means the sample is
    recoverable from work alone, with no cryptanalysis.
    """
    module = _load_instrument()
    result = module.measure_linear_scan()
    rows = result["rows"]

    # Anti-vacuity: assert what was parsed before judging it.
    assert len(rows) >= 5, (
        f"only {len(rows)} values measured; a sweep that narrow cannot show "
        f"one-to-one correspondence"
    )
    assert result["support"] == len(rows) or result["support"] == 2 * 6 + 1, (
        f"support {result['support']} does not match the {len(rows)} rows"
    )

    counts = [pulled for _, pulled, _ in rows]
    assert len(set(counts)) == len(counts), (
        f"iteration counts {counts} are not distinct -- the linear scan no "
        f"longer leaks the value, so the recorded measurement is stale and the "
        f"roadmap number must be re-derived"
    )
    # The walk must actually lengthen with the value: index+1, not a constant.
    assert counts == list(range(1, len(counts) + 1)), (
        f"iteration counts {counts} are not 1..{len(counts)}; the loop shape "
        f"changed and the 'iterations == index+1' claim no longer holds"
    )
    spread = max(counts) / min(counts)
    assert spread > 5.0, (
        f"iteration spread is only x{spread:.2f}; a small spread would mean the "
        f"walk is mostly constant work and the leak is milder than recorded"
    )


# ---------------------------------------------------------------------------
# Control A: the byte source does constant work.
# ---------------------------------------------------------------------------

def test_control_the_uniform_unit_reads_exactly_once():
    module = _load_instrument()
    control = module.measure_control()
    assert control["distinct"] == 1, (
        f"_uniform_unit reads varied across seeds: {control['reads']} -- then the "
        f"sampler's variation could come from the source, not the walk"
    )
    assert control["reads"][0] == 1, (
        f"_uniform_unit performed {control['reads'][0]} reads, expected 1"
    )


# ---------------------------------------------------------------------------
# Control B: the linear-scan arm's variation comes from the walk.
# ---------------------------------------------------------------------------

def test_control_the_linear_scan_takes_one_read_per_draw():
    """One read per draw proves the counting observes the SUPPORT WALK."""
    module = _load_instrument()
    rows = module.measure_linear_scan()["rows"]
    reads = [reads for _, _, reads in rows]
    assert set(reads) == {1}, (
        f"byte-source reads per draw were {reads}, expected all 1 -- if the arm "
        f"re-seeded, its iteration count would not isolate the walk"
    )


# ---------------------------------------------------------------------------
# Control C: the instrument measured the whole support.
# ---------------------------------------------------------------------------

def test_control_the_linear_scan_covered_the_whole_support():
    module = _load_instrument()
    result = module.measure_linear_scan()
    values = [value for value, _, _ in result["rows"]]
    tail = 6
    assert values == list(range(-tail, tail + 1)), (
        f"values measured were {values}; the arm must cover the full support "
        f"or its spread understates the truth"
    )


# ---------------------------------------------------------------------------
# Guard 3: the bisect sampler is measured, and is milder than the walk.
# ---------------------------------------------------------------------------

def test_bisect_probe_count_varies_but_stays_below_the_linear_scan():
    """Both directions matter, so the arm cannot pass trivially.

    If the probe count became constant the sampler would be value-independent
    and the recorded x1.33 would be stale. If it reached the linear scan's
    x13.00 the two samplers were conflated by the harness.
    """
    module = _load_instrument()
    bisect = module.measure_bisect()
    linear = module.measure_linear_scan()

    probes = [p for _, p in bisect["rows"]]
    assert len(probes) >= 5, (
        f"only {len(probes)} values probed; cannot characterise a spread"
    )

    bisect_spread = max(probes) / min(probes)
    linear_spread = max(
        pulled for _, pulled, _ in linear["rows"]
    ) / min(pulled for _, pulled, _ in linear["rows"])

    assert len(set(probes)) > 1, (
        f"bisect probe counts were all {probes[0]} -- the sampler no longer "
        f"varies with the value, so the recorded x{bisect_spread:.2f} is stale"
    )
    assert bisect_spread < linear_spread, (
        f"bisect spread x{bisect_spread:.2f} is not below the linear scan's "
        f"x{linear_spread:.2f} -- the two arms are measuring the same thing"
    )
    # A binary search over n cells is bounded by ceil(log2(n))+1 probes.
    assert max(probes) <= len(probes).bit_length() + 1, (
        f"bisect used {max(probes)} probes over {len(probes)} cells; more than a "
        f"binary search can take, so the counting is not observing bisect"
    )


# ---------------------------------------------------------------------------
# Guard 4: the rejection sampler's draws are measured, not assumed.
# ---------------------------------------------------------------------------

def test_rejection_draw_count_is_measured_and_can_exceed_one_per_value():
    """`_uniform_bounded` retries on out-of-range draws, so its count can vary.

    The bound must be recorded per bound, and at least one bound must show more
    draws than values -- otherwise the arm never exercised a rejection and
    'rejection leaks' would be an assumption.
    """
    module = _load_instrument()
    rows = module.measure_rejection()
    assert len(rows["rows"]) >= 3, (
        f"only {len(rows['rows'])} bounds measured; too few to show a trend"
    )
    for bound, draws, values in rows["rows"]:
        assert values > 0, f"bound {bound} produced no values"
        assert draws >= values, (
            f"bound {bound} took {draws} draws for {values} values; fewer draws "
            f"than values is impossible for one-draw-per-value sampling"
        )
    assert any(draws > values for _, draws, values in rows["rows"]), (
        "no bound showed a rejection event (draws > values); the arm never "
        "exercised the retry path it claims to measure"
    )


# ---------------------------------------------------------------------------
# Guard 5: the roadmap records the numbers instead of denying one exists.
# ---------------------------------------------------------------------------

def test_the_roadmap_records_the_measurement_instead_of_denying_it():
    line = _roadmap_side_channel_line()
    lowered = line.lower()

    assert "measure_sampling_leak" in line or "measure_sampling_leak.py" in line, (
        "the side-channel item does not name the instrument that measured the "
        "sampling paths, so the next reader cannot re-run it"
    )
    # The stale sentence this run replaced.
    assert "no side-channel review exists for the lattice sampling paths" not in lowered, (
        "the roadmap still says no side-channel review exists for the lattice "
        "sampling paths, while tools/measure_sampling_leak.py measures them"
    )
    # The numbers must be present, not merely referenced.
    for number in ("13", "1.33"):
        assert number in line, (
            f"the recorded measurement does not carry the figure {number}; a "
            f"sentence that names an instrument but no result is a pointer, "
            f"not a measurement"
        )
