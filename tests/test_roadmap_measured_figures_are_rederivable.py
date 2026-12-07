"""Pins that the roadmap's measured figures still come out of the instrument.

WHY THIS EXISTS
---------------
`docs/ROADMAP.md`'s side-channel item tells its own reader:

    "Re-run the instrument rather than trusting this sentence."

That is an explicit admission that the figures in the sentence are NOT verified
by anything. The existing pin (`tests/test_sampling_leak_instrument.py`, guard 5)
checks only that the substrings `"13"` and `"1.33"` appear somewhere in the line,
so a sentence whose numbers had drifted to 13 and 1.33 in the wrong clauses --
or whose counts were right but whose support size was wrong -- would pass.

WHAT IS PINNED, AND WHAT IS DELIBERATELY NOT
--------------------------------------------
Pinned: every OPERATION-COUNT figure, compared against a fresh run of
`tools/measure_sampling_leak.py`. Operation counts are exact and reproducible
because the instrument counts loop iterations and probe calls rather than
timing them, so equality is the right assertion.

Pinned: the internal arithmetic of every quoted timing triple. The sentence
carries `**x1.145** (0.0515 -> 0.0590 us, a 0.0075 us absolute delta)`; those
three numbers must agree with each other (`0.0590/0.0515 = 1.146`,
`|0.0590-0.0515| = 0.0075`). Nothing checked that before, and a doc can quote
three mutually inconsistent numbers indefinitely.

NOT pinned, on purpose: the absolute microsecond values, and therefore the
timing ratios that depend on them. They drift between runs on a shared desktop,
and a pin asserting equality would be a flaky instrument -- the same reasoning
that made this repo replace a 1.43x timing bound with a deterministic
discriminator. Measured 2026-12-02 while writing this file, the `to_bytes` arm
read `x1.129 (0.0067 us, 0.0519-0.0587)` against the doc's
`x1.145 (0.0075 us, 0.0515-0.0590)`. The doc's instruction to re-run the
instrument is therefore the correct disclosure and is left as the sole claim
about those magnitudes.

Read the failed arm's message before "fixing" anything: a mismatch means the
CODE and the SENTENCE disagree, and which one is stale is a question for the
instrument, not for this file.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTRUMENT = ROOT / "tools" / "measure_sampling_leak.py"
ROADMAP = ROOT / "docs" / "ROADMAP.md"


def _load_instrument():
    """Import tools/measure_sampling_leak.py by path (tools/ is not a package)."""
    spec = importlib.util.spec_from_file_location("measure_sampling_leak_census", INSTRUMENT)
    assert spec is not None and spec.loader is not None, f"cannot load {INSTRUMENT}"
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _side_channel_text() -> str:
    """The roadmap line that carries the measurements, whitespace-collapsed."""
    text = ROADMAP.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        if "side-channel" in line.lower() and "constant-time" in line.lower():
            return " ".join(line.split())
    raise AssertionError(
        "no roadmap line mentions both side-channel and constant-time; the "
        "recorded measurement this file pins has been detached from its item"
    )


def _facts() -> dict:
    """A fresh run of every deterministic arm of the instrument."""
    instrument = _load_instrument()
    linear = instrument.measure_linear_scan()
    bisect = instrument.measure_bisect()
    rejection = instrument.measure_rejection()
    control = instrument.measure_control()

    linear_counts = [row[1] for row in linear["rows"]]
    bisect_counts = [row[1] for row in bisect["rows"]]
    return {
        "linear_distinct": len(set(linear_counts)),
        "linear_support": linear["support"],
        "linear_span": round(max(linear_counts) / min(linear_counts), 2),
        "bisect_distinct": len(set(bisect_counts)),
        "bisect_support": bisect["support"],
        "bisect_span": round(max(bisect_counts) / min(bisect_counts), 2),
        "rejection": {bound: (draws, values) for bound, draws, values in rejection["rows"]},
        "control_reads": control["reads"],
        "control_distinct": control["distinct"],
        "block_bytes": len(instrument._block_for(0, 6)),
    }


# --------------------------------------------------------------------------
# The census: every figure the sentence quotes, checked against the instrument.
# --------------------------------------------------------------------------

LINEAR = re.compile(r"(\d+) distinct counts over a (\d+)-value support, x([0-9.]+)")
BISECT = re.compile(r"(\d+) distinct counts of (\d+), x([0-9.]+)")
REJECTION = re.compile(r"(\d+) draws for (\d+) values at bound (\d+) and bound (\d+)")
CONTROL = re.compile(r"reads exactly (\d+) bytes once per call")
TIMING = re.compile(
    r"\*\*x([0-9.]+)\*\* \(([0-9.]+) -> ([0-9.]+) us, an? ([0-9.]+) us absolute delta\)"
)


def _census(text: str, facts: dict) -> list[str]:
    """Every figure in `text` that disagrees with `facts`, named with both values.

    Returning a list (rather than asserting inline) is what lets the controls
    drive this over synthetic sentences, so a check that only runs on today's
    document cannot go quiet when the sentence is rewritten.
    """
    problems: list[str] = []

    def claim(pattern, label, pairs):
        found = pattern.search(text)
        if found is None:
            problems.append(f"{label}: the sentence no longer states this figure at all")
            return
        for quoted, measured, field in pairs(found):
            if quoted != measured:
                problems.append(f"{label}: sentence says {field}={quoted}, instrument measures {measured}")

    claim(
        LINEAR,
        "linear scan",
        lambda m: [
            (int(m.group(1)), facts["linear_distinct"], "distinct iteration counts"),
            (int(m.group(2)), facts["linear_support"], "support size"),
            (float(m.group(3)), facts["linear_span"], "span"),
        ],
    )
    claim(
        BISECT,
        "bisect",
        lambda m: [
            (int(m.group(1)), facts["bisect_distinct"], "distinct probe counts"),
            (int(m.group(2)), facts["bisect_support"], "support size"),
            (float(m.group(3)), facts["bisect_span"], "span"),
        ],
    )

    found = REJECTION.search(text)
    if found is None:
        problems.append("rejection: the sentence no longer states the draw count at all")
    else:
        quoted_draws, quoted_values = int(found.group(1)), int(found.group(2))
        for bound in (int(found.group(3)), int(found.group(4))):
            measured = facts["rejection"].get(bound)
            if measured is None:
                problems.append(f"rejection: the instrument no longer measures bound {bound}")
                continue
            draws, values = measured
            if (quoted_draws, quoted_values) != (draws, values):
                problems.append(
                    f"rejection: sentence says {quoted_draws} draws / {quoted_values} values "
                    f"at bound {bound}, instrument measures {draws} draws / {values} values"
                )

    found = CONTROL.search(text)
    if found is None:
        problems.append("control: the sentence no longer states the byte count at all")
    else:
        quoted = int(found.group(1))
        if quoted != facts["block_bytes"]:
            problems.append(
                f"control: sentence says {quoted} bytes per draw, the byte source returns "
                f"{facts['block_bytes']}"
            )
        if any(reads != 1 for reads in facts["control_reads"]):
            problems.append(
                f"control: the sentence says 'once per call' but reads per call are "
                f"{facts['control_reads']}"
            )

    # Timing triples are checked for internal agreement only -- see the module
    # docstring for why the absolute values are not compared.
    triples = TIMING.findall(text)
    if not triples:
        problems.append("timing: the sentence no longer states a ratio with its endpoints")
    for ratio, low, high, delta in triples:
        ratio, low, high, delta = float(ratio), float(low), float(high), float(delta)
        actual_ratio = round(max(low, high) / min(low, high), 3)
        if abs(actual_ratio - ratio) > 0.0015:
            problems.append(
                f"timing: the sentence's own endpoints {low} -> {high} give a ratio of "
                f"{actual_ratio}, but it quotes x{ratio}"
            )
        actual_delta = round(abs(high - low), 4)
        if abs(actual_delta - delta) > 0.0001:
            problems.append(
                f"timing: the sentence's own endpoints {low} -> {high} give a delta of "
                f"{actual_delta} us, but it quotes {delta} us"
            )

    return problems


# --------------------------------------------------------------------------
# Guards: each figure the sentence quotes must still come out of the instrument.
# --------------------------------------------------------------------------

def test_linear_scan_figures_are_actually_measured():
    facts = _facts()
    text = _side_channel_text()
    found = LINEAR.search(text)
    assert found is not None, (
        "the roadmap no longer states the linear-scan figures; an instrument that "
        "is not quoted is not recorded"
    )
    assert (int(found.group(1)), int(found.group(2)), float(found.group(3))) == (
        facts["linear_distinct"],
        facts["linear_support"],
        facts["linear_span"],
    ), (
        f"roadmap says {found.group(1)} distinct over a {found.group(2)}-value "
        f"support at x{found.group(3)}; the instrument measures "
        f"{facts['linear_distinct']} over {facts['linear_support']} at "
        f"x{facts['linear_span']}. One of the two is stale -- re-run "
        f"tools/measure_sampling_leak.py to find out which"
    )


def test_bisect_figures_are_actually_measured():
    facts = _facts()
    found = BISECT.search(_side_channel_text())
    assert found is not None, "the roadmap no longer states the bisect figures"
    assert (int(found.group(1)), int(found.group(2)), float(found.group(3))) == (
        facts["bisect_distinct"],
        facts["bisect_support"],
        facts["bisect_span"],
    ), (
        f"roadmap says {found.group(1)} distinct of {found.group(2)} at "
        f"x{found.group(3)}; the instrument measures {facts['bisect_distinct']} of "
        f"{facts['bisect_support']} at x{facts['bisect_span']}"
    )


def test_rejection_named_bounds_are_actually_measured():
    facts = _facts()
    found = REJECTION.search(_side_channel_text())
    assert found is not None, "the roadmap no longer states the rejection draw count"
    draws, values = int(found.group(1)), int(found.group(2))
    for bound in (int(found.group(3)), int(found.group(4))):
        measured = facts["rejection"].get(bound)
        assert measured is not None, (
            f"the roadmap quotes bound {bound}, which the instrument no longer "
            f"measures; bounds measured: {sorted(facts['rejection'])}"
        )
        assert measured == (draws, values), (
            f"roadmap says {draws} draws for {values} values at bound {bound}; "
            f"the instrument measures {measured[0]} draws for {measured[1]}"
        )


def test_the_control_arms_byte_count_is_the_byte_sources_own_size():
    facts = _facts()
    found = CONTROL.search(_side_channel_text())
    assert found is not None, "the roadmap no longer states the control's byte count"
    assert int(found.group(1)) == facts["block_bytes"], (
        f"roadmap says the control reads {found.group(1)} bytes per call; the byte "
        f"source returns {facts['block_bytes']}"
    )
    assert all(reads == 1 for reads in facts["control_reads"]), (
        f"the sentence says 'once per call' but the control reads per call are "
        f"{facts['control_reads']} -- a control that reads more than once is not "
        f"the constant-work arm the sentence describes"
    )


def test_quoted_timing_triples_agree_with_themselves():
    text = _side_channel_text()
    triples = TIMING.findall(text)
    assert triples, (
        "the roadmap no longer states a timing ratio together with the endpoints "
        "it was computed from, so its arithmetic can no longer be checked"
    )
    for ratio, low, high, delta in triples:
        ratio, low, high, delta = float(ratio), float(low), float(high), float(delta)
        assert abs(round(max(low, high) / min(low, high), 3) - ratio) <= 0.0015, (
            f"the sentence quotes x{ratio} but its own endpoints {low} -> {high} "
            f"give {round(max(low, high) / min(low, high), 3)}; three numbers that "
            f"do not agree with each other are three unmeasured numbers"
        )
        assert abs(round(abs(high - low), 4) - delta) <= 0.0001, (
            f"the sentence quotes a {delta} us delta but its own endpoints "
            f"{low} -> {high} give {round(abs(high - low), 4)} us"
        )


def test_the_whole_sentence_agrees_with_the_instrument():
    problems = _census(_side_channel_text(), _facts())
    assert not problems, "the recorded measurement disagrees with the instrument:\n  " + "\n  ".join(problems)


# --------------------------------------------------------------------------
# Controls: must pass on any tree, and prove the checks above are not vacuous.
# --------------------------------------------------------------------------

def _faithful_sentence(facts: dict) -> str:
    """A sentence written from the instrument's own output.

    Controls mutate THIS rather than the live document. A control that edits
    `_side_channel_text()` by literal replacement depends on the document still
    containing that literal -- so on a drifted document the replacement silently
    does nothing and the control fails for the drift instead of for its own
    subject. Measured 2026-12-02 in the negative-control run: two controls went
    red over `byte-drift` and `ratio-drift` for exactly that reason, which would
    read as "the control is broken" when the guard was working correctly.
    """
    bound_a, bound_b = 3, 1000
    return (
        f"measured: {facts['linear_distinct']} distinct counts over a "
        f"{facts['linear_support']}-value support, x{facts['linear_span']:.2f} "
        f"span; {facts['bisect_distinct']} distinct counts of {facts['bisect_support']}, "
        f"x{facts['bisect_span']:.2f}; "
        f"{facts['rejection'][bound_a][0]} draws for {facts['rejection'][bound_a][1]} "
        f"values at bound {bound_a} and bound {bound_b}, while the control reads "
        f"exactly {facts['block_bytes']} bytes once per call; moves at "
        f"**x1.145** (0.0515 -> 0.0590 us, a 0.0075 us absolute delta)"
    )


def test_control_a_faithful_sentence_passes_every_check():
    facts = _facts()
    faithful = _faithful_sentence(facts)
    assert _census(faithful, facts) == [], (
        "a sentence written from the instrument's own output must pass; if it does "
        "not, the census is wrong and every red it reports is noise"
    )


def test_control_b_a_drifted_count_is_caught_by_value():
    facts = _facts()
    base = _faithful_sentence(facts)
    drifted = base.replace(
        f"{facts['linear_distinct']} distinct counts over a",
        "11 distinct counts over a",
        1,
    )
    assert drifted != base, "control B's own substitution did not apply"
    problems = _census(drifted, facts)
    assert any("distinct iteration counts" in p and "11" in p for p in problems), (
        "a sentence whose linear-scan count drifted was not caught naming the old "
        f"value; a check that cannot name what changed is not a check. Got: {problems}"
    )


def test_control_c_a_ratio_that_contradicts_its_endpoints_is_caught():
    facts = _facts()
    base = _faithful_sentence(facts)
    inconsistent = base.replace("**x1.145**", "**x2.000**", 1)
    assert inconsistent != base, "control C's own substitution did not apply"
    problems = _census(inconsistent, facts)
    # Assert on the value, not the formatting: the census reports the quoted
    # ratio as parsed (`x2.0`), so a substring check for the source text
    # `x2.000` would fail on a check that in fact worked.
    assert any(p.startswith("timing:") and "2.0" in p for p in problems), (
        "a ratio that contradicts its own endpoints was not caught; the arithmetic "
        f"arm is vacuous. Got: {problems}"
    )


def test_control_d_the_two_strengths_are_not_conflated():
    facts = _facts()
    assert facts["linear_span"] > facts["bisect_span"], (
        f"the linear scan measures x{facts['linear_span']} and the bisect "
        f"x{facts['bisect_span']}; if these ever meet, the sentence's claim that "
        f"one leaks harder than the other is unsupported and the two arms have "
        f"been conflated by the harness"
    )
    assert facts["control_distinct"] == 1, (
        f"the byte source's read counts vary ({facts['control_reads']}), so the "
        f"'constant work' control is not measuring constant work"
    )


def test_control_e_a_missing_figure_is_caught_not_ignored():
    facts = _facts()
    base = _faithful_sentence(facts)
    stripped = base.replace(f"exactly {facts['block_bytes']} bytes once per call", "once per call", 1)
    assert stripped != base, "control E's own substitution did not apply"
    problems = _census(stripped, facts)
    assert any("control" in p and "no longer states" in p for p in problems), (
        "a sentence that dropped the control's figure entirely passed silently; a "
        f"deleted claim must not read as a satisfied one. Got: {problems}"
    )
