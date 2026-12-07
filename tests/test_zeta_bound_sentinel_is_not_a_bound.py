"""A defeated grinding bound and a one-attempt bound were the same number.

THE DEFECT, MEASURED 2026-12-10 on DESKTOP-V52NF2O
--------------------------------------------------
`GrindingReport.grinding_advantage_bound` published `0.0` as a SENTINEL meaning
"a favourable zeta was found, so no bound applies". But `-math.log2(1)` is also
`0.0`, and 0.0 log2 is the STRONGEST claim this property can make: success
probability 1 per attempt. So the two opposite ends of the answer were one
float. Driven over constructed reports differing only in what was found:

    A  found a zeta with peak 7 < 8   -> 0.0
    B  asked once, found nothing      -> -0.0
    identical value?                 True

The verdict strings differ, so a human reading `verdict` is fine. Everything
else is not: `summary()` rounds the property into JSON under
`log2_grinding_advantage_bound`, where a consumer sees one number and no way to
tell "the margin was ground down" from "we asked a single question". This is the
one-status-string-for-opposite-causes class on the figure axis, and the sentinel
chosen IS the dangerous value — a defeated protocol published as a maximally
strong one.

A report holding `attempts=0` was worse than either: `math.log2(0)` raised a bare
`ValueError: math domain error`, so a caller asking a report with no denominator
what it bounds got an exception from outside its own reach instead of a refusal.
That is the "figure published over a denominator that was never read" class,
arriving as a traceback.

WHAT THE FIX DOES
-----------------
`bound_unavailable` names why no number is on offer -- `favourable_zeta_found`,
`no_attempts`, or None when a real number is published. `grinding_advantage_bound`
returns None instead of a sentinel when nothing is claimed, because 0.0 is a real
and maximally alarming value here. `summary()` publishes None plus the cause, so
a JSON consumer can separate the two. `verdict` gained a `NO ATTEMPTS` branch so
it cannot format a None.

WHY EXISTING TESTS FAILED AND WERE REPAIRED, NOT RELAXED: two arms asserted
`grinding_advantage_bound == 0.0` while their own docstrings said the report must
"refuse to claim any advantage bound". `== 0.0` is satisfied BY the strongest
claim, so those arms encoded the defect they described. They now assert
`is None` and name the cause, which is what "refuses" means.

WHAT DID NOT CHANGE: every verdict string for a report that produced an answer,
the `BROKEN` and `WEAKENED` branches, `simulate_grinding`'s own positivity guard
(it still raises `GrindingError` before a report exists), and the bound's value
for every N >= 2.
"""
from __future__ import annotations

import json
import subprocess
import sys
import types

import pytest

from pqct.zeta_grinding import GrindingReport, simulate_grinding

#: `pqct/zeta_grinding.py` before this fix, as a BLOB id read with
#: `git cat-file blob`. A literal sha, never `HEAD~1`.
PRE_FIX_BLOB = "90fe0f330081bc90f99621a3c9a5b5393366eb83"


def _report(**kw):
    base = dict(attempts=100, minimum_peak_seen=8, nominal_peak=8,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56)
    base.update(kw)
    return GrindingReport(**base)


FOUND_PEAK = dict(minimum_peak_seen=7, peak_ever_below_nominal=True)
FOUND_ZERODIV = dict(zero_divisors_found=1)


# ----------------------------------------------------------------- the defect -

def test_a_found_zeta_is_not_a_one_attempt_bound():
    """GUARD A: the two ends of the answer must not share a float."""
    found = _report(**FOUND_PEAK)
    asked_once = _report(attempts=1)
    assert found.grinding_advantage_bound != asked_once.grinding_advantage_bound, (
        "a defeated margin and a single-question bound published the same "
        "number: %r vs %r"
        % (found.grinding_advantage_bound, asked_once.grinding_advantage_bound))


def test_a_found_zeta_publishes_no_bound_and_names_why():
    """GUARD B: None plus a cause, in the property and in the JSON."""
    for label, kw in (("peak", FOUND_PEAK), ("zero-divisor", FOUND_ZERODIV)):
        report = _report(**kw)
        assert report.grinding_advantage_bound is None, (
            "%s: a found zeta must not publish a number" % label)
        assert report.bound_unavailable == "favourable_zeta_found", (
            "%s: the cause must be named, got %r"
            % (label, report.bound_unavailable))
        summary = report.summary()
        assert summary["log2_grinding_advantage_bound"] is None, summary
        assert summary["log2_grinding_bound_unavailable"] == "favourable_zeta_found"


def test_zero_attempts_is_refused_not_a_traceback():
    """GUARD C: no denominator means no figure, stated as a refusal."""
    report = _report(attempts=0)
    assert report.bound_unavailable == "no_attempts", report.bound_unavailable
    assert report.grinding_advantage_bound is None
    assert "NO ATTEMPTS" in report.verdict, report.verdict
    summary = report.summary()
    assert summary["log2_grinding_advantage_bound"] is None
    assert summary["log2_grinding_bound_unavailable"] == "no_attempts"


def test_the_three_states_are_distinguishable_in_json():
    """GUARD D: the whole point -- a JSON reader sees three different answers."""
    found = _report(**FOUND_PEAK).summary()
    zero = _report(attempts=0).summary()
    real = _report(attempts=128).summary()
    key = "log2_grinding_advantage_bound"
    causes = {found["log2_grinding_bound_unavailable"],
              zero["log2_grinding_bound_unavailable"],
              real["log2_grinding_bound_unavailable"]}
    assert len(causes) == 3, "the three states collapsed in summary(): %r" % causes
    assert real[key] == -7.0, real[key]
    assert found[key] is None and zero[key] is None


# ---------------------------------------------------------------- controls ---

def test_a_real_denominator_still_publishes_its_number():
    """CONTROL: the fix must not turn every bound into None."""
    assert _report(attempts=16).grinding_advantage_bound == pytest.approx(-4.0)
    assert _report(attempts=256).grinding_advantage_bound == pytest.approx(-8.0)
    report = _report(attempts=32)
    assert report.bound_unavailable is None
    assert "no favourable zeta" in report.verdict
    assert "2^-5.0" in report.verdict, report.verdict


def test_simulate_grinding_still_refuses_zero_attempts():
    """CONTROL: the existing guard is load-bearing and unchanged."""
    from pqct.zeta_grinding import GrindingError
    with pytest.raises(GrindingError):
        simulate_grinding(0)


def test_a_real_simulation_publishes_a_number():
    """CONTROL: the shipped path over real sampled zetas is unaffected."""
    report = simulate_grinding(32, zero_divisor_probe=False)
    assert report.bound_unavailable is None
    assert report.grinding_advantage_bound == pytest.approx(-5.0)


# ------------------------------------------------------- the negative control

def _blob(sha):
    proc = subprocess.run(["git", "cat-file", "blob", sha],
                          capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(
            "cannot read the pinned pre-fix blob %s: %s"
            % (sha, proc.stderr.decode("utf-8", "replace")))
    return proc.stdout.decode("utf-8")


def _pre_fix_module():
    """The pinned pre-fix source as a real module, so `dataclass` resolves.

    A dataclass whose module is not in `sys.modules` fails to build, and that
    failure reads as "the defect is not there" -- so the module is registered
    before exec, not after.
    """
    source = _blob(PRE_FIX_BLOB)
    for marker in ("bound_unavailable", "no_attempts", "NO ATTEMPTS"):
        assert marker not in source, (
            "the pinned pre-fix blob already contains %r, so it cannot serve as "
            "a negative control" % marker)
    assert "grinding_advantage_bound" in source and "def simulate_grinding" in source
    module = types.ModuleType("zeta_grinding_pre_fix")
    sys.modules[module.__name__] = module
    exec(compile(source, PRE_FIX_BLOB, "exec"), module.__dict__)  # noqa: S102
    return module


def test_the_pre_fix_report_publishes_one_number_for_both_ends():
    """CONTROL: the pre-fix blob must answer 0.0 for a found zeta AND for N=1.

    By VALUE on both, and the arms that prove it bites are the identity arm and
    the zero-attempt arm -- a control that failed only by AttributeError would
    prove nothing, so every assertion below reads something that exists on both
    trees.
    """
    pre = _pre_fix_module()
    Report = pre.GrindingReport

    def make(**kw):
        base = dict(attempts=100, minimum_peak_seen=8, nominal_peak=8,
                    peak_ever_below_nominal=False, zero_divisors_found=0,
                    minimum_weight_seen=56, nominal_weight=56)
        base.update(kw)
        return Report(**base)

    found = make(**FOUND_PEAK).grinding_advantage_bound
    asked_once = make(attempts=1).grinding_advantage_bound
    assert found == 0.0, "the pre-fix sentinel was 0.0, measured: %r" % found
    assert found == asked_once, (
        "the pre-fix tree must give one number to both ends, got %r and %r"
        % (found, asked_once))

    # And the crash the fix removes, which a pre-fix reader could not avoid.
    with pytest.raises(ValueError):
        make(attempts=0).grinding_advantage_bound

    # And no cause is published at all on that tree.
    assert not hasattr(make(**FOUND_PEAK), "bound_unavailable"), (
        "the pre-fix report already names a cause, so this control is measuring "
        "something else")
