"""A report that contradicts itself published a verdict anyway -- and one
direction was a cryptographic alarm, the other an all-clear.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O
--------------------------------------------------
`bound_unavailable` and `verdict` both branch on TRUTHINESS of report fields
whose meaning the module never checked. Constructing `GrindingReport` directly:

    zero_divisors_found = -3   -> bound_unavailable 'favourable_zeta_found'
                                  verdict "BROKEN: -3 zero-divisor zeta(s) found
                                  in 1000 attempts -- grinding to a degenerate
                                  challenge is feasible"
    zero_divisors_found = -1   -> the same sentence, with -1 in it
    minimum_peak_seen = 500 > nominal_peak = 64
                               -> bound_unavailable None
                                  verdict "no favourable zeta ... peak is always
                                  exactly 64 (by construction of the sampler)
                                  ... grinding buys at most 2^-10.0 per attempt"

TWO OPPOSITE FAILURES OUT OF ONE MISTAKE. `if self.zero_divisors_found:` is
true of -3, so a report assembled by a sign error announces that the protocol is
BROKEN and that grinding to a degenerate challenge is feasible -- the loudest
sentence this module can print, over a census no experiment can return. And
`minimum_peak_seen > nominal_peak` is not a "favourable zeta", so it fell
through to the success branch, which published "peak is always exactly 64" while
the report's own minimum field read 500. The all-clear used a figure its own
inputs contradict.

WHY NAMED AND NOT FOLDED. An impossible ALARM says "stop, the protocol is
defeated"; an impossible ALL-CLEAR says "ship it". Opposite instructions, so
opposite names: `divisors_negative` and `peak_exceeds_nominal`, plus the type
axis `divisor_count_not_a_count` / `peak_not_a_count` for the same reason the
sibling pin exists (`True` is an int subclass; a float peak is not a peak).

WHAT THIS PIN DOES NOT CLAIM
----------------------------
That a negative count or an oversized peak is a real finding. Both are
arithmetic upstream of this dataclass; `simulate_grinding` cannot produce
either. The claim is only that a report whose fields contradict each other must
publish no verdict and no bound, and must say which field is wrong.

A REAL BRUISE IS NOT A BRUISE. The arms pin that genuine findings still speak:
`zero_divisors_found=1` is still `favourable_zeta_found` / "BROKEN: 1 ...", and a
peak below nominal with the flag set is still "WEAKENED". Without those, a repair
that refused every report would pass everything else here.
"""

import os
import subprocess
import sys
import types

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from pqct.zeta_grinding import GrindingReport  # noqa: E402

#: A literal BLOB id, read with `git cat-file blob`. Never `HEAD~1`.
PRE_FIX_BLOB = "4ba936ab151a482f2bfffad5a632969c3291eb16"


def _report(**kw):
    base = dict(attempts=1000, minimum_peak_seen=64, nominal_peak=64,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=100, nominal_weight=100)
    base.update(kw)
    return GrindingReport(**base)


# --------------------------------------------------- the alarm that was false -
def test_a_negative_divisor_count_is_not_a_broken_protocol():
    """THE ALARM ARM. -3 divisors means an arithmetic fault, not a defeat."""
    report = _report(zero_divisors_found=-3)
    assert report.bound_unavailable == "divisors_negative", (
        "a negative census was reported as %r" % (report.bound_unavailable,))
    assert report.grinding_advantage_bound is None, (
        "an impossible census published a bound: %r"
        % (report.grinding_advantage_bound,))
    verdict = report.verdict
    assert "BROKEN" not in verdict, (
        "an impossible census announced a broken protocol: %r" % verdict)
    assert "feasible" not in verdict, (
        "an impossible census claimed grinding is feasible: %r" % verdict)
    assert "-3" in verdict, (
        "the verdict must name the value it refused, so an operator can find "
        "the sign error: %r" % verdict)


def test_every_negative_count_is_refused_not_just_the_one_i_tested():
    """A guard on -3 alone would miss a different sign error upstream."""
    for value in (-1, -2, -3, -1000):
        report = _report(zero_divisors_found=value)
        assert report.bound_unavailable == "divisors_negative", (
            "zero_divisors_found=%r was reported as %r"
            % (value, report.bound_unavailable))
        assert "BROKEN" not in report.verdict


# --------------------------------------------- the all-clear that was false -
def test_a_peak_above_nominal_is_not_an_all_clear():
    """THE ALL-CLEAR ARM. The report's own two fields disagree."""
    report = _report(minimum_peak_seen=500, nominal_peak=64)
    assert report.bound_unavailable == "peak_exceeds_nominal", (
        "a contradictory report was reported as %r"
        % (report.bound_unavailable,))
    assert report.grinding_advantage_bound is None, (
        "a bound was computed from a peak the sampler cannot produce: %r"
        % (report.grinding_advantage_bound,))
    verdict = report.verdict
    assert "always exactly 64" not in verdict, (
        "the success sentence asserted a nominal the report's own minimum "
        "contradicts: %r" % verdict)
    assert "500" in verdict and "64" in verdict, (
        "the verdict must name BOTH fields so the contradiction is visible: %r"
        % verdict)


def test_a_peak_exactly_at_nominal_is_still_a_success():
    """CONTROL: the boundary must not be off by one in the refusing direction."""
    report = _report(minimum_peak_seen=64, nominal_peak=64)
    assert report.bound_unavailable is None, (
        "peak == nominal was refused: %r" % (report.bound_unavailable,))
    assert report.grinding_advantage_bound == pytest.approx(-9.965784284662087)


def test_a_peak_one_above_nominal_is_refused():
    """CONTROL: the boundary bites at +1, which is the smallest impossible."""
    report = _report(minimum_peak_seen=65, nominal_peak=64)
    assert report.bound_unavailable == "peak_exceeds_nominal"


# --------------------------------------------------- the type axis, twice ---
def test_a_boolean_divisor_count_is_not_a_broken_protocol():
    """`True` is an int subclass, so truthiness admits it exactly like -3."""
    report = _report(zero_divisors_found=True)
    assert report.bound_unavailable == "divisor_count_not_a_count", (
        "a boolean census was reported as %r" % (report.bound_unavailable,))
    assert "BROKEN" not in report.verdict


def test_a_non_integer_peak_is_not_a_measurement():
    for value in (2.5, 64.0, "64", None, True):
        report = _report(minimum_peak_seen=value)
        assert report.bound_unavailable == "peak_not_a_count", (
            "minimum_peak_seen=%r was reported as %r"
            % (value, report.bound_unavailable))
        assert report.grinding_advantage_bound is None


# ------------------------------------------------- real findings still speak -
def test_a_real_zero_divisor_still_announces_a_broken_protocol():
    """A REAL BRUISE. A repair that refused every report would pass the rest."""
    report = _report(zero_divisors_found=1)
    assert report.bound_unavailable == "favourable_zeta_found", (
        "a genuine zero divisor was refused: %r" % (report.bound_unavailable,))
    assert "BROKEN: 1 zero-divisor" in report.verdict


def test_a_real_weakened_peak_still_announces_weakening():
    report = _report(minimum_peak_seen=32, peak_ever_below_nominal=True)
    assert report.bound_unavailable == "favourable_zeta_found"
    assert "WEAKENED" in report.verdict
    assert "32" in report.verdict


def test_the_ordinary_case_is_untouched():
    """CONTROL: the common path must be byte-identical to before the fix."""
    report = _report()
    assert report.bound_unavailable is None
    assert report.grinding_advantage_bound == pytest.approx(-9.965784284662087)
    assert report.verdict.startswith("no favourable zeta in 1000 attempts")
    assert report.summary()["log2_grinding_advantage_bound"] == -9.97


# ------------------------------------------------------------ the control ---
def _load_pre_fix():
    """The pre-fix module, exec'd from its pinned BLOB.

    `pqct.zeta_grinding` imports its siblings relatively, so the module needs
    `__package__` set before exec -- the sibling idiom in this repository.
    """
    raw = subprocess.run(
        ["git", "-C", REPO_ROOT, "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True)
    if raw.returncode != 0:
        raise AssertionError(
            "pinned pre-fix blob %s unavailable (%s), so this control cannot "
            "run and the guard is unproven"
            % (PRE_FIX_BLOB, raw.stderr.decode("utf-8", "replace")[:200]))
    source = raw.stdout.decode("utf-8")
    assert "divisors_negative" not in source, (
        "the pinned blob already carries the new cause; wrong artifact")
    assert "attempts_not_a_count" in source, (
        "the pinned blob predates the earlier fix, so it is the wrong pin")

    name = "pqct._pre_fix_zeta_grinding_neg"
    module = types.ModuleType(name)
    module.__file__ = REPO_ROOT + "/pqct/zeta_grinding.py"
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


def test_control_the_pre_fix_blob_announces_a_broken_protocol_for_minus_three():
    """NEGATIVE CONTROL, by value. It must fail for the DEFECT'S reasons.

    A control that dies of an import error or a decode error has measured
    nothing, so the loader's own failures are separate assertions above.
    """
    pre = _load_pre_fix()

    # (1) The alarm, by value.
    report = pre.GrindingReport(
        attempts=1000, minimum_peak_seen=64, nominal_peak=64,
        peak_ever_below_nominal=False, zero_divisors_found=-3,
        minimum_weight_seen=100, nominal_weight=100)
    assert report.bound_unavailable == "favourable_zeta_found", (
        "the pre-fix tree already refuses a negative census")
    assert "BROKEN" in report.verdict, (
        "the control did not reproduce the false alarm: %r" % report.verdict)

    # (2) The all-clear, by value -- a second, opposite direction on the same
    # blob, so a control that only covers one half cannot pass.
    contradictory = pre.GrindingReport(
        attempts=1000, minimum_peak_seen=500, nominal_peak=64,
        peak_ever_below_nominal=False, zero_divisors_found=0,
        minimum_weight_seen=100, nominal_weight=100)
    assert contradictory.bound_unavailable is None, (
        "the pre-fix tree already refused a contradictory peak")
    assert contradictory.grinding_advantage_bound is not None, (
        "the pre-fix tree published no bound, so it is not the defect")
    assert "always exactly 64" in contradictory.verdict, (
        "the control did not reproduce the false all-clear: %r"
        % contradictory.verdict)
