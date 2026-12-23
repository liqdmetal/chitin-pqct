"""A denominator that is not an integer published a number as if it were one.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O
--------------------------------------------------
`GrindingReport.bound_unavailable` tested `attempts < 0` and `attempts == 0`
and then returned None, which means "a figure is on offer". Every non-integer
value falls through those two comparisons, and two of the shapes print a
NUMBER computed over a denominator no simulation could have produced.
Constructing the report directly over eight `attempts` values:

    1000        cause None                  bound -9.9658   (the intended case)
    True        cause None                  bound -0.0      <-- DANGEROUS
    2.5         cause None                  bound -1.3219
    1000.0      cause None                  bound -9.9658
    "1000"      raises TypeError: '<' not supported between instances of
                'str' and 'int'
    None        raises TypeError: '<' not supported between instances of
                'NoneType' and 'int'

`True` IS THE WORST OF THE FOUR AND IT IS THE EXACT DEFECT THIS PROPERTY WAS
WRITTEN TO REMOVE, ARRIVED AT FROM A NEW DIRECTION. `bool` is an `int`
subclass, `math.log2(True)` is `math.log2(1)`, and `-0.0` is the maximally
dangerous figure this module's own docstring names -- success probability 1
per attempt. A caller that wrote `attempts=some_flag` publishes a figure
byte-identical to one that ground out a single favourable attempt. That is the
same conflation `b1bdb49` closed when it removed the `0.0` sentinel, and the
`-0.0` arrived by falling through a guard written for the sign of an integer.

`2.5` and `1000.0` are subtler and are why the guard is a TYPE test rather
than a truthiness or a range test: `-log2(2.5)` is a perfectly ordinary-looking
bound computed over two and a half attempts, and nothing downstream can tell it
from a real one.

THE THREE SHAPES ARE NOT ONE POPULATION, WHICH IS WHY THE RAISE IS NOT GOOD
ENOUGH EITHER. `"1000"` and `None` already fail loudly, but they fail from
outside the caller's reach as an uncaught TypeError out of a property that
every other input answers with a named cause -- the caller cannot `except
GrindingError`. Naming the cause makes all six non-integer shapes answer in the
module's own vocabulary, and keeps the remedy distinct from its neighbours:

    attempts_not_a_count   the TYPE of the denominator is wrong. No run can
                           produce a simulation count that is fractional,
                           boolean or non-numeric; the fault is in the
                           arithmetic that built the report value.
    attempts_negative      the SIGN is wrong. Also the caller's arithmetic,
                           but a different one -- kept under its own name.
    no_attempts            the count is 0: the question was never asked. A
                           run CAN fix this one.

`type(...) is not int` rather than `isinstance`, because `bool` is an int
subclass and `True` is precisely the shape being excluded.

WHAT THIS PIN HOLDS
-------------------
  - every non-integer shape names `attempts_not_a_count` and claims no bound;
  - `True` no longer publishes `-0.0`, and `False` no longer reads as zero;
  - a real integer still publishes a real figure, so the guard cannot swallow
    the answering case;
  - `0` still names `no_attempts` and `-1` still names `attempts_negative`, so
    neither earlier cause is relabelled;
  - `summary()` publishes the fourth cause beside a None bound, so the JSON
    consumer sees it too;
  - a population control comparing DECLARED causes against PRODUCED causes, so
    a future cause with no fixture fails here;
  - a by-value control on the pre-fix blob, which must publish a NUMBER for
    `True` and raise for `"1000"`.
"""
import importlib.util
import math
import os
import subprocess
import sys

import pytest

from pqct.zeta_grinding import GrindingReport

#: `pqct/zeta_grinding.py` before this fix, as a BLOB id read with
#: `git cat-file blob`. A literal sha, never `HEAD~1`.
PRE_FIX_BLOB = "53df78ddfe2add0963b7fcb2ff8d4f77257806d6"

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Every cause `bound_unavailable` can publish. A cause outside this set means
#: the vocabulary grew without this pin being told, which is a failure here
#: rather than a surprise in a subscriber.
DECLARED_CAUSES = {
    "favourable_zeta_found",
    "no_attempts",
    "attempts_negative",
    "attempts_not_a_count",
}

#: (label, attempts value) -- every non-integer shape a caller could hand over.
#: `True` is first because it is the one that prints the dangerous number.
NON_COUNTS = [
    ("bool True", True),
    ("bool False", False),
    ("float 2.5", 2.5),
    ("float 1000.0", 1000.0),
    ("str '1000'", "1000"),
    ("None", None),
]


def _report(**kw):
    base = dict(attempts=100, minimum_peak_seen=8, nominal_peak=8,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56)
    base.update(kw)
    return GrindingReport(**base)


# ------------------------------------------------------------ the named cause

def test_a_boolean_count_does_not_publish_the_dangerous_figure():
    """THE HEADLINE. -0.0 is probability 1 per attempt, printed by a bool."""
    report = _report(attempts=True)
    assert report.grinding_advantage_bound is None, (
        "a boolean denominator published %r -- -0.0 is the strongest possible "
        "claim and this module removed that sentinel at b1bdb49"
        % (report.grinding_advantage_bound,))
    assert report.bound_unavailable == "attempts_not_a_count", (
        "a boolean count was reported as %r" % (report.bound_unavailable,))


def test_no_non_integer_publishes_a_bound():
    """GUARD. Every shape answers in the module's own vocabulary, none silently."""
    for label, attempts in NON_COUNTS:
        report = _report(attempts=attempts)
        assert report.bound_unavailable == "attempts_not_a_count", (
            "%s was reported as %r" % (label, report.bound_unavailable))
        assert report.bound_unavailable in DECLARED_CAUSES, label
        bound = report.grinding_advantage_bound
        assert bound is None, "%s published a bound of %r" % (label, bound)
        assert bound != 0.0, (
            "%s published %r -- 0.0 log2 is success probability 1" % (label, bound))


def test_a_non_count_never_raises_outside_the_callers_reach():
    """The two shapes that DID fail loudly must now fail in the vocabulary.

    `"1000"` and `None` raised TypeError from a comparison inside a property,
    which a caller catching this module's own error class cannot catch. The
    remedy is a named cause, not a traceback.
    """
    for label, attempts in (("str '1000'", "1000"), ("None", None)):
        report = _report(attempts=attempts)
        # Reaching this line at all is the assertion: constructing and asking
        # did not raise.
        summary = report.summary()
        assert summary["log2_grinding_bound_unavailable"] == "attempts_not_a_count", (
            "%s summary published %r"
            % (label, summary["log2_grinding_bound_unavailable"]))


def test_the_verdict_names_the_type_and_the_value():
    """A report an operator reads must say which value was wrong, and its type."""
    verdict = _report(attempts=2.5).verdict
    assert "NOT A COUNT" in verdict, verdict
    assert "2.5" in verdict, "the offending value is not named: %s" % verdict
    assert "float" in verdict, "the offending type is not named: %s" % verdict
    assert "no advantage bound can be claimed" in verdict, verdict


# ------------------------------------------------------- the earlier causes

def test_the_earlier_causes_are_not_relabelled():
    """A fix that renamed a tested state would trade one collapse for another."""
    assert _report(attempts=0).bound_unavailable == "no_attempts"
    assert _report(attempts=-1).bound_unavailable == "attempts_negative"
    assert _report(attempts=-5).bound_unavailable == "attempts_negative"
    # False is int-valued 0 by `==` and must NOT land in either earlier cause.
    assert _report(attempts=False).bound_unavailable == "attempts_not_a_count"


def test_a_real_integer_still_publishes_a_figure():
    """COUNTER-ARM. The guard must not swallow the answering case."""
    report = _report(attempts=1000)
    assert report.bound_unavailable is None
    bound = report.grinding_advantage_bound
    assert bound == pytest.approx(-math.log2(1000)), bound
    assert bound < 0, "a real bound is negative"


def test_the_summary_publishes_the_cause_beside_a_none_bound():
    """The JSON consumer must see the cause, not infer one from a None."""
    summary = _report(attempts=True).summary()
    assert summary["log2_grinding_advantage_bound"] is None
    assert summary["log2_grinding_bound_unavailable"] == "attempts_not_a_count"


def test_the_cause_population_matches_the_fixtures():
    """POPULATION. A declared cause with no fixture is unreachable code.

    `None` is NOT a cause -- it is the "a bound is on offer" answer, so it is
    excluded rather than compared. My first draft collected it into the
    produced set and then compared that set against the declared vocabulary,
    which made the arm red for its own bookkeeping rather than for a missing
    fixture.
    """
    produced = set()
    for attempts in (0, -1, True):
        produced.add(_report(attempts=attempts).bound_unavailable)
    produced.add(_report(zero_divisors_found=1).bound_unavailable)
    produced.add(_report(peak_ever_below_nominal=True,
                         minimum_peak_seen=7).bound_unavailable)
    assert None not in produced, "a fixture answered with no cause at all"
    assert produced == DECLARED_CAUSES, (
        "declared %r but the fixtures produce %r"
        % (sorted(DECLARED_CAUSES), sorted(produced)))
    # The answering case is asserted separately, and explicitly NOT a cause.
    assert _report(attempts=100).bound_unavailable is None


# ------------------------------------------------------------- the control

def _load_pre_fix():
    """The pre-fix module, exec'd from its pinned BLOB.

    `pqct.zeta_grinding` imports its siblings relatively, so the module needs
    `__package__` set before exec_module, the sibling idiom in this repository.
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
    assert "attempts_not_a_count" not in source, (
        "the pinned blob already carries the new cause; wrong artifact")
    assert "attempts_negative" in source, (
        "the pinned blob predates the earlier fix, so it is the wrong pin")

    import types
    name = "pqct._pre_fix_zeta_grinding"
    module = types.ModuleType(name)
    module.__file__ = REPO_ROOT + "/pqct/zeta_grinding.py"
    module.__package__ = "pqct"
    sys.modules[name] = module
    try:
        exec(compile(source, module.__file__, "exec"), module.__dict__)
    finally:
        pass
    return module


def test_control_the_pre_fix_blob_publishes_a_bound_for_a_boolean():
    """NEGATIVE CONTROL, by value. It must fail for the DEFECT'S reasons.

    A control that dies of an import error or a decode error has measured
    nothing, so the loader's own failures are separate assertions above.
    """
    pre = _load_pre_fix()

    # (1) The dangerous figure, by value.
    report = pre.GrindingReport(
        attempts=True, minimum_peak_seen=8, nominal_peak=8,
        peak_ever_below_nominal=False, zero_divisors_found=0,
        minimum_weight_seen=56, nominal_weight=56)
    assert report.bound_unavailable is None, (
        "the pre-fix tree already distinguishes a boolean denominator")
    pre_bound = report.grinding_advantage_bound
    assert pre_bound is not None, (
        "the control did not reproduce the defect: no bound was published")
    assert pre_bound == 0.0, (
        "the pre-fix tree published %r rather than the dangerous 0.0 log2"
        % (pre_bound,))
    assert not math.isnan(pre_bound) and pre_bound == -0.0, (
        "the pre-fix figure is not the -0.0 this pin names: %r" % (pre_bound,))

    # (2) A fractional denominator publishes an ordinary-looking number.
    frac = pre.GrindingReport(
        attempts=2.5, minimum_peak_seen=8, nominal_peak=8,
        peak_ever_below_nominal=False, zero_divisors_found=0,
        minimum_weight_seen=56, nominal_weight=56)
    assert frac.grinding_advantage_bound == pytest.approx(-math.log2(2.5)), (
        "the control did not reproduce the fractional case")

    # (3) The two shapes that raised must still raise on the pre-fix tree --
    # by TypeError, from the comparison, not from anything this pin added.
    for bad in ("1000", None):
        with pytest.raises(TypeError):
            pre.GrindingReport(
                attempts=bad, minimum_peak_seen=8, nominal_peak=8,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56).bound_unavailable


def test_control_the_pre_fix_blob_lacks_the_new_cause_entirely():
    """The artifact, not the topic: the pinned source has no fourth name."""
    pre = _load_pre_fix()
    report = pre.GrindingReport(
        attempts=True, minimum_peak_seen=8, nominal_peak=8,
        peak_ever_below_nominal=False, zero_divisors_found=0,
        minimum_weight_seen=56, nominal_weight=56)
    published = {report.bound_unavailable}
    assert "attempts_not_a_count" not in published, (
        "the pre-fix tree publishes the cause this fix adds, so the pin is "
        "measuring nothing: %r" % (published,))
