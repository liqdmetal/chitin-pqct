"""The nominal half of the peak axis had no guard, and it failed two ways.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O
--------------------------------------------------
`GrindingReport` carries `minimum_peak_seen` and `nominal_peak`. The peak axis
was closed at `e755490` for the MINIMUM half only:

    if type(self.minimum_peak_seen) is not int:
        return "peak_not_a_count"
    if self.minimum_peak_seen > self.nominal_peak:
        return "peak_exceeds_nominal"

Nothing ever looked at `nominal_peak` itself. Constructed directly and read
through the real properties:

    nominal_peak          bound_unavailable        verdict
    64 (shipped)          None                     the success sentence
    64.0 (a float)        None                     success: "peak is always
                                                    exactly 64.0 ..."
    Decimal("64")         None                     the same, as a Decimal
    "64" (a string)       RAISES TypeError         RAISES TypeError
    None                  RAISES TypeError         RAISES TypeError
    True (a bool)         peak_exceeds_nominal     CONTRADICTORY REPORT
    -64                   peak_exceeds_nominal     CONTRADICTORY REPORT
    -1                    peak_exceeds_nominal     CONTRADICTORY REPORT
    peak 10, nominal -64  peak_exceeds_nominal     CONTRADICTORY REPORT

TWO OPPOSITE FAILURES FROM ONE MISSING GUARD.

THE FIRST IS A RAISE PAST EVERY NAMED REFUSAL. `bound_unavailable` exists so a
report that cannot produce a bound NAMES its cause; every other malformed field
in this dataclass already returns a string. But the comparison is
`minimum_peak_seen > self.nominal_peak`, so a string or a None nominal raises
`TypeError: '>' not supported between instances of 'int' and 'str'` FROM INSIDE
the property, and `summary()` dies with it -- so a consumer that reads a report
gets a traceback instead of the cause string, which is the same
out-of-the-caller's-reach shape this lane has closed three times.

THE SECOND IS A CAUSE THAT BLAMES THE MEASUREMENT. `True` and any negative
nominal fall through to `minimum_peak_seen > nominal_peak` and publish
`peak_exceeds_nominal`: "the two fields disagree, so neither the success
sentence nor an advantage bound may be published over them". That sentence is a
claim about the MEASUREMENT. In all three cases the measurement is fine and the
PARAMETER is not. A bool is not a peak -- `isinstance(True, int)` is True, so
`type(x) is not int` is the only test that excludes it -- and `effective_peak`
returns `max(abs(c) ...)`, which can never be negative, so a negative nominal
makes every measured peak a contradiction and must be named BEFORE the
comparison or the sign error hides inside it. That is the ordering the weight
axis already states for `nominal_weight` one branch below.

A FLOAT NOMINAL IS THE QUIET ONE: it publishes the success sentence with
"peak is always exactly 64.0" in it, so a non-integer is delivered as the
sampler's own peak on an all-clear.

WHAT IS DELIBERATELY NOT REFUSED
---------------------------------
`nominal_peak == 0` is NOT named impossible. MEASURED through the real
constructor, `simulate_grinding(3, peak=0)` returns a report with nominal_peak 0
and raises nothing, so 0 is constructible here even though the module default is
8. Naming a constructible value impossible is the manufacture this lane keeps
refusing. A minimum BELOW nominal is likewise untouched: it is the `WEAKENED`
case, one field over from the weight axis's stated reasoning.
"""

import decimal
import os
import subprocess
import sys
import types

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from pqct.zeta_grinding import GrindingReport  # noqa: E402

#: A literal BLOB id, read with `git cat-file blob`. Never `HEAD~1`, never
#: `HEAD`: the subject is this file at the commit before THIS fix.
PRE_FIX_BLOB = "3548113ca8b39d98f3ca3506c2bdd72b3862d6b2"

BASE = dict(attempts=1000, minimum_peak_seen=64, nominal_peak=64,
            peak_ever_below_nominal=False, zero_divisors_found=0,
            minimum_weight_seen=56, nominal_weight=56)


def _report(**kw):
    merged = dict(BASE)
    merged.update(kw)
    return GrindingReport(**merged)


#: `expected` is the cause the fix must name; None means the report is CLEAN
#: and must keep publishing the success sentence.
POPULATIONS = {
    "clean": ({}, None),
    "nominal_is_float": ({"nominal_peak": 64.0}, "nominal_peak_not_a_count"),
    "nominal_is_decimal": ({"nominal_peak": decimal.Decimal("64")},
                           "nominal_peak_not_a_count"),
    "nominal_is_str": ({"nominal_peak": "64"}, "nominal_peak_not_a_count"),
    "nominal_is_none": ({"nominal_peak": None}, "nominal_peak_not_a_count"),
    "nominal_is_bool": ({"nominal_peak": True}, "nominal_peak_not_a_count"),
    "nominal_negative": ({"nominal_peak": -64}, "nominal_peak_negative"),
    "nominal_negative_one": ({"nominal_peak": -1}, "nominal_peak_negative"),
    "min_above_a_negative_nominal": ({"minimum_peak_seen": 10,
                                      "nominal_peak": -64},
                                     "nominal_peak_negative"),
}

#: The cause strings this fix introduces. The control below requires the pinned
#: blob to carry NONE of them.
NEW_CAUSES = ("nominal_peak_not_a_count", "nominal_peak_negative")


# ------------------------------------------------------------------- guards --

@pytest.mark.parametrize("name", sorted(POPULATIONS))
def test_the_cause_names_the_peak_population(name):
    overrides, expected = POPULATIONS[name]
    assert _report(**overrides).bound_unavailable == expected, name


@pytest.mark.parametrize("name", sorted(POPULATIONS))
def test_no_population_raises_out_of_the_property(name):
    """The property's whole contract is a cause, not an exception.

    This is the arm that fails on the pre-fix tree for the two populations that
    raised, and it is asserted separately from the cause so a future edit cannot
    swap a raise for a cause string while quietly breaking `summary()` too.
    """
    overrides, _ = POPULATIONS[name]
    report = _report(**overrides)
    cause = report.bound_unavailable          # must not raise
    assert cause is None or isinstance(cause, str), name


@pytest.mark.parametrize("name", sorted(POPULATIONS))
def test_every_named_cause_still_yields_a_verdict(name):
    """A cause with no verdict sentence is a crash one call later.

    `verdict` formats `self.grinding_advantage_bound`, which is None whenever a
    cause is published; a cause added without its own branch therefore reaches
    the success sentence and raises `TypeError: unsupported format string passed
    to NoneType.__format__`. This arm is the one that caught that exact mistake
    in `6af46d2`.
    """
    overrides, _ = POPULATIONS[name]
    verdict = _report(**overrides).verdict
    assert isinstance(verdict, str) and verdict.strip(), name


@pytest.mark.parametrize("name", sorted(POPULATIONS))
def test_summary_is_readable_for_every_population(name):
    """A consumer reads `summary()` in JSON, so it must survive every shape."""
    overrides, _ = POPULATIONS[name]
    out = _report(**overrides).summary()
    assert out["log2_grinding_bound_unavailable"] == POPULATIONS[name][1], name
    assert isinstance(out["verdict"], str) and out["verdict"].strip(), name


def test_a_negative_nominal_is_not_blamed_on_the_measurement():
    """The cause must name the PARAMETER, not claim the two fields disagree.

    A `peak_exceeds_nominal` here would tell an operator their measurement
    contradicts the report, when the measurement is an ordinary 10 and the
    nominal is the impossible value.
    """
    report = _report(minimum_peak_seen=10, nominal_peak=-64)
    assert report.bound_unavailable == "nominal_peak_negative"
    lowered = report.verdict.lower()
    assert "nominal_peak is -64" in lowered
    assert "contradictory report" not in lowered, (
        "the verdict blames the two fields for disagreeing: %r"
        % report.verdict)


def test_a_clean_report_still_publishes_the_success_sentence():
    """The opposite arm: the fix must not refuse a well-formed report."""
    report = _report()
    assert report.bound_unavailable is None
    assert "no favourable zeta" in report.verdict
    assert report.grinding_advantage_bound == pytest.approx(-9.9658, abs=1e-3)


def test_zero_nominal_is_left_alone_because_the_sampler_constructs_it():
    """MEASURED: `simulate_grinding(peak=0)` returns nominal_peak 0, no raise.

    So 0 must NOT be named an impossible parameter. It still reports a
    contradiction when the measured peak is above it, which is the honest
    reading of a report whose fields genuinely disagree.
    """
    from pqct.zeta_grinding import simulate_grinding

    real = simulate_grinding(3, peak=0)
    assert real.nominal_peak == 0
    assert _report(nominal_peak=0).bound_unavailable == "peak_exceeds_nominal"


def test_a_minimum_below_nominal_is_not_named_here():
    """The WEAKENED direction stays out of this guard, as the weight axis does."""
    report = _report(minimum_peak_seen=4, peak_ever_below_nominal=True)
    assert report.bound_unavailable == "favourable_zeta_found"


# --------------------------------------------------------- NEGATIVE CONTROL --

def _load_pre_fix():
    """The pre-fix module, exec'd from its pinned BLOB, outside the tree.

    `pqct.zeta_grinding` imports its siblings relatively, so `__package__` is
    set before exec -- the sibling idiom in this repository -- and `__file__` is
    supplied because the module resolves nothing from it at import but a future
    edit might.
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
    assert source.strip(), "pinned blob is empty"
    # Pin the ARTIFACT: the blob must BE the pre-fix body for THIS fix.
    for cause in NEW_CAUSES:
        assert cause not in source, (
            "the pinned blob already carries %r, so it is not the commit "
            "before this fix" % cause)
    assert '"peak_not_a_count"' in source, (
        "the pinned blob does not carry the MINIMUM-half guard, so it is not "
        "the tree this fix extends")
    assert "if self.minimum_peak_seen > self.nominal_peak:" in source, (
        "the pinned blob does not carry the bare comparison this fix guards")

    name = "pqct._pre_fix_zeta_grinding_peak"
    module = types.ModuleType(name)
    module.__file__ = REPO_ROOT + "/pqct/zeta_grinding.py"
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


def test_control_the_pre_fix_blob_raises_and_misblames():
    """NEGATIVE CONTROL, by value, on the seeded defect.

    Two discriminators, because the defect has two halves and a control that
    measured only one of them would pass on a half-fixed tree:

      (1) the non-numeric nominal RAISES out of `bound_unavailable` rather than
          naming a cause, and `summary()` raises with it;
      (2) the bool and negative nominals publish `peak_exceeds_nominal`, so the
          cause blames the measurement.
    """
    pre = _load_pre_fix()

    raised = 0
    for name in ("nominal_is_str", "nominal_is_none"):
        overrides, _ = POPULATIONS[name]
        report = pre.GrindingReport(**dict(BASE, **overrides))
        with pytest.raises(TypeError):
            report.bound_unavailable
        with pytest.raises(TypeError):
            report.summary()
        raised += 1
    assert raised == 2, "the raise half did not reproduce"

    misblamed = []
    for name in ("nominal_is_bool", "nominal_negative",
                 "nominal_negative_one", "min_above_a_negative_nominal"):
        overrides, _ = POPULATIONS[name]
        report = pre.GrindingReport(**dict(BASE, **overrides))
        assert report.bound_unavailable == "peak_exceeds_nominal", (
            "pre-fix %s did not reach the comparison, so this control is not "
            "measuring the defect" % name)
        misblamed.append(name)
    assert len(misblamed) == 4, misblamed


def test_control_the_pre_fix_blob_publishes_a_float_peak_as_the_sampler():
    """The quiet half: a float nominal reached the SUCCESS sentence.

    A control that only proved "a string raised" would still pass on a tree
    that refused non-integers but formatted a float nominal into an all-clear.
    """
    pre = _load_pre_fix()
    report = pre.GrindingReport(**dict(BASE, nominal_peak=64.0))
    assert report.bound_unavailable is None
    assert "exactly 64.0" in report.verdict, (
        "the pre-fix success sentence did not carry the float: %r"
        % report.verdict)
