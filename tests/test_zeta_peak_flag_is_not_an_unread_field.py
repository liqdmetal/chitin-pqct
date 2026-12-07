"""peak_ever_below_nominal was read by three branches and validated by none.

THE DEFECT, MEASURED 2026-12-20 on DESKTOP-V52NF2O
-------------------------------------------------
`GrindingReport` carries two peaks and one flag about them:

    minimum_peak_seen : int
    nominal_peak      : int
    peak_ever_below_nominal : bool      <- derived: minimum < nominal

Every other field on this report has been type- and consistency-checked over
three runs of this lane: the three counts (`attempts`, `zero_divisors_found`,
both minima), both nominals, and the two min-below-nominal directions. The flag
was READ by three branches -- `bound_unavailable`, the WEAKENED arm of
`verdict`, and `summary()` -- and checked by no branch anywhere.

Constructed directly, every numeric field a real reading, at HEAD fa0adb68:

    minimum_peak_seen / nominal_peak / flag    bound_unavailable   verdict
    64 / 64 / False (the shipped shape)        None                all-clear
    32 / 64 / False                            None                all-clear
    32 / 64 / None                             None                all-clear
    32 / 64 / "false"                          favourable_zeta     WEAKENED
    32 / 64 / 2                                favourable_zeta     WEAKENED
    32 / 64 / True                             favourable_zeta     WEAKENED
    64 / 64 / True                             favourable_zeta     "peak 64 < 64"

TWO OPPOSITE DIRECTIONS, ONE MISSING GUARD.

THE DANGEROUS ONE IS FALSY. Rows 2 and 3 are the absent-as-zero shape this lane
keeps removing: the report's own `minimum_peak_seen` is 32 against a nominal of
64, so the cancellation margin WAS ground down -- and a falsy flag published
"no favourable zeta ... peak is always exactly 64 (by construction of the
sampler) ... grinding buys at most 2^-10.0 per attempt". A weakening that the
report itself measured was replaced by the sentence that says it never happened,
with no exception and no cause string. That is the direction that loses a
finding, and it is the direction `summary()` publishes to a machine consumer.

THE OTHER ONE IS LOUD-AND-WRONG. Rows 4 to 6 make a truthy non-bool or a true
flag beside equal peaks publish WEAKENED, including the self-refuting "a zeta
with peak 64 < 64 appeared". Here the defect is visible in the sentence, which
is why it is the lesser half -- but it is the same missing guard.

THE FIX NAMES TWO CAUSES, because the remedies differ. A non-bool is a shape
fault in whatever assembled the report and no reading of it is possible; a bool
that contradicts the peaks is a report whose fields disagree, so neither the
flag nor the measurement may be published. Both are checked AFTER the existing
numeric causes so the cause ladder keeps its order, and BOTH are named rather
than folded into `favourable_zeta_found` -- a fold would have published WEAKENED
over the `"false"` string, which is the loud-and-wrong half again.

NOT REFUSED, deliberately: a true flag with a genuine below-nominal minimum is
the report's own WEAKENED case and still reads WEAKENED. The guard tests the
flag against the peaks rather than against the verdict, so it cannot swallow the
finding it exists to protect.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO / "pqct" / "zeta_grinding.py"

#: `pqct/zeta_grinding.py` at HEAD fa0adb68, the commit under test when this
#: pin was written. A LITERAL blob sha, never a revision expression: HEAD~1 and
#: friends drift as soon as anything lands, and the control would then measure
#: a different subject than the docstring names.
PRE_FIX_BLOB = "fa0adb681aeab33db763e0fb54b9ca5d0d81689a"


def _report(**over):
    """A report whose every numeric field is a reading a real run can produce.

    `minimum_weight_seen == nominal_weight` and both peaks 64 are the shipped
    shape, so a test that overrides one field is isolated to that field.
    """
    from pqct.zeta_grinding import GrindingReport
    base = dict(attempts=1000, minimum_peak_seen=64, nominal_peak=64,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56)
    base.update(over)
    return GrindingReport(**base)


def _load_live():
    spec = importlib.util.spec_from_file_location("zeta_grinding_live",
                                                  MODULE_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["zeta_grinding_live"] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_pre_fix(tmp_path):
    """The pinned blob as a real module, materialised in a TEMP dir.

    Never inside the repo tree: a control that writes its subject into the
    working tree leaves an untracked file behind on every run, which is the
    defect 98e228b closed in a sibling repo.
    """
    proc = subprocess.run(["git", "-C", str(REPO), "cat-file", "blob",
                           PRE_FIX_BLOB], capture_output=True)
    if proc.returncode != 0:
        pytest.fail("cannot read pinned blob %s: %s"
                    % (PRE_FIX_BLOB,
                       proc.stderr.decode("utf-8", "replace")[:200]))
    source = proc.stdout.decode("utf-8")
    if not source.strip():
        pytest.fail("pinned blob %s is empty" % PRE_FIX_BLOB)
    target = tmp_path / "zeta_grinding_pre_fix.py"
    target.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("zeta_grinding_pre_fix",
                                                  target)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["zeta_grinding_pre_fix"] = mod
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------
# guards: each MUST fail on the pre-fix tree
# --------------------------------------------------------------------------

def test_a_falsy_flag_over_a_real_weakening_is_not_an_all_clear():
    """THE DANGEROUS DIRECTION: the report measured 32 < 64 and said it did not.

    At fa0adb68 this returned None and the all-clear sentence.
    """
    r = _report(minimum_peak_seen=32, peak_ever_below_nominal=False)
    assert r.bound_unavailable == "peak_flag_contradicts_the_peaks", (
        "a false flag beside minimum_peak_seen 32 < nominal_peak 64 is a "
        "contradiction; got %r" % (r.bound_unavailable,))
    assert "WEAKENED" not in r.verdict, r.verdict
    assert "no favourable zeta" not in r.verdict, (
        "the all-clear must not be published over a weakening the report "
        "itself measured: %s" % r.verdict)


def test_a_none_flag_over_a_real_weakening_is_named_not_called_a_bool():
    """None is not a bool, and it is not `False` either.

    At fa0adb68 this returned None and the all-clear sentence, identically to
    the False case -- so the two shapes were indistinguishable as well as both
    wrong. They get different causes here because one is a defect in the
    report's assembly and the other is a disagreement between two readings.
    """
    r = _report(minimum_peak_seen=32, peak_ever_below_nominal=None)
    assert r.bound_unavailable == "peak_flag_not_a_bool", r.bound_unavailable
    assert "no favourable zeta" not in r.verdict, r.verdict


#: NOT `True`: `type(True) is bool`, so a true flag over a below-nominal
#: minimum is the report's own WEAKENED case and must still read WEAKENED --
#: an arm listing it here would demand the guard swallow the finding it exists
#: to protect. Caught by running: this parameterisation first included True and
#: failed on the guard doing the right thing.
@pytest.mark.parametrize("value", ["false", "", 0, 2, 1.0, "True"])
def test_a_non_bool_flag_is_named_and_never_reaches_the_verdict(value):
    """A truthy string or int published WEAKENED at fa0adb68; a falsy one was
    silently read as False. Neither is a reading of the question asked.

    The assertion is on the VERDICT PREFIX, not on the presence of the word:
    the refusal text this fix publishes names the verdict it is withholding
    ("neither the all-clear nor a WEAKENED verdict may be published over
    it"), so a substring test would fail on the fix's own wording. An arm that
    fails because the message mentions the thing it refuses is measuring the
    prose, not the behaviour -- the same misread this lane recorded for a
    control that grepped the whole pre-fix source for a token an unrelated
    docstring already contained.
    """
    r = _report(minimum_peak_seen=32, peak_ever_below_nominal=value)
    assert r.bound_unavailable == "peak_flag_not_a_bool", (
        "flag %r (%s) is not a bool" % (value, type(value).__name__))
    assert not r.verdict.startswith("WEAKENED"), r.verdict


def test_a_true_flag_over_equal_peaks_does_not_publish_a_self_refuting_sentence():
    """At fa0adb68 this published "a zeta with peak 64 < 64 appeared"."""
    r = _report(minimum_peak_seen=64, peak_ever_below_nominal=True)
    assert r.bound_unavailable == "peak_flag_contradicts_the_peaks"
    assert "64 < 64" not in r.verdict, (
        "the WEAKENED sentence must not be built from a false comparison: %s"
        % r.verdict)


def test_an_inconsistent_flag_over_an_impossible_peak_keeps_the_earlier_cause():
    """LADDER ORDER: a minimum ABOVE nominal is already impossible.

    `minimum_peak_seen 128 > nominal_peak 64` cannot come from this sampler at
    all, so `peak_exceeds_nominal` names it first and the new flag cause stays
    out of the way. Caught by running: this arm first asserted the flag cause
    here and failed on the ladder doing the right thing.
    """
    r = _report(minimum_peak_seen=128, peak_ever_below_nominal=True)
    assert r.bound_unavailable == "peak_exceeds_nominal", r.bound_unavailable


def test_the_contradiction_reaches_summary_not_only_the_verdict():
    """`summary()` is what a machine consumer reads, and it carries the flag.

    A guard that only shaped `verdict` would leave the JSON publishing True
    beside a minimum that denies it.
    """
    r = _report(minimum_peak_seen=32, peak_ever_below_nominal=False)
    out = r.summary()
    assert out["log2_grinding_bound_unavailable"] == (
        "peak_flag_contradicts_the_peaks"), out
    assert out["peak_ever_below_nominal"] is False, out


# --------------------------------------------------------------------------
# controls: each MUST pass on BOTH trees, or the guards are not isolated
# --------------------------------------------------------------------------

def test_control_the_shipped_shape_still_publishes_its_all_clear():
    """The overwhelmingly common real report, which must not be touched."""
    r = _report()
    assert r.bound_unavailable is None, r.bound_unavailable
    assert "no favourable zeta" in r.verdict, r.verdict


def test_control_a_genuine_weakening_still_reads_weakened():
    """THE FINDING THIS GUARD EXISTS TO PROTECT.

    A true flag with a genuinely below-nominal minimum is the report's own
    WEAKENED case. Refusing it would hide a real result behind a wording fault,
    which is the mistake the weight axis names and refuses.
    """
    r = _report(minimum_peak_seen=32, peak_ever_below_nominal=True)
    assert r.bound_unavailable == "favourable_zeta_found", r.bound_unavailable
    assert "WEAKENED" in r.verdict, r.verdict


def test_control_a_below_nominal_minimum_is_still_not_refused_for_being_below():
    """Direction check: only the FLAG is guarded, not the peak relationship.

    A below-nominal minimum with a truthful flag must never be refused for
    being below.
    """
    r = _report(minimum_peak_seen=1, nominal_peak=64,
                peak_ever_below_nominal=True)
    assert r.bound_unavailable == "favourable_zeta_found", r.bound_unavailable


def test_control_the_earlier_numeric_causes_still_win_the_ladder():
    """The new causes are LAST, so a numeric fault keeps its own name."""
    assert _report(nominal_peak="64").bound_unavailable == (
        "nominal_peak_not_a_count")
    assert _report(nominal_peak=-64).bound_unavailable == (
        "nominal_peak_negative")
    assert _report(minimum_peak_seen=128, nominal_peak=64).bound_unavailable == (
        "peak_exceeds_nominal")
    assert _report(attempts=0).bound_unavailable == "no_attempts"


def test_control_the_zero_divisor_branch_is_untouched():
    """A zero divisor is BROKEN regardless of the flag, and still is."""
    r = _report(zero_divisors_found=2)
    assert "BROKEN" in r.verdict, r.verdict


# --------------------------------------------------------------------------
# the negative control: the same reading must FAIL on the pre-fix source
# --------------------------------------------------------------------------

def test_control_the_pre_fix_source_published_the_all_clear(tmp_path):
    """By value on the pinned blob, materialised outside the repo tree.

    Two discriminator families, because a control that proves only the falsy
    half would pass on a tree that added a bool type check and left the peaks
    comparison out -- and that tree still silences a measured weakening.
    """
    pre = _load_pre_fix(tmp_path)

    def pre_report(**over):
        base = dict(attempts=1000, minimum_peak_seen=64, nominal_peak=64,
                    peak_ever_below_nominal=False, zero_divisors_found=0,
                    minimum_weight_seen=56, nominal_weight=56)
        base.update(over)
        return pre.GrindingReport(**base)

    falsy = pre_report(minimum_peak_seen=32, peak_ever_below_nominal=False)
    assert falsy.bound_unavailable is None, (
        "the control does not bite: the pre-fix source already refused this "
        "population (%r), so the pin is measuring something else"
        % (falsy.bound_unavailable,))
    assert "no favourable zeta" in falsy.verdict, (
        "the pre-fix source no longer publishes the all-clear over a measured "
        "weakening, so this pin's premise is wrong: %s" % falsy.verdict)

    truthy = pre_report(minimum_peak_seen=32, peak_ever_below_nominal="false")
    assert truthy.bound_unavailable == "favourable_zeta_found", (
        "the pre-fix source already named a non-bool flag, so the second "
        "discriminator does not bite: %r" % (truthy.bound_unavailable,))

    self_refuting = pre_report(peak_ever_below_nominal=True)
    assert "64 < 64" in self_refuting.verdict, (
        "the pre-fix source no longer builds the self-refuting sentence, so "
        "the third discriminator does not bite: %s" % self_refuting.verdict)


def test_control_the_live_module_is_the_fixed_one():
    """The live module must not be the pre-fix blob re-imported by accident."""
    live = _load_live()
    assert hasattr(live, "GrindingReport")
    r = live.GrindingReport(attempts=1000, minimum_peak_seen=32, nominal_peak=64,
                            peak_ever_below_nominal=False,
                            zero_divisors_found=0, minimum_weight_seen=56,
                            nominal_weight=56)
    assert r.bound_unavailable == "peak_flag_contradicts_the_peaks", (
        "the module under test does not carry the fix")
