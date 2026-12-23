"""An impossible attempt count was reported as an unasked question.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O
--------------------------------------------------
`GrindingReport.bound_unavailable` tested `self.attempts <= 0` and returned
`no_attempts` for the whole range, and `verdict` then told all of them:

    "NO ATTEMPTS: no grinding attempt was simulated, so no advantage bound
     exists -- this report answers nothing"

Constructing the report directly with a NEGATIVE count:

    GrindingReport(attempts=-5, ...)  ->  bound_unavailable  no_attempts
                                          grinding_advantage_bound  None
                                          verdict  "NO ATTEMPTS: no grinding
                                          attempt was simulated ..."

That sentence is TRUE of 0 and FALSE of a negative count. The two states have
opposite remedies:

    attempts == 0   the question was never asked. Ask it, or stop publishing a
                    bound over it. Another run can fix this.
    attempts  < 0   an impossible denominator. `simulate_grinding` refuses a
                    non-positive count, so a negative here was assembled by hand
                    or by upstream arithmetic that underflowed or subtracted the
                    wrong way. No number of runs fixes it -- the sign in the
                    CALLER's code does.

Reporting both as "never asked" sends an operator to re-run a simulation when
the real fault is a number in their own code, and the report looks like a
measurement while doing it.

WHY <= 0 WAS A REASONABLE THING TO WRITE, AND STILL WRONG
---------------------------------------------------------
The earlier fix at b1bdb49 replaced a `0.0` sentinel with `None` and added the
`no_attempts` cause, because `math.log2(0)` raised a bare ValueError -- a figure
published over a denominator never read, arriving as a traceback. That repair
was correct and stays. Its guard was written as `<= 0` because at the time the
only reachable zero came from an unasked question. The class this repository
keeps finding is what happened next: two populations, one guard, because the
operator that reads naturally for the one state it was written for silently
covers a neighbouring state with a different remedy.

WHAT THIS PIN HOLDS
-------------------
  - `attempts < 0` names `attempts_negative`, and `verdict` says the count is
    impossible rather than merely absent;
  - `attempts == 0` STILL names `no_attempts` -- the earlier cause is not
    relabelled, because a fix that renamed the tested state would be trading one
    collapse for another;
  - `attempts > 0` still publishes a real figure, so neither new branch can
    swallow the answering case;
  - `summary()` publishes the third cause beside a None bound, so the JSON
    consumer sees it too;
  - a population control comparing DECLARED causes against PRODUCED causes, so a
    future cause with no fixture fails here;
  - a by-value control on the pre-fix blob, which must fold -1 and 0 into one
    name.
"""
import importlib.util
import os
import subprocess
import sys

import pytest

from pqct.zeta_grinding import GrindingError, GrindingReport, simulate_grinding

#: `pqct/zeta_grinding.py` before this fix, as a BLOB id read with
#: `git cat-file blob`. A literal sha, never `HEAD~1`.
PRE_FIX_BLOB = "6e6d69820755b192946a938d54c99c1d699a989d"

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Every cause `bound_unavailable` can publish. A cause outside this set means
#: the vocabulary grew without this pin being told, which is a failure here
#: rather than a surprise in a subscriber.
DECLARED_CAUSES = {"favourable_zeta_found", "no_attempts", "attempts_negative"}


def _report(**kw):
    base = dict(attempts=100, minimum_peak_seen=8, nominal_peak=8,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56)
    base.update(kw)
    return GrindingReport(**base)


# ------------------------------------------------------------ the named cause -

def test_a_negative_attempt_count_is_not_an_unasked_question():
    """GUARD. -1 and 0 must not share a cause: one is a sign error."""
    negative = _report(attempts=-1)
    zero = _report(attempts=0)
    assert negative.bound_unavailable == "attempts_negative", (
        "a negative count was reported as %r" % (negative.bound_unavailable,))
    assert zero.bound_unavailable == "no_attempts", (
        "the tested zero state was relabelled to %r -- that trades one "
        "collapse for another" % (zero.bound_unavailable,))
    assert negative.bound_unavailable != zero.bound_unavailable, (
        "opposite remedies still share one name")


def test_the_negative_verdict_does_not_claim_nothing_was_simulated():
    """The sentence itself was the defect: it asserted a fact about a run."""
    verdict = _report(attempts=-5).verdict
    assert "IMPOSSIBLE COUNT" in verdict, verdict
    assert "-5" in verdict, "the offending count is not named: %s" % verdict
    assert "no grinding attempt was simulated" not in verdict, (
        "an impossible count still claims nothing was simulated: %s" % verdict)


def test_every_negative_count_reads_the_same_way():
    """1, 2 and 5 negated are one state, not three, and not a boundary."""
    for attempts in (-1, -2, -5, -10 ** 9):
        report = _report(attempts=attempts)
        assert report.bound_unavailable == "attempts_negative", (
            "attempts=%d gave %r" % (attempts, report.bound_unavailable))
        assert report.grinding_advantage_bound is None, (
            "attempts=%d published a bound over an impossible denominator: %r"
            % (attempts, report.grinding_advantage_bound))


def test_the_summary_publishes_the_third_cause_beside_a_none_bound():
    """A JSON consumer must see the cause, not just an absent number."""
    summary = _report(attempts=-3).summary()
    assert summary["log2_grinding_bound_unavailable"] == "attempts_negative", (
        summary["log2_grinding_bound_unavailable"])
    assert summary["log2_grinding_advantage_bound"] is None, (
        "a bound was published over an impossible denominator: %r"
        % (summary["log2_grinding_advantage_bound"],))


# ------------------------------------------------- the states that must not move -

def test_a_real_run_still_publishes_a_real_figure():
    """CONTROL. The answering case must survive both new branches."""
    report = _report(attempts=128)
    assert report.bound_unavailable is None, (
        "a 128-attempt report claims no bound: %r" % (report.bound_unavailable,))
    assert report.grinding_advantage_bound == pytest.approx(-7.0, abs=1e-9), (
        "expected -log2(128) == -7.0, got %r"
        % (report.grinding_advantage_bound,))
    assert "IMPOSSIBLE COUNT" not in report.verdict, report.verdict
    assert "NO ATTEMPTS" not in report.verdict, report.verdict


def test_a_found_zeta_still_outranks_the_attempt_count():
    """CONTROL. Precedence: a defeated protocol beats a bad denominator.

    A report that found a zero divisor has a REAL finding whatever its count
    says, and filing that as 'impossible count' would bury the result this
    module exists to surface.
    """
    report = _report(attempts=-4, zero_divisors_found=1)
    assert report.bound_unavailable == "favourable_zeta_found", (
        report.bound_unavailable)
    assert "BROKEN" in report.verdict, report.verdict


def test_simulate_grinding_still_refuses_a_negative_count():
    """CONTROL. The producer refuses it; only a hand-built report reaches here.

    This is why the new cause is not 'a simulation that ran backwards': no
    simulation can. It is a report whose denominator came from somewhere else,
    which is exactly the caller's sign.
    """
    for attempts in (0, -1):
        with pytest.raises(GrindingError):
            simulate_grinding(attempts)


# --------------------------------------------------------------- population -

def test_every_declared_cause_is_produced_by_its_own_fixture():
    """A CLOSED VOCABULARY, compared as a SET.

    A cause-by-cause parametrisation stays green with a dead name in the list --
    the shape that let two of nine declared causes be unreachable in this tree's
    repair-order work. This asserts declared-minus-produced is empty, and
    produced-minus-declared too, so neither a dead name nor an unrecorded one
    can hide.
    """
    fixtures = {
        "favourable_zeta_found": _report(attempts=8, zero_divisors_found=1),
        "no_attempts": _report(attempts=0),
        "attempts_negative": _report(attempts=-1),
    }
    produced = {name: r.bound_unavailable for name, r in fixtures.items()}
    assert set(produced.values()) == DECLARED_CAUSES, (
        "the fixtures do not produce exactly the declared set: %r" % (produced,))
    answering = _report(attempts=8)
    assert answering.bound_unavailable is None, (
        "the answering fixture published a cause: %r"
        % (answering.bound_unavailable,))


# ----------------------------------------------------------- negative control -

def _load_pre_fix():
    proc = subprocess.run(["git", "-C", REPO_ROOT, "cat-file", "blob",
                           PRE_FIX_BLOB], capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(
            "cannot read the pinned pre-fix blob %s: %s"
            % (PRE_FIX_BLOB, proc.stderr.decode("utf-8", "replace")[:200]))
    src = proc.stdout.decode("utf-8")
    if "attempts_negative" in src:
        raise AssertionError(
            "blob %s already contains 'attempts_negative', so it cannot be a "
            "negative control" % PRE_FIX_BLOB)
    if "class GrindingReport" not in src:
        raise AssertionError(
            "blob %s holds no GrindingReport; it is not the module under test"
            % PRE_FIX_BLOB)
    spec = importlib.util.spec_from_loader("zeta_grinding_pre_fix", loader=None)
    module = importlib.util.module_from_spec(spec)
    # THE MODULE MUST BE IN `sys.modules` BEFORE ITS BODY RUNS, or dataclasses
    # raises during the decorator: `@dataclass` resolves a string annotation by
    # looking up `sys.modules.get(cls.__module__).__dict__` and that returns None
    # for a module nobody registered. MEASURED 2026-12-06 -- the first draft of
    # this arm set `__name__` and exec'd into `__dict__` directly and died with
    # `AttributeError: 'NoneType' object has no attribute '__dict__'` from
    # `dataclasses.py:749`, which reads as "the pre-fix blob is broken" rather
    # than "the loader is incomplete".
    module.__dict__["__name__"] = "zeta_grinding_pre_fix"
    sys.modules["zeta_grinding_pre_fix"] = module
    try:
        exec(compile(src, "<pre-fix zeta_grinding>", "exec"), module.__dict__)
    finally:
        # Leave no half-built module behind for a later test to import.
        sys.modules.pop("zeta_grinding_pre_fix", None)
    return module


def test_the_pre_fix_report_folds_a_negative_count_into_no_attempts():
    """CONTROL BY VALUE. The old source must answer -1 with 'no attempts'."""
    old = _load_pre_fix()
    base = dict(minimum_peak_seen=8, nominal_peak=8,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56)
    negative = old.GrindingReport(attempts=-1, **base)
    zero = old.GrindingReport(attempts=0, **base)
    assert negative.bound_unavailable == "no_attempts", (
        "the pre-fix blob already distinguishes a negative count (%r); the pin "
        "is vacuous" % (negative.bound_unavailable,))
    assert negative.bound_unavailable == zero.bound_unavailable, (
        "the pre-fix blob no longer folds -1 and 0 into one name")
    assert "no grinding attempt was simulated" in negative.verdict, (
        "the pre-fix blob does not say the sentence this fix removes: %s"
        % negative.verdict)
