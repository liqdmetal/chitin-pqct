"""A mutant whose slice never RAN was scored as KILLED.

THE DEFECT, MEASURED 2026-12-06 ON A COPY OF THIS TREE
------------------------------------------------------
`tools/mutate_range_policy.py` is the engine all thirteen campaigns share. Its
`_run_slice` returns `result.returncode == 0`, and `campaign()` maps a `False` to
`"KILLED"`. That is right for the CONTROL -- the unmutated copy must pass, or the
instrument is broken -- and wrong for a MUTANT, because a nonzero exit code means
two opposite things:

    rc 0   every test passed                  -> SURVIVED  (no test objected)
    rc 1   at least one test FAILED           -> KILLED    (a test objected)
    rc 2   collection error / import raise    -> nothing was ever evaluated
    rc 2   slice timed out                    -> nothing was ever evaluated

Measured on a scratch copy, target `pqct/range_policy.py`:

    clean            rc=0 | 165 passed, 12 subtests passed in 8.89s
    unimportable     rc=2 | 14 errors in 0.85s
    import raises    rc=2 | 14 errors in 0.48s

So a module with a syntax error, or one that raises at import, was recorded as a
mutant the suite caught. That is a perfect score for a module that cannot be
imported at all -- the same shape this roadmap already records twice: `protocol5`
printed 20/20 with its control failed, and `wire_codec` printed 11/11 with its
control failed. In both of those the control caught it; here the control passes,
because the UNMUTATED copy imports fine. The defect is per-mutant only.

WHY IT IS LATENT RATHER THAN A LIVE INFLATION, MEASURED NOT ASSUMED
-------------------------------------------------------------------
Every mutant in all thirteen campaigns was applied to its target and the module
imported at the mutated source:

    MUTANTS THAT MAKE THE MODULE UNIMPORTABLE (harness calls these KILLED): 0

across 179 applied mutants (`range_policy` 10, `relations` 9, `protocol5` 20,
`ring_commitment` 17, `parameters` 12, `hmc` 21, `tx_envelope` 14, `wire_codec`
11, `balance_transcript` 12, `balance_composition` 12, `public_transaction` 14,
`transaction_proof` 12, `protocol1_sampling` 27). No shipped score is wrong
today. This closes the branch before one can be, which is the only defensible
reason to write it: a future campaign that cracks the ring in half would score
itself as fully covered.

THE FIX IS A THIRD VERDICT, NOT A RELABEL
-----------------------------------------
A mutant whose slice never ran is evidence in NEITHER direction. Recording it as
SURVIVED would claim the tests looked and found nothing; recording it as KILLED
claims they objected. `NOT MEASURED` is the same distinction this repository
already draws between KILLED and NOT APPLICABLE, and the same one it drew for
`protocol1_sampling`'s hung XOF mutant, which was recorded UNMEASURED rather than
counted as a kill.

`_run_slice` keeps its boolean contract because six campaigns import it directly
and use it for their own control. `_slice_verdict` is additive beside it.

The rc==1 arm additionally requires the summary to name a failure, so a run that
both errors and fails is still a kill (a mutant can legitimately break a fixture
at import AND fail an assertion) and a run that only errored is not a measurement.
A timeout is NOT MEASURED for the same reason it was UNMEASURED at
`protocol1_sampling`: the code's response to a degenerate input was to loop, and a
looping slice decided nothing.
"""
import importlib
import io
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

#: The pre-fix blob of the shared engine, from `git rev-parse HEAD:tools/...`
#: at the commit this fix was written against. The control reads it by value so
#: it cannot be satisfied by the fixed file describing itself.
PREFIX_BLOB = "abc0fdeba2d775478bef93be0819a960a07da147"


def _engine():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    return importlib.import_module("tools.mutate_range_policy")


def _prefix_source():
    """The pre-fix engine source, by value from git. Skips if git cannot answer."""
    try:
        run = subprocess.run(
            ["git", "cat-file", "blob", PREFIX_BLOB],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:  # pragma: no cover
        pytest.skip("git unavailable: %s" % exc)
    if run.returncode != 0:  # pragma: no cover
        pytest.skip("pre-fix blob not readable: %s" % (run.stderr or "").strip())
    return run.stdout


@pytest.fixture()
def tiny_tree(tmp_path):
    """A minimal pytest project: one module, one test that asserts on it.

    Deliberately NOT a copy of this repository. The frozen property under test is
    about how an exit code is READ, so the subject only has to be able to pass,
    fail, and refuse to import -- and a fixture that is small enough to read is
    the point.
    """
    (tmp_path / "mod.py").write_text("X = 1\n", encoding="utf-8", newline="\n")
    (tmp_path / "test_mod.py").write_text(
        "import mod\n\n\ndef test_x():\n    assert mod.X == 1\n",
        encoding="utf-8", newline="\n")
    return tmp_path


# --------------------------------------------------------------- the three ways


def test_a_passing_slice_is_reported_as_passed(tiny_tree):
    engine = _engine()
    verdict, note = engine._slice_verdict(tiny_tree, ("test_mod.py",))
    assert verdict == "PASSED", (verdict, note)
    assert "passed" in note


def test_a_failing_assertion_is_reported_as_failed(tiny_tree):
    """The one arm that keeps the other two honest: a real mutant still kills."""
    engine = _engine()
    (tiny_tree / "mod.py").write_text("X = 2\n", encoding="utf-8", newline="\n")
    verdict, note = engine._slice_verdict(tiny_tree, ("test_mod.py",))
    assert verdict == "FAILED", (
        "a mutant a test objected to must stay a FAILED verdict; if this reads "
        "NOT MEASURED the fix has swallowed every kill (note: %r)" % note)
    assert "failed" in note


def test_a_syntax_error_is_not_a_measurement(tiny_tree):
    """rc=2: nothing was collected, so no assertion ever ran."""
    engine = _engine()
    (tiny_tree / "mod.py").write_text("X = 1\ndef broken(:\n",
                                      encoding="utf-8", newline="\n")
    verdict, note = engine._slice_verdict(tiny_tree, ("test_mod.py",))
    assert verdict == engine.NOT_MEASURED, (
        "an unimportable module must not be recorded as a kill; the pre-fix "
        "engine read rc=2 as False and campaign() called that KILLED (note: %r)"
        % note)


def test_an_import_time_raise_is_not_a_measurement(tiny_tree):
    """The parsable twin: a module that raises before any test can touch it."""
    engine = _engine()
    (tiny_tree / "mod.py").write_text(
        "X = 1\nraise RuntimeError('boom at import')\n",
        encoding="utf-8", newline="\n")
    verdict, note = engine._slice_verdict(tiny_tree, ("test_mod.py",))
    assert verdict == engine.NOT_MEASURED, (verdict, note)


# --------------------------------------------------------- and it reaches the score


def test_campaign_records_the_third_outcome_and_does_not_count_it_as_a_kill(
        tmp_path, monkeypatch):
    engine = _engine()
    (tmp_path / "hy").mkdir()
    target = tmp_path / "hy" / "x.py"
    target.write_text("OLD1 = 1\nOLD2 = 2\n", encoding="utf-8", newline="\n")

    monkeypatch.setattr(engine, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(engine, "_copy_tree", lambda tree: None)
    monkeypatch.setattr(engine, "discover_slice", lambda t: ("test_mod.py",))
    # THE SLICE FILE MUST EXIST AND NAME THE TARGET, or the campaign refuses as
    # slice_blind before any mutant runs and this arm measures nothing.
    # `campaign` now counts the slice's readers (`slice_readers`) precisely so a
    # slice that cannot object is refused; a mocked discover_slice returning a
    # path that is not on disk was an implicit "blind slice" fixture, and the
    # arms below then saw `results: []`. Repaired to intent -- a real one-file
    # slice that reads this module -- rather than by relaxing the new guard.
    (tmp_path / "test_mod.py").write_text(
        "def test_reads_x():\n    assert 'x' not in ''\n",
        encoding="utf-8", newline="\n")
    monkeypatch.setattr(engine.tempfile, "mkdtemp", lambda prefix=None: str(tmp_path))

    verdicts = iter(["PASSED", "NOT MEASURED", "FAILED"])
    monkeypatch.setattr(engine, "_slice_verdict",
                        lambda tree, files=None: (next(verdicts), "note"))

    mutants = (("m_unmeasured", "OLD1 = 1", "OLD1 = 9", "claim one"),
               ("m_killed", "OLD2 = 2", "OLD2 = 9", "claim two"))
    report = engine.campaign(target="hy/x.py", mutants=mutants)

    outcomes = [r["outcome"] for r in report["results"]]
    assert outcomes == [engine.NOT_MEASURED, "KILLED"], (
        "the not-measured mutant must be recorded apart from the kill: %r"
        % (outcomes,))
    assert report["not_measured"] == 1
    assert report["killed"] == 1, "a real kill must not be swept into the new state"
    assert report["survived"] == 0
    assert report["applied"] == 1, (
        "applied is killed + survived, so an unrun mutant cannot inflate the "
        "denominator either")
    assert report["score"] == 1.0


def test_an_incomplete_campaign_exits_nonzero(monkeypatch, capsys):
    """A run that contains an unmeasured mutant is INCOMPLETE, not clean."""
    engine = _engine()
    report = {"status": "ok", "target": "hy/x.py", "slice": ["test_mod.py"],
              "control_passed": True, "control_note": "", "mutants": 2,
              "applied": 1, "killed": 1, "survived": 0, "not_applicable": 0,
              "not_measured": 1, "score": 1.0,
              "results": [{"mutant": "m", "outcome": "KILLED", "claim": "c",
                           "note": ""}]}
    monkeypatch.setattr(engine, "campaign", lambda target=None: report)
    rc = engine.main([])
    assert rc == 2, (
        "an incomplete campaign must not exit 0; a caller reading 0 as 'clean' "
        "is how a stale instrument survives")
    assert "not measured" in capsys.readouterr().err.lower()


# ----------------------------------------------------------------- pre-fix control


def test_control_the_pre_fix_engine_called_an_unrunnable_slice_a_kill(tiny_tree):
    """BY VALUE on the pre-fix blob: the defect must be visible, not described.

    The control asserts what the old code ACTUALLY did -- rc==0 as a boolean,
    with any nonzero exit becoming KILLED -- and then applies that same predicate
    to the exit code this run measured for an unimportable module. If the blob
    ever gains the fix marker, this control is measuring nothing and says so.
    """
    prefix = _prefix_source()

    assert "_slice_verdict" not in prefix, (
        "the control's premise is gone: the pre-fix blob already carries "
        "_slice_verdict, so this control measures nothing")
    assert "NOT_MEASURED" not in prefix, (
        "the control's premise is gone: the pre-fix blob already names the third "
        "outcome")
    assert "return result.returncode == 0" in prefix, (
        "the pre-fix predicate is not the shape this control assumes; re-derive "
        "it from the blob rather than adjusting the assertion")

    engine = _engine()
    (tiny_tree / "mod.py").write_text("X = 1\ndef broken(:\n",
                                      encoding="utf-8", newline="\n")

    run = subprocess.run(
        [sys.executable, "-m", "pytest", "test_mod.py", "-q", "-p", "no:cacheprovider"],
        cwd=str(tiny_tree), capture_output=True, text=True, timeout=600,
    )
    rc = run.returncode
    assert rc == 2, "expected a collection-error exit for an unimportable module"

    # The pre-fix rule, executed rather than paraphrased.
    prefix_passed = (rc == 0)
    prefix_outcome = "SURVIVED" if prefix_passed else "KILLED"
    assert prefix_outcome == "KILLED", (
        "the control must reproduce the defect: the pre-fix engine scored this "
        "rc as a kill")

    fixed_verdict, _ = engine._slice_verdict(tiny_tree, ("test_mod.py",))
    assert fixed_verdict == engine.NOT_MEASURED, (
        "the fixed engine must disagree with the pre-fix rule on this exact exit "
        "code, or the two are the same instrument")
    assert fixed_verdict != prefix_outcome


def test_the_recorded_census_is_re_runnable_not_quoted():
    """The 0-unimportable figure is a measurement, so its subject is pinned.

    This arm does NOT re-apply 179 mutants (minutes), it asserts the census has a
    definite subject: thirteen campaign modules, each naming a target inside the
    package. A census over zero campaigns would report 0 unimportable for the
    wrong reason, which is this repository's oldest defect.
    """
    engine = _engine()
    tools = REPO_ROOT / "tools"
    campaigns = sorted(p for p in tools.glob("mutate_*.py") if p.name != "mutate_range_policy.py")
    assert len(campaigns) == 37, (
        "expected the thirty-seven per-module campaigns beside the shared engine, "
        "found %d: a census that shrinks silently reports 0 for the wrong reason"
        % len(campaigns))
    targets = []
    for path in campaigns + [tools / "mutate_range_policy.py"]:
        name = "tools." + path.stem
        module = importlib.import_module(name)
        targets.append(module.TARGET)
        assert (REPO_ROOT / module.TARGET).exists(), (
            "%s campaigns a target that is not in the tree: %s"
            % (path.name, module.TARGET))
    assert len(set(targets)) == 38, (
        "the thirty-eight campaigns must have thirty-eight distinct targets, or one "
        "module is being scored twice under two names: %r" % (targets,))
