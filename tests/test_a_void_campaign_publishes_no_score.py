"""A VOID CAMPAIGN PUBLISHED A PERFECT SCORE.

WHY THIS FILE EXISTS
--------------------
This item's own record names the same failure three separate times, in three
different campaigns, and each time it printed a number in the direction that
hides a broken instrument:

    mutate_protocol5        20 of 20 killed, control FAILED
    mutate_public_transaction  11 of 11 killed, control FAILED
    mutate_wire_codec        11 applied 11 killed          score 1.000

The engine already answers `score: None` for two of its nothing-was-measured
states -- `target_absent` and `slice_blind` -- and `campaign_exit` already
refuses a failed control with rc 2 and a stderr sentence. The gap was the
figure itself.

MEASURED 2026-12-08 on DESKTOP-V52NF2O, forcing the engine's own
`_slice_verdict` to answer FAILED for the control and PASSED/FAILED for every
mutant, then driving each wrapper's real `main([])`:

    forced outcome          rc   stdout the reader sees first
    every mutant "dies"      2   mutants 27  killed 27  survived 0
                                 score 1.000
    every mutant "lives"     2   mutants 27  killed  0  survived 27
                                 score 0.000

Both numbers are fabrications: the unmutated copy could not pass its own slice,
so no mutant outcome was meaningful. rc 2 and the stderr sentence were already
right; the stdout line a human or a CI job reads first was not.

TWO HALVES, AND THE SECOND IS WHY THE FIRST SURVIVED A FIX
----------------------------------------------------------
1. `tools/mutate_range_policy.py` computed `score` from `applied` alone.
2. `tools/mutate_protocol1_sampling.py` did not read `report["score"]` at all --
   it recomputed `killed / applied` from the rows it had just printed. It is the
   only wrapper of ELEVEN that does this; the other ten read the engine's key.
   So teaching the engine to withhold the score changed nothing here: measured
   after the engine fix, this wrapper still printed `score 1.000` on a forced
   control failure, because it never asked.

That is the shape worth remembering: a wrapper that recomputes a figure is how a
void measurement survives a fix one layer down.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

#: `tools/mutate_range_policy.py` at 9354163, before the score gate.
PRE_FIX_ENGINE = "377913a05757a6642905184ec11a9c328bb0e674"
#: `tools/mutate_protocol1_sampling.py` at 9354163, before it read the report.
PRE_FIX_WRAPPER = "89232eafe93daf5897a7ca2da9b774268873c31f"


# --------------------------------------------------------------- the fixture


def _engine():
    import tools.mutate_range_policy as engine
    return engine


def _wrapper():
    import tools.mutate_protocol1_sampling as wrapper
    return wrapper


def _fast_copy(monkeypatch, engine):
    """Replace the whole-tree copy with the two directories it is about.

    The subject under test is the SCORE RULE, not the copier: copying the repo
    27 times would measure `shutil.copytree` at four minutes a run and add
    nothing. The mutant files are still written and restored by the engine's own
    code path.

    `monkeypatch.setattr`, NOT a bare assignment. A bare `engine._copy_tree = f`
    stays installed for the rest of the session, and the first draft of this
    file did exactly that: it left a fake verdict returning FAILED in the engine
    and broke FIVE later tests in
    `test_mutation_slice_that_never_ran_is_not_a_kill.py`, which drives the real
    `_slice_verdict`. Measured on the full suite: 2175 passed, 5 failed, all five
    in that file and none of them a defect in shipped code. A pin that poisons
    its neighbours is the same class as a pin that measures nothing.
    """
    def fake(scratch: Path) -> None:
        (scratch / "pqct").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(engine, "_copy_tree", fake)


def _forced(monkeypatch, engine, *, control: str, mutants: str):
    """Make the slice verdict answer without running a single test."""
    calls = {"n": 0}

    def fake_verdict(tree, slice_files=None, *a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return control, ("forced: control %s" % control.lower())
        return mutants, ""

    monkeypatch.setattr(engine, "_slice_verdict", fake_verdict)
    return calls


def _run_wrapper_main(wrapper):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = wrapper.main([])
    return rc, buf.getvalue()


def _score_lines(out: str):
    return [line.strip() for line in out.splitlines()
            if line.strip().startswith("score ")]


def _load_blob(blob: str, name: str):
    """The pinned pre-fix source, exec'd as its own module. Never from HEAD:."""
    proc = subprocess.run(["git", "cat-file", "blob", blob], cwd=str(ROOT),
                          capture_output=True)
    if proc.returncode != 0:
        pytest.fail("cannot read pinned blob %s: %s"
                    % (blob, proc.stderr.decode("utf-8", "replace")[:200]))
    source = proc.stdout.decode("utf-8")
    assert source, "pinned blob %s is empty" % blob
    tmp = Path(tempfile.mkdtemp(prefix="chitin-void-"))
    try:
        path = tmp / (name + ".py")
        path.write_text(source, encoding="utf-8")
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        # The module lives on in memory; the file is only read by exec_module.
        shutil.rmtree(tmp, ignore_errors=True)
    return mod


# --------------------------------------------- guards: RED on the pre-fix tree


def test_a_failed_control_publishes_no_score(monkeypatch):
    """THE GUARD. A void campaign must not carry a number at all."""
    engine = _engine()
    wrapper = _wrapper()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="FAILED", mutants="FAILED")

    report = engine.campaign(target="pqct/protocol1_sampling.py",
                             mutants=wrapper.MUTANTS,
                             slice_files=wrapper.discover_slice())

    assert report["status"] == "control_failed", (
        "premise: the control must be recorded as FAILED, got %r"
        % (report["status"],))
    assert report["control_passed"] is False
    assert report["score"] is None, (
        "a campaign whose unmutated copy could not pass its own slice published "
        "score=%r; there is no coverage figure to report" % (report["score"],))


def test_the_printed_line_says_n_a_instead_of_a_number(monkeypatch):
    """THE GUARD ON THE SURFACE A HUMAN READS FIRST."""
    engine = _engine()
    wrapper = _wrapper()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="FAILED", mutants="FAILED")

    rc, out = _run_wrapper_main(wrapper)

    assert rc == 2, "a void campaign is rc 2, never rc 1 (rc 1 means a survivor)"
    lines = _score_lines(out)
    assert lines, "the tool must still state a score LINE, so its absence is not "
    assert lines[0] == "score n/a (killed / applied)", (
        "pre-fix this line read `score 1.000` on a failed control; got %r"
        % (lines[0],))
    assert "1.000" not in out, (
        "no fabricated perfect score may appear anywhere in a void campaign")


def test_the_zero_direction_is_refused_too(monkeypatch):
    """0.000 is the same fabrication pointed the other way.

    It reads as "every mutant survived", which is a finding about the module, and
    it was printed by the same broken instrument.
    """
    engine = _engine()
    wrapper = _wrapper()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="FAILED", mutants="PASSED")

    rc, out = _run_wrapper_main(wrapper)

    assert rc == 2
    assert _score_lines(out)[0] == "score n/a (killed / applied)", (
        "got %r" % (_score_lines(out),))
    assert "0.000" not in out


def test_the_line_says_why_no_score_is_published(monkeypatch):
    """`n/a` alone does not say which of three causes applied."""
    engine = _engine()
    wrapper = _wrapper()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="FAILED", mutants="FAILED")

    _, out = _run_wrapper_main(wrapper)

    lowered = out.lower()
    assert "unmutated control" in lowered, (
        "the void cause must be named beside the n/a: %r" % (out[-400:],))
    assert "no mutant outcome is meaningful" in lowered


# ------------------------------------------------------- controls: must stay


def test_a_green_control_still_publishes_its_score(monkeypatch):
    """CONTROL. The fix must not silence a real measurement."""
    engine = _engine()
    wrapper = _wrapper()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="PASSED", mutants="FAILED")

    rc, out = _run_wrapper_main(wrapper)

    assert rc == 0, "a complete campaign with only kills is clean"
    assert _score_lines(out)[0] == "score 1.000 (killed / applied)", (
        "a genuine 1.000 must still print as a number: %r" % (_score_lines(out),))


def test_a_green_control_with_survivors_still_publishes_its_score(monkeypatch):
    """CONTROL, the other row: the engine's own figure still reaches the line."""
    engine = _engine()
    wrapper = _wrapper()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="PASSED", mutants="PASSED")

    report = engine.campaign(target="pqct/protocol1_sampling.py",
                             mutants=wrapper.MUTANTS,
                             slice_files=wrapper.discover_slice())

    assert report["control_passed"] is True
    assert report["killed"] == 0 and report["survived"] == 27
    assert report["score"] == 0.0, (
        "a real all-survivors campaign is a 0.0 finding, not None: %r"
        % (report["score"],))


def test_every_wrapper_reads_the_engines_score():
    """STRUCTURAL. No wrapper may recompute the figure it is handed.

    This is the half that let the defect outlive a fix one layer down: the engine
    withheld the score and this wrapper printed its own anyway. Asserting the
    READ is what stops a twelfth wrapper from reintroducing it.
    """
    wrappers = sorted(p for p in (ROOT / "tools").glob("mutate_*.py"))
    assert len(wrappers) >= 11, "the wrapper population moved: %d" % len(wrappers)
    offenders = []
    for path in wrappers:
        text = path.read_text(encoding="utf-8")
        if "mutate_range_policy" not in text or path.name == "mutate_range_policy.py":
            continue
        if 'report["score"]' not in text and 'report.get("score")' not in text:
            offenders.append(path.name)
    assert not offenders, (
        "these wrappers print a score they computed instead of the engine's: %r"
        % (offenders,))


# ----------------------------------------- by-value controls: PRE-FIX behaviour


def test_the_pre_fix_engine_published_a_score_on_a_failed_control(monkeypatch):
    """CONTROL BY VALUE. The pinned engine blob, driven the same way."""
    pre = _load_blob(PRE_FIX_ENGINE, "pfx_engine")
    wrapper = _wrapper()
    # `repo_root()` answers `Path(__file__).parent.parent`, and this blob lives in
    # a temp dir, so it resolved to a path with no repository in it and the
    # campaign reported `target_absent` -- the fixture failing, not the blob. The
    # path is substituted for the real root; what this arm measures is the
    # blob's OWN score rule, which is untouched.
    monkeypatch.setattr(pre, "repo_root", lambda: ROOT)
    _fast_copy(monkeypatch, pre)
    _forced(monkeypatch, pre, control="FAILED", mutants="FAILED")

    report = pre.campaign(target="pqct/protocol1_sampling.py",
                          mutants=wrapper.MUTANTS,
                          slice_files=wrapper.discover_slice())

    assert report["status"] == "control_failed", (
        "premise: the pre-fix engine also recorded the failure as a status, "
        "got %r" % (report["status"],))
    assert report["score"] == 1.0, (
        "the pre-fix engine published %r; if it withholds the score, this blob "
        "is not the pre-fix source" % (report["score"],))


def test_the_pre_fix_wrapper_printed_its_own_score_anyway(monkeypatch):
    """CONTROL BY VALUE, THE SECOND HALF: the wrapper recomputed the figure.

    Driven against the LIVE engine, which now withholds the score. A pre-fix
    wrapper that still prints `1.000` proves the wrapper's own defect was
    independent of the engine's and needed its own fix.
    """
    pre = _load_blob(PRE_FIX_WRAPPER, "pfx_wrapper")
    engine = _engine()
    _fast_copy(monkeypatch, engine)
    _forced(monkeypatch, engine, control="FAILED", mutants="FAILED")

    rc, out = _run_wrapper_main(pre)

    assert rc == 2
    assert _score_lines(out)[0] == "score 1.000", (
        "the pre-fix wrapper printed %r; if it already said n/a, this blob is "
        "not the pre-fix source" % (_score_lines(out),))
