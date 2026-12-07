"""A SLICE THAT NEVER READS THE TARGET SCORED A MUTANT AS "SURVIVED".

THE DEFECT, MEASURED 2026-12-07 on DESKTOP-V52NF2O at blob 2c3cf8a
--------------------------------------------------------------------
`discover_slice` returns every test file whose TEXT mentions the target module's
stem, then appends `ALWAYS_INCLUDE` --
`tests/test_mutation_survivors_range_policy.py`, kept in every slice because it
names its module only inside strings. Correct for range_policy. The problem is
what happens when the target is a module NO test mentions: the ALWAYS_INCLUDE
pin is still a real, passing slice, so the CONTROL passes, every mutant applies
cleanly, no assertion can object, and the campaign publishes

    status ok | applied 1 | killed 0 | survived 1 | score 0.0

"SURVIVED" is a claim that the tests LOOKED and did not object. Here no test
looked at all -- the one slice file is the range_policy survivors' pin, present
for a different module. So the score is not a weak measurement, it is a
fabricated one, and the two remedies are opposite: a survivor says tighten the
code, a blind slice says write a test that reads this module. An operator reading
0.0 would go and harden a module whose real coverage is zero.

The engine's own docstring already states the rule -- "the interesting question
is not 'which file is named after the module' but 'which assertions actually
read this code'" -- and then never checked whether ANY file did.

THE FIX IS A REFUSAL, NOT A SCORE. `slice_readers` counts how many slice files
mention the target module; `campaign` refuses with `slice_blind` BEFORE the
control runs, so the cause can never be confused with a broken instrument, and
`main` names it with rc 2. rc 1 stays reserved for "a mutant survived", which is
a finding.

THE BAR IS "AT LEAST ONE", NOT "ALL", and that is load-bearing in both
directions. `ALWAYS_INCLUDE` is deliberately blind, so requiring every file to
name the module would reject `pqct/hmc.py` (readers 69, blind 1) -- a perfectly
good 70-file slice.

WHY THIS PIN NEVER SPELLS ITS TARGET
------------------------------------
`discover_slice` is a TEXTUAL scan: a file is a "reader" if the module's stem
appears anywhere in it, which is exactly why ALWAYS_INCLUDE exists. So a pin that
named its blind target literally would be counted as a reader of that target and
the fixture would stop being blind -- measured, and it is how the first draft of
this file failed: with the target spelled out, the slice came back with
readers=1 and the refusal arm saw `status="ok"`.

That is not a flaw in the fixture, it is the same false-positive the engine
documents, so the target is RESOLVED AT RUNTIME from a scan for a module no test
names, and one arm asserts this very file does not name it. A pin that spelled it
would be measuring itself.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

#: The engine's pre-fix blob, from `git rev-parse HEAD:tools/...` at the commit
#: this was written against. Read BY VALUE so a control cannot be satisfied by
#: the fixed file describing itself.
PREFIX_BLOB = "2c3cf8a25b62c80d52e5ab20c8c3d7f5663f7944"


def _engine():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    return importlib.import_module("tools.mutate_range_policy")


def _test_texts():
    return [(p.name, p.read_text(encoding="utf-8", errors="ignore"))
            for p in sorted((REPO_ROOT / "tests").glob("test_*.py"))]


def _blind_target():
    """A real module that NO test file mentions -- resolved, never spelled.

    `tools/` and `pqct/` are both scanned; the engine itself is excluded so the
    fixture can never pick the file under test. Returns (rel_path, stem).
    """
    texts = _test_texts()
    candidates = []
    for directory in ("tools", "pqct"):
        for path in sorted((REPO_ROOT / directory).glob("*.py")):
            if path.stem in ("__init__", "mutate_range_policy"):
                continue
            candidates.append(f"{directory}/{path.name}")
    blind = [rel for rel in candidates
             if not any(Path(rel).stem in text for _, text in texts)]
    assert blind, (
        "every module under tools/ and pqct/ is now named by some test, so this "
        "fixture has no blind target; the guard's subject is gone and the arms "
        "below would measure nothing")
    return blind[0], Path(blind[0]).stem


def _prefix_module():
    """The pre-fix engine, executed BY VALUE from its pinned blob."""
    try:
        run = subprocess.run(["git", "cat-file", "blob", PREFIX_BLOB],
                             cwd=str(REPO_ROOT), capture_output=True,
                             timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:  # pragma: no cover
        pytest.skip("git unavailable: %s" % exc)
    if run.returncode != 0:  # pragma: no cover
        pytest.skip("cannot read %s" % PREFIX_BLOB)
    src = run.stdout.decode("utf-8")
    assert src.strip(), "the pinned blob is empty; the control would fail by absence"
    assert "def campaign(" in src, "the pinned blob is not this engine"
    assert "slice_blind" not in src, (
        "the blob already carries the fix, so it cannot be a pre-fix control")
    module_spec = importlib.util.spec_from_loader("engine_prefix_blind",
                                                  loader=None)
    module = importlib.util.module_from_spec(module_spec)
    module.__file__ = str(REPO_ROOT / "tools" / "_prefix_blind_tmp.py")
    exec(compile(src, module.__file__, "exec"), module.__dict__)
    return module, src


def _readers_of(slice_files, stem, root):
    readers, blind = 0, []
    for rel in slice_files:
        try:
            text = (Path(root) / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            blind.append(rel)
            continue
        if stem in text:
            readers += 1
        else:
            blind.append(rel)
    return readers, blind


# ------------------------------------------------------------ the fixture itself

def test_this_pin_does_not_name_its_own_target():
    """A pin that spelled the target would be counted as a reader of it."""
    rel, stem = _blind_target()
    own = Path(__file__).read_text(encoding="utf-8", errors="ignore")
    assert stem not in own, (
        "this file names %r, so discover_slice would count it as a reader and "
        "the blind fixture would measure itself (resolved: %s)" % (stem, rel))
    readers, blind = _readers_of(_engine().discover_slice(rel), stem,
                                 _engine().repo_root())
    assert readers == 0, (
        "%s is not blind any more (readers=%d); the guard's subject has moved"
        % (rel, readers))
    assert blind, "a blind target must still have a slice, or there is nothing to refuse"


# ------------------------------------------------------------------- the guard

def test_a_blind_slice_is_refused_rather_than_scored():
    """The whole defect: no reader means no measurement, so the campaign says so."""
    rel, stem = _blind_target()
    engine = _engine()
    report = engine.campaign(target=rel, mutants=engine.MUTANTS[:2])
    assert report["status"] == "slice_blind", (
        "a campaign over a slice that never mentions the target must refuse; "
        "got status=%r with score=%r" % (report["status"], report["score"]))
    assert report["score"] is None, (
        "a refused campaign must publish NO score, never 0.0 -- 0.0 reads as a "
        "weak measurement of a module whose real coverage is zero")
    assert report["applied"] == 0, (
        "no mutant may be applied where no test can object to one")
    assert report["slice_readers"] == 0
    assert report["slice_blind_files"], (
        "the refusal must NAME the blind files, or the operator cannot tell "
        "which slice to replace")


def test_the_control_never_ran_so_the_refusal_is_not_read_as_a_broken_tool():
    """Ordering: refuse BEFORE the control, so two causes stay distinguishable."""
    rel, stem = _blind_target()
    report = _engine().campaign(target=rel, mutants=())
    assert report["control_passed"] is False
    assert report["control_note"] == "no slice file mentions the target module", (
        "the refusal must state its own cause; a bare False would read as a "
        "checkout that cannot run its own tests, whose remedy is different")


def test_the_count_is_what_would_be_measured_not_how_many_mutants_exist():
    """`mutants` keeps its meaning; applied/killed/survived are all zero."""
    rel, stem = _blind_target()
    engine = _engine()
    report = engine.campaign(target=rel, mutants=engine.MUTANTS[:3])
    assert report["mutants"] == 3, (
        "the report must still say how many mutants were REQUESTED, so a reader "
        "can tell 'nothing was applied' from 'nothing was asked for'")
    assert report["applied"] == 0


# ------------------------------------------- positive controls: nothing relaxed

def test_a_module_with_some_blind_files_is_still_admissible():
    """The bar is at least one reader, not all -- ALWAYS_INCLUDE can be blind.

    MEASURED 2026-12-07: `pqct/hmc.py` reads readers=69 blind=1 (the blind file
    is the ALWAYS_INCLUDE pin, which names range_policy and not hmc), while
    `pqct/range_policy.py` reads readers=22 blind=0 because that pin IS about
    it. So "blind is non-empty" holds for one of the pair and not the other;
    an arm asserting it for both was my fixture error, not a code defect.
    """
    engine = _engine()
    root = Path(engine.repo_root())
    observed = {}
    for target in ("pqct/hmc.py", "pqct/range_policy.py"):
        readers, blind = _readers_of(engine.discover_slice(target),
                                     Path(target).stem, root)
        observed[target] = (readers, blind)
        assert readers > 0, (
            "%s lost its readers, so requiring one would reject a real slice"
            % target)
    # At least one of the pair must carry a blind file, or the ALWAYS_INCLUDE
    # blindness this rule exists to tolerate has stopped being represented.
    assert any(blind for _, blind in observed.values()), (
        "neither module carries a blind slice file, so this arm no longer shows "
        "why requiring ALL files to read the target would be wrong: %r"
        % {k: len(v[1]) for k, v in observed.items()})
    report = engine.campaign(target="pqct/range_policy.py", mutants=(),
                             slice_files=("tests/test_range_policy.py",))
    assert report["status"] == "ok", (
        "a real module must stay admissible; got %r" % report["status"])
    assert report["control_passed"] is True
    # THE SLICE IS PASSED EXPLICITLY, and that is load-bearing rather than tidy:
    # `discover_slice` is a TEXT scan, and this file names range_policy (it must,
    # to test that a real module stays admissible), so it lands in the
    # discovered slice. A campaign would then run its slice in a scratch copy,
    # reach this arm, and start another campaign -- nested sweeps until the
    # 600 s slice budget expires and the CONTROL records `control_failed`, a
    # broken instrument reported where the engine is fine. MEASURED
    # 2026-12-07: 607.09 s and 'control_failed' before this; 1.78 s after.


def test_the_refusal_cannot_be_satisfied_by_an_absent_target():
    """Two causes, two sentences: a blind slice is not a missing file."""
    engine = _engine()
    report = engine.campaign(target="pqct/zz_no_such_module.py", mutants=())
    assert report["status"] == "target_absent", (
        "a missing target must stay its own status; if the blind check ran "
        "first, every typo would be reported as a coverage problem")


# --------------------------------------------------- negative control, by value

def _mutant_for(rel, root):
    """A mutant that APPLIES to this specific file, built from its own source.

    `MUTANTS` is a table of range_policy anchors, so applying it to any other
    module reports NOT APPLICABLE and the campaign then publishes no score at
    all -- measured, and it is why the first draft of this control asserted a
    score and got None. The control needs a change the target really contains.

    The anchor is an `import` line occurring EXACTLY ONCE, rewritten; `_apply`
    refuses an ambiguous anchor by design, so a non-unique line would silently
    produce applied=0 again.
    """
    src = (Path(root) / rel).read_text(encoding="utf-8")
    for line in src.splitlines():
        s = line.strip()
        if not s.startswith("import ") and not s.startswith("from "):
            continue
        if src.count(line) != 1:
            continue
        return [(f"mutant into {rel}", line,
                 line + "  # mutated by the control", "probe: applies to target")]
    for line in src.splitlines():
        s = line.strip()
        if s.startswith("def ") and src.count(line) == 1:
            return [(f"mutant into {rel}", line,
                     line.replace(":", ":  # mutated", 1),
                     "probe: applies to target")]
    raise AssertionError(
        "no unique import or def line in %s to build an applying mutant from"
        % rel)


def test_the_pre_fix_engine_scores_a_blind_slice_instead_of_refusing():
    """CONTROL: pre-fix, the same blind target produced a SCORE over no readers.

    This is what makes the guard load-bearing. Without it the arms above prove
    only that the fixed code returns the fixed strings.
    """
    rel, stem = _blind_target()
    prefix, src = _prefix_module()
    root = Path(prefix.repo_root())
    readers, _ = _readers_of(prefix.discover_slice(rel), stem, root)
    assert readers == 0, (
        "the fixture must be blind for the control to mean anything")

    mutants = _mutant_for(rel, root)
    report = prefix.campaign(target=rel, mutants=mutants)
    assert report["applied"] == 1, (
        "the control's own mutant must APPLY to the target, or the campaign "
        "publishes no score and the control measures nothing (applied=%r)"
        % report["applied"])
    assert report["status"] == "ok", (
        "PRE-FIX the engine accepted this slice; got %r. If it refuses, the "
        "blob is not the pre-fix source" % report["status"])
    assert report["control_passed"] is True, (
        "PRE-FIX the control passed -- a real, passing slice that reads nothing")
    assert report["score"] == 0.0, (
        "PRE-FIX a score WAS published over zero readers, which is the defect; "
        "got %r" % (report["score"],))
    assert report["survived"] == 1, (
        "PRE-FIX the mutant 'survived' because no test could read it, which is "
        "the fabricated measurement")
    assert "slice_readers" not in report, (
        "PRE-FIX the engine could not state how many files read the target")
