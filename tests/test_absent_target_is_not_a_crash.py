"""A CAMPAIGN GIVEN A TARGET THAT DOES NOT EXIST DIED IN ITS OWN REPORT RENDERER.

THE DEFECT, MEASURED 2026-12-07 on DESKTOP-V52NF2O at blob d094a7e7
--------------------------------------------------------------------
`tools/mutate_range_policy.py` is the engine all thirteen campaigns share, and
`campaign()` answered a missing target with a THREE-KEY dict:

    return {"status": "target_absent", "target": target, "results": []}

`main()` then reads `report["slice"]` to print it, `report["not_measured"]` to
print it, and branches on `report["control_passed"]`. Driven exactly as a CI job
would drive the CLI:

    --target pqct/no_such_module.py
        KeyError: 'slice'                  rc 1, no report
    --target pqct/no_such_module.py --json
        KeyError: 'control_passed'         rc 1, no report

Both modes crashed, and the JSON mode crashed AFTER printing a valid-looking
object, so a consumer reading the stream saw a partial report and a traceback on
stderr. rc 1 is the code this engine uses for "a mutant SURVIVED", so a
mis-typed `--target` arrived looking like a finding about a module.

THE THREE SIBLING CAMPAIGNS ALREADY ANSWERED THIS CORRECTLY, which is why this
is a defect and not a design choice: `mutate_balance_composition.py`,
`mutate_protocol5.py` and `mutate_public_transaction.py` each return the absent
report with the FULL key set including `control_passed: False`, and their
`main()` then refuses with a sentence and rc 2. Measured on the same absent
target, `mutate_balance_composition.py` printed the refusal and rc 2 while
`mutate_range_policy.py` printed a traceback. The engine host was the one that
diverged.

WHY `control_passed: False` AND NOT OMITTED. No control RAN against an absent
target, so nothing can be said to have passed it. Filling the key with False is
what lets the existing refusal speak; leaving it out is what made `main()` die
instead. `slice: []` is likewise stated so the renderer can print "0 files"
rather than crash.

WHY rc 2 AND NOT 1. The engine's own codes already separate these: 0 every
selected mutant was killed, 1 a mutant SURVIVED, 2 the campaign could not be
measured (control failed, a mutant was NOT MEASURED, an anchor was stale). A
target that does not exist is the same class as a failed control -- the
instrument never ran -- so it belongs in 2. The cause is named APART from a
failed control in a separate sentence, because the remedies are opposite: fix
the path you typed, versus fix a checkout that cannot run its own tests.

NEGATIVE CONTROL BY VALUE. The pre-fix blob is exec'd from `git cat-file` (never
`HEAD:path`, which becomes the fix the moment this commits) and is required to
raise KeyError in BOTH modes over the same absent target this fix now refuses.
A control that dies of a build error measures nothing, so the blob is first
asserted to be the pre-fix source.
"""
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE = REPO_ROOT / "tools" / "mutate_range_policy.py"

#: The pre-fix blob of the shared engine, from
#: `git rev-parse HEAD:tools/mutate_range_policy.py` at the commit this fix was
#: written against. Read BY VALUE so the control cannot be satisfied by the
#: fixed file describing itself.
PREFIX_BLOB = "d094a7e7c14a628e4e0a5cd51e7142e55bf32566"

ABSENT = "pqct/no_such_module_at_all.py"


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
    assert run.stdout, "the pre-fix blob came back empty; a control that fails " \
                       "by ABSENCE measures nothing"
    return run.stdout


def _run_engine(engine_path, *args):
    """The real CLI as CI drives it, with the engine at `engine_path`."""
    run = subprocess.run(
        [sys.executable, str(engine_path), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=600, cwd=str(REPO_ROOT),
    )
    return run.returncode, run.stdout, run.stderr


@pytest.fixture()
def prefix_engine(tmp_path):
    """The pre-fix engine, materialised at a path that keeps `cwd` meaningful.

    Written NEXT TO the real tools directory is not acceptable (it would be a
    stray file in the repo); it is written under tmp_path and run with cwd at
    the repo root, which is exactly how a campaign resolves `repo_root()`.
    """
    path = tmp_path / "mutate_range_policy_prefix.py"
    path.write_text(_prefix_source(), encoding="utf-8", newline="\n")
    return path


# ------------------------------------------------------- the refused shapes ---

def test_an_absent_target_refuses_in_text_mode():
    rc, out, err = _run_engine(ENGINE, "--target", ABSENT)
    assert rc == 2, (
        "an absent target must exit 2 (the campaign could not be measured); "
        "rc 1 is this engine's 'a mutant survived'. stderr: %r" % err)
    assert "does not exist" in err
    assert ABSENT in err
    # The rule is not scoped to the path you typed: name the remedy.
    assert "--target" in err
    assert "Traceback" not in (out + err)


def test_an_absent_target_refuses_in_json_mode():
    rc, out, err = _run_engine(ENGINE, "--target", ABSENT, "--json")
    assert rc == 2
    assert "Traceback" not in (out + err), (
        "JSON mode must not print a partial report and then a traceback")
    report = json.loads(out)
    assert report["status"] == "target_absent"
    assert report["control_passed"] is False, (
        "no control ran, so the key must be present and False; omitting it is "
        "what made main() die")
    assert report["score"] is None
    assert report["applied"] == 0


def test_the_absent_report_carries_every_key_the_renderer_reads():
    """The keys `main()` touches, stated as a set so a new one cannot be missed.

    This is the arm that would have caught the defect directly: the pre-fix dict
    had three keys and the renderer read five.
    """
    rc, out, _err = _run_engine(ENGINE, "--target", ABSENT, "--json")
    report = json.loads(out)
    for key in ("slice", "control_passed", "not_measured", "mutants", "applied",
                "killed", "survived", "not_applicable", "score", "target",
                "status", "results", "control_note"):
        assert key in report, "the absent report omits %r, which main() reads" % key


def test_the_cause_is_named_apart_from_a_failed_control():
    """Two causes, two sentences: 'fix your path' vs 'fix your checkout'."""
    rc, out, err = _run_engine(ENGINE, "--target", ABSENT)
    assert "does not exist" in err
    assert "instrument is broken" not in err, (
        "an absent target must not be reported as a broken control: the "
        "remedies are opposite")


# ------------------------------------------- positive controls: work still runs

def test_a_real_target_still_measures_and_can_pass():
    """The arm that keeps the refusals honest: a live campaign still runs.

    `mutants=()` keeps it fast and still exercises discovery, the control, and
    the full report shape. `applied == 0` is reported as `score: None` rather
    than as a division by zero or a score of 0.

    THE SLICE IS PASSED EXPLICITLY, and that is not tidiness. `discover_slice`
    scans `tests/` for the target module's stem, and THIS FILE names that stem
    (it has to -- it is a pin about that module's campaign engine), so the file
    lands in its own slice. A campaign would then copy the tree, run its slice,
    and reach this arm, which starts campaign() again: nested sweeps until the
    600 s slice budget expires, and the CONTROL records `control_failed` -- a
    broken instrument reported where the engine is in fact fine. MEASURED
    2026-12-07: without the explicit slice this arm alone ran 600.81 s and the
    control came back `control_failed`.

    One test file outside the slice is enough to read a real campaign's shape
    end to end, and it keeps every future campaign over this module from
    inheriting a test that spawns campaigns.
    """
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    spec = importlib.util.spec_from_file_location("engine_live", ENGINE)
    engine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(engine)
    report = engine.campaign(target="pqct/range_policy.py", mutants=(),
                             slice_files=("tests/test_range_policy.py",))
    assert report["status"] == "ok", (
        "a live campaign must still measure (control note: %r)"
        % report.get("control_note"))
    assert report["control_passed"] is True, (
        "the unmutated copy must pass its own slice (note: %r)"
        % report["control_note"])
    assert report["applied"] == 0
    assert report["score"] is None, (
        "a campaign that applied no mutant must publish no score, not 0.000")
    assert report["slice"] == ["tests/test_range_policy.py"]


def test_the_refusal_codes_stay_distinct():
    """0 / 1 / 2 mean one thing each, read from the engine's own source."""
    source = ENGINE.read_text(encoding="utf-8")
    assert "return 2" in source
    # The engine must not have gained a bare rc 1 for an absent target.
    absent_block = source.split('if report["status"] == "target_absent":')[1]
    absent_block = absent_block.split('if not report["control_passed"]:')[0]
    assert "return 2" in absent_block
    assert "return 1" not in absent_block


# ------------------------------------------------- negative control by value ---

def test_the_pre_fix_engine_crashes_in_text_mode(prefix_engine):
    rc, out, err = _run_engine(prefix_engine, "--target", ABSENT)
    assert rc == 1, ("the pre-fix blob is the subject of this control; it must "
                     "answer rc 1 over an absent target")
    assert "KeyError" in (out + err), (
        "the pre-fix engine must die in its renderer; if it now reports "
        "cleanly the control is measuring the fixed source")
    assert "slice" in err


def test_the_pre_fix_engine_crashes_in_json_mode(prefix_engine):
    rc, out, err = _run_engine(prefix_engine, "--target", ABSENT, "--json")
    assert rc == 1
    assert "KeyError" in (out + err)
    assert "control_passed" in err, (
        "the JSON-mode crash must be the control_passed read specifically")
    # The partial object it printed before dying: three keys.
    assert '"status": "target_absent"' in out
    assert '"slice"' not in out
