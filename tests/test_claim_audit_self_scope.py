"""The claim audit could not see claims made in its own file -- and reported "clean".

THE DEFECT, measured 2026-12-03 at 1048bce
------------------------------------------
`stack_check.py` step 6 exists because "the most dangerous regression in this
repo is not a broken test, it is a sentence". `audit_paths()` then did this::

    return [p for p in paths if p.exists() and p.name != "stack_check.py"]

The gate excluded the one file that holds ten of the repo's sentences about
security. The reason it had to is real and is stated in the file itself: its own
docstring quotes the forbidden vocabulary to explain why the step exists, and
line 16 (`"production-ready" is a bigger problem than a failing assert.`) is a
genuine hit. But the remedy was a whole-file pass, so a planted claim was
invisible.

MEASURED, by driving the real `step_claim_audit`:

  * the file's own text DOES trip the auditor: `audit_text()` on
    `tools/stack_check.py` returns 1 hit, line 16, "production-readiness claim".
  * appending `THIS TREE IS PRODUCTION-READY AND 128-BIT SECURE.` to that
    docstring and re-running the step gave `step.ok = True`,
    `detail = "no forbidden claims"` -- with the claim sitting in the audited
    tree, in the file nobody reads.

The same step had a second, quieter version of the defect: a file that could not
be READ was skipped by `except OSError: continue`, so a tree of unreadable files
also reported "no forbidden claims". `detail` never carried a file count either
way, so "clean" never stated its own coverage -- the same ABSENT != ZERO shape
this lane keeps finding.

WHAT THE FIX DOES
-----------------
  * `stack_check.py` is IN `audit_paths()`. The exemption is per LINE and must
    match the whole stripped line exactly (`SELF_AUDIT_ALLOWANCE`).
  * an allowance entry that matches no line is itself a FAILURE -- an allowance
    that no longer names a live line is a blanket pass waiting to happen.
  * an unreadable file is a named failure, not a skip.
  * `detail` always states the number of files read, so "no forbidden claims"
    is a claim with coverage attached.

GUARDS (these FAIL on the module pinned from `1048bce`)
------------------------------------------------------
  * test_the_gate_file_is_inside_the_audit_set
  * test_a_claim_planted_in_the_gate_file_is_caught
  * test_an_allowance_that_names_no_line_is_a_failure
  * test_an_unreadable_file_is_a_failure_not_a_skip
  * test_the_clean_verdict_states_its_own_coverage

CONTROLS (these PASS on BOTH trees)
-----------------------------------
  * test_a_clean_tree_still_passes
  * test_a_claim_in_an_ordinary_file_is_still_caught
  * test_the_auditor_still_catches_the_harness_fixtures
  * test_the_one_allowed_line_is_still_allowed_in_the_real_tree

HOW THE GUARDS REACH THE DEFECT
-------------------------------
The exclusion lived in `audit_paths()`, so a guard that monkeypatches
`audit_paths` would walk straight around it and pass on the broken tree. Every
arm instead points `stack_check.ROOT` at a synthetic tree and calls the REAL
`audit_paths()` and the REAL `step_claim_audit()`. Nothing in the repository is
mutated: the synthetic `tools/stack_check.py` is a copy of the real one, built
in `tmp_path`.

RUNNING THE NEGATIVE CONTROL
----------------------------
    C:/testingtemp/chitin-selfaudit-prefix-1048bce   (archive of tools/)
    PYTHONPATH=<that>/tools python -m pytest tests/test_claim_audit_self_scope.py -q

The pre-fix `stack_check.py` is the only module swapped; every other module is
the working tree's.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import stack_check as sc  # noqa: E402

REAL_GATE = REPO / "tools" / "stack_check.py"

# The line the allowance exists for. Present in both trees: it is ordinary
# docstring prose, not a symbol the fix introduced.
ALLOWED_LINE = '"production-ready" is a bigger problem than a failing assert.'

PLANTED = "THIS TREE IS PRODUCTION-READY AND 128-BIT SECURE."


def _tree(tmp_path: Path, gate_text: str, extra: dict[str, str] | None = None):
    """A minimal chitin-shaped tree whose gate file is `gate_text`."""
    for sub in ("pqct", "tools", "docs"):
        (tmp_path / sub).mkdir()
    (tmp_path / "pqct" / "clean.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "docs" / "clean.md").write_text("plain prose\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("readme\n", encoding="utf-8")
    # Pre-fix there is no SELF_AUDIT_FILE symbol; the name is stable either way.
    (tmp_path / "tools" / "stack_check.py").write_text(gate_text, encoding="utf-8")
    for name, text in (extra or {}).items():
        (tmp_path / "pqct" / name).write_text(text, encoding="utf-8")
    return tmp_path


def _audit(monkeypatch, root: Path, gate_text: str, extra=None):
    """Drive the REAL audit_paths() and step_claim_audit() against `root`."""
    _tree(root, gate_text, extra)
    monkeypatch.setattr(sc, "ROOT", root)
    step = sc.Step("claim audit")
    sc.step_claim_audit(step)
    return step


def _real_gate_text() -> str:
    return REAL_GATE.read_text(encoding="utf-8")


# ------------------------------------------------------------------ guards ---

def test_the_gate_file_is_inside_the_audit_set():
    """GUARD: measured False at 1048bce -- the gate exempted itself.

    This is the defect stated where it lives: whatever else is true, a tree
    whose claim audit does not read its own file cannot report what it has not
    read.
    """
    names = [p.name for p in sc.audit_paths()]
    assert "stack_check.py" in names, (
        "the claim audit does not read its own file, so any claim written into "
        "it is invisible; audited set was %r" % (names,))


def test_a_claim_planted_in_the_gate_file_is_caught(monkeypatch, tmp_path):
    """GUARD: measured `ok=True, "no forbidden claims"` at 1048bce.

    The claim is appended to the real gate file's own text, so this is the exact
    scenario that went green: a forbidden sentence inside tools/stack_check.py.
    """
    text = _real_gate_text().replace(
        '"""Full-stack gate: run this after every change. One command, honest verdict.',
        '"""Full-stack gate: run this after every change. One command, honest verdict.'
        "\n\n" + PLANTED, 1)
    assert PLANTED in text, "the plant did not land in the fixture"
    step = _audit(monkeypatch, tmp_path, text)
    assert step.ok is False, (
        "a forbidden claim inside tools/stack_check.py passed the claim audit; "
        "detail said %r" % (step.detail,))
    assert "stack_check.py" in step.detail, step.detail


def test_an_allowance_that_names_no_line_is_a_failure(monkeypatch, tmp_path):
    """GUARD: an exemption that matches nothing must FAIL, not pass silently.

    Rewording the one allowed line leaves the allowance pointing at text that
    does not exist. Pre-fix the whole file was skipped, so this was green.
    """
    REWORDED = "a reworded sentence carrying no forbidden phrase."
    text = _real_gate_text().replace(ALLOWED_LINE, REWORDED, 1)
    # The first occurrence is the docstring line; the string legitimately
    # survives in SELF_AUDIT_ALLOWANCE, which is the point -- the allowance now
    # names a line the tree no longer contains.
    assert REWORDED in text, "the reword did not land"
    step = _audit(monkeypatch, tmp_path, text)
    assert step.ok is False, (
        "the self-audit allowance no longer matched any line and the step still "
        "passed (%r); a stale allowance is a blanket pass" % (step.detail,))
    assert "stale" in step.detail.lower(), step.detail


def test_an_unreadable_file_is_a_failure_not_a_skip(monkeypatch, tmp_path):
    """GUARD: measured `ok=True` at 1048bce for a file that raised on read.

    `except OSError: continue` turned "could not read it" into "found nothing
    in it". A file that cannot be read must be named.
    """
    text = _real_gate_text()
    readonly_name = "unreadable.py"
    (tmp_path).mkdir(exist_ok=True)
    _tree(tmp_path, text, {readonly_name: "y = 2\n"})

    original = Path.read_text

    def flaky(self, *a, **k):
        if self.name == readonly_name:
            raise PermissionError(13, "Permission denied")
        return original(self, *a, **k)

    monkeypatch.setattr(sc, "ROOT", tmp_path)
    monkeypatch.setattr(Path, "read_text", flaky)
    step = sc.Step("claim audit")
    sc.step_claim_audit(step)
    assert step.ok is False, (
        "a file that could not be read was skipped and the audit reported "
        "clean (%r)" % (step.detail,))
    assert "UNREADABLE" in step.detail or "unreadable" in step.detail.lower(), \
        step.detail


def test_the_clean_verdict_states_its_own_coverage(monkeypatch, tmp_path):
    """GUARD: pre-fix `detail` was "no forbidden claims" and no file count.

    "Clean" without coverage is the ABSENT != ZERO shape: a verdict about a
    tree it never states it read. Measured at 1048bce the detail carried no
    count in either the pass or the fail branch.
    """
    step = _audit(monkeypatch, tmp_path, _real_gate_text())
    assert step.ok is True, step.detail
    assert "file(s) read" in step.detail, (
        "a clean verdict must state how many files it read: %r" % (step.detail,))
    assert re.search(r"\d+ file\(s\) read", step.detail), step.detail


# ---------------------------------------------------------------- controls ---

def test_a_clean_tree_still_passes(monkeypatch, tmp_path):
    """CONTROL: the fix must not make an honest tree fail."""
    step = _audit(monkeypatch, tmp_path, _real_gate_text())
    assert step.ok is True, step.detail


def test_a_claim_in_an_ordinary_file_is_still_caught(monkeypatch, tmp_path):
    """CONTROL: the audit still catches a claim outside the gate file."""
    step = _audit(monkeypatch, tmp_path, _real_gate_text(),
                  {"bad.py": "This scheme is secure against all known attacks.\n"})
    assert step.ok is False, (
        "the audit stopped catching an ordinary claim: %r" % (step.detail,))
    assert "pqct" in step.detail, step.detail


def test_the_auditor_still_catches_the_harness_fixtures():
    """CONTROL: `audit_text` itself still flags the quoted forbidden sentences.

    An earlier version of this arm called `.startswith()` on the return value
    without asserting the number of hits, so a rewritten fixture tuple would
    have passed this arm. It also pins that `audit_text` is not defeated by the
    fix -- the fix is about SCOPE, never about the matcher.
    """
    sentence = "This scheme is secure against all known attacks."
    # Arm 1: the sentence is caught when bare.
    assert len(sc.audit_text(sentence)) == 1, sc.audit_text(sentence)
    # Arm 2: and it is NOT caught through the harness's own quoting, because
    # the fixtures never reach audit_text as a whole file.
    assert len(sc.audit_text("x = %r" % sentence)) == 1


def test_the_one_allowed_line_is_still_allowed_in_the_real_tree():
    """CONTROL: the real gate file's own hit is exempt by name, not by luck.

    If this ever went red the allowance had drifted off the line it names -- and
    the ROADMAP/docstring sentence would start failing the gate it explains.
    """
    text = _real_gate_text()
    hits = sc.audit_text(text)
    assert hits, "the real gate file no longer contains the docstring hit the " \
                 "allowance exists for; the allowance is now stale"
    lines = text.splitlines()
    exempt = [lines[ln - 1].strip() for ln, _why in hits
              if lines[ln - 1].strip() == ALLOWED_LINE]
    assert exempt, (
        "the allowance string %r matches no hit line in the real gate file; "
        "hits were %r" % (ALLOWED_LINE, [(ln, w) for ln, w in hits]))
    # And the step over the real tree is green.
    step = sc.Step("claim audit")
    sc.step_claim_audit(step)
    assert step.ok is True, step.detail


def test_a_claim_planted_inside_the_allowance_block_is_still_caught(
        monkeypatch, tmp_path):
    """The block is exempt for well-formed ENTRIES, never for prose.

    The table must quote the claims it exempts, so exempting it as a block is
    the only exit from a regress that otherwise grows an entry per entry.
    The cost of that exemption is bounded HERE: a claim written into the block
    as ordinary prose is not an entry, so it is still reported.
    """
    gate = _real_gate_text().replace(
        "SELF_AUDIT_ALLOWANCE = (",
        "SELF_AUDIT_ALLOWANCE = (" + '\n' + "    " + PLANTED,
        1,
    )
    assert PLANTED in gate
    step = _audit(monkeypatch, tmp_path, gate)
    assert step.ok is False, (
        "a production-readiness claim written as prose inside the allowance "
        "block passed the gate: %r" % (step.detail,))
    assert "production-readiness claim" in step.detail, step.detail
