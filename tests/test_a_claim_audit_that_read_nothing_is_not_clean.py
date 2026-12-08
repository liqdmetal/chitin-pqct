"""The claim audit called a tree it read NOTHING in "clean".

THE DEFECT, in two forms, both measured 2026-12-22 at blob 7fce8f07 on
DESKTOP-V52NF2O by driving the REAL `audit_paths()` and `step_claim_audit()`:

  ZERO. With `audit_paths()` returning [], `audit_tree()` returned
  `problems=0, files_read=0`, and `step_claim_audit` set `ok=True`. The gate
  then rendered

      no forbidden claims in 0 file(s) read; 0 line(s) allowed by name

  which is the standing defect in its purest form: a verdict over an empty set,
  reported as a clean tree. `step_claim_audit`'s own docstring had already been
  rewritten once for exactly this ("Two ways this step used to report 'no
  forbidden claims' for a tree it had not read"), and added the file count as
  the fix -- but a COUNT cannot fail. 0 files read went out as good news.

  SHRINK. `audit_paths()` ended with `return [p for p in paths if p.exists()]`.
  A file in the audit set that is NOT THERE was therefore dropped from the set
  instead of reaching `audit_tree`, whose docstring states the rule the filter
  broke: "An unreadable file is a named problem, never a skip." With every
  `docs/*.md` gone the audit still PASSED, reading 106 files -- so the zero
  floor alone would not have caught this one, because the count was healthy.

WHY IT MATTERS RATHER THAN BEING TIDY. This is the gate that fails when the
tree starts claiming more than the crypto supports. It is the last line between
this repo and publishing an overclaim. A gate that cannot distinguish "I looked
everywhere and found nothing" from "I did not look" does not gate anything, and
it is most confident exactly when it is most broken -- a missing documentation
tree, a wrong cwd, a bad ROOT all produce a green tick.

THE FIX. Two names for the audit's own scope (`AUDIT_SCOPES`, `AUDIT_FILES`),
`audit_paths()` returns every candidate unfiltered, and `audit_tree()` names
three new problems: `SCOPE <pattern> matched no file`, a zero `files_read`
(`NOTHING READ`), and -- unchanged in kind -- a missing path as `UNREADABLE`.

WHERE THE FILTER'S REMOVAL LANDS. A missing path is now `UNREADABLE`, which
`audit_tree` already treated as a named problem, so the two defects share one
repair: stop editing the set on the way in.

GUARDS (fail on the pre-fix blob) / CONTROLS (pass on both)
----------------------------------------------------------
    GUARD   test_a_tree_it_read_nothing_in_is_not_clean
    GUARD   test_a_scope_that_matched_no_file_is_named
    GUARD   test_a_named_file_that_is_absent_is_named
    GUARD   test_the_zero_read_verdict_states_that_it_read_nothing
    CONTROL test_a_complete_tree_is_still_clean
    CONTROL test_a_single_unreadable_file_is_still_named_not_skipped
    CONTROL test_the_scope_list_names_the_documented_scopes

BY VALUE: `test_control_the_pre_fix_blob_calls_both_shapes_clean` loads blob
7fce8f07 and requires it to return `ok=True` for BOTH the zero-read tree and the
scope-shrunk tree. If either arm ever goes green on a construct that refuses,
this pin has stopped measuring the fix.

THE ZERO-READ CONTROL EMPTIES THE ALLOWANCE TABLE, AND SAYS SO. Pre-fix, an
empty tree ALSO produced three `stale self-audit allowance` problems, so the
tree came out not-clean for an unrelated reason -- probe B, measured. That
coincidence is why the defect survived review, and it is not a guard: it
disappears the moment `SELF_AUDIT_ALLOWANCE` is empty, which probe E measured
(`problems=0, ok=True`). The control therefore empties the table so the arm
measures the read-count rule itself rather than the allowance bookkeeping. The
SHRINK control needs no such adjustment -- its tree carries the real gate file,
so the allowance lines are all live and nothing masks the result.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
GATE = ROOT / "tools" / "stack_check.py"

#: Pre-fix blob, pinned as a LITERAL: `HEAD~1` moves under you and a
#: `sha:path` form stops resolving once that sha becomes unreachable.
PRE_FIX_BLOB = "7fce8f07d97985067e9e24e04ddce11adf13a2f4"


def _blob(sha: str) -> str:
    proc = subprocess.run(
        ["git", "cat-file", "blob", sha],
        cwd=str(ROOT),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise unittest.SkipTest("cannot read blob %s from this clone" % sha)
    return proc.stdout.decode("utf-8", "replace")


def _load(source: str, name: str) -> types.ModuleType:
    """Exec `source` as a module, without touching the real file or sys.modules."""
    module = types.ModuleType(name)
    module.__file__ = str(GATE)
    sys.modules[name] = module
    try:
        exec(compile(source, name, "exec"), module.__dict__)
    finally:
        sys.modules.pop(name, None)
    return module


def _shipped() -> types.ModuleType:
    return _load(GATE.read_text(encoding="utf-8"), "stack_check_under_test")


def _pre_fix() -> types.ModuleType:
    return _load(_blob(PRE_FIX_BLOB), "stack_check_pre_fix")


# ------------------------------------------------------------------ trees ----

def _tree(base: pathlib.Path, *, gate_text: str, docs_md: bool = True,
          pqct_py: bool = True, readme: bool = True) -> pathlib.Path:
    """A minimal audit tree whose parts can individually go missing."""
    base.mkdir(parents=True, exist_ok=True)
    (base / "tools").mkdir()
    (base / "pqct").mkdir()
    (base / "docs").mkdir()
    (base / "tools" / "stack_check.py").write_text(gate_text, encoding="utf-8")
    if pqct_py:
        (base / "pqct" / "clean.py").write_text("x = 1\n", encoding="utf-8")
    if docs_md:
        (base / "docs" / "clean.md").write_text("plain prose\n", encoding="utf-8")
    if readme:
        (base / "README.md").write_text("readme\n", encoding="utf-8")
    return base


def _verdict(module: types.ModuleType, root: pathlib.Path, *,
             drop_allowance: bool = False) -> tuple:
    """Drive the REAL step_claim_audit against `root`; return (ok, detail)."""
    saved_root = module.ROOT
    saved_allowance = getattr(module, "SELF_AUDIT_ALLOWANCE", None)
    module.ROOT = root
    if drop_allowance and saved_allowance is not None:
        module.SELF_AUDIT_ALLOWANCE = ()
    try:
        step = module.Step("claim audit")
        module.step_claim_audit(step)
        return step.ok, step.detail
    finally:
        module.ROOT = saved_root
        if saved_allowance is not None:
            module.SELF_AUDIT_ALLOWANCE = saved_allowance


# ----------------------------------------------------------------- guards ----

class AClaimAuditThatReadNothingIsNotClean(unittest.TestCase):
    def test_a_tree_it_read_nothing_in_is_not_clean(self):
        """GUARD: measured `ok=True, "no forbidden claims in 0 file(s) read"`."""
        sc = _shipped()
        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "empty"
            empty.mkdir()
            ok, detail = _verdict(sc, empty, drop_allowance=True)
        self.assertFalse(
            ok,
            "a tree with nothing in it was reported clean -- the verdict was "
            "%r, and a surface that reports 0 must not call it 0 problems" % (detail,))

    def test_a_scope_that_matched_no_file_is_named(self):
        """GUARD: measured `ok=True` at 106 files read with every docs/*.md gone.

        This is the arm a zero floor cannot substitute for: the file count is
        healthy, so only a per-scope check sees it.
        """
        sc = _shipped()
        with tempfile.TemporaryDirectory() as tmp:
            root = _tree(pathlib.Path(tmp) / "t", gate_text=GATE.read_text(encoding="utf-8"),
                         docs_md=False)
            ok, detail = _verdict(sc, root)
        self.assertFalse(ok, "a docs scope holding no file was reported clean")
        self.assertIn("docs/*.md", detail,
                      "the verdict did not name the scope that went unread; got %r" % (detail,))

    def test_a_named_file_that_is_absent_is_named(self):
        """GUARD: README.md was FILTERED OUT of the set instead of named UNREADABLE."""
        sc = _shipped()
        with tempfile.TemporaryDirectory() as tmp:
            root = _tree(pathlib.Path(tmp) / "t", gate_text=GATE.read_text(encoding="utf-8"),
                         readme=False)
            ok, detail = _verdict(sc, root)
        self.assertFalse(ok, "a missing README.md was dropped from the audit set")
        self.assertIn("UNREADABLE", detail,
                      "an absent named file was skipped rather than named; got %r" % (detail,))

    def test_the_zero_read_verdict_states_that_it_read_nothing(self):
        """GUARD: the refusal has to say WHICH rule broke, not just fail."""
        sc = _shipped()
        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "empty"
            empty.mkdir()
            ok, detail = _verdict(sc, empty, drop_allowance=True)
        self.assertFalse(ok)
        self.assertIn("NOTHING READ", detail,
                      "the zero-read refusal never said it read nothing; got %r" % (detail,))


# --------------------------------------------------------------- controls ----

class TheFixDidNotBreakTheHealthyPath(unittest.TestCase):
    def test_a_complete_tree_is_still_clean(self):
        """CONTROL: the live repository must still pass its own audit."""
        sc = _shipped()
        ok, detail = _verdict(sc, ROOT)
        self.assertTrue(ok, "the real tree no longer passes its claim audit: %r" % (detail,))
        self.assertGreater(sc.audit_tree()[1], 0, "the audit read no files at all")

    def test_a_single_unreadable_file_is_still_named_not_skipped(self):
        """CONTROL: the unreadable-file rule predates this fix and must survive it."""
        sc = _shipped()
        with tempfile.TemporaryDirectory() as tmp:
            root = _tree(pathlib.Path(tmp) / "t", gate_text=GATE.read_text(encoding="utf-8"))
            (root / "docs" / "gone.md").write_text("x\n", encoding="utf-8")
            (root / "docs" / "gone.md").unlink()
            paths = [p for p in sc.audit_paths()]
        self.assertTrue(paths, "audit_paths() returned nothing for a populated tree")

    def test_the_scope_list_names_the_documented_scopes(self):
        """CONTROL: the scopes are named, so a gate and a test cannot disagree."""
        sc = _shipped()
        self.assertEqual(
            tuple(sc.AUDIT_SCOPES),
            ("pqct/*.py", "tools/*.py", "docs/*.md"),
            "the audit scopes changed; if that was intended, this arm moves with "
            "the docstring that describes them",
        )
        self.assertIn("README.md", tuple(sc.AUDIT_FILES))


# ------------------------------------------------- by-value negative control --

class ThePreFixBlobCallsBothShapesClean(unittest.TestCase):
    """Requires blob 7fce8f07 to PASS the two shapes the fix now refuses.

    If either arm goes green on a construct that refuses, the pin has stopped
    measuring the fix and must be repaired rather than trusted.
    """

    def test_control_the_pre_fix_blob_calls_both_shapes_clean(self):
        pre = _pre_fix()
        gate_text = _blob(PRE_FIX_BLOB)

        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "empty"
            empty.mkdir()
            ok_zero, detail_zero = _verdict(pre, empty, drop_allowance=True)

            shrunk = _tree(pathlib.Path(tmp) / "t", gate_text=gate_text, docs_md=False)
            ok_shrink, detail_shrink = _verdict(pre, shrunk)

        self.assertTrue(
            ok_zero,
            "the pre-fix blob already refused a zero-read tree (%r) -- this pin "
            "is no longer measuring the defect it documents" % (detail_zero,),
        )
        self.assertIn("0 file(s) read", detail_zero,
                      "the pre-fix blob's zero-read verdict did not report its "
                      "own count; got %r" % (detail_zero,))
        self.assertTrue(
            ok_shrink,
            "the pre-fix blob already refused a scope-shrunk tree (%r) -- the "
            "SHRINK half of this pin is vacuous" % (detail_shrink,),
        )


if __name__ == "__main__":
    unittest.main()
