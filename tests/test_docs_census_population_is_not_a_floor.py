"""The docs census is bounded by a FLOOR, so tracked documents can leave it silently.

THE DEFECT -- the census that enforces "no doc may call the envelope nonce replay
protection" enumerates `docs/*.md` from the FILESYSTEM and checks the total
against two floors:

    MIN_DOCS             50
    MIN_DOC_PARAGRAPHS  500

A floor answers "did the tree shrink a lot?", never "is this the population the
rule is written over?". MEASURED 2026-12-03 at e8ea0ca by driving the real
`_doc_census` with the population truncated:

    git-tracked docs/*.md            65
    read by the census               65
    MIN_DOCS                         50
    slack                            15

    first 15 files removed   -> files=50 paras=962 sents=2702 offenders=0
                               shipped assertions: files>=50 PASS, paras>=500 PASS
    docs/DESIGN.md removed   -> PASS

`docs/DESIGN.md` is the document a reader starts from AND the file the guard's
own docstring names as the pre-fix offender at line 52. Deleting it, or fifteen
others, leaves every shipped arm green and the census still reporting a clean
verdict over a tree it no longer reads.

The wider scope has the same hole from the other side: `_tracked_markdown_
outside_docs()` asks git for every tracked `*.md` and then filters with
`if not rel.startswith('docs/')` -- so git's knowledge of the docs tree is
computed and thrown away. The one set that cannot lose a file is the set of
files git is willing to hand to a reader.

WHY A FLOOR CANNOT BE TIGHTENED INSTEAD. Making MIN_DOCS 65 would break on the
next document added (adding docs is normal and must not read as breakage) and
would still admit a swap: delete one, add one, count unchanged. The property
that matters is not the count but the MEMBERSHIP.

NEGATIVE CONTROL by value: the pre-fix census module at the same commit is
materialised and must report no tracked-but-unread file for a population with a
tracked doc removed -- i.e. it demonstrates the blindness, not the fix. The
control therefore fails if my guard is vacuous.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tests'))
sys.path.insert(0, ROOT)

CENSUS_MODULE = 'test_nonce_is_not_described_as_replay_protection'
PRE_FIX_REV = 'e8ea0ca'
#: The blob is carried as a frozen snapshot under tests/fixtures/prefix/
#: because no branch, tag or remote reaches the commit it was taken from.
from tests import prefix_snapshots  # noqa: E402


def _load_census_module(name):
    """Import the census module under a chosen name, from the real tests dir."""
    import importlib
    return importlib.import_module(name)


def _load_module_at(path, name):
    """Load a module from a file path, rebinding its repo roots.

    A module loaded from a temp path computes ROOT from its own __file__, which
    would point at the temp directory and make every path arm die with a
    FileNotFoundError instead of returning a verdict. The roots are re-bound to
    the real tree, so the control drives the PRE-FIX LOGIC over the REAL
    documents -- which is the only way it can show the blindness rather than a
    missing directory.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = ROOT
    module.PKG = os.path.join(ROOT, 'pqct')
    module.DOCS = os.environ.get('CHITIN_DOCS_DIR') or os.path.join(ROOT, 'docs')
    return module


def _tracked_docs():
    """Every tracked `docs/*.md`, repo-relative, from git alone."""
    proc = subprocess.run(['git', '-C', ROOT, 'ls-files', 'docs/*.md'],
                          capture_output=True, text=True, check=True)
    return sorted(rel.strip().replace('\\', '/')
                  for rel in proc.stdout.splitlines() if rel.strip())


def _unread_tracked(census_module):
    """Tracked docs files the census will not read, as repo-relative paths.

    Calls the SHIPPED `missing_tracked_docs()` when the module has it, so the
    arms bind real module behaviour instead of a second copy of the same
    arithmetic that could drift from it. The fallback exists only so the
    pre-fix control module -- which has no such function -- can still be driven.
    """
    fn = getattr(census_module, 'missing_tracked_docs', None)
    if fn is not None:
        return fn()
    read = {os.path.relpath(p, ROOT).replace(os.sep, '/')
            for p in census_module._docs_only_paths()}
    return sorted(rel for rel in _tracked_docs() if rel not in read)


class TheDocsPopulationIsAPopulation(unittest.TestCase):
    """THE PIN: every tracked doc must be read, or named as unread."""

    def test_every_tracked_doc_is_in_the_census_population(self):
        census = _load_census_module(CENSUS_MODULE)
        unread = _unread_tracked(census)
        self.assertEqual(
            unread, [],
            '%d tracked document(s) exist that the census will not read, so its '
            'clean verdict is a verdict about a smaller tree than the rule is '
            'written over: %r' % (len(unread), unread))

    def test_the_population_is_not_just_a_floor(self):
        """Anti-vacuity: the pinned tree must have slack over the floor, or the
        arm above would pass for a tree where a floor was already enough."""
        census = _load_census_module(CENSUS_MODULE)
        read = census._docs_only_paths()
        self.assertGreater(
            len(read), census.MIN_DOCS,
            'the tree carries only %d docs against a floor of %d, so this pin '
            'cannot demonstrate that a floor admits loss'
            % (len(read), census.MIN_DOCS))

    def test_a_dropped_doc_is_named_rather_than_counted(self):
        """Driving the truncation must produce the dropped file BY NAME."""
        census = _load_census_module(CENSUS_MODULE)
        tracked = _tracked_docs()
        self.assertGreater(len(tracked), census.MIN_DOCS)
        dropped = tracked[0]
        kept = [p for p in census._docs_only_paths()
                if os.path.relpath(p, ROOT).replace(os.sep, '/') != dropped]
        original = census._docs_only_paths
        census._docs_only_paths = lambda: kept
        try:
            unread = _unread_tracked(census)
            files, paras, _sents, offenders = census._doc_census(
                census.SCOPE_POLICED)
        finally:
            census._docs_only_paths = original
        self.assertEqual(unread, [dropped],
                         'the dropped document was not named: %r' % (unread,))
        # And the floor still passes, which is the whole point.
        self.assertGreaterEqual(files, census.MIN_DOCS,
                                'the truncation moved the floor after all')
        self.assertGreaterEqual(paras, census.MIN_DOC_PARAGRAPHS)
        self.assertEqual(offenders, [])

    def test_the_design_document_is_covered(self):
        """The named pre-fix offender must be in the population by name."""
        census = _load_census_module(CENSUS_MODULE)
        design = 'docs/DESIGN.md'
        self.assertIn(design, _tracked_docs(),
                      'docs/DESIGN.md is not tracked, so this arm cannot speak '
                      'about it')
        self.assertNotIn(design, _unread_tracked(census),
                         'the document the guard names as its pre-fix offender '
                         'is not in the census population')


class TheControlIsThePreFixCensus(unittest.TestCase):
    """A control that must show the BLINDNESS, by value."""

    @classmethod
    def setUpClass(cls):
        src = prefix_snapshots.read_text(
            PRE_FIX_REV, 'tests/%s.py' % CENSUS_MODULE)
        assert 'missing_tracked_docs' not in src, (
            'the pinned revision already carries the fix, so this control '
            'measures nothing')
        import shutil
        import tempfile
        cls.tmp = tempfile.mkdtemp(prefix='chitin-census-prefix-')
        try:
            path = os.path.join(cls.tmp, '%s_prefix.py' % CENSUS_MODULE)
            with open(path, 'w', encoding='utf-8', newline='\n') as fh:
                fh.write(src)
            cls.module = _load_module_at(path, CENSUS_MODULE + '_prefix')
        finally:
            # The module lives on in memory; the file is only read at load.
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_prefix_cannot_see_a_dropped_doc(self):
        census = self.module
        tracked = _tracked_docs()
        dropped = tracked[0]
        kept = [p for p in census._docs_only_paths()
                if os.path.relpath(p, ROOT).replace(os.sep, '/') != dropped]
        original = census._docs_only_paths
        census._docs_only_paths = lambda: kept
        try:
            files, paras, _sents, offenders = census._doc_census(
                census.SCOPE_POLICED)
        finally:
            census._docs_only_paths = original
        # The pre-fix tree reports a fully clean census with a document gone.
        self.assertGreaterEqual(files, census.MIN_DOCS)
        self.assertGreaterEqual(paras, census.MIN_DOC_PARAGRAPHS)
        self.assertEqual(offenders, [])
        # ...and has no vocabulary for the loss at all.
        self.assertFalse(
            hasattr(census, 'missing_tracked_docs'),
            'the pinned source already names the missing set, so it is not '
            'pre-fix')


if __name__ == '__main__':
    unittest.main()
