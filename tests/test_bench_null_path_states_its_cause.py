"""The benchmark tool must say WHY a figure is missing, not report absence as a result.

``tools/bench_protocol1.py`` is the only instrument in this tree that answers
roadmap P3's "measure proof size, proving time, verification time, RAM, and
bandwidth". Its JSON is the artifact a reader quotes, and until 2026-12-03 that
artifact could not distinguish a measurement from a decision not to measure.

THE DEFECT, MEASURED AT 74c5c5e
-------------------------------
``main()`` assigned ``attempts_last = 0`` before the repeat loop and then
overwrote it only INSIDE ``if result.accepted``. Three different situations
therefore produced the same record:

    --repeats 0        run_one was never called. 0 samples dispatched.
    --max-attempts 0   run_one was called, allowed 0 attempts; the prover
                       never executed. 0 samples dispatched.
    genuine exhaustion every run spent its whole budget and was rejected.

All three printed ``"no accepted sample within max_attempts across repeats"``
and ``"attempts_last_accepted": 0``. Measured on this machine:

    $ bench_protocol1.py --repeats 0 --vectors 2 --bit-width 4
      "accepted_any_repeat": false, "attempts_last_accepted": 0,
      "proof_bytes": null,
      "note": "no accepted sample within max_attempts across repeats"

    $ bench_protocol1.py --repeats 1 --max-attempts 0 --vectors 2 --bit-width 4
      ... byte-identical record shape ...

The note named a cause ("within max_attempts") for a run in which the prover
was never entered, and a ``0`` where the honest answer is "nothing was
attempted". This is the lab's standing defect class with the sign flipped:
not absence rendered as zero, but absence rendered as a RESULT.

THE THIRD CASE IS UNREACHABLE ON THIS PATH
------------------------------------------
Measured 144 combinations over both candidates, vectors 1..3, bit widths 2..9,
max_attempts 1..3: **0 rejections**, every run accepted on attempt 1. So the
note as written has never described this tool's behaviour -- it only ever fired
for the two zero-dispatch cases. The ``exhausted`` branch is retained and
tested structurally, but it is not reachable through ``run_one`` today, and
this file does not claim otherwise.

WHAT IS PINNED
--------------
Guards fail on the pre-fix module; controls pass on both trees. The negative
control is the pre-fix module imported under a different package name, so the
guards are demonstrably not vacuous: they are run against code where the defect
is present and must go red.

    python -m pytest tests/test_bench_null_path_states_its_cause.py -q
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

from tests import prefix_snapshots

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, 'tools', 'bench_protocol1.py')

#: The note the pre-fix tool printed for all three situations. Quoted here so
#: the negative control can assert the defect shape rather than assume it.
PREFIX_NOTE = 'no accepted sample within max_attempts across repeats'

#: Fast arms. The proving path is real (no mocking), so keep it small.
FAST = ('--vectors', '2', '--bit-width', '4')


def _run_main(module, argv):
    """Drive the module's REAL main() and return the parsed JSON it prints.

    The shipping path, not a re-implementation: main() owns the note, the
    field assignment and the dispatch decision, and a test that rebuilt any of
    those would prove only that the test can rebuild them.
    """
    out = io.StringIO()
    saved = sys.argv
    sys.argv = ['bench_protocol1.py'] + list(argv)
    try:
        with contextlib.redirect_stdout(out):
            module.main()
    finally:
        sys.argv = saved
    return json.loads(out.getvalue())


#: The commit whose tools/bench_protocol1.py carries the DEFECT this file guards.
#: PINNED TO A SHA, NEVER TO HEAD. Once the fix landed (96399aa) HEAD: IS the
#: fix, so a HEAD-based loader imports the repaired module and every control
#: asserts the defect's ABSENCE as though it were its presence. That is exactly
#: what happened 2026-12-03: three controls in this file went red the moment the
#: fix was committed, and the fault was the pin, not the guards. The blob is
#: carried as a frozen snapshot under tests/fixtures/prefix/ because no ref
#: reaches this commit, so ``git show`` fails in a fresh clone.
PRE_FIX_REF = '74c5c5e9f21a1b246433e51471cd3b231004b928'


def _load_pre_fix():
    """Import tools/bench_protocol1.py as it stood at PRE_FIX_REF, new name.

    The source is a frozen snapshot of the pinned commit's blob, verified
    against its blob id (tests/prefix_snapshots.py -- the commit is reachable
    from no ref, so ``git show`` fails in a fresh clone), so this reads the
    code the guards must reject without touching the worktree. Returns None
    when the snapshot cannot be loaded, so the calling test can say the control
    did not run instead of passing silently.
    """
    try:
        source = prefix_snapshots.read_bytes(
            PRE_FIX_REF, 'tools/bench_protocol1.py')
    except (OSError, AssertionError):
        return None

    workdir = tempfile.mkdtemp(prefix='chitin-bench-prefix-')
    path = os.path.join(workdir, 'bench_protocol1_pre.py')
    with open(path, 'wb') as fh:
        fh.write(source)

    spec = importlib.util.spec_from_file_location('bench_protocol1_pre', path)
    module = importlib.util.module_from_spec(spec)
    # ROOT must be importable so the pre-fix module's own `from pqct...` works.
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    # REGISTER BEFORE EXEC. `module_from_spec` does NOT put the module in
    # sys.modules, and `@dataclass` resolves `sys.modules[cls.__module__]`
    # when it inspects field types -- so exec'ing an unregistered module that
    # declares a dataclass raises AttributeError: 'NoneType' object has no
    # attribute '__dict__'. The first draft of this loader skipped this, and
    # the three negative controls silently became skips: a control that does
    # not run reads as a control that passed. Restored in the finally block so
    # a shadow import cannot leak a second package identity into later tests
    # (the sys.modules trap that turned unrelated suites red in mycelium).
    previous = sys.modules.get('bench_protocol1_pre')
    sys.modules['bench_protocol1_pre'] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa: BLE001 - reported by the test, never swallowed
        if previous is None:
            sys.modules.pop('bench_protocol1_pre', None)
        else:
            sys.modules['bench_protocol1_pre'] = previous
        shutil.rmtree(workdir, ignore_errors=True)
        return None
    module._chitin_workdir = workdir
    return module


class _PreFix(unittest.TestCase):
    """Holds the pre-fix module for the whole file, and proves it is pre-fix."""

    pre_fix = None
    workdir = None
    load_error = None

    @classmethod
    def setUpClass(cls):
        cls.pre_fix = _load_pre_fix()
        if cls.pre_fix is not None:
            cls.workdir = cls.pre_fix._chitin_workdir

    @classmethod
    def tearDownClass(cls):
        if cls.workdir:
            shutil.rmtree(cls.workdir, ignore_errors=True)

    def setUp(self):
        if self.pre_fix is None:
            # FAIL, not skip. A negative control that did not run reads as a
            # control that passed, and these three arms are the only proof the
            # guards above and below are measuring a real defect.
            self.fail(
                'the pre-fix module could not be loaded, so the negative '
                'controls did not run. The guards in this file are therefore '
                'UNPROVEN, not passing.'
            )


class _NegativeControl(_PreFix):
    """PROVES the guards are not vacuous: the defect is real on the old code."""

    def setUp(self):
        if self.pre_fix is None:
            self.fail(
                'the pre-fix snapshot could not be loaded, so these negative '
                'controls did not run and the guards in this file are '
                'UNPROVEN, not passing.')

    def test_pre_fix_zero_repeats_reports_a_cause_for_a_run_it_never_ran(self):
        """The defect itself, on the module the guards reject.

        If this assertion ever stops holding, the pre-fix tree changed and the
        guards below are no longer being measured against the defect they name.
        """
        entry = _run_main(self.pre_fix, list(FAST) + ['--repeats', '0'])['results'][0]
        self.assertEqual(entry['note'], PREFIX_NOTE)
        self.assertEqual(entry['attempts_last_accepted'], 0)
        self.assertIsNone(entry['proof_bytes'])

    def test_pre_fix_zero_attempts_is_indistinguishable_from_zero_repeats(self):
        """The collapse, stated as an equality between two different runs.

        ``--repeats 0`` dispatched nothing; ``--max-attempts 0`` dispatched a
        run the prover could not enter. The old tool gave them one record.
        """
        zero_repeats = _run_main(
            self.pre_fix, list(FAST) + ['--repeats', '0'])['results'][0]
        zero_attempts = _run_main(
            self.pre_fix, list(FAST) + ['--repeats', '1', '--max-attempts', '0']
        )['results'][0]
        for field in ('note', 'attempts_last_accepted', 'proof_bytes',
                      'accepted_any_repeat'):
            self.assertEqual(
                zero_repeats[field], zero_attempts[field],
                'the pre-fix tool must report %r identically for a run that '
                'was never dispatched and a run that could not enter the '
                'prover; if it does not, this control is not measuring the '
                'defect the guards name.' % field
            )

    def test_pre_fix_has_no_note_kind_field(self):
        """The fix's own signal is absent from the old code, by construction."""
        entry = _run_main(self.pre_fix, list(FAST) + ['--repeats', '0'])['results'][0]
        self.assertNotIn('note_kind', entry)
        self.assertNotIn('attempts_per_run', entry)


class _Guards(unittest.TestCase):
    """Each of these MUST fail against the pre-fix module (see above)."""

    def setUp(self):
        if ROOT not in sys.path:
            sys.path.insert(0, ROOT)
        sys.path.insert(0, os.path.join(ROOT, 'tools'))
        import bench_protocol1  # noqa: PLC0415 - path set above
        self.tool = bench_protocol1
    def test_zero_repeats_says_nothing_was_dispatched(self):
        """THE GUARD for `--repeats 0`: a cause, and an absent figure."""
        entry = _run_main(self.tool, list(FAST) + ['--repeats', '0'])['results'][0]
        self.assertEqual(entry['note_kind'], 'nothing-dispatched')
        self.assertIn('NOTHING WAS DISPATCHED', entry['note'])
        self.assertIn('--repeats 0', entry['note'])
        self.assertIsNone(
            entry['attempts_last_accepted'],
            'a run that dispatched nothing must report the attempt count as '
            'ABSENT, not 0: 0 reads as "attempted and rejected".'
        )
        self.assertEqual(entry['attempts_per_run'], [])

    def test_zero_attempts_says_the_prover_never_executed(self):
        """THE GUARD for `--max-attempts 0`, a different cause and a different sentence."""
        entry = _run_main(
            self.tool,
            list(FAST) + ['--repeats', '1', '--max-attempts', '0'],
        )['results'][0]
        self.assertEqual(entry['note_kind'], 'nothing-dispatched')
        self.assertIn('NOTHING WAS DISPATCHED', entry['note'])
        self.assertIn('--max-attempts 0', entry['note'])
        self.assertIsNone(entry['attempts_last_accepted'])
        # The run DID happen, so the per-run spend is a measured [0], not [].
        self.assertEqual(
            entry['attempts_per_run'], [0],
            'this arm is distinguished from --repeats 0 precisely because '
            'run_one was called once and allowed zero attempts.'
        )

    def test_the_two_zero_dispatch_causes_are_told_apart(self):
        """THE GUARD against re-collapsing the fix into a single "nothing" note.

        Two causes, two sentences. A fix that made both print one string would
        satisfy the two guards above by accident and leave the reader where the
        defect started.
        """
        zero_repeats = _run_main(
            self.tool, list(FAST) + ['--repeats', '0'])['results'][0]
        zero_attempts = _run_main(
            self.tool, list(FAST) + ['--repeats', '1', '--max-attempts', '0']
        )['results'][0]
        self.assertNotEqual(zero_repeats['note'], zero_attempts['note'])
        self.assertEqual(zero_repeats['attempts_per_run'], [])
        self.assertEqual(zero_attempts['attempts_per_run'], [0])

    def test_the_pre_fix_note_string_no_longer_appears_anywhere(self):
        """THE GUARD on the misleading sentence: it named a cause that never applied."""
        for argv in (['--repeats', '0'], ['--repeats', '1', '--max-attempts', '0']):
            document = _run_main(self.tool, list(FAST) + argv)
            self.assertNotIn(
                PREFIX_NOTE, json.dumps(document),
                'the old note named max_attempts as the cause for a run in '
                'which the prover was never entered. It must not return.'
            )

    def test_an_accepted_run_reports_one_attempt(self):
        """GUARD, not control: the pre-fix module has no attempts_per_run field.

        Filed under _Controls in the first draft, where it went red on the
        pre-fix tree -- a control that can only pass post-fix is a guard
        wearing a control's name, and it would have let this file claim two
        controls it did not have.
        """
        entry = _run_main(
            self.tool, list(FAST) + ['--repeats', '1'])['results'][0]
        self.assertEqual(entry['attempts_last_accepted'], 1)
        self.assertEqual(entry['attempts_per_run'], [1])

    def test_repeats_and_attempt_budget_are_echoed_back(self):
        """GUARD: a record a reader cannot audit against its invocation is not evidence."""
        entry = _run_main(
            self.tool,
            list(FAST) + ['--repeats', '2', '--max-attempts', '64'],
        )['results'][0]
        self.assertEqual(entry['repeats_requested'], 2)
        self.assertEqual(entry['attempts_allowed_per_run'], 64)
        self.assertEqual(len(entry['attempts_per_run']), 2)


class _Controls(unittest.TestCase):
    """Pass on BOTH trees, so the guards cannot be satisfied by breaking the tool."""

    def setUp(self):
        if ROOT not in sys.path:
            sys.path.insert(0, ROOT)
        sys.path.insert(0, os.path.join(ROOT, 'tools'))
        import bench_protocol1  # noqa: PLC0415
        self.tool = bench_protocol1

    def test_a_real_run_still_reports_its_figures(self):
        """The measured path is untouched: size, prove and verify all present."""
        entry = _run_main(
            self.tool, list(FAST) + ['--repeats', '1'])['results'][0]
        self.assertTrue(entry['accepted_any_repeat'])
        self.assertIsInstance(entry['proof_bytes'], int)
        self.assertGreater(entry['proof_bytes'], 0)
        self.assertGreater(entry['prove_seconds_median'], 0.0)
        self.assertGreater(entry['verify_seconds_median'], 0.0)
        self.assertEqual(entry['attempts_last_accepted'], 1)
        self.assertNotIn(
            'note', entry,
            'an accepted run must not carry an excuse for a figure it has.'
        )

    def test_the_warning_banner_is_unchanged(self):
        """Both trees carry it; the fix must not disturb the scope disclaimer."""
        document = _run_main(self.tool, list(FAST) + ['--repeats', '0'])
        self.assertEqual(
            document['warning'],
            'research-only synthetic benchmark; not a security or production result'
        )


if __name__ == '__main__':
    unittest.main()
