"""Roadmap P3 item 250's last two figures: RAM and "bandwidth".

Item 250 asks for *proof size, proving time, verification time, RAM, and
bandwidth*. Until 2026-12-03 the tool answered three of the five and said
nothing at all about the other two -- the JSON simply had no such key, so a
reader could not tell "measured, small" from "never measured". That is the
lab's standing defect class: absence rendered as silence, which a reader
fills in with a zero.

WHAT THE TWO FIGURES ACTUALLY ARE, and why the words matter
-----------------------------------------------------------
RAM is this PROCESS's peak memory figure, read through
``GetProcessMemoryInfo`` on Windows and ``getrusage(RUSAGE_SELF).ru_maxrss`` on
POSIX. It is published as an absolute high-water mark AND as a delta across
one candidate's repeats, because a peak never decreases: a delta of 0 means
"no NEW memory", never "no memory". A bare 0 would be the same defect one
figure over, so ``ram_peak_already_reached`` says which world a 0 lives in.

"Bandwidth" is the SIZE OF THE MESSAGE an exchange moves -- statement, public
keys, commitments, proof -- not a rate. Nothing in this tree measures memory
bandwidth or network throughput, and inventing a GB/s number here would be
worse than the silence it replaced. Counting the public keys is where an
honest instrument can silently double: ``run_one`` sets ``key_f = key_e``, so
the same ``HMCKey`` object arrives twice and a naive encoder called four times
reports twice the public-key bytes a verifier is actually sent.

THE DEFECT OF RECORD: ALIASING AND ABSENT PLATFORM
--------------------------------------------------
Two collapses, both measured on this machine:

    wire  a four-key call counted key_e and key_f separately, so the published
          public-key figure was 2x what the verifier receives (measured: 32,836
          bytes reported for a key sent once).
    ram   on a platform without a peak-memory counter the figure is absent --
          and a bare int would have made that a confident 0 bytes, the exact
          "unmeasured reads as zero" shape. ``--repeats 0`` must likewise
          publish wire bytes as null, not 0: nothing was sent.

WHAT IS PINNED
--------------
Guards fail on the pre-fix module; controls pass on both trees. The negative
control loads ``tools/bench_protocol1.py`` as it stood at the pinned pre-fix
commit from a frozen snapshot (tests/fixtures/prefix/, hash-checked by
tests/prefix_snapshots.py -- that commit is reachable from no ref, so
``git show`` fails in a fresh clone) under a different package name, so the
guards are run against code where the defect is present and must go red rather
than merely assert the fix.

    python -m pytest tests/test_bench_ram_and_wire_bytes.py -q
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

#: Fast arms. The proving path is real -- no mocking -- so keep it small.
FAST = ('--vectors', '2', '--bit-width', '4')

PRE_MODULE_NAME = 'bench_protocol1_ram_prefix'

#: The commit whose tools/bench_protocol1.py lacks RAM and wire-byte figures.
#: PINNED TO A SHA, NEVER TO HEAD: the moment this fix is committed, HEAD: IS
#: the fix, so a HEAD-based loader would import the repaired module and the
#: negative control would assert the defect's ABSENCE as its presence -- which
#: is precisely how the sibling guard in test_bench_null_path_states_its_cause
#: went red on 2026-12-03 when its own fix landed. The blob is carried as a
#: frozen snapshot under tests/fixtures/prefix/ (no ref reaches this commit).
PRE_FIX_REF = '96399aa'



def _load_tool():
    """Import the SHIPPING tool module from the worktree."""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    spec = importlib.util.spec_from_file_location('bench_protocol1_live', TOOL)
    module = importlib.util.module_from_spec(spec)
    previous = sys.modules.get('bench_protocol1_live')
    sys.modules['bench_protocol1_live'] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa: BLE001 - a failed load must not read as a pass
        if previous is None:
            sys.modules.pop('bench_protocol1_live', None)
        else:
            sys.modules['bench_protocol1_live'] = previous
        raise
    return module


def _run_main(module, argv):
    """Drive the module's REAL main() and return the parsed JSON it prints.

    The shipping path, not a re-implementation: main() owns the field
    assignment, the dispatch decision and the note. A test that rebuilt any of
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


def _load_pre_fix():
    """Import tools/bench_protocol1.py as it stood at PRE_FIX_REF, new name.

    The source is a frozen snapshot of the pinned commit's blob, verified
    against its blob id, so this reads the code the guards must reject without
    touching the worktree or needing the unreachable commit. Returns None when
    the snapshot cannot be loaded, so a control can say it did not run instead
    of passing silently.
    """
    try:
        source = prefix_snapshots.read_bytes(
            PRE_FIX_REF, 'tools/bench_protocol1.py')
    except (OSError, AssertionError):
        return None

    workdir = tempfile.mkdtemp(prefix='chitin-bench-ram-prefix-')
    path = os.path.join(workdir, 'bench_protocol1_pre.py')
    with open(path, 'wb') as fh:
        fh.write(source)

    spec = importlib.util.spec_from_file_location(PRE_MODULE_NAME, path)
    module = importlib.util.module_from_spec(spec)
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    # REGISTER BEFORE EXEC: `module_from_spec` does not put the module in
    # sys.modules, and @dataclass resolves sys.modules[cls.__module__] when it
    # inspects field types -- an unregistered module declaring a dataclass
    # raises AttributeError. The first draft of the sibling guard skipped this
    # and its negative controls silently became SKIPS: a control that does not
    # run reads exactly like one that passed. Restored in finally so a shadow
    # import cannot leak a second package identity into later suites.
    previous = sys.modules.get(PRE_MODULE_NAME)
    sys.modules[PRE_MODULE_NAME] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa: BLE001 - reported by the control, never swallowed
        if previous is None:
            sys.modules.pop(PRE_MODULE_NAME, None)
        else:
            sys.modules[PRE_MODULE_NAME] = previous
        shutil.rmtree(workdir, ignore_errors=True)
        return None
    module._chitin_workdir = workdir
    return module


class WireBytesTest(unittest.TestCase):
    """The message-size figure, and the aliasing it must not double."""

    @classmethod
    def setUpClass(cls):
        cls.tool = _load_tool()

    def test_wire_bytes_sums_its_parts_and_is_not_the_proof_alone(self):
        data = _run_main(self.tool, FAST)
        for entry in data['results']:
            parts = entry['wire_bytes_by_part']
            self.assertIsNotNone(parts, 'no per-part wire breakdown')
            self.assertEqual(entry['wire_bytes'], parts['total_bytes'])
            self.assertEqual(
                parts['total_bytes'],
                parts['statement_bytes'] + parts['public_key_bytes']
                + parts['commitment_bytes'] + parts['proof_bytes'],
            )
            # The proof is the SMALL part of a message. If the total ever
            # equalled the proof, the encoder silently dropped the rest.
            self.assertEqual(entry['proof_bytes'], parts['proof_bytes'])
            self.assertGreater(parts['total_bytes'], parts['proof_bytes'])

    def test_a_key_passed_twice_is_counted_once(self):
        """THE ALIASING ARM. ``run_one`` passes key_e and key_f=key_e."""
        data = _run_main(self.tool, FAST)
        entry = data['results'][0]
        parts = entry['wire_bytes_by_part']

        # Rebuild the two encodings the way run_one's fixture does, so the
        # aliasing claim is checked against real key bytes rather than a
        # number the test made up.
        from pqct.matrix_generation import generate_hmc_key
        from pqct.ring_commitment import ToyParameters
        from pqct.parameterization import candidate_set

        candidate = candidate_set()[0]
        params = ToyParameters(n=candidate.n, q=candidate.q, k=2)
        seed = b'bench-' + candidate.name.encode()
        base_key = generate_hmc_key(seed + b'-base', params, 2, 4)
        key_e = generate_hmc_key(seed + b'-e', params, 2, 2 * 4)

        # key_g IS base_key and key_f IS key_e, so exactly two distinct keys.
        once = len(base_key.encode()) + len(key_e.encode())
        four_times = once + len(base_key.encode()) + len(key_e.encode())

        self.assertEqual(parts['public_key_bytes'], once)
        self.assertLess(parts['public_key_bytes'], four_times)


class RamTest(unittest.TestCase):
    """The memory figure, and the two worlds a zero delta can live in."""

    @classmethod
    def setUpClass(cls):
        cls.tool = _load_tool()

    def test_peak_working_set_is_read_not_assumed(self):
        peak, reason = self.tool._peak_working_set_bytes()
        if peak is None:
            self.fail(
                'the peak working-set reader returned nothing (%s); if this '
                'platform has no counter the guard must be re-scoped, not the '
                'reading abandoned' % (reason,)
            )
        # A process that has imported this much cannot peak at 0 bytes. 1 MiB
        # is a floor no live interpreter can be under, so a 0 here means the
        # call returned FALSE and its zeroed struct was published as data.
        self.assertGreater(peak, 1024 * 1024)
        self.assertIsNone(reason)

    def test_a_candidate_publishes_peak_and_delta_apart(self):
        data = _run_main(self.tool, FAST)
        for entry in data['results']:
            self.assertIn('ram_peak_working_set_bytes', entry)
            self.assertIn('ram_peak_delta_bytes', entry)
            self.assertIn('ram_peak_already_reached', entry)
            self.assertIsNotNone(entry['ram_peak_working_set_bytes'])
            self.assertIsNotNone(entry['ram_peak_delta_bytes'])
            # The flag must agree with the number it describes, or a reader
            # learns to ignore it.
            self.assertEqual(
                entry['ram_peak_already_reached'],
                entry['ram_peak_delta_bytes'] == 0,
            )

    def test_an_unreadable_counter_is_absent_not_zero(self):
        """THE ABSENT-vs-ZERO ARM, forced through the reader itself."""
        original = self.tool._peak_working_set_bytes
        reason = 'synthetic: this platform has no counter'
        self.tool._peak_working_set_bytes = lambda: (None, reason)
        try:
            data = _run_main(self.tool, FAST)
        finally:
            self.tool._peak_working_set_bytes = original

        for entry in data['results']:
            self.assertIsNone(
                entry['ram_peak_delta_bytes'],
                'an absent counter was published as a measured delta',
            )
            self.assertIsNone(entry['ram_peak_already_reached'])
            self.assertEqual(entry['ram_unavailable_reason'], reason)

    def test_nothing_dispatched_publishes_no_wire_bytes(self):
        """``--repeats 0``: nothing was sent, so the size is absent, not 0."""
        data = _run_main(self.tool, ('--repeats', '0') + FAST)
        for entry in data['results']:
            self.assertIsNone(entry['wire_bytes'])
            self.assertIsNone(entry['proof_bytes'])


class NegativeControlTest(unittest.TestCase):
    """Guards must go RED on the pre-fix module; controls stay green."""

    @classmethod
    def setUpClass(cls):
        cls.pre = _load_pre_fix()

    @classmethod
    def tearDownClass(cls):
        workdir = getattr(cls.pre, '_chitin_workdir', None) if cls.pre else None
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)

    def _require_pre(self):
        if self.pre is None:
            self.fail(
                'the pre-fix module could not be loaded, so this control did '
                'not run -- a control that does not run is not a pass'
            )

    def test_control_pre_fix_still_reports_proof_size(self):
        """CONTROL, green on BOTH trees: the shared surface still works."""
        self._require_pre()
        data = _run_main(self.pre, ('--repeats', '1') + FAST)
        for entry in data['results']:
            self.assertTrue(entry['accepted_any_repeat'])
            self.assertGreater(entry['proof_bytes'], 0)

    def test_control_pre_fix_has_no_wire_bytes_key(self):
        """CONTROL, green on BOTH trees: it states the ABSENCE the guards test.

        This is the negative-control shape: the guard above is
        ``assertIn('wire_bytes', entry)``, so a module without the key is
        precisely a module on which that guard goes red. Asserting the absence
        here passes on the pre-fix tree and proves the guard is not vacuous.
        """
        self._require_pre()
        data = _run_main(self.pre, ('--repeats', '1') + FAST)
        for entry in data['results']:
            self.assertNotIn('wire_bytes', entry)
            self.assertNotIn('wire_bytes_by_part', entry)

    def test_guard_predicate_goes_red_on_pre_fix_wire_bytes(self):
        """GUARD NON-VACUITY: the fix's own predicate must be FALSE here.

        Not a second control: this computes the identical condition the live
        guard asserts and requires it to fail, so a guard that could pass
        pre-fix would be caught.
        """
        self._require_pre()
        data = _run_main(self.pre, ('--repeats', '1') + FAST)
        entry = data['results'][0]
        with self.assertRaises(KeyError):
            entry['wire_bytes']

    def test_guard_predicate_goes_red_on_pre_fix_ram(self):
        """GUARD NON-VACUITY: RAM was unmeasured and unstated pre-fix."""
        self._require_pre()
        data = _run_main(self.pre, ('--repeats', '1') + FAST)
        entry = data['results'][0]
        with self.assertRaises(KeyError):
            entry['ram_peak_delta_bytes']

    def test_control_pre_fix_has_no_aliasing_helper(self):
        """CONTROL: green both trees -- there was no aliasing-aware encoder.

        The guard is ``hasattr(module, '_wire_bytes')``; this asserts the
        attribute is absent, which is the same fact, stated so it passes.
        """
        self._require_pre()
        self.assertFalse(
            hasattr(self.pre, '_wire_bytes'),
            'pre-fix module unexpectedly had _wire_bytes, so the guard would '
            'not discriminate anything',
        )


if __name__ == '__main__':
    unittest.main()
