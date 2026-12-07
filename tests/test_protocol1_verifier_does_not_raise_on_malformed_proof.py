"""`verify_protocol1` raised IndexError out of a verifier instead of rejecting.

THE DEFECT, MEASURED 2026-12-07
-------------------------------
`verify_protocol1` read `width = len(proof.responses_g[0])` BEFORE it checked
`len(proof.responses_g) != count`, and its `except` tuple is
`(HMCError, Protocol1Error, EncodingError, TypeError, ValueError, OverflowError)`
-- `IndexError` is not in it. Measured on a proof whose `responses_g` is empty
while `bit_commitments` has one entry:

    empty responses_g -> RAISED IndexError : tuple index out of range

A verifier that can raise is not a verifier: its contract is a bool, and a
caller writing `if verify_protocol1(...)` gets a traceback instead of a
rejection. An exception is also not a verdict -- a harness catching broadly
reads the crash as neither accept nor reject.

The sibling implementations already answer this correctly, which is what makes
it a defect rather than a design choice -- three of the four guard first:

    binary_protocol1_ring.py:476   width = len(proof.responses_g[0]) if proof.responses_g else 0
    protocol1_independent_oracle    `len(proof.responses_g) != count` before indexing
    binary_hmc.verify_binary        `len(proof.responses_g) != count` in the first guard

`binary_protocol1.verify_protocol1` was the only one of the four that indexed
first. It now uses the ring verifier's own `if proof.responses_g else 0` guard.

REACHABILITY STATED, NOT IMPLIED
--------------------------------
Nothing in this tree calls `verify_protocol1` -- a grep over `pqct/`, `tests/`
and `tools/` finds it only in `pqct/__init__.py`'s export list. So no live path
crashes today. It is fixed because the property must hold before a caller
exists: the natural thing a caller writes is `if verify_protocol1(...)`, and
that is exactly the line the IndexError breaks.

WHY THIS FILE CONSTRUCTS NO HMCKey
----------------------------------
`tests/test_hmckey_site_count.py` sizes the deferred wire change by counting
`HMCKey(` construction sites (64 over pqct/tests/tools). A first draft of this
file built real keys for its fixture, which moved that census to 66 and turned
six unrelated arms red -- a fixture inflating a metric that means something
else. Measured: every emptiness guard in `verify_protocol1` runs before key
material is touched, so the keys are passed as `None` and the census stays
exactly where it was. If a future edit makes these arms need real keys, move the
census deliberately in the same commit rather than letting a test file do it.

CONTROL
-------
`PRE_FIX_SHA` is the `pqct/binary_protocol1.py` blob as it stood before this
change, pinned as a literal (`git cat-file -t` answers "blob", so it is read with
`git cat-file blob`). The pre-fix module is loaded with `_module_from`, so every
arm answers BY VALUE on both trees: the pre-fix arm asserts the RAISE, the fixed
arm asserts the `False`. An arm that only asserted "returns False" would fail by
ABSENCE on the old tree -- an exception is not a return -- which is the shape
this repo keeps closing.
"""

from __future__ import annotations

import subprocess
import sys
import types
from pathlib import Path

import pytest

#: pqct/binary_protocol1.py as it stood at f725d0f, before this fix.
PRE_FIX_SHA = 'c6cef9c854a9c6ebb00ec1e553555eda53b1d5dc'

#: Present only BEFORE the fix: the unguarded index.
PRE_FIX_SENTINEL = 'width = len(proof.responses_g[0])'

#: Present only AFTER the fix: the same line carrying its own emptiness guard.
POST_FIX_SENTINEL = ('width = len(proof.responses_g[0]) if proof.responses_g '
                     'else 0')


def _git_blob(sha):
    return subprocess.run(
        ['git', 'cat-file', 'blob', sha],
        check=True, capture_output=True, encoding='utf-8',
        cwd=str(Path(__file__).resolve().parents[1]),
    ).stdout


def _module_from(source, name):
    """Load `source` under the real package so its relative imports resolve."""
    import pqct
    from pqct import binary_protocol1
    namespace = types.ModuleType(name)
    namespace.__package__ = pqct.__name__
    namespace.__file__ = binary_protocol1.__file__
    sys.modules[name] = namespace
    exec(compile(source, binary_protocol1.__file__, 'exec'), namespace.__dict__)
    return namespace


@pytest.fixture(scope='module')
def pre_fix():
    # This file is committed with CRLF; the sentinels carry no newline so they
    # read the same on either checkout.
    source = _git_blob(PRE_FIX_SHA).replace('\r\n', '\n')
    assert PRE_FIX_SENTINEL in source, (
        'the pinned blob no longer carries the unguarded index; the pin moved')
    assert POST_FIX_SENTINEL not in source, (
        'the pinned blob already carries the fix, so every arm would pass '
        'vacuously')
    return _module_from(source, 'pqct_binary_protocol1_pre_fix_index')


def _one():
    """One real ring element, so the commitment has the true element type."""
    from pqct.hmc import bounded_ring_element
    from pqct.ring_commitment import ToyParameters
    return bounded_ring_element((1, 0), ToyParameters(n=2, q=12289, k=1))


def _verify(module, commitments, responses_g, response_zb):
    """Call the module's verifier with keys as None -- the guards come first."""
    params = module.Protocol1Parameters(100, 100, 3)
    element = _one()
    proof = module.Protocol1Proof(tuple(), tuple(), tuple(), responses_g,
                                  (element,), response_zb)
    return module.verify_protocol1(b't', None, None, None, None, commitments,
                                   proof, params)


class TestAMalformedProofIsRejectedNotCrashed:
    def test_the_pre_fix_verifier_raises_and_the_fixed_one_returns_false(
            self, pre_fix):
        """The arm that makes this fix load-bearing: raise vs False, by value."""
        from pqct import binary_protocol1 as fixed

        with pytest.raises(IndexError):
            _verify(pre_fix, ((_one(),),), (), ())
        assert _verify(fixed, ((_one(),),), (), ()) is False

    def test_a_zero_width_response_is_rejected_on_both_trees(self, pre_fix):
        """Counter-arm: must pass on BOTH trees, so a red suite proves nothing.

        A proof whose `responses_g` rows are width zero is malformed in a
        different way -- the pre-fix code reaches its own width guard here
        rather than the index, so this arm is green either side.
        """
        from pqct import binary_protocol1 as fixed

        for module in (pre_fix, fixed):
            assert _verify(module, ((_one(),),), ((),), ((),)) is False

    def test_an_empty_commitment_set_is_rejected_on_both_trees(self, pre_fix):
        """Different guard, same answer: count==0 rejects before the index."""
        from pqct import binary_protocol1 as fixed

        for module in (pre_fix, fixed):
            assert _verify(module, (), (), ()) is False


class TestTheGuardMatchesTheSiblingVerifiers:
    def test_no_verifier_indexes_responses_g_without_an_emptiness_guard(self):
        """The census that stops the next one, read lexically.

        The defect IS lexical: an index on a length not yet guarded. A file
        that guards a statement earlier is listed explicitly rather than
        silently skipped, so moving one of those guards becomes a visible edit
        to that set instead of an invisible change of verdict.
        """
        root = Path(__file__).resolve().parents[1] / 'pqct'
        guarded_on_a_prior_statement = {
            # these check `len(proof.responses_g) != count` before indexing
            'binary_hmc.py',
            'protocol1_independent_oracle.py',
        }
        offenders = []
        for name in ('binary_protocol1.py', 'binary_protocol1_ring.py',
                     'binary_hmc.py', 'protocol1_independent_oracle.py'):
            text = (root / name).read_text(encoding='utf-8', errors='replace')
            for number, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if 'proof.responses_g[0]' not in stripped:
                    continue
                if stripped.startswith('#'):
                    continue
                if 'if proof.responses_g else' in stripped:
                    continue          # guarded inline
                if 'len(proof.responses_g) !=' in stripped:
                    continue          # guarded on the same line
                if name in guarded_on_a_prior_statement:
                    continue          # guarded an earlier statement
                offenders.append('%s:%d %s' % (name, number, stripped))
        assert not offenders, (
            'a verifier indexes proof.responses_g[0] with no emptiness guard: '
            '%s' % offenders)

    def test_the_inline_guard_is_really_in_the_fixed_file(self):
        """Non-vacuity: the census above can only pass because the fix landed."""
        text = (Path(__file__).resolve().parents[1] / 'pqct'
                / 'binary_protocol1.py').read_text(encoding='utf-8')
        flat = text.replace('\r\n', '\n')
        assert POST_FIX_SENTINEL in flat, (
            'the inline emptiness guard is gone from verify_protocol1')
