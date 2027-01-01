"""No source prose may call the envelope nonce replay protection.

``docs/ROADMAP.md`` P1 and ``docs/BINDING_SPEC.md`` §2 both state one rule in
the imperative: *until the nonce shape is decided, nothing may describe the
envelope nonce as replay protection*. The rule is not stylistic. The nonce is
bound into the Fiat-Shamir statement and therefore immutable, but it is enforced
by nothing: ``ReplayGuard.check_and_record`` has zero production callers, the
node's replay key is ``(chain_id, txid)``, and two distinct valid transactions
carrying the same nonce are both admitted (``tests/test_binding_spec.py``
measures this). A reader who is told the field provides replay protection will
not go and check, and the field they would trust is decorative.

WHY THIS TEST EXISTS, GIVEN THAT RULE ALREADY HAD A PIN
-------------------------------------------------------
``tests/test_binding_spec.py::test_two_transactions_sharing_a_nonce_are_both_accepted``
carries a docstring saying it exists *"so no commit, doc or report can describe
the current nonce as replay protection without going red"*. It does not do that.
It asserts that two same-nonce transactions are accepted -- a fact about
admission, which would stay true however many docstrings claimed otherwise. The
stated guarantee and the executed assertion were two different things, and the
gap between them is where the offence below sat. A test that NAMES a property it
does not check is worse than no test, because the name is quoted as coverage.

So this file measures the prose instead of trusting a sentence about it.

MEASURED 2026-12-01 at ``0b9a668`` (pre-fix, the state this guard is built to
reject)::

    files parsed under pqct/                72
    parse failures                           0
    prose lines read (comments + strings)  5907
    offences                                 1
    positive-control phrase occurrences      3

the offence being ``pqct/tx_envelope.py:12`` -- ``nonce -- per-tx uniqueness
(replay protection within one chain+state)``. The three phrase occurrences are
the positive control: the census demonstrably sees the phrase it hunts, so the
single offence is a reading of the tree and not a scanner walking nothing.

WHAT IS AND IS NOT AN OFFENCE
-----------------------------
Comments and string literals only, by ``tokenize`` -- never code, never the
``docs/`` tree, which has its own census at the end of this file -- the
per-line rule is right for code comments, where one comment line is one
thought, and wrong for markdown, which wraps one sentence across lines. A line is an offence when it mentions ``nonce`` AND carries a
replay-protection phrase AND carries no negation on the same line. The negation
clause is load-bearing rather than generous: ``txid-only tracking is not replay
protection`` is the CORRECT statement of the same fact, and a guard that
rejected it would push authors away from the explanation and toward silence.

DELIBERATELY NOT FLAGGED, with the reason stated so this is a boundary and not
an oversight: ``ReplayGuard``'s own docstring describes what that class does with
a ``(chain_id, nonce)`` key. That class is real code with real behaviour, and
its docstring states, in the same breath, the argument ``BINDING_SPEC.md`` §2
calls unsound. ``test_the_guard_docstring_states_the_boundary`` pins that the
class keeps BOTH halves -- it may not silently drop the concession and leave the
claim.
"""
import os
import re
import subprocess
import sys
import tokenize
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, 'pqct')

#: Phrases that attribute replay protection. Case-insensitive.
#: Phrases that attribute replay protection. Case-insensitive.
#:
#: The agreement variants are here because the rule is about the CLAIM and
#: not about grammar: docs/DESIGN.md says "nonce checks prevent replay",
#: which the participle-only list above could not see. MEASURED at 680431f
#: over all 72 files under pqct/: widening adds 0 offenders and misses 0.
PHRASES = ('replay protection', 'replay-protection', 'anti-replay',
           'prevents replay', 'prevents a replay', 'prevent replay',
           'prevents replays', 'prevented replay', 'anti replay',
           'replay safety', 'replay-safe', 'replay guard')

#: A negation on the same line makes the sentence the CORRECT one.
NEGATION = re.compile(r"\b(not|never|cannot|no|isn't|doesn't|wouldn't|without)\b",
                      re.I)

NONCE = re.compile(r'\bnonce', re.I)

#: Measured at 0b9a668. A floor, not an equality: adding modules is normal and
#: must not turn this red for the wrong reason.
MIN_FILES = 60

#: ``tools/`` is shipping prose too. It holds 19 tracked production scripts a
#: reader runs, and no census read them: this file walked ``pqct/`` only and the
#: docs census covers markdown. Measured 2026-12-05 at 0b7ffbc: 19 files, 1,710
#: prose lines, 0 offences -- so this widening is COVERAGE and not a repair,
#: which is precisely the case where a silent narrowing is never noticed.
TOOLSDIR = os.path.join(ROOT, 'tools')
TOOLS_MIN_FILES = 15
TOOLS_MIN_PROSE = 1000

#: Scope names for the source census. ``pkg-only`` is the PRE-FIX scope, kept as
#: a parameter rather than deleted, because that is how the negative control
#: reproduces the defect: it narrows the walk back to what shipped and measures
#: what the guard then cannot see.
SCOPE_POLICED = 'policed'
SCOPE_PKG_ONLY = 'pkg-only'


def _prose_lines(path):
    """(lineno, text) for every comment and string-literal line in `path`.

    AN F-STRING IS PROSE TOO, AND PYTHON 3.12 DOES NOT TOKENIZE ONE AS
    ``tokenize.STRING``.

    MEASURED 2026-12-06 on this box's CPython 3.12: ``f"the nonce gives replay
    protection"`` tokenizes as ``FSTRING_START`` + ``FSTRING_MIDDLE`` +
    ``FSTRING_END``, while the identical b-string is one ``STRING``. The pre-fix
    walk matched ``tok.type == tokenize.STRING`` only, so every f-string in the
    policed scope was invisible to the guard -- and this guard's whole subject is
    SHIPPED PROSE, which an f-string carries exactly as well as a docstring.

    Blast radius measured over the policed scope (``pqct/`` plus the 19 tracked
    production modules in ``tools/``): 104 files, 9,889 STRING prose lines read,
    and **836 FSTRING_MIDDLE segments never read at all**. Offences among them
    today: ZERO -- so this widening is COVERAGE, not a repair, which is precisely
    the case where a narrow scope is never noticed. The same distinction
    ``tools/`` itself was added under at 0b7ffbc, and the reason it is worth a
    pin is that the day an f-string does carry the claim, the guard would report
    a clean tree over a file it cannot see.

    ``FSTRING_MIDDLE`` carries the literal text only: the hole between the braces
    is separate tokens, so ``f"{x} replay protection"`` yields the middle
    ``' replay protection'``, which is the part a claim would live in. Only
    FSTRING_MIDDLE is read, never the expression tokens inside the braces, so a
    variable NAMED ``replay_protection`` in a format expression is not prose and
    is not flagged.
    """
    with open(path, 'rb') as fh:
        tokens = list(tokenize.tokenize(fh.readline))
    out = []
    for tok in tokens:
        if tok.type == tokenize.COMMENT:
            out.append((tok.start[0], tok.string))
        elif tok.type == tokenize.STRING:
            for offset, line in enumerate(tok.string.splitlines()):
                out.append((tok.start[0] + offset, line))
        elif tokenize.tok_name[tok.type] == 'FSTRING_MIDDLE':
            for offset, line in enumerate(tok.string.splitlines()):
                out.append((tok.start[0] + offset, line))
    return out


def _is_test_module(path, root):
    """Whether `path` is a test module rather than shipping prose.

    Name-based, and deliberately NOT ``*test*``: ``tools/run_testnet.py`` is a
    production script that runs a testnet, and a substring rule would drop it
    from the census while reporting a clean verdict over a file the rule is
    written for. Only the two unittest conventions and a ``tests`` directory
    component count.
    """
    name = os.path.basename(path)
    if name.startswith('test_') or name.endswith('_test.py'):
        return True
    rel = os.path.relpath(path, root).replace(os.sep, '/')
    return rel.startswith('tests/') or '/tests/' in rel


def _py_under(root):
    """Every ``*.py`` under `root`, sorted absolute paths."""
    out = []
    for dirpath, _dirnames, names in os.walk(root):
        for name in sorted(names):
            if name.endswith('.py'):
                out.append(os.path.join(dirpath, name))
    return sorted(out)


def _census_paths(scope=SCOPE_POLICED):
    """Absolute paths the source census reads under `scope`."""
    paths = _py_under(PKG)
    if scope == SCOPE_PKG_ONLY:
        return sorted(paths)
    paths = paths + [path for path in _py_under(TOOLSDIR)
                     if not _is_test_module(path, TOOLSDIR)]
    return sorted(set(paths))


def _all_tracked_py():
    """Production ``*.py`` git tracks under the two roots, repo-relative.

    None when git cannot answer, so a caller fails loudly instead of comparing
    the census against a set derived from the same walk it is checking.
    """
    try:
        proc = subprocess.run(['git', '-C', ROOT, 'ls-files', '*.py'],
                              capture_output=True, text=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    keep = []
    for rel in (r.strip().replace(chr(92), '/') for r in proc.stdout.splitlines()):
        if not rel:
            continue
        if not (rel.startswith('pqct/') or rel.startswith('tools/')):
            continue
        top = os.path.join(ROOT, rel.split('/')[0])
        if _is_test_module(os.path.join(ROOT, *rel.split('/')), top):
            continue
        keep.append(rel)
    return sorted(keep)


def _census(scope=SCOPE_POLICED):
    """(files, parse_failures, prose_lines, offenders) over `scope`."""
    files = 0
    failed = 0
    read = 0
    offenders = []
    for path in _census_paths(scope):
        files += 1
        try:
            lines = _prose_lines(path)
        except (tokenize.TokenError, SyntaxError, IndentationError):
            failed += 1
            continue
        for lineno, text in lines:
            read += 1
            if not NONCE.search(text):
                continue
            lowered = text.lower()
            if not any(phrase in lowered for phrase in PHRASES):
                continue
            if NEGATION.search(text):
                continue
            rel = os.path.relpath(path, ROOT).replace(os.sep, '/')
            offenders.append((rel, lineno, text.strip()))
    return files, failed, read, offenders


def _is_offence(line):
    """The rule, applied to one line. Shared with the structural controls."""
    if not NONCE.search(line):
        return False
    if not any(phrase in line.lower() for phrase in PHRASES):
        return False
    return not NEGATION.search(line)


class _Scope(unittest.TestCase):
    def test_the_census_actually_reads_the_package(self):
        """A census that walks an empty tree reports the same zero as a clean one."""
        files, failed, read, _ = _census()
        self.assertGreaterEqual(
            files, MIN_FILES,
            'only %d files parsed under pqct/. A refactor that moved the package '
            'would make every assertion below pass by reading nothing.' % files)
        self.assertEqual(failed, 0,
                         '%d files failed to parse, so their prose was never '
                         'read and any clean verdict is partial.' % failed)
        self.assertGreater(read, 1000,
                           'only %d prose lines read, which cannot be the whole '
                           'package.' % read)


class _PositiveControl(unittest.TestCase):
    def test_the_census_sees_the_phrase_it_hunts(self):
        """Without this, an offence count of zero is indistinguishable from a
        scanner that cannot match the phrase at all."""
        hits = 0
        for dirpath, _dirnames, names in os.walk(PKG):
            for name in names:
                if not name.endswith('.py'):
                    continue
                try:
                    lines = _prose_lines(os.path.join(dirpath, name))
                except (tokenize.TokenError, SyntaxError, IndentationError):
                    continue
                for _lineno, text in lines:
                    if any(p in text.lower() for p in PHRASES):
                        hits += 1
        self.assertGreaterEqual(
            hits, 2,
            'the phrase occurs %d times in pqct/ prose, yet the guard depends on '
            'finding it. Either the wording of the prohibition changed and this '
            'file needs updating, or the census is reading nothing.' % hits)


class _Rule(unittest.TestCase):
    def test_no_source_prose_describes_the_nonce_as_replay_protection(self):
        """THE GUARD. Fails on 0b9a668 naming pqct/tx_envelope.py:12."""
        _files, _failed, _read, offenders = _census()
        self.assertEqual(
            offenders, [],
            'pqct/ prose describes the envelope nonce as replay protection, '
            'which docs/ROADMAP.md P1 forbids until the nonce shape is decided '
            '(it is bound into the statement but enforced by nothing):\n%s'
            % '\n'.join('  %s:%d  %s' % o for o in offenders))

    def test_the_rule_flags_the_offence_shape(self):
        """Structural control: the rule is not vacuous by construction."""
        self.assertTrue(_is_offence(
            'nonce        -- per-tx uniqueness (replay protection)'))
        self.assertTrue(_is_offence(
            'The nonce provides anti-replay across the chain.'))

    def test_the_rule_permits_the_correct_statement(self):
        """The negation clause must not push authors toward silence.

        The spec's own correction of this fact names txid tracking, so a guard
        that rejected it would forbid the explanation and leave only the myth.
        """
        self.assertFalse(_is_offence(
            'tracking is not replay protection, because the nonce is unenforced'))
        self.assertFalse(_is_offence(
            'nonce must not be read as replay protection'))
        # ...and a line about a different field is never an offence, so the
        # guard cannot creep from the nonce to every use of the word replay.
        self.assertFalse(_is_offence(
            'txid-only tracking is not replay protection'))


class _SourceScope(unittest.TestCase):
    """The scope is part of the rule, not an implementation detail.

    ``docs/ROADMAP.md`` P1 forbids describing the envelope nonce as replay
    protection -- the rule is about SHIPPED PROSE, and prose ships in ``tools/``
    as much as in ``pqct/``. Until this change the source census walked
    ``pqct/`` only, so 19 tracked production scripts (1,710 prose lines) were
    judged by nothing while the guard returned a clean verdict about the tree.

    This is the same shape the docs census already closed one level out: a
    census narrower than the rule it enforces reports a true number about the
    files it read and says nothing about the ones it skipped. Measured here at
    ``0b7ffbc``: 0 offences in ``tools/``, so this widening is COVERAGE and not
    a repair -- which is exactly the case where a narrow scope is never
    noticed.
    """

    def test_the_census_reads_every_tracked_production_module(self):
        """THE SCOPE GUARD. Fails at 0b7ffbc: 72 files read, 91 tracked."""
        tracked = _all_tracked_py()
        if tracked is None:
            self.fail('git ls-files *.py failed, so the set of production '
                      'modules this census is required to read is unknown and '
                      'a clean verdict cannot be distinguished from a narrow '
                      'one.')
        files, _failed, _read, _offenders = _census()
        self.assertEqual(
            files, len(tracked),
            'the source census read %d modules while git tracks %d under '
            'pqct/ and tools/. The rule is written over every shipping '
            'module, so a file this census does not open is a file the rule '
            'silently does not apply to:\n%s'
            % (files, len(tracked), '\n'.join(
                '  not read: %s' % rel for rel in tracked
                if rel not in {os.path.relpath(p, ROOT).replace(os.sep, '/')
                               for p in _census_paths()})))

    def test_the_widened_scope_adds_the_prose_it_claims_to(self):
        """A widened scope must move the count, or it widened nothing.

        Measured independently of ``_census_paths``: this walks ``tools/`` with
        the same low-level helper the pre-fix census used and counts the prose
        directly, so both numbers exist on either tree and this arm fails by
        VALUE pre-fix (7,746 read against 6,036 + the tools/ total) rather than
        by a missing symbol.
        """
        pkg_prose = 0
        for path in _py_under(PKG):
            try:
                pkg_prose += len(_prose_lines(path))
            except (tokenize.TokenError, SyntaxError, IndentationError):
                pass

        tools_paths = [p for p in _py_under(TOOLSDIR)
                       if not _is_test_module(p, TOOLSDIR)]
        self.assertGreaterEqual(
            len(tools_paths), TOOLS_MIN_FILES,
            'only %d production modules under tools/, so this arm proves '
            'nothing about widening and should be removed rather than kept as '
            'a green tick.' % len(tools_paths))

        tools_prose = 0
        for path in tools_paths:
            try:
                tools_prose += len(_prose_lines(path))
            except (tokenize.TokenError, SyntaxError, IndentationError):
                pass
        self.assertGreaterEqual(
            tools_prose, TOOLS_MIN_PROSE,
            'tools/ holds %d prose lines, below the %d floor, so the widening '
            'would move the count for a reason other than coverage.'
            % (tools_prose, TOOLS_MIN_PROSE))

        _files, _failed, read, _offenders = _census()
        self.assertGreaterEqual(
            read, pkg_prose + tools_prose,
            'the census read %d prose lines but pqct/ alone holds %d and '
            'tools/ holds %d, so %d lines of tracked prose were never judged.'
            % (read, pkg_prose, tools_prose,
               pkg_prose + tools_prose - read))

    def test_the_narrow_scope_reproduces_the_old_reading(self):
        """The pre-fix scope stays reproducible, and it really is narrower.

        ``SCOPE_PKG_ONLY`` exists so the negative control has something to
        narrow back to. If it ever equalled the policed scope, the control
        below would pass on both trees and stop proving anything.
        """
        pkg_only = _census(SCOPE_PKG_ONLY)
        policed = _census()
        self.assertEqual(
            pkg_only[0], len(_py_under(PKG)),
            'the pkg-only scope read %d files but pqct/ holds %d, so it is not '
            'the scope that shipped.' % (pkg_only[0], len(_py_under(PKG))))
        self.assertLess(
            pkg_only[0], policed[0],
            'the pkg-only scope (%d files) is not narrower than the policed '
            'scope (%d files), so the widening moved nothing and the control '
            'below is vacuous.' % (pkg_only[0], policed[0]))

    def test_a_wider_scope_still_reports_no_offence(self):
        """The widening must not turn a clean tree red for the wrong reason.

        If the scope change pulled in a vendored script or generated output
        that merely mentions the phrase, the guard would go red on prose nobody
        wrote as a claim -- and the fix would be reverted instead of read.
        """
        _files, _failed, _read, offenders = _census()
        self.assertEqual(offenders, [],
                         'widening the scope found offences, which must be '
                         'read before this lands:\n%s'
                         % '\n'.join('  %s:%d %s' % o for o in offenders))

    def test_run_testnet_is_production_prose_not_a_test_module(self):
        """The test-module rule may not swallow a production script.

        ``tools/run_testnet.py`` runs a testnet; it is not a test. A substring
        rule (``'test' in name``) would exclude it from the census while
        reporting a clean verdict over a file the rule is written for. This
        pins the name-based convention against that shortcut.
        """
        path = os.path.join(TOOLSDIR, 'run_testnet.py')
        self.assertTrue(os.path.exists(path),
                        'tools/run_testnet.py is gone, so this control can no '
                        'longer show that a substring rule would be wrong.')
        self.assertFalse(
            _is_test_module(path, TOOLSDIR),
            'tools/run_testnet.py is now classified a test module, so a '
            'production script the rule governs is outside the census.')
        # ...and a real test module is still a test module, so the rule is not
        # simply "never exclude anything".
        tests_dir = os.path.join(ROOT, 'tests')
        sample = os.path.join(tests_dir, 'test_binding_spec.py')
        self.assertTrue(os.path.exists(sample), 'tests/test_binding_spec.py '
                        'is gone, so this arm cannot show the rule excludes '
                        'anything at all.')
        self.assertTrue(_is_test_module(sample, ROOT))


class _SourceScopeControls(unittest.TestCase):
    """Mutation battery, because this change repaired NOTHING.

    ``tools/`` holds 0 offences today, so unlike the ``tx_envelope.py:12`` and
    ``docs/DESIGN.md`` fixes there is no pre-fix tree that fails: the widening
    adds coverage, and coverage that nobody can falsify is indistinguishable
    from a widened ``if`` that does nothing. The repo's idiom for exactly this
    case (``tests/test_amount_bound_site_count.py``) is to mutate the new code
    and require every mutant to be caught BY VALUE, so each arm below breaks
    one part of the widening and asserts the number moves.
    """

    def _patched(self, attr, value, fn):
        """Run `fn` with one module global replaced."""
        module = sys.modules[__name__]
        original = getattr(module, attr)
        setattr(module, attr, value)
        try:
            return fn()
        finally:
            setattr(module, attr, original)

    def test_mutant_empty_tools_tree_is_caught_by_value(self):
        """Mutant 1: point TOOLSDIR at an empty directory.

        This is the shape the whole defect had before the change -- a walk over
        one root reporting a clean verdict about the tree. The policed file
        count must collapse to the pkg-only count, which the scope guard
        rejects.
        """
        import shutil
        import tempfile
        empty = tempfile.mkdtemp(prefix='chitin-empty-tools-')
        self.addCleanup(shutil.rmtree, empty, ignore_errors=True)
        policed = self._patched('TOOLSDIR', empty, lambda: _census())
        pkg_only = _census(SCOPE_PKG_ONLY)
        self.assertEqual(
            policed[0], pkg_only[0],
            'an empty tools/ tree read %d files while pkg-only read %d, so '
            'the widening is reading something this control did not remove.'
            % (policed[0], pkg_only[0]))
        self.assertLess(
            policed[0], _census()[0],
            'the mutant did not move the count (%d vs %d), so the control is '
            'vacuous and the widening is not load-bearing.'
            % (policed[0], _census()[0]))

    def test_mutant_offence_in_tools_is_seen_by_policed_scopes_only(self):
        """Mutant 2: plant a real offence in a tools/ script.

        The sharpest arm. It proves the widened scope can SEE an offence the
        pre-fix scope could not, so the clean verdict in ``tools/`` is a reading
        and not a blind spot -- the exact distinction this repo's defect class
        keeps collapsing.
        """
        import shutil
        import tempfile
        staging = tempfile.mkdtemp(prefix='chitin-offence-tools-')
        self.addCleanup(shutil.rmtree, staging, ignore_errors=True)
        planted = os.path.join(staging, 'not_a_test_script.py')
        with open(planted, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('# nonce -- per-tx uniqueness (replay protection)\n'
                     'VALUE = 1\n')

        policed = self._patched('TOOLSDIR', staging, lambda: _census())
        pkg_only = _census(SCOPE_PKG_ONLY)

        self.assertEqual(
            pkg_only[3], [],
            'the pkg-only scope reported offences, so this arm cannot show '
            'that a tools/ offence is invisible to it:\n%s'
            % '\n'.join('  %s:%d %s' % o for o in pkg_only[3]))
        rel_expected = os.path.relpath(planted, ROOT).replace(os.sep, '/')
        seen = [o for o in policed[3] if o[0] == rel_expected]
        self.assertEqual(
            len(seen), 1,
            'the widened scope did not report the planted offence at %s, so '
            'the clean tools/ verdict may be a walk that finds nothing. '
            'Offenders seen: %r' % (rel_expected, policed[3]))

    def test_mutant_substring_test_rule_drops_a_production_script(self):
        """Mutant 3: classify test modules by substring instead of by name.

        ``tools/run_testnet.py`` is production prose. A ``'test' in name`` rule
        excludes it, shrinking the census while still printing a clean verdict
        -- so the exclusion rule is as load-bearing as the walk itself.
        """
        real = _is_test_module(os.path.join(TOOLSDIR, 'run_testnet.py'),
                               TOOLSDIR)
        self.assertFalse(real, 'precondition: run_testnet.py is production')

        def substring_rule(path, root):
            return 'test' in os.path.basename(path).lower()

        mutant_excludes = substring_rule(
            os.path.join(TOOLSDIR, 'run_testnet.py'), TOOLSDIR)
        self.assertTrue(
            mutant_excludes,
            'the mutant rule did not exclude run_testnet.py, so this control '
            'cannot demonstrate the damage it causes.')
        self.assertNotEqual(
            real, mutant_excludes,
            'the real rule and the substring rule agree on run_testnet.py, so '
            'the name-based rule is not doing the work claimed for it.')

    def test_the_unmutated_tree_is_clean_in_both_scopes(self):
        """Counter-arm: the mutants above must be the only thing that goes red.

        A battery where everything fails proves only that something is broken.
        Both scopes must report 0 offences on the real tree.
        """
        pkg_only = _census(SCOPE_PKG_ONLY)
        policed = _census()
        self.assertEqual(pkg_only[3], [])
        self.assertEqual(policed[3], [])
        self.assertGreater(policed[0], pkg_only[0],
                           'the two scopes read the same number of files, so '
                           'no mutant above can distinguish them.')


class _GuardClassBoundary(unittest.TestCase):
    def test_the_guard_docstring_states_the_boundary(self):
        """ReplayGuard may not drop the concession and keep the claim.

        ``BINDING_SPEC.md`` §2 calls its argument unsound as phrased: binding a
        nonce prevents relabelling a proof, not two transactions sharing a
        value. The class is real, so it is not silenced here -- but a future
        edit must not delete the correction and leave only the reassurance.
        """
        with open(os.path.join(PKG, 'tx_envelope.py'), encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn('not replay protection', text,
                      'ReplayGuard lost the sentence distinguishing what binding '
                      'the nonce does from replay protection. Restore the '
                      'concession or remove the claim it qualifies.')
        self.assertIn('cannot carry a different valid proof', text,
                      'the docstring no longer states the narrow thing binding '
                      'does achieve -- that a duplicate pair cannot carry a '
                      'different valid proof. Without it the class reads as a '
                      'replay guard with nothing qualifying it.')


# ---------------------------------------------------------------------------
# The same rule, in docs/
#
# The census above reads only ``pqct/``, on the stated ground that the docs are
# where the rule is written down. That is true of the two files that write it,
# ``docs/ROADMAP.md`` P1 and ``docs/BINDING_SPEC.md`` 2, and false of the other
# sixty. ``docs/DESIGN.md`` is the document a reader starts from, and its
# "Separation of roles" list carried the forbidden claim as a one-line bullet:
#
#     - Ledger state and nonce checks prevent replay and enforce ordering.
#
# So for as long as this guard has been green, the tree shipped a design
# document telling a reader the nonce checks prevent replay, while the nonce is
# bound into the statement and enforced by nothing. A rule policed only against
# the prose that cites it cannot see the prose that contradicts it.
#
# The judgement here is per SENTENCE, not per line, for two measured reasons.
# Markdown wraps, so a negation and the claim it governs land on different
# physical lines. And the prohibition is written with a plural quantifier --
# "nothing may describe the envelope nonce as replay protection" -- which a
# negation list holding only ``\bno\b`` does not match, so a faithful port of
# the per-line rule would report the rule itself as an offender.
# ---------------------------------------------------------------------------

#: Scope names for the docs census.
#:
#: ``policed`` is the whole set this rule is written over: every ``docs/*.md``
#: plus every markdown file git tracks elsewhere in the tree. ``docs-only`` is
#: the PRE-FIX scope, kept as a parameter rather than deleted, because that is
#: how the negative control reproduces the defect -- it narrows the scope back
#: to what shipped and measures what the guard then cannot see. Deleting the
#: old scope would leave the control with nothing to fail against.
SCOPE_POLICED = 'policed'
SCOPE_DOCS_ONLY = 'docs-only'

DOCS = os.environ.get('CHITIN_DOCS_DIR') or os.path.join(ROOT, 'docs')

#: A paragraph is what a negation can govern; a sentence is what a claim lives
#: in. Splitting on sentence-enders keeps "the rule, stated: X. Y is false"
#: from inheriting the negation across the boundary.
SENTENCE = re.compile(r'(?<=[.;])\s+')

#: Wider than NEGATION on purpose: the rule's own wording uses "nothing".
DOC_NEGATION = re.compile(
    r"\b(not|never|cannot|no|nothing|none|nobody|nor|without|isn't|doesn't|"
    r"wouldn't)\b", re.I)

#: Measured at 680431f: 62 markdown files, 1,254 paragraphs, 3,905 sentences.
#: Floors, not equalities -- adding docs is normal and must not read as
#: breakage.
MIN_DOCS = 50
MIN_DOC_PARAGRAPHS = 500


def _doc_is_offence(sentence):
    """The rule, applied to one sentence of markdown."""
    if not NONCE.search(sentence):
        return False
    if not any(phrase in sentence.lower() for phrase in PHRASES):
        return False
    return not DOC_NEGATION.search(sentence)


def _doc_blocks(path):
    """(lineno, joined-paragraph) for `path`, blank line separated."""
    block, start = [], 0
    with open(path, encoding='utf-8', errors='replace') as fh:
        for lineno, line in enumerate(fh, 1):
            if line.strip():
                if not block:
                    start = lineno
                block.append(line.rstrip('\r\n'))
            elif block:
                yield start, ' '.join(block)
                block = []
    if block:
        yield start, ' '.join(block)


def _doc_rel(path):
    """Repo-relative, forward-slashed -- the form every offender row reports."""
    return os.path.relpath(path, ROOT).replace(os.sep, '/')


def _docs_only_paths():
    """``docs/*.md``, top level -- the scope that shipped.

    ``os.listdir`` rather than a walk, so a markdown file in ``docs/``
    subdirectory would also be missed. There is none today; this comment is the
    boundary, not an oversight.
    """
    return [os.path.join(DOCS, name) for name in sorted(os.listdir(DOCS))
            if name.endswith('.md')]


def missing_tracked_docs():
    """Tracked ``docs/*.md`` the census will not read, repo-relative.

    THE POPULATION, NOT ITS SIZE. `MIN_DOCS` is a floor, and a floor answers
    "did the tree shrink a lot?" rather than "is this the set the rule is
    written over?". MEASURED 2026-12-03 at e8ea0ca: 65 tracked documents, a
    floor of 50, so fifteen could leave the population -- including
    `docs/DESIGN.md`, the document a reader starts from and the file this
    module's own docstring names as the pre-fix offender at line 52 -- with
    every shipped arm still green and the census still reporting a clean
    verdict. Tightening the floor would not have fixed it either: a swap
    (delete one, add one) leaves the count unchanged.

    Returns [] when git cannot answer, because an unanswerable git is not a
    missing file; the caller's own census floor still applies in that case.
    """
    everything = _all_tracked_markdown()
    if everything is None:
        return []
    read = {os.path.relpath(path, ROOT).replace(os.sep, '/')
            for path in _docs_only_paths()}
    return sorted(rel for rel in everything
                  if rel.startswith('docs/') and rel not in read)


def _tracked_markdown_outside_docs():
    """Tracked markdown the ``docs/`` walk cannot reach, or None if git failed.

    Tracked-ness is the whole point: a markdown file under gitignored
    ``.scratch/`` can carry a replay-protection claim, and it is not tracked,
    so a plain tree walk would report an offence in a file no reader of this
    repository receives. The rule is about shipped prose, so the set is git's,
    not the filesystem's.
    """
    everything = _all_tracked_markdown()
    if everything is None:
        return None
    return sorted(os.path.join(ROOT, *rel.split('/'))
                  for rel in everything if not rel.startswith('docs/'))


def _all_tracked_markdown():
    """Every tracked ``*.md``, repo-relative. None when git cannot answer."""
    try:
        proc = subprocess.run(['git', '-C', ROOT, 'ls-files', '*.md'],
                              capture_output=True, text=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return sorted(rel.strip().replace('\\', '/') for rel in
                  proc.stdout.splitlines() if rel.strip())


def _doc_paths(scope=SCOPE_POLICED):
    """Absolute paths the docs census reads under `scope`."""
    if scope == SCOPE_DOCS_ONLY:
        return _docs_only_paths()
    extra = _tracked_markdown_outside_docs()
    if extra is None:
        raise RuntimeError(
            'git ls-files could not enumerate the tracked markdown, so the '
            'set of files this census is required to read is unknown. Failing '
            'rather than skipping: a census that quietly reads less of the '
            'tree than the rule is written over is the defect this scope was '
            'widened to close.')
    return sorted(set(_docs_only_paths()) | set(extra))


def _doc_census(scope=SCOPE_POLICED):
    """(files, paragraphs, sentences, offenders) over `scope`."""
    files = 0
    paras = 0
    sents = 0
    offenders = []
    for path in _doc_paths(scope):
        files += 1
        for lineno, text in _doc_blocks(path):
            paras += 1
            for sentence in SENTENCE.split(text):
                sents += 1
                if not _doc_is_offence(sentence):
                    continue
                offenders.append((
                    _doc_rel(path),
                    lineno, ' '.join(sentence.split())))
    return files, paras, sents, offenders


class _DocScope(unittest.TestCase):
    def test_the_docs_census_reads_the_docs(self):
        """A census over a missing docs/ reports the same zero as a clean one."""
        files, paras, sents, _ = _doc_census()
        self.assertGreaterEqual(
            files, MIN_DOCS,
            'only %d markdown files read under docs/. A move or rename would '
            'make the guard below pass by reading nothing.' % files)
        self.assertGreaterEqual(
            paras, MIN_DOC_PARAGRAPHS,
            'only %d paragraphs read, which cannot be the whole docs/ tree.'
            % paras)
        self.assertGreater(
            sents, paras,
            '%d sentences from %d paragraphs means the splitter did nothing '
            'and every paragraph is being judged as one unbroken claim.'
            % (sents, paras))

    def test_no_tracked_document_falls_outside_the_census(self):
        """THE POPULATION ARM. Floors cannot catch a document leaving the set.

        MEASURED at e8ea0ca: 65 tracked docs against MIN_DOCS 50, so removing
        fifteen (or `docs/DESIGN.md` alone) left `files >= 50` and
        `paras >= 500` both true and the offence count at zero -- a clean
        verdict about a smaller tree than the rule is written over.
        """
        missing = missing_tracked_docs()
        self.assertEqual(
            missing, [],
            '%d tracked document(s) are not read by this census, so its verdict '
            'is about a smaller tree than the rule covers: %r'
            % (len(missing), missing))


class _DocPositiveControl(unittest.TestCase):
    def test_the_docs_census_can_see_the_phrase(self):
        """Without this, a clean docs verdict is indistinguishable from a
        scanner that cannot match the phrase at all."""
        hits = 0
        for name in sorted(os.listdir(DOCS)):
            if not name.endswith('.md'):
                continue
            with open(os.path.join(DOCS, name), encoding='utf-8',
                      errors='replace') as fh:
                for line in fh:
                    if any(phrase in line.lower() for phrase in PHRASES):
                        hits += 1
        self.assertGreaterEqual(
            hits, 3,
            'the phrase occurs %d times in docs/, yet the guard depends on '
            'finding it. Either the wording of the prohibition changed and '
            'this file needs updating, or the census is reading nothing.'
            % hits)


class _DocRule(unittest.TestCase):
    def test_no_doc_describes_the_nonce_as_replay_protection(self):
        """THE GUARD. Fails on 680431f naming docs/DESIGN.md:52."""
        _files, _paras, _sents, offenders = _doc_census()
        self.assertEqual(
            offenders, [],
            'a doc describes the envelope nonce as replay protection, which '
            'docs/ROADMAP.md P1 and docs/BINDING_SPEC.md 2 both forbid until '
            'the nonce shape is decided (it is bound into the statement and '
            'enforced by nothing):\n%s'
            % '\n'.join('  %s:%d  %s' % o for o in offenders))

    def test_the_doc_rule_flags_the_offence_shape(self):
        """Structural control: the rule is not vacuous by construction."""
        self.assertTrue(_doc_is_offence(
            'Ledger state and nonce checks prevent replay and enforce '
            'ordering.'))
        self.assertTrue(_doc_is_offence(
            'The nonce provides anti-replay across the chain.'))

    def test_the_doc_rule_permits_the_prohibition_itself(self):
        """The rule is written with "nothing may describe...".

        A negation list holding only ``\bno\b`` would make this census flag
        the sentence that states the rule, which is how a guard becomes its own
        offender and gets deleted by the next author.
        """
        self.assertFalse(_doc_is_offence(
            'Until decided, nothing may describe the envelope nonce as replay '
            'protection.'))
        self.assertFalse(_doc_is_offence(
            'the envelope nonce is bound into the statement but is not replay '
            'protection'))

    def test_the_doc_rule_permits_claims_about_other_fields(self):
        """The census may not creep from the nonce to every use of replay."""
        self.assertFalse(_doc_is_offence(
            'replay and double-spend resistance'))
        self.assertFalse(_doc_is_offence(
            'txid-only tracking is not replay protection'))


class _DocCoverage(unittest.TestCase):
    """The scope is part of the rule, not an implementation detail.

    ``docs/ROADMAP.md`` P1 forbids a description of the envelope nonce as replay
    protection. A census that reads ``docs/`` polices that rule over 62 of the
    65 markdown files git tracks -- and reports a clean verdict, because the
    three it never opened cannot offend. The number it prints is true of the
    files it read; nothing in it says which files those were.

    This is the same shape as the ``docs/DESIGN.md`` hole recorded above, one
    level out: that was a census reading the wrong SCOPE of prose, this is a
    census reading the wrong scope of the TREE. The fix is not a new rule -- the
    sentence rule already flags the offence correctly -- it is widening which
    files it runs over, and then stating the count so a future narrowing is
    visible instead of silent.
    """

    def test_the_census_reads_every_tracked_markdown_file(self):
        """THE SCOPE GUARD. Fails on 99732f6: 62 files read, 65 tracked."""
        tracked = _all_tracked_markdown()
        if tracked is None:
            self.fail('git ls-files *.md failed, so the set of markdown files '
                      'this census is required to read is unknown and a clean '
                      'verdict cannot be distinguished from a narrow one.')
        files, _paras, _sents, _offenders = _doc_census()
        self.assertEqual(
            files, len(tracked),
            'the docs census read %d markdown files while git tracks %d. The '
            'rule is written over every document in the tree, so a file this '
            'census does not open is a file the rule silently does not apply '
            'to:\n%s'
            % (files, len(tracked), '\n'.join(
                '  not read: %s' % rel for rel in tracked
                if rel not in {_doc_rel(p) for p in _doc_paths()})))
        # Only reached once the count above agrees, so a pre-fix tree fails on
        # the number rather than on a missing attribute.
        read = {_doc_rel(p) for p in _doc_paths()}
        self.assertEqual(
            sorted(rel for rel in tracked if rel not in read), [],
            'tracked markdown is outside the census scope.')

    def test_the_widened_scope_adds_the_sentences_it_claims_to(self):
        """A widened scope must move the count, or it widened nothing.

        Measured independently of ``_doc_paths``: this walks ``docs/`` with the
        pre-existing helpers and reads each uncovered file directly, so both
        numbers exist on either tree and the arm fails by VALUE pre-fix (2883
        sentences read against 2987 present) rather than by a missing symbol.
        """
        docs_only_sents = 0
        for name in sorted(os.listdir(DOCS)):
            if not name.endswith('.md'):
                continue
            for _lineno, text in _doc_blocks(os.path.join(DOCS, name)):
                docs_only_sents += len(SENTENCE.split(text))

        tracked = _all_tracked_markdown()
        self.assertIsNotNone(tracked, 'git ls-files *.md failed')
        uncovered_sents = 0
        for rel in tracked:
            if rel.startswith('docs/'):
                continue
            path = os.path.join(ROOT, *rel.split('/'))
            for _lineno, text in _doc_blocks(path):
                uncovered_sents += len(SENTENCE.split(text))
        self.assertGreater(
            uncovered_sents, 0,
            'every tracked markdown file lives under docs/, so this arm proves '
            'nothing about widening and should be removed rather than kept as '
            'a green tick.')

        _files, _paras, sents, _offenders = _doc_census()
        self.assertGreaterEqual(
            sents, docs_only_sents + uncovered_sents,
            'the census read %d sentences but docs/ alone holds %d and the '
            'uncovered files hold %d, so %d sentences of tracked prose were '
            'never judged.'
            % (sents, docs_only_sents, uncovered_sents,
               docs_only_sents + uncovered_sents - sents))


class _DocCoverageControls(unittest.TestCase):
    """Controls: the widening must not disturb the verdict it exists to give."""

    def test_a_wider_scope_still_reports_no_offence(self):
        """The widening must not turn a clean tree red for the wrong reason.

        The uncovered three are real documents; if the scope change pulled in
        non-markdown, build output or a vendored license that merely mentions
        the phrase, the guard would go red on prose nobody wrote as a claim.
        """
        _files, _paras, _sents, offenders = _doc_census()
        self.assertEqual(offenders, [],
                         'widening the scope found offences, which must be '
                         'read before this fix lands:\n%s'
                         % '\n'.join('  %s:%d %s' % o for o in offenders))

    def test_untracked_markdown_is_excluded_by_tracked_ness(self):
        """Exclusion must be git's answer, not the filesystem's.

        A markdown file under gitignored ``.scratch/`` carrying a
        replay-protection claim is not tracked, so no reader of this repository
        receives it, and policing it would make the guard red over a file the
        rule does not govern. This control writes that file itself and removes
        it afterwards, so it does not depend on an untracked file that exists
        only in the author's checkout; it proves the sentence really is an
        offence, that git ignores and does not track the file, and that the
        census leaves it unread.
        """
        rel = '.scratch/nonce-census-untracked-probe.md'
        path = os.path.join(ROOT, *rel.split('/'))
        sentence = ('The envelope nonce provides replay protection for every '
                    'transaction.')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('# untracked probe\n\n%s\n' % sentence)
        try:
            self.assertTrue(
                _doc_is_offence(sentence),
                'the probe sentence is not an offence, so excluding the file '
                'would show nothing')
            proc = subprocess.run(
                ['git', '-C', ROOT, 'check-ignore', '-q', rel])
            self.assertEqual(
                proc.returncode, 0,
                '%s is no longer gitignored, so it would reach a reader' % rel)
            tracked = _all_tracked_markdown()
            self.assertIsNotNone(tracked, 'git ls-files *.md failed')
            self.assertNotIn(
                rel, tracked,
                '%s is now tracked, so it is real shipped prose and the census '
                'MUST read it. Remove this exclusion argument.' % rel)
            proc = subprocess.run(
                ['git', '-C', ROOT, 'ls-files', '--error-unmatch', rel],
                capture_output=True, text=True)
            self.assertNotEqual(
                proc.returncode, 0,
                '%s is tracked even though it is not in git ls-files *.md' % rel)
            read = {_doc_rel(p) for p in _doc_paths()}
            self.assertNotIn(
                rel, read,
                'the census read untracked %s; the scope is the filesystem, '
                'not the tracked set' % rel)
            _files, _paras, _sents, offenders = _doc_census()
            self.assertNotIn(
                rel, {row[0] for row in offenders},
                'the untracked file produced an offence, so the census is '
                'policing prose no reader receives')
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
            try:
                os.rmdir(os.path.dirname(path))
            except OSError:
                pass


def _fstring_shape():
    """Which way THIS interpreter tokenizes an f-string: 'split' or 'whole'.

    MEASURED on this box. CPython 3.12 emits FSTRING_START / FSTRING_MIDDLE /
    FSTRING_END and no STRING for ``f"..."``, so a walk matching STRING alone
    reads ZERO of its prose -- the defect this file pins. CPython 3.11 emits ONE
    ``STRING`` token for the whole f-string, so the pre-fix walk already read it
    and the defect cannot arise there at all.

    Returned as a WORD rather than a boolean so every arm below has to say which
    world it is asserting in, and a third shape raises instead of being silently
    treated as one of the two.
    """
    import io
    names = [tokenize.tok_name[t.type]
             for t in tokenize.tokenize(
                 io.BytesIO(b'y = f"x{z}"\n').readline)]
    if 'FSTRING_MIDDLE' in names and 'STRING' not in names:
        return 'split'
    if 'STRING' in names and 'FSTRING_MIDDLE' not in names:
        return 'whole'
    raise AssertionError(
        'this interpreter tokenized an f-string as neither the 3.12 shape '
        '(FSTRING_MIDDLE, no STRING) nor the 3.11 shape (STRING, no '
        'FSTRING_MIDDLE), so every arm below is reading the wrong tokens: %r'
        % (names,))


class _FStringScope(unittest.TestCase):
    """The census must read f-strings, because on 3.12 they are not STRING.

    MEASURED 2026-12-06 on this box's CPython 3.12: an f-string tokenizes as
    FSTRING_START / FSTRING_MIDDLE / FSTRING_END, so a walk matching
    ``tokenize.STRING`` only reads ZERO of its prose. Over the policed scope that
    was 836 FSTRING_MIDDLE segments never judged while 9,889 STRING lines were.
    """

    def test_the_interpreter_really_splits_an_f_string(self):
        """Premise, asserted BY VALUE in whichever world the interpreter is in.

        This arm used to assert the 3.12 shape unconditionally, so on the 3.11
        floor the repo claims in ``requires-python`` it failed on a premise that
        is correctly False there. A premise that only holds on one supported
        interpreter is not a premise, it is an assumption about the runner.
        """
        import io

        def names(src):
            return [tokenize.tok_name[t.type]
                    for t in tokenize.tokenize(io.BytesIO(src).readline)]

        f_names = names(b'y = f"the nonce gives replay protection"\n')
        s_names = names(b'y = "the nonce gives replay protection"\n')
        shape = _fstring_shape()

        if shape == 'split':
            self.assertIn('FSTRING_MIDDLE', f_names,
                          'a split interpreter tokenized an f-string without a '
                          'FSTRING_MIDDLE, so the widening targets nothing: %r'
                          % (f_names,))
            self.assertNotIn('STRING', f_names,
                             'an f-string now tokenizes WITH a STRING, so the '
                             'old walk would have read it and the defect never '
                             'existed: %r' % (f_names,))
        else:
            self.assertIn('STRING', f_names,
                          'a whole-string interpreter tokenized an f-string '
                          'without a STRING, so the pre-fix walk read nothing '
                          'and the defect WOULD exist here: %r' % (f_names,))
            self.assertNotIn('FSTRING_MIDDLE', f_names,
                             'a whole-string interpreter emitted an '
                             'FSTRING_MIDDLE, contradicting its own shape: %r'
                             % (f_names,))

        self.assertIn('STRING', s_names,
                      'a plain string no longer tokenizes as STRING, so the '
                      'widening reads a token that no longer exists: %r'
                      % (s_names,))
        self.assertEqual(
            shape == 'split', hasattr(tokenize, 'FSTRING_MIDDLE'),
            'the shape this file measured disagrees with the interpreter\'s '
            'own token constants: shape=%r hasattr=%r'
            % (shape, hasattr(tokenize, 'FSTRING_MIDDLE')))

    def test_a_plain_string_still_reads(self):
        """The other direction: the widening must not have replaced the old walk."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'm.py')
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write('x = "the nonce gives replay protection"\n')
            lines = [text for _n, text in _prose_lines(path)]
        self.assertTrue(any('replay protection' in t for t in lines),
                        'the census no longer reads a plain string literal: %r'
                        % (lines,))

    def test_an_f_string_now_reaches_the_census(self):
        """THE GUARD. Fails by value pre-fix: zero lines, no phrase."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'm.py')
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write('x = 1\n'
                         'y = f"the nonce gives replay protection on {x}"\n')
            lines = [text for _n, text in _prose_lines(path)]
        self.assertTrue(any('replay protection' in t for t in lines),
                        'an f-string carrying the phrase was never read, so the ' 'guard cannot see the claim it forbids: %r' % (lines,))

    def test_an_offending_f_string_is_flagged_end_to_end(self):
        """The phrase, the rule and the file walk, together in one arm."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'm.py')
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write('x = 1\n'
                         'y = f"nonce gives replay protection for {x}"\n')
            offenders = [(n, t) for n, t in _prose_lines(path) if _is_offence(t)]
        self.assertEqual(len(offenders), 1,
                         'the rule did not flag the f-string offence: %r'
                         % (offenders,))

    def test_a_negated_f_string_is_still_permitted(self):
        """The negation clause must survive the widening unchanged."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'm.py')
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write('x = 1\n'
                         'y = f"nonce is not replay protection, {x}"\n')
            flagged = [t for _n, t in _prose_lines(path) if _is_offence(t)]
        self.assertEqual(flagged, [],
                         'the widening pushed the correct statement toward ' 'silence: %r' % (flagged,))

    def test_a_variable_named_replay_protection_inside_braces_is_not_prose(self):
        """Only FSTRING_MIDDLE is read, never the expression tokens.

        A field named ``replay_protection`` in a format expression is CODE, and
        flagging it would creep the rule from prose to identifiers.
        """
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'm.py')
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write('replay_protection = 1\n'
                         'y = f"{replay_protection}"\n')
            flagged = [t for _n, t in _prose_lines(path) if _is_offence(t)]
        self.assertEqual(flagged, [],
                         'an identifier inside a format expression was read as ' 'prose: %r' % (flagged,))

    def test_the_policed_scope_really_holds_f_string_prose(self):
        """A zero here is the INTERPRETER or the TREE -- this arm says which.

        This repo's standing defect is a 0 rendered as data. Under 100
        FSTRING_MIDDLE segments on a split interpreter means the policed tree
        holds almost no f-strings, so the widening covers nothing and is a green
        tick over air. On a whole-string interpreter the 0 is the token not
        existing, which ``hasattr`` proves by value, and the widening is inert
        rather than useless -- a different fact with a different remedy.
        """
        segments = 0
        for path in _census_paths():
            try:
                with open(path, 'rb') as fh:
                    toks = list(tokenize.tokenize(fh.readline))
            except (tokenize.TokenError, SyntaxError, IndentationError, OSError):
                continue
            segments += sum(1 for t in toks
                            if tokenize.tok_name[t.type] == 'FSTRING_MIDDLE')

        if _fstring_shape() == 'split':
            self.assertGreaterEqual(
                segments, 100,
                'the policed scope holds only %d FSTRING_MIDDLE segments, so '
                'this widening adds coverage of nothing and should be removed '
                'rather than kept as a green tick.' % segments)
        else:
            self.assertFalse(
                hasattr(tokenize, 'FSTRING_MIDDLE'),
                'a whole-string interpreter HAS FSTRING_MIDDLE, so the zero '
                'counted here is a real absence and not an inert branch')
            self.assertEqual(
                segments, 0,
                'a whole-string interpreter counted %d FSTRING_MIDDLE tokens, '
                'so its shape is not what _fstring_shape() reported'
                % segments)

    # ------------------------------------------------------------------
    # NEGATIVE CONTROL -- the pre-fix walk, by value
    # ------------------------------------------------------------------

    def test_control_the_pre_fix_walk_reads_zero_f_string_prose(self):
        """The pre-fix rule, reproduced EXACTLY, and what it does HERE.

        On a split interpreter it must MISS the phrase -- that IS the defect.
        On a whole-string interpreter it must READ it, because the f-string
        arrives as one STRING; that is asserted positively, so the floor does
        not get a skip in place of a control. The extra equality on the whole
        branch is the load-bearing one: the widening must change NOTHING there,
        which is what makes "inert on 3.11" a measurement rather than a claim.
        """
        def pre_fix_prose_lines(path):
            with open(path, 'rb') as fh:
                tokens = list(tokenize.tokenize(fh.readline))
            out = []
            for tok in tokens:
                if tok.type == tokenize.COMMENT:
                    out.append((tok.start[0], tok.string))
                elif tok.type == tokenize.STRING:
                    for offset, line in enumerate(tok.string.splitlines()):
                        out.append((tok.start[0] + offset, line))
            return out

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'm.py')
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write('x = 1\n'
                         'y = f"nonce gives replay protection for {x}"\n')
            old = pre_fix_prose_lines(path)
            new = _prose_lines(path)

        old_hits = [t for _n, t in old if 'replay protection' in t]

        if _fstring_shape() == 'split':
            self.assertEqual(
                old_hits, [],
                'the pre-fix walk now reads the f-string, so the defect is '
                'gone and this control measures nothing')
            self.assertEqual(
                len(old), 0,
                'the pre-fix walk found %d lines in a file whose only prose is '
                'one f-string' % len(old))
            self.assertTrue(
                [t for _n, t in new if 'replay protection' in t],
                'the fixed walk ALSO misses it, so the widening did nothing')
        else:
            self.assertTrue(
                old_hits,
                'a whole-string interpreter should let the PRE-FIX walk read '
                'the f-string, and it did not: %r' % (old_hits,))
            self.assertEqual(
                old, new,
                'on a whole-string interpreter the widened walk must equal the '
                'pre-fix walk exactly; it does not: %r != %r' % (old, new))
if __name__ == '__main__':
    unittest.main()
