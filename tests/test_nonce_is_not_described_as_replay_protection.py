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
``docs/`` tree (the doc rule is about what the code CLAIMS, and the docs are
where the rule is written down, so scanning them here would make the guard its
own subject). A line is an offence when it mentions ``nonce`` AND carries a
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
import tokenize
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, 'pqct')

#: Phrases that attribute replay protection. Case-insensitive.
PHRASES = ('replay protection', 'replay-protection', 'anti-replay',
           'prevents replay', 'prevents a replay', 'replay safety',
           'replay guard')

#: A negation on the same line makes the sentence the CORRECT one.
NEGATION = re.compile(r"\b(not|never|cannot|no|isn't|doesn't|wouldn't|without)\b",
                      re.I)

NONCE = re.compile(r'\bnonce', re.I)

#: Measured at 0b9a668. A floor, not an equality: adding modules is normal and
#: must not turn this red for the wrong reason.
MIN_FILES = 60


def _prose_lines(path):
    """(lineno, text) for every comment and string-literal line in `path`."""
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


def _census():
    """(files, parse_failures, prose_lines, offenders) over pqct/."""
    files = 0
    failed = 0
    read = 0
    offenders = []
    for dirpath, _dirnames, names in os.walk(PKG):
        for name in sorted(names):
            if not name.endswith('.py'):
                continue
            path = os.path.join(dirpath, name)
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


if __name__ == '__main__':
    unittest.main()
