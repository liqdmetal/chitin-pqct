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


def _tracked_markdown_outside_docs():
    """Tracked markdown the ``docs/`` walk cannot reach, or None if git failed.

    Tracked-ness is the whole point: ``.scratch/`` holds a markdown file
    carrying ``nonce-replay guard``, and it is gitignored, so a plain tree walk
    would report an offence in a file no reader of this repository receives.
    The rule is about shipped prose, so the set is git's, not the filesystem's.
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

        ``.scratch/`` holds a markdown file carrying ``nonce-replay guard``.
        It is gitignored, so no reader of this repository receives it, and
        policing it would make the guard red over a file the rule does not
        govern. This control proves the file really does carry the phrase -- so
        the exclusion is a decision about what ships, not a blind spot.
        """
        rel = '.scratch/PQCT-ADVANCE-COMPLETION-20261110.md'
        path = os.path.join(ROOT, '.scratch', 'PQCT-ADVANCE-COMPLETION-20261110.md')
        if not os.path.exists(path):
            self.fail('%s is gone, so this control can no longer show that '
                      'untracked prose is excluded deliberately rather than '
                      'missed. Point it at another gitignored markdown file '
                      'that still carries a replay-protection phrase.' % rel)
        tracked = _all_tracked_markdown()
        self.assertIsNotNone(tracked, 'git ls-files *.md failed')
        self.assertNotIn(
            rel, tracked,
            '%s is now tracked, so it is real shipped prose and the census '
            'MUST read it. Remove this exclusion argument.' % rel)
        with open(path, encoding='utf-8', errors='replace') as fh:
            text = fh.read()
        phrases = [s for s in SENTENCE.split(text.replace('\n', ' '))
                   if any(p in s.lower() for p in PHRASES)]
        self.assertNotEqual(
            phrases, [],
            '%s no longer carries a replay-protection phrase, so it no longer '
            'demonstrates that the census excludes a file it COULD have '
            'flagged. A control whose subject went quiet is not a control.'
            % rel)


if __name__ == '__main__':
    unittest.main()
