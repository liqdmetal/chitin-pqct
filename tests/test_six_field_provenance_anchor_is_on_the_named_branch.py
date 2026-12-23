"""The six-field binding doc named a measuring tree that is not on its branch.

WHY THIS FILE EXISTS
--------------------
`docs/SIX_FIELD_BINDING.md` opens with a provenance sentence:

    Every claim below was measured at branch `research/rust-vectors`,
    HEAD `49f733b`, on 2026-11-28.

That sentence is the whole warrant for six "bound / not bound" verdicts a reader
is asked to reason from. It is also a claim about the repository, and nobody
executed it: the two pins that read this document
(`tests/test_six_field_binding.py`, `tests/test_six_field_binding_total.py`)
check the TABLE and the statements the code produces. Neither reads the anchor,
and a grep for `49f733b` across `tests/` found no reference at all.

MEASURED 2026-12-07 on DESKTOP-V52NF2O, at HEAD `6bb7a4d`:

    $ git rev-parse --verify -q 49f733b^{commit}
    49f733bb1ad2016d5467522510266132f6708086        # it resolves
    $ git log -1 --format=%ad --date=short 49f733b
    2026-11-24                                       # four days BEFORE the date claimed
    $ git merge-base --is-ancestor 49f733b research/rust-vectors ; echo $?
    1                                                # NOT an ancestor
    $ git for-each-ref --contains 49f733b --format='%(refname)'
    <no output>                                      # no branch, tag or remote holds it

So a reader who does what the sentence says -- check out `research/rust-vectors`
and go to `49f733b` -- arrives on a tree that does not contain it, 148 commits
past the merge base. The named commit descends from a SIDE history: 17 commits of
its own against the branch's 148, sharing only `0bf3b6b`.

This is this repository's standing class one layer out. Every other instance was
a COUNT or a STATE published without being measured; this is a PROVENANCE line,
and its failure mode is worse than a wrong number because a wrong number invites
a re-measure while a wrong anchor invites trust.

WHAT IS PINNED
--------------
  - if the document carries a `measured at branch X, HEAD Y` sentence, Y must be
    an ancestor of X -- a sentence nobody can reproduce is not evidence;
  - that anchor must be reachable from SOME ref, so it is not a sha that only an
    invalidated reflog still holds;
  - the repaired sentence must name the two pins that DO execute the claims, so
    the warrant points at something that runs on every build.

NEGATIVE CONTROL, by value: `PRE_FIX_DOC_BLOB` is the literal blob of this
document before the repair -- never `HEAD~1`, which re-resolves as commits land.
The control parses the old sentence out of that blob and requires the same
predicate to REJECT it, so a predicate that cannot fire is not mistaken for a
clean tree.

NOTHING HERE CLAIMS A CRYPTOGRAPHIC PROPERTY. Whether the six fields are bound is
decided by the cited pins executing the code; this file only refuses to let the
document assert a measuring tree it is not on.
"""
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC = ROOT / 'docs' / 'SIX_FIELD_BINDING.md'

#: The blob of docs/SIX_FIELD_BINDING.md at 6bb7a4d, before this repair.
PRE_FIX_DOC_BLOB = '56b7d141bebfdf740fb6a540780b850521d96b10'

#: The shape the document must no longer carry.
STALE_ANCHOR = re.compile(
    r'measured at branch `(?P<branch>[^`]+)`, HEAD `(?P<sha>[0-9a-f]{7,40})`')

#: The two pins the repaired sentence must name.
EXECUTING_PINS = ('tests/test_six_field_binding.py',
                  'tests/test_six_field_binding_total.py')


def _git(*args):
    """Run git in the repository, returning (rc, stdout) with bytes decoded."""
    proc = subprocess.run(['git', *args], cwd=str(ROOT),
                          capture_output=True, text=True,
                          encoding='utf-8', errors='replace')
    return proc.returncode, proc.stdout


def _blob(sha):
    rc, out = _git('cat-file', 'blob', sha)
    assert rc == 0, (
        'cannot read blob %s (rc=%s); a control that cannot load its subject '
        'measures nothing' % (sha, rc))
    assert out, 'blob %s read as empty' % sha
    return out


def _doc_text():
    assert DOC.is_file(), 'the six-field document is missing at %s' % DOC
    return DOC.read_text(encoding='utf-8')


def _preamble(text):
    """Everything before the first `## ` section heading, whitespace-collapsed.

    A structural boundary rather than a wording one: the document's provenance
    belongs in its preamble by construction, and keying the check to that means
    a reworded paragraph is still judged instead of quietly falling outside the
    window. Measured on this file: the preamble is paragraphs 0-5 and section 1
    begins at `## 1. Summary table`.
    """
    head = text.split('\n## ', 1)[0]
    return ' '.join(head.split())


def _provenance(text):
    """The preamble's provenance paragraph, or None.

    Returns the whole preamble rather than one paragraph: a repair that splits
    the warrant across two paragraphs (what the measured date and what executes
    it) is a truthful warrant, and a selector that insisted on one paragraph
    would refuse it for its shape rather than its content.
    """
    head = text.split('\n## ', 1)[0]
    if 'measured' not in head and 'HEAD' not in head:
        return None
    return _preamble(text)


def anchor_problems(text):
    """Every reason the document's provenance line is not reproducible.

    Returns whole sentences so a failure says what the reader is told, and takes
    the text as an argument so the same predicate can judge the pre-fix blob.
    """
    problems = []
    match = STALE_ANCHOR.search(text)
    if match:
        branch, sha = match.group('branch'), match.group('sha')
        problems.append(
            'the document still claims it was measured at HEAD `%s` of branch '
            '`%s`' % (sha, branch))
        rc, _ = _git('merge-base', '--is-ancestor', sha,
                     'refs/heads/' + branch)
        if rc != 0:
            problems.append(
                '`%s` is not an ancestor of refs/heads/%s (merge-base '
                '--is-ancestor exited %d), so no checkout of that branch '
                'contains the tree the sentence names' % (sha, branch, rc))
        rc_kind, kind = _git('cat-file', '-t', sha)
        if rc_kind == 0 and kind.strip() == 'commit':
            rc, refs = _git('for-each-ref', '--contains', sha,
                            '--format=%(refname)')
            if rc != 0:
                problems.append(
                    '`for-each-ref --contains %s` failed (rc=%d), so reachability '
                    'was not measured' % (sha, rc))
            elif not refs.strip():
                problems.append(
                    'no ref contains `%s`, so the anchor survives only in '
                    'unreferenced history' % sha)
        else:
            # The object is absent (a fresh clone has no unreferenced
            # commits) or is not a commit: no ref can contain it, so it is
            # not reachable evidence.
            why = ('the object is not present in this clone'
                   if rc_kind != 0 else 'the object is not a commit')
            problems.append(
                'no ref contains `%s`: %s, so the anchor survives only in '
                'unreferenced history' % (sha, why))
        return problems

    para = _provenance(text)
    if para is None:
        problems.append(
            'the document carries no provenance paragraph at all, so a reader '
            'cannot tell which tree its six verdicts describe')
        return problems
    for pin in EXECUTING_PINS:
        if pin not in para:
            problems.append(
                'the provenance paragraph names no %s, so nothing states that '
                'the claims are executed on every build' % pin)
    return problems


# --- guards: RED on the pre-fix document ------------------------------------


def test_the_document_does_not_name_a_measuring_tree_it_is_not_on():
    """The measured defect: the claimed anchor is not on the claimed branch."""
    problems = [p for p in anchor_problems(_doc_text())
                if 'still claims' in p or 'not an ancestor' in p
                or 'no ref contains' in p]
    assert not problems, (
        'the six-field document asserts provenance a reader cannot reproduce:\n'
        + '\n'.join('  ' + p for p in problems))


def test_the_provenance_paragraph_names_the_pins_that_execute_the_claims():
    """A warrant must point at something that runs on every build."""
    para = _provenance(_doc_text())
    assert para is not None, (
        'the document carries no provenance paragraph, so its six verdicts '
        'state no measuring tree and no pin')
    missing = [pin for pin in EXECUTING_PINS if pin not in para]
    assert not missing, (
        'the provenance paragraph does not name %s, so nothing tells a reader '
        'the claims are re-checked rather than trusted' % ', '.join(missing))


def test_the_named_pins_exist_on_disk():
    """Naming a pin that is not there would be the same defect one step along."""
    for pin in EXECUTING_PINS:
        path = ROOT / pin
        assert path.is_file(), (
            'the provenance paragraph names %s, which is not a file in this '
            'tree -- the warrant points at nothing' % pin)


# --- controls: the predicate must fire on the pre-fix blob -----------------


def test_control_the_predicate_rejects_the_pinned_pre_fix_sentence():
    """By value, on the blob this repair was measured against."""
    problems = anchor_problems(_blob(PRE_FIX_DOC_BLOB))
    assert problems, (
        'the pre-fix blob produced NO problem, so this predicate cannot see '
        'the defect it was written for and every guard above is vacuous')
    joined = '\n'.join(problems)
    for want in ('still claims', 'not an ancestor', 'no ref contains'):
        assert want in joined, (
            'the control did not fire on %r; it only reported:\n%s'
            % (want, joined))


def test_control_a_reproducible_anchor_is_accepted():
    """The other direction: a true sentence must not be refused.

    Built from a commit that IS on this branch, so the guard cannot pass only
    by rejecting every provenance line it is shown.
    """
    rc, sha = _git('rev-parse', '--short', 'HEAD')
    assert rc == 0, 'cannot resolve HEAD to build the control sentence'
    good = ('Every claim below was measured on branch `research/rust-vectors`, '
            'HEAD `%s`, and is executed by %s and %s on every build.'
            % (sha.strip(), EXECUTING_PINS[0], EXECUTING_PINS[1]))
    assert anchor_problems(good) == [], (
        'a provenance line whose anchor IS on the named branch was refused, '
        'so this guard would fail the repair it asks for: %s'
        % anchor_problems(good))
