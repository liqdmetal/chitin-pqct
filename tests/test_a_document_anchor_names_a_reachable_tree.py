"""A document's measuring anchor must name a tree a reader can actually reach.

WHY THIS FILE EXISTS
--------------------
`docs/BINDING_SPEC.md` opened with:

    Every claim below was measured on 2026-11-24 at HEAD `25d96d4`.

and `tests/test_binding_spec.py` repeated it. Both are provenance: the warrant a
reader is asked to accept six "measured rather than asserted" verdicts on. Neither
was executable by anything, and nobody had run them.

MEASURED 2026-12-07 on DESKTOP-V52NF2O, at HEAD `a929878`:

    $ git merge-base --is-ancestor 25d96d4 research/rust-vectors ; echo $?
    1
    $ git for-each-ref --contains 25d96d4 --format='%(refname)'
    <no output>
    $ git clone --no-local --bare . /tmp/cc && git -C /tmp/cc cat-file -e 25d96d4
    fatal: Not a valid object name 25d96d4          # absent from a fresh clone

The commit descends from a side history: merge base `0bf3b6b`, 6 commits on its
side against 149 here. The TREE it names is not lost -- `98b4bfa` on this branch
carries the identical tree `5271280b3c1e6e8ee825a7d9940b0d461fd6fa0c` -- but the
sha is unreachable, so a reader told to check it out arrives nowhere.

THE TRAP THIS FILE EXISTS TO AVOID, in its own subject
-----------------------------------------------------
`git rev-list --all` is NOT the set a clone has. On this box it also walks six
linked-worktree HEADs kept outside the repository, and reported 318 commits and
"found" `25d96d4`; the seven real refs walk 204 and the clone agrees with the
refs. A
census built on `--all` would have cleared every anchor here while a clone could
not materialise one of them. So the reachable set is built from `for-each-ref`
only.

WHAT IS PINNED
--------------
  - every "measured ... at [HEAD] `<sha>`" claim in `docs/`: the sha must be
    reachable from a ref a clone gets, OR the same paragraph must say in words
    that it is not (not on this branch / not an ancestor / absent from a fresh
    clone / withdrawn / no ref contains it);
  - an UNRESOLVABLE sha counts as NOT reachable, so the guard still bites in a
    fresh clone where the object is simply absent -- a predicate that skipped
    unknown shas would go green exactly where the reader is;
  - the population and the outstanding debt are STATED FIGURES, not an absence:
    a new unwithdrawn anchor reddens this, and so does repairing one without
    updating the figure, which is what makes the number load-bearing.

NOTHING HERE CLAIMS A CRYPTOGRAPHIC PROPERTY. Whether the nonce is enforced is
decided by `tests/test_binding_spec.py` executing the node; this file only
refuses to let a document warrant its claims with a tree nobody can reach.
"""
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]

#: The blob of docs/BINDING_SPEC.md before this repair (at `a929878`).
PRE_FIX_DOC_BLOB = '6cb57a95060c5e139627a77fad271027bcc05535'

#: "measured ... at HEAD `<sha>`" / "measured ... at `<sha>`", on JOINED text:
#: this repo soft-wraps at ~78 columns, so a per-line pattern sees a claim only
#: when the wrap happens to fall outside it.
CLAIM = re.compile(
    r'(?i)(?:measured|re-measured)\b[^.;]{0,140}?\b(?:at\s+HEAD\s+|at\s+)'
    r'`?([0-9a-f]{7,40})`?')

#: Other ways a paragraph warrants a figure with a commit. MEASURED 2026-12-12:
#: `CLAIM` alone sees 13 of the 26 backticked shas under docs/, so anchors
#: phrased "CORRECTED 2026-12-13 at `<sha>`", "at the pinned sha `<sha>`" or
#: "in a detached worktree at `<sha>`" were outside the population this file
#: claims to judge. Five of those are unreachable AND unwithdrawn, and one of
#: them is LOAD-BEARING: `tests/test_bench_ram_and_wire_bytes.py` sets
#: `PRE_FIX_REF = '96399aa'` and `git show 96399aa:tools/bench_protocol1.py`
#: exits 128 in a fresh clone, so that control fails there rather than passing
#: -- which is at least honest, but the census that should have named the debt
#: could not see it.
PROVENANCE = re.compile(
    r'(?i)\b(?:corrected|correction|re-?run|re-?ran|verified|pinned\s+sha'
    r'|detached\s+worktree|pre-fix\s+state)\b')

#: A backticked sha in a paragraph that makes a provenance claim. Used only
#: when CLAIM does not already name one, so a paragraph is never counted twice.
BACKTICKED = re.compile(r'`([0-9a-f]{7,40})`')

#: Words by which a paragraph WITHDRAWS its own anchor.
WITHDRAWN = re.compile(
    r'(?i)not\s+on\s+this\s+branch|not\s+an\s+ancestor|absent\s+from\s+a\s+fresh'
    r'|withdrawn|no\s+ref\s+contains|does\s+not\s+contain\s+the\s+object')

#: Stated figures, measured 2026-12-07 at `a929878`.
ANCHORS_JUDGED = 18
UNWITHDRAWN_BASELINE = frozenset((
    # docs/ROADMAP.md -- twelve live anchors, measured and NOT yet withdrawn.
    # The last two became visible only when `PROVENANCE` widened the census
    # beyond the "measured ... at <sha>" phrasing; both were already live debt
    # and neither paragraph withdraws them.
    '8954e16', '930b5ae', '6ee9aa6', 'bcbd16c', '91fab63', '36b68fa',
    'd83a7df', '719aa5d', '1badf06', '5e89f1c',
    '27814f0', '96399aa',
))


def _git(*args, stdin=None):
    proc = subprocess.run(['git', *args], cwd=str(ROOT), capture_output=True,
                          text=True, encoding='utf-8', errors='replace',
                          input=stdin)
    return proc.returncode, proc.stdout


def _blob(sha):
    rc, out = _git('cat-file', 'blob', sha)
    assert rc == 0, (
        'cannot read blob %s (rc=%s); a control that cannot load its subject '
        'measures nothing' % (sha, rc))
    assert out, 'blob %s read as empty' % sha
    return out


def reachable_commits():
    """The commits a fresh clone's refs reach.

    Deliberately `for-each-ref` + `rev-list --stdin` and NOT `rev-list --all`:
    `--all` adds linked-worktree HEADs, which no clone receives.
    """
    rc, out = _git('for-each-ref', '--format=%(refname)')
    assert rc == 0, 'for-each-ref failed (rc=%s), so reachability was not measured' % rc
    refs = [line for line in out.split('\n') if line]
    assert refs, 'this repository reported no refs at all, so the population is empty'
    rc, out = _git('rev-list', '--stdin', stdin='\n'.join(refs))
    assert rc == 0, 'rev-list over %d refs failed (rc=%s)' % (len(refs), rc)
    return {line for line in out.split('\n') if line}, refs


def paragraphs(text):
    """(first_line_no, whitespace-joined) for each blank-line-separated block.

    A block whose every line is indented by four spaces is a MARKDOWN CODE BLOCK,
    and it is skipped: a pre-fix sentence quoted inside a fence is a QUOTATION of
    what was wrong, not a warrant, and treating it as one would make this file's
    own negative control trip this file's own guard. Measured before adding it:
    the document population is identical with and without this exclusion
    (18 judged / 2 withdrawn / 12 outstanding), so the skip costs no coverage.
    """
    cur, start, indented = [], None, True
    for i, line in enumerate(text.replace('\r', '').split('\n'), 1):
        if not line.strip():
            if cur:
                if not indented:
                    yield start, ' '.join(cur)
            cur, start, indented = [], None, True
            continue
        if start is None:
            start = i
        if not line.startswith('    '):
            indented = False
        cur.append(line.strip())
    if cur and not indented:
        yield start, ' '.join(cur)


def anchors(text, reachable):
    """Every measurement anchor in `text`, with whether it stands.

    Returns dicts so a failure can name the file, line, sha and why.
    """
    found = []
    for line_no, joined in paragraphs(text):
        shas = [m.group(1) for m in CLAIM.finditer(joined)]
        basis = 'measured'
        if not shas and PROVENANCE.search(joined):
            # A provenance paragraph that CLAIM cannot parse. Every backticked
            # sha in it is judged, because this repo warrants figures with
            # "CORRECTED ... at <sha>" as often as with "measured ... at <sha>".
            shas = [m.group(1) for m in BACKTICKED.finditer(joined)]
            basis = 'provenance'
        for sha in shas:
            # Type-check the OBJECT, not the commit peel: `rev-parse
            # ^{commit}` fails both for a blob id and for an object this
            # clone simply does not have. A blob or tree is not a measurement
            # anchor and is skipped by TYPE; an object that is absent is
            # judged as NOT reachable so the guard still bites in a fresh
            # clone, which is exactly the tree a reader is in.
            rc_kind, kind = _git('cat-file', '-t', sha)
            if rc_kind == 0 and kind.strip() != 'commit':
                continue
            full = ''
            if rc_kind == 0:
                rc, full = _git('rev-parse', '--verify', '-q',
                                sha + '^{commit}')
                if rc != 0:
                    continue
            ok = full.strip() in reachable
            found.append({
                'sha': sha,
                'line': line_no,
                'reachable': ok,
                'withdrawn': bool(WITHDRAWN.search(joined)),
                'basis': basis,
                'text': joined[:200],
            })
    return found


def unwithdrawn(text, reachable):
    """The anchors that are neither reachable nor withdrawn -- live debt."""
    return [a for a in anchors(text, reachable) if not a['reachable'] and not a['withdrawn']]


def doc_files():
    docs = sorted((ROOT / 'docs').glob('*.md'))
    assert docs, 'no markdown documents under docs/, so nothing was judged'
    return docs


def all_anchors():
    reachable, _ = reachable_commits()
    out = []
    for doc in doc_files():
        text = doc.read_text(encoding='utf-8')
        for a in anchors(text, reachable):
            a['doc'] = doc.name
            out.append(a)
    return out


# --- guards ----------------------------------------------------------------


def test_the_binding_spec_anchor_is_no_longer_outstanding():
    """The measured defect, scoped to the document this commit repaired."""
    reachable, refs = reachable_commits()
    text = (ROOT / 'docs' / 'BINDING_SPEC.md').read_text(encoding='utf-8')
    offenders = unwithdrawn(text, reachable)
    assert not offenders, (
        'BINDING_SPEC.md stands %d provenance anchor(s) that no ref reaches '
        '(%d refs walked) and that the document does not withdraw:'
        + chr(10) + '  %s'
        % (len(offenders), len(refs),
           (chr(10) + '  ').join('line %d: `%s`' % (a['line'], a['sha'])
                                for a in offenders)))


def test_every_outstanding_anchor_is_one_the_tree_already_records():
    """Ten anchors in docs/ROADMAP.md are outstanding and recorded as debt.

    This does NOT demand zero: demanding zero here would either fail every build
    on pre-existing debt or force the baseline to be deleted. What it demands is
    that the outstanding set is exactly the recorded one, so nothing new slips in
    unnoticed and nothing is repaired silently.
    """
    reachable, refs = reachable_commits()
    live = set()
    for doc in doc_files():
        for a in unwithdrawn(doc.read_text(encoding='utf-8'), reachable):
            live.add(a['sha'])
    assert live == set(UNWITHDRAWN_BASELINE), (
        'the outstanding provenance anchors are not the recorded set. refs '
        'walked: %d.\n  new here  : %s\n  gone here : %s'
        % (len(refs), ', '.join(sorted(live - set(UNWITHDRAWN_BASELINE))) or '(none)',
           ', '.join(sorted(set(UNWITHDRAWN_BASELINE) - live)) or '(none)'))



def test_the_anchor_population_is_a_stated_figure():
    """A guard that judges nothing passes for the wrong reason."""
    found = all_anchors()
    assert len(found) == ANCHORS_JUDGED, (
        'docs/ carries %d measurement anchors, not the %d this pin states. '
        'Raise ANCHORS_JUDGED here AND in the file docstring together, with '
        'the date, when a document gains or loses one.'
        % (len(found), ANCHORS_JUDGED))
    reachable = sum(1 for a in found if a['reachable'])
    withdrawn = sum(1 for a in found if not a['reachable'] and a['withdrawn'])
    assert reachable + withdrawn + len(UNWITHDRAWN_BASELINE) == ANCHORS_JUDGED, (
        '%d reachable + %d withdrawn + %d outstanding != %d judged, so an '
        'anchor changed class without the figures moving'
        % (reachable, withdrawn, len(UNWITHDRAWN_BASELINE), ANCHORS_JUDGED))


def test_outstanding_debt_is_exactly_the_recorded_set():
    """Both directions: a new one reddens it, and so does a silent repair."""
    reachable, _ = reachable_commits()
    live = {}
    for doc in doc_files():
        for a in unwithdrawn(doc.read_text(encoding='utf-8'), reachable):
            live[a['sha']] = doc.name
    new = set(live) - UNWITHDRAWN_BASELINE
    fixed = UNWITHDRAWN_BASELINE - set(live)
    assert not new, (
        'new provenance anchors that are unreachable and not withdrawn: %s. '
        'Either keep the anchor reachable or state the withdrawal in its own '
        'paragraph.' % ', '.join('%s (%s)' % (s, live[s]) for s in sorted(new)))
    assert not fixed, (
        'these anchors are no longer outstanding: %s. That is a repair -- '
        'remove them from UNWITHDRAWN_BASELINE and lower it in the same '
        'commit, so the figure stays a measurement.' % ', '.join(sorted(fixed)))
    assert len(UNWITHDRAWN_BASELINE) == 12, (
        'UNWITHDRAWN_BASELINE states %d outstanding anchors; the measured '
        'figure on 2026-12-12 with the widened census was 12.'
        % len(UNWITHDRAWN_BASELINE))


def test_the_binding_spec_tells_the_reader_its_anchor_is_unreachable():
    """Naming the anchor is not enough; the document must say it cannot be got."""
    text = (ROOT / 'docs' / 'BINDING_SPEC.md').read_text(encoding='utf-8')
    assert '25d96d4' in text, (
        'BINDING_SPEC.md no longer names 25d96d4 at all. The correction is a '
        'withdrawal, not a deletion: a reader who meets the old sentence in '
        'history must find out why it no longer stands.')
    satisfying = [p for _, p in paragraphs(text)
                  if '25d96d4' in p and WITHDRAWN.search(p)]
    assert satisfying, (
        'BINDING_SPEC.md names 25d96d4 but no paragraph explains that the '
        'commit is not on this branch, so the anchor reads as live provenance')
    joined = ' '.join(satisfying)
    for fact in ('98b4bfa', '5271280b3c'):
        assert fact in joined, (
            'the withdrawal does not name %s, so a reader is told the anchor is '
            'unreachable without being told which tree IS on the branch' % fact)


def test_the_test_file_carries_no_unwithdrawn_anchor_of_its_own():
    """The pin must not repeat the sentence it repairs, in its own docstring."""
    reachable, _ = reachable_commits()
    text = pathlib.Path(__file__).read_text(encoding='utf-8')
    offenders = unwithdrawn(text, reachable)
    assert not offenders, (
        'this file carries its own unreachable provenance anchor(s): %s'
        % ', '.join(a['sha'] for a in offenders))


# --- negative control: RED on the pre-fix document -------------------------


def test_the_pre_fix_document_stood_its_anchor_with_no_withdrawal():
    """By value, never `HEAD~1`: this control must not re-resolve as commits land."""
    reachable, _ = reachable_commits()
    old = _blob(PRE_FIX_DOC_BLOB)
    found = anchors(old, reachable)
    assert found, (
        'blob %s carries no measurement anchor at all, so this control would '
        'pass without measuring anything' % PRE_FIX_DOC_BLOB)
    named = [a for a in found if a['sha'] == '25d96d4']
    assert named, (
        'blob %s does not name 25d96d4, so it is not the pre-fix document this '
        'control is supposed to bite on' % PRE_FIX_DOC_BLOB)
    assert not any(a['reachable'] for a in named), (
        '25d96d4 reads as REACHABLE from the pinned blob, so this control no '
        'longer measures the unreachable-anchor class')
    assert not any(a['withdrawn'] for a in named), (
        'the pre-fix blob already withdrew its anchor, so it cannot be the '
        'before-state')
    assert unwithdrawn(old, reachable), (
        'the pre-fix blob has no outstanding anchor, so the guard predicate '
        'would not have fired on it and this control is vacuous')


# --- the widening, measured by value on the same document -------------------


def test_the_narrow_census_was_blind_to_the_load_bearing_anchor():
    """CONTROL: the pre-widening predicate misses an anchor that is live debt.

    Not a mutation of a string and not a pre-fix blob -- the SUBJECT here is
    the census rule itself, and the document is unchanged. Running the old
    rule over today's `docs/` is the only way to show the gap was in the
    predicate rather than in the document.

    MEASURED 2026-12-12: the old rule judges 13 anchors and never names
    `96399aa`, which `tests/test_bench_ram_and_wire_bytes.py` loads as
    `PRE_FIX_REF` and which a fresh clone cannot resolve (`git show
    96399aa:tools/bench_protocol1.py` exits 128). The widened rule judges 18
    and names it.
    """
    reachable, _ = reachable_commits()
    text = (ROOT / 'docs' / 'ROADMAP.md').read_text(encoding='utf-8')

    # The old rule, verbatim: "measured|re-measured ... at <sha>".
    narrow = set()
    for _line_no, joined in paragraphs(text):
        for match in CLAIM.finditer(joined):
            narrow.add(match.group(1))

    wide = {a['sha'] for a in anchors(text, reachable)}

    assert '96399aa' not in narrow, (
        'the narrow rule already sees 96399aa, so this control no longer '
        'measures a blind spot')
    assert '96399aa' in wide, (
        'the widened rule does not see 96399aa either, so the widening did '
        'not fix the gap this control exists for')
    assert wide > narrow, (
        'the widened census is not a superset of the narrow one (%d vs %d), '
        'so it dropped anchors instead of adding them'
        % (len(wide), len(narrow)))

    # The anchor is not merely unseen; it is UNREACHABLE and UNWITHDRAWN, so
    # it was live debt that no guard could name.
    live = {a['sha'] for a in unwithdrawn(text, reachable)}
    assert '96399aa' in live, (
        '96399aa is not outstanding in ROADMAP.md, so the blind spot was '
        'harmless and this control proves nothing')
