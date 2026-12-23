"""The "54 `HMCKey(` sites" figure was a count nobody could re-check.

`docs/RING_PARAMETER_K.md` defers a wire change because it would touch the
`HMCKey` constructor at every call site. The count it gave was **54**, and it
was the sole support for "a deliberate API decision rather than a cleanup" --
the number that says how big the decision is. Nothing executed it.

RE-MEASURED 2026-12-03 by AST census over every `.py` file in the tree (264
files, 0 parse failures):

    HMCKey( call sites   67      55 in tests/, 8 in tools/, 4 in pqct/
    distinct files       33

RE-MEASURED 2026-12-06, after `tests/test_mutation_survivors_hmc_boundary.py`
landed with one `HMCKey(` fixture of its own:

    HMCKey( call sites   68      56 in tests/, 8 in tools/, 4 in pqct/
    distinct files       34

That is a REAL addition, not drift: the hmc boundary pin constructs its own
key, so the deferred wire change grew by one site and one file.

RE-MEASURED 2026-12-23, after
`tests/test_mutation_survivors_binary_protocol1_ring.py` landed with one
`HMCKey(` fixture of its own, again a real addition:

    HMCKey( call sites   69      57 in tests/, 8 in tools/, 4 in pqct/
    distinct files       35

    HMCKey class defs     1      pqct/hmc.py:81  (excluded, it is the class)

The same census at 2026-11-29, when this pin was written, was 66 sites across
32 files -- so the figure drifted once more and this pin is what caught it.
The 67th site is REAL: it arrived with the balance-transcript domain pins in
`554b0e9`, which constructs its own HMCKey fixture. A guard that must be
updated when the tree legitimately grows is doing its job; the defect it
exists for is the figure drifting with NOBODY noticing, which is what the
66-vs-67 and 32-vs-33 red arms had been saying for several runs.

and at `6f0bc05`, the commit that first wrote the sentence:

    total 62       tests/ 50   tools/ 8   pqct/ 4      tests/+pqct/ = 54

So 54 was never a fabricated number. It was a TRUE count of the `tests/` +
`pqct/` slice at the moment it was written -- and it was unusable anyway,
because the sentence it sits in says the change touches "the fixtures", which
is `tests/` alone (50 then, 52 now), and it named no slice at all. A reader
checking 54 against the fixtures would have found 50; against the whole tree,
62. A number that agrees with one unstated slice and disagrees with every
stated one is not a measurement a second implementation can act on.

WHY THIS IS THE REPO'S OWN DEFECT CLASS
---------------------------------------
"Written down precisely enough that two independent implementations would
agree" is this lane's bar for done, and a bare integer with no denominator
fails it: it cannot be re-derived, so it cannot be checked, so it drifts in
silence. The pinned number had already drifted upward by two before anyone
looked. This file makes the count executable and the slice explicit.

WHY THE CENSUS IS AN AST AND NOT A GREP
---------------------------------------
The obvious `grep -c 'HMCKey('` measures the wrong thing twice over: it counts
the `class HMCKey:` line and any mention inside a comment or a string, and it
counts a hypothetical `notHMCKey(` because the substring is present. The
control arms below build exactly those sources and require the census to
disagree with the substring count on them, so a future "simplification" to
grep fails a test instead of quietly reporting a different number under the
same name.

WHAT IS PINNED
--------------
  - The measured counts, with the tree size and the parse-failure count
    asserted FIRST, so a walker that silently stopped finding files cannot
    report a smaller tree as a smaller count.
  - The document's live figure, parsed out of prose, must equal the measured
    total -- and the per-directory breakdown must be stated, because that is
    what makes the whole an auditable slice rather than a bare integer.
  - The superseded 54 must still be present and labelled as history. Deleting
    it would lose the only record of why the number looked right.

CONTROLS pass on both trees; the guards fail on the pre-fix document by value
(measured 64 against a stated 54), which is the negative control.
"""

import ast
import io
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "docs", "RING_PARAMETER_K.md")

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv",
             "target", "node_modules", ".mypy_cache", ".ruff_cache"}


# --------------------------------------------------------------------------
# the census
# --------------------------------------------------------------------------
def _python_files(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if name.endswith(".py"):
                found.append(os.path.join(dirpath, name))
    return found


def _calls_in_source(source):
    """HMCKey(...) call sites in one source string. Raises SyntaxError upward."""
    tree = ast.parse(source)
    sites = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
        elif isinstance(func, ast.Attribute):
            name = func.attr
        else:
            name = None
        if name == "HMCKey":
            sites += 1
    return sites


def census(root=ROOT):
    """Every HMCKey(...) call site in the tree, with the reading's own facts.

    ``files_scanned`` and ``parse_failures`` are returned so a caller can pin
    them: a census that walked nothing reports zero sites and looks calm.
    """
    files = _python_files(root)
    by_dir = {}
    files_with_sites = set()
    total = 0
    parse_failures = []
    for path in files:
        rel = os.path.relpath(path, root).replace("\\", "/")
        try:
            source = io.open(path, encoding="utf-8", newline="").read()
            sites = _calls_in_source(source)
        except (SyntaxError, UnicodeDecodeError) as exc:
            parse_failures.append((rel, "%s: %s" % (type(exc).__name__, exc)))
            continue
        if sites:
            total += sites
            top = rel.split("/")[0] if "/" in rel else "."
            by_dir[top] = by_dir.get(top, 0) + sites
            files_with_sites.add(rel)
    return {
        "files_scanned": len(files),
        "parse_failures": parse_failures,
        "total": total,
        "by_dir": by_dir,
        "files_with_sites": sorted(files_with_sites),
    }


def _substring_count(root=ROOT):
    """The naive measurement the AST census must not silently equal."""
    hits = 0
    for path in _python_files(root):
        try:
            text = io.open(path, encoding="utf-8", newline="").read()
        except UnicodeDecodeError:
            continue
        hits += text.count("HMCKey(")
    return hits


def _doc_text():
    return io.open(DOC, encoding="utf-8", newline="").read()


# --------------------------------------------------------------------------
# guards: the measurement, and the reading that supports it
# --------------------------------------------------------------------------
def test_the_census_read_the_whole_tree():
    """A walker that stopped early reports a smaller tree as a smaller total.

    Pinned first, deliberately: every count below is meaningless if this fails.
    """
    result = census()
    assert result["files_scanned"] >= 150, (
        "the census walked only %d .py file(s); the tree held 200 when the "
        "figure was measured, so a smaller walk cannot be compared against it"
        % result["files_scanned"])
    assert not result["parse_failures"], (
        "the census could not parse %d file(s), so its total is a lower bound "
        "presented as a count: %r"
        % (len(result["parse_failures"]), result["parse_failures"][:5]))
    assert result["total"] > 0, (
        "the census found zero HMCKey call sites in a tree that constructs "
        "them; that is a broken instrument, not an empty tree")


def test_the_call_site_total_matches_the_measured_figure():
    """THE GUARD. Pre-fix this compares 64 against a stated 54."""
    result = census()
    assert result["total"] == 69, (
        "the tree now constructs HMCKey at %d call sites, and this figure is "
        "what says how large the deferred wire change is. Raise the number in "
        "the test AND in docs/RING_PARAMETER_K.md together, with the date, or "
        "the document is describing a different tree: by_dir=%r"
        % (result["total"], result["by_dir"]))


def test_the_per_directory_breakdown_matches():
    """A total with no denominator is the defect this file exists to fix."""
    result = census()
    assert result["by_dir"] == {"tests": 57, "tools": 8, "pqct": 4}, (
        "the slice breakdown moved; the deferred wire change is sized by "
        "where these sites live, not only by how many there are: %r"
        % (result["by_dir"],))


def test_the_distinct_file_count_matches():
    result = census()
    assert len(result["files_with_sites"]) == 35, (
        "HMCKey is constructed in %d distinct file(s) (measured 35); the "
        "re-pinning cost of a wire change is per-file as well as per-site"
        % (len(result["files_with_sites"]),))


def test_the_document_states_the_measured_total():
    """The live number in prose must equal the live number in the tree."""
    text = _doc_text()
    measured = census()["total"]
    stated = [int(n) for n in re.findall(
        r"\*\*(\d+)\*\*[^\n]*?call sites|\*\*(\d+)\s*call sites",
        text) if n] if False else None
    stated = [int(m) for m in re.findall(r"\*\*(\d+)\s+call sites\*\*", text)]
    assert stated, (
        "docs/RING_PARAMETER_K.md no longer states the call-site total in the "
        "form '**N** call sites', so the figure cannot be checked against the "
        "tree at all")
    assert stated == [measured], (
        "the document states %r call site(s) and the tree constructs HMCKey "
        "at %d; one of them is describing a different tree"
        % (stated, measured))


def test_the_document_states_the_slice() -> None:
    """The breakdown is what turns the total into something re-derivable."""
    text = _doc_text()
    result = census()
    for top, count in result["by_dir"].items():
        assert re.search(r"%d\s+in\s+`%s/`" % (count, top), text), (
            "the document does not state that %s/ contributes %d call site(s), "
            "so a second implementation cannot reproduce the total from it"
            % (top, count))


def test_the_document_names_the_distinct_file_count():
    text = _doc_text()
    assert re.search(r"35\s*\ndistinct files|35 distinct files", text), (
        "the document no longer states the number of distinct files holding "
        "an HMCKey construction")


def test_the_superseded_figure_is_kept_and_labelled():
    """Deleting the wrong number would erase why it looked right."""
    text = _doc_text()
    assert "54" in text, (
        "the corrected document dropped the original figure entirely; 54 was "
        "a true count of one unstated slice and that is the whole lesson")
    assert re.search(r"originally said[^.]{0,80}54|54[^.]{0,160}6f0bc05",
                     text), (
        "the document mentions 54 without recording that it was the old "
        "figure or which commit wrote it, so a reader cannot tell history "
        "from a live claim")


# --------------------------------------------------------------------------
# controls: these must pass on BOTH trees
# --------------------------------------------------------------------------
def test_control_the_census_ignores_a_mention_in_a_comment_or_string():
    """The naive measurement counts these; the census must not."""
    source = (
        "x = 1  # HMCKey( in a comment is not a construction\n"
        "s = 'HMCKey( inside a string is not a construction'\n"
        "y = 2\n"
    )
    assert _calls_in_source(source) == 0, (
        "a mention inside a comment and a string were counted as call sites")
    assert source.count("HMCKey(") == 2, (
        "the control's own premise is wrong: the source should contain two "
        "substring hits, or the arm proves nothing")


def test_control_the_census_ignores_a_longer_identifier():
    """`notHMCKey(` contains the substring and constructs nothing."""
    source = "notHMCKey(1)\nMyHMCKey(2)\nHMCKeyFactory(3)\n"
    assert _calls_in_source(source) == 0, (
        "a longer identifier containing 'HMCKey' was counted as a "
        "construction; this is the substring trap the census exists to avoid")
    assert source.count("HMCKey(") == 2, (
        "the control's premise is wrong: `notHMCKey(` and `MyHMCKey(` each "
        "carry one substring hit while `HMCKeyFactory(` carries none, so the "
        "naive count must read 2")


def test_control_a_qualified_call_is_counted():
    """`hmc.HMCKey(...)` is a construction and must count."""
    source = "import pqct.hmc as hmc\nk = hmc.HMCKey(params, rows, msgs)\n"
    assert _calls_in_source(source) == 1, (
        "an attribute-form construction was not counted, so any module that "
        "qualified its import would vanish from the census")


def test_control_the_class_definition_file_contributes_no_call_site():
    """`pqct/hmc.py` defines the class and, measured, constructs it nowhere.

    My first draft asserted the opposite -- that the defining file would
    appear in the call-site set -- which was a fixture guess rather than a
    measurement. It is absent: `class HMCKey:` on line 81 is the only
    occurrence of the name in that file.
    """
    hits = [rel for rel in census()["files_with_sites"]
            if rel.endswith("pqct/hmc.py")]
    assert hits == [], (
        "pqct/hmc.py appeared in the call-site set; it defines the class and "
        "measured 2026-11-29 constructs none: %r" % (hits,))
    text = io.open(os.path.join(ROOT, "pqct", "hmc.py"),
                   encoding="utf-8", newline="").read()
    assert "class HMCKey" in text and text.count("HMCKey(") == 0, (
        "this arm's premise moved: pqct/hmc.py now contains an HMCKey( text, "
        "so its absence from the set has a different cause")


def test_control_the_ast_total_differs_from_the_naive_substring_count():
    """If these ever coincide, the census may have degenerated into a grep."""
    ast_total = census()["total"]
    naive = _substring_count()
    assert naive != ast_total, (
        "the AST census and a raw substring count both read %d; the whole "
        "reason for an AST is that these differ (line 81's `class HMCKey:` "
        "alone is one), so this arm failing means the census is not parsing "
        "what it claims to parse" % naive)





# --------------------------------------------------------------------------
# the figure is cited in FIVE documents, and only one of them was pinned
# --------------------------------------------------------------------------
# MEASURED 2026-11-29, after `f7b2530` corrected `RING_PARAMETER_K.md`'s own
# "54" to 64: the SAME stale figure survived in four other documents, as six
# live citations --
#
#     AMOUNT_CEILING.md        "and 54 `HMCKey(` construction sites"
#     ROADMAP.md        x3     "and 54 construction sites" / "the 54-site wire
#                              change" / "across the 54 construction sites"
#     SIX_FIELD_BINDING.md x2  "already has 54 construction" / "across 54
#                              construction sites"
#
# `f7b2530` fixed the number in one place because it looked at one file. Every
# one of those sentences DEFERS the same wire change on the strength of the same
# integer, so a reader who checks any of the other four is told the change is
# ten sites smaller than it is. That is this file's own defect class one level
# up: a figure that IS pinned, beside five restatements that are not, so the
# corpus disagrees with itself and only the pinned copy is right.
#
# The scanner below matches the SHAPE a site-count citation takes, in all three
# phrasings actually used, and requires every one to equal the measured total.
# It deliberately does not match a bare number, because the same documents quote
# unrelated figures that must survive untouched: `2^48.54` (MSIS_HARDNESS.md, a
# q-ary hardness bound) and `k=2` beside `ring_rows=8`. A regex that swept those
# in would fail on every tree and teach nobody anything.

CITED = re.compile(
    r"(?P<n>\d+)"
    r"(?:"
    r"-site\b"
    r"|\s+`HMCKey\(`\s+construction\s+sites?"
    r"|\s+construction\s+sites?"
    r")",
    re.IGNORECASE)

#: A sentence recording what the figure USED to be is history, not a live claim.
HISTORY = re.compile(r"originally said|was a true count|superseded", re.IGNORECASE)


def _doc_files(root=ROOT):
    docs = os.path.join(root, "docs")
    return sorted(os.path.join(docs, n) for n in os.listdir(docs)
                  if n.endswith(".md"))


def _flatten(text):
    """(flat text, char -> source line) for whitespace-run-insensitive reads.

    A citation is a SENTENCE and Markdown hard-wraps sentences, so scanning
    line by line measures the WRAPPING rather than the corpus. Measured
    2026-12-10 at b8f5638: docs/SIX_FIELD_BINDING.md §4 wraps
    ``already has 64 construction`` / ``sites for one profile field``, and the
    per-line scanner reported ONE citation for a document that states TWO --
    so the corpus check agreed with a document that was wrong.
    """
    flat_chars = []
    char_line = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        if flat_chars:
            flat_chars.append(" ")
            char_line.append(lineno)
        for ch in stripped:
            flat_chars.append(ch)
            char_line.append(lineno)
    return "".join(flat_chars), char_line


def _citations_in_text(text):
    """(first line, number, sentence) for every live site-count citation.

    The sentence a citation sits in is read across line breaks; the recorded
    line number is where that sentence STARTS in the source. HISTORY is applied
    to the whole span a match covers, so a sentence recording the superseded
    figure stays history even when it is wrapped.
    """
    if not text:
        return []
    lines = text.splitlines()
    flat, char_line = _flatten(text)
    found = []
    for match in CITED.finditer(flat):
        start = char_line[match.start()]
        end = char_line[match.end() - 1]
        span = " ".join(l.strip() for l in lines[start - 1:end] if l.strip())
        if HISTORY.search(span):
            continue
        found.append((start, int(match.group("n")), span))
    return found


def _all_citations(root=ROOT):
    out = []
    for path in _doc_files(root):
        text = io.open(path, encoding="utf-8", newline="").read()
        for lineno, number, line in _citations_in_text(text):
            out.append((os.path.basename(path), lineno, number, line))
    return out


def test_the_scanner_read_the_documents_at_all():
    """Pinned first: a scanner that matches nothing agrees with every corpus."""
    cited = _all_citations()
    assert len(cited) >= 6, (
        "the citation scanner found only %d site-count sentence(s); six were "
        "measured across four documents, so a smaller reading is a broken "
        "instrument rather than a clean corpus: %r" % (len(cited), cited[:4]))
    docs = {name for name, _lineno, _n, _line in cited}
    assert len(docs) >= 4, (
        "the figure is restated in four documents and the scanner read %d: %r"
        % (len(docs), sorted(docs)))


def test_every_document_cites_the_measured_figure():
    """THE GUARD. Pre-fix, six citations say 54 against a tree that has 64."""
    measured = census()["total"]
    wrong = [(name, lineno, number, line)
             for name, lineno, number, line in _all_citations()
             if number != measured]
    assert not wrong, (
        "the tree constructs HMCKey at %d call sites and %d document "
        "sentence(s) say otherwise. Every one of these defers the same wire "
        "change, so each is a different size of the same decision: %r"
        % (measured, len(wrong), wrong[:6]))


def test_no_document_still_carries_the_superseded_figure_as_a_live_claim():
    """54 may survive only where it is labelled as the old figure."""
    live = [c for c in _all_citations() if c[2] == 54]
    assert not live, (
        "the superseded figure is still asserted as current in %r; it was a "
        "true count of one unstated slice at 6f0bc05 and the tree has moved"
        % (live[:4],))


# --------------------------------------------------------------------------
# controls: these pass on BOTH trees
# --------------------------------------------------------------------------
def test_control_the_scanner_leaves_an_unrelated_number_alone():
    """2^48.54 is a hardness exponent; k=2 is a matrix order. Neither is a site."""
    text = ("Eq.(2) RHS at delta=1.0045 = 2^48.54\n"
            "the generator emits a header stating `k=2` beside `ring_rows=8`\n"
            "the change touches 2 profiles\n")
    assert _citations_in_text(text) == [], (
        "the scanner swept in a number that does not size a construction-site "
        "change, so it would fail on documents that are correct")


def test_control_the_scanner_reads_all_three_phrasings():
    """Missing a phrasing means those sentences go unchecked, silently."""
    text = ("the 12-site wire change\n"
            "and 12 `HMCKey(` construction sites\n"
            "across the 12 construction sites it records\n")
    found = _citations_in_text(text)
    assert [n for _l, n, _line in found] == [12, 12, 12], (
        "the scanner read %r; all three phrasings size the same change and a "
        "phrase it does not know is a sentence nobody checks" % (found,))


def test_control_a_wrong_number_is_reported_not_corrected():
    """The scanner must not be hardcoded to the number it is checking."""
    text = "the 7-site wire change\n"
    found = _citations_in_text(text)
    assert [n for _l, n, _line in found] == [7], (
        "a citation of 7 was not read as 7, so the guard would compare against "
        "a constant rather than against what the document says")


def test_control_history_is_not_a_live_claim():
    """The superseded figure must stay recorded, and stay out of the census."""
    text = 'section originally said "54 `HMCKey(` sites" and 54 was a true\n'
    assert _citations_in_text(text) == [], (
        "a sentence recording the old figure was counted as a live claim, so "
        "the corpus could never both keep its history and pass")
    assert "54" in text, "the control's premise is wrong"


# --------------------------------------------------------------------------
# the WRAPPING arm: a citation is a sentence and Markdown wraps sentences
# --------------------------------------------------------------------------
# MEASURED 2026-12-09 at b8f5638. docs/SIX_FIELD_BINDING.md §4 reads
#
#     `docs/RING_PARAMETER_K.md` records that this tree already has 64 construction
#     sites for one profile field.
#
# The number and the phrase that makes it a site-count citation are on DIFFERENT
# LINES. The scanner iterated `text.splitlines()`, so it saw `... has 64
# construction` with no `sites` after it and reported NOTHING for that sentence.
# Measured: the whole document yielded ONE citation (the §9 table row, 68) for a
# corpus that states TWO, and the corpus guard therefore PASSED a document whose
# §4 told the reader the wire change is four sites smaller than it is.
#
# That is this file's own defect class one level down from its stated one: the
# guard exists because a figure drifted from a pinned census, and here the
# SCANNER could not reach a citation that drifted. A guard that reads only the
# lines someone happened to wrap correctly is a sample wearing the population's
# name.

PRE_FIX_REV = "c85229496138aea7f3d2fbdd8d2e40c136af123f"

#: The sentence exactly as the document wraps it. Verbatim from §4 at b8f5638.
WRAPPED = (
    "`docs/RING_PARAMETER_K.md` records that this tree already has 64 construction\n"
    "sites for one profile field. Editing that surface unreviewed, as a research\n"
)


def _pre_fix_scanner():
    """The pre-fix `_citations_in_text`, executed by value from its own blob."""
    import subprocess
    import textwrap
    raw = subprocess.run(
        ["git", "cat-file", "blob", PRE_FIX_REV],
        cwd=ROOT, capture_output=True, check=True,
    ).stdout.decode("utf-8")
    tree = ast.parse(raw)
    wanted = {"_citations_in_text"}
    body = [n for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name in wanted]
    assert body, "the pre-fix blob has no _citations_in_text definition"
    ns = {"CITED": CITED, "HISTORY": HISTORY}
    exec(compile(ast.Module(body=body, type_ignores=[]), "<pre-fix>", "exec"), ns)
    return ns["_citations_in_text"]


def test_a_citation_wrapped_across_lines_is_still_a_citation():
    """THE GUARD. The sentence the scanner used to step over."""
    found = _citations_in_text(WRAPPED)
    assert [n for _l, n, _s in found] == [64], (
        "the scanner read %r from a citation wrapped as the document actually "
        "wraps it. A sentence split across lines is still a sentence, and this "
        "arm exists because the corpus check passed §4 while §4 said 64"
        % (found,))


def test_the_wrapped_citation_reports_where_the_sentence_starts():
    """The line number must point at the sentence, not at the number."""
    found = _citations_in_text(WRAPPED)
    assert found and found[0][0] == 1, (
        "the citation reported line %r; the sentence starts on line 1 and a "
        "reader following the number needs the start of what was measured"
        % (found[:1],))


def test_control_the_pre_fix_scanner_steps_over_the_wrapped_sentence():
    """BY VALUE on blob c8522949: the old scanner must MISS what the new sees.

    Without this, the arm above could be passing because the fixture is easy
    rather than because the flatten fixed anything. The pre-fix code is read
    out of its own blob and required to return NOTHING here.
    """
    old = _pre_fix_scanner()
    assert old(WRAPPED) == [], (
        "the pre-fix scanner found the wrapped citation (%r), so the defect "
        "this arm pins never existed and the fixture proves nothing"
        % (old(WRAPPED),))


def test_control_the_pre_fix_scanner_still_reads_a_single_line_citation():
    """The hole is WRAPPING, not line scanning generally -- prove that too.

    A control that only shows the old code failing would be satisfied by a
    scanner that reads nothing at all. This one shows it read the easy shape.
    """
    old = _pre_fix_scanner()
    assert [n for _l, n, _s in old("and 12 `HMCKey(` construction sites\n")] == [12]

if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
