"""The docs quote how many tests pin a claim. Nothing re-derived those numbers.

THE DEFECT THIS PINS
--------------------
Sixteen places in `docs/` state a test count as evidence for a claim, e.g.

    `tests/test_amount_bound_site_count.py` (7 tests: 4 guards, 3 controls) pins
    the total, the per-callee breakdown and the package split ...

That number is the claim's own evidence. It says "this assertion is defended by
N arms", and a reader has no cheaper way to check it than counting. Measured
2026-12-02 over every such claim in `docs/`:

    ROADMAP.md:205 would say 24 tests for tests/test_v2_document_vectors.py
    pytest --collect-only says 25

The 25th arrived in commit `b377ea9` ("the HMC header is now read back, so its
contradiction is a value"), which ADDED an arm to that file and did not touch
the sentence citing it. So the count drifted by exactly the mechanism it is
there to detect: work landed, the citation did not follow.

WHY A STALE CITATION IS A DEFECT AND NOT TIDINESS
-------------------------------------------------
In this repo the count is load-bearing, not decorative. `ROADMAP.md:91` uses
"(7 tests: 4 guards, 3 controls)" to argue the guarantee cannot shrink silently;
`ROADMAP.md:251` uses "(14 tests: 5 guards, 9 controls)" to argue a discriminator
is non-vacuous. Those sentences are the reason a reader trusts the test file
without reading it. A count that is one too low reads as "one arm was dropped"
-- the precise failure the sentence says cannot happen -- and a count that is
one too high reads as coverage that is not there. Either direction turns
reassurance into a false statement about defence.

THE INSTRUMENT, AND WHY IT IS `pytest --collect-only` AND NOT AN AST WALK
-------------------------------------------------------------------------
My first two attempts counted `def test_*` by AST and disagreed with reality:

    file                                 ast  collected
    tests/test_hmc_header_decode.py       13         18
    tests/test_ring_commitment_reference.py 6         11

Both use `@pytest.mark.parametrize`, so one function is several collected arms
and the AST sees one. A census built on the AST would have reported eleven
confident mismatches that do not exist, and I would have "fixed" correct docs.
The AST is the wrong instrument for this subject; pytest's own collection is
the same instrument the gate uses, so the two numbers cannot disagree by
construction. Collection is run once for the whole population.

ATTRIBUTION: WHICH FILE DOES A NUMBER BELONG TO
-----------------------------------------------
A count is attributed to the NEAREST `tests/test_*.py` reference within
`_WINDOW` characters, in either direction, because the docs write both
`tests/x.py (7 tests)` and `Pinned by tests/x.py (14 tests: ...)`. Measured
attribution distance across all sixteen claims, the widest is 93 characters
(`ROADMAP.md:27`, where the sentence names a single arm
`test_plaintext_and_commitment_are_not_linked` before the file). A claim with no
reference inside the window is EXCLUDED and counted, never guessed -- see the
controls, one of which proves a distant reference yields no claim.

WHAT IS PINNED AND WHAT IS DELIBERATELY NOT
-------------------------------------------
PINNED: the total collected arm count per cited file.

NOT PINNED: the guard/control split ("5 guards, 3 controls"). The split is not
derivable from collection, and the one file that names its sections proves the
names cannot be trusted either: `tests/test_constant_time_secret_comparison.py`
declares 5 guards, 8 controls and a third section marked "Measurement, not a
guard", while `ROADMAP.md:251` reports it as "14 tests: 5 guards, 9 controls".
The total is right (14) and the split is wrong by one, in the direction of
claiming a control where a measurement arm sits. A test enforcing the split
would have to parse section comments, and section comments are not a contract.
So the split stays OPEN and is named here rather than silently passed over --
pinning a number I can verify while implying I verified the one I cannot is
exactly the "a test that NAMES a property it does not check" failure this repo
keeps finding.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs"
REPO = DOCS.parent

#: A count claim: "7 tests", "(14 tests: 5 guards, 9 controls)", "Pinned by 22 tests".
_CLAIM = re.compile(r"\(?(\d+)\s+tests?\b", re.IGNORECASE)

#: A test file reference, as the docs spell it.
_FILE = re.compile(r"tests/test_[a-z0-9_]+\.py")

#: How far from a number a file reference may sit and still own it.
_WINDOW = 320

#: Attribution distance observed on the widest real claim, with headroom.
_MAX_OBSERVED_DISTANCE = 120

#: The census source at HEAD 3f5ac6b, pinned as a literal blob sha.
#:
#: Never `HEAD:` -- this file is the thing being pinned, so a `HEAD:` reference
#: becomes the fixed version the moment the fix is committed, and the arm that
#: is supposed to prove the pre-fix tree could not see the defect would then be
#: inspecting its own repair.
PINNED_CENSUS_BLOB = "5710a8d"


def attribute(text: str) -> list[tuple[int, int, str, int]]:
    """Every (line, claimed, file, distance) in one document.

    A count with no test-file reference inside the window is dropped, not
    guessed. Dropping it is visible: the census counts what it excluded.
    """
    found: list[tuple[int, int, str, int]] = []
    for match in _CLAIM.finditer(text):
        lo = max(0, match.start() - _WINDOW)
        hi = min(len(text), match.end() + _WINDOW)
        best: str | None = None
        best_gap: int | None = None
        for ref in _FILE.finditer(text, lo, hi):
            gap = min(abs(ref.start() - match.end()), abs(match.start() - ref.end()))
            if best_gap is None or gap < best_gap:
                best, best_gap = ref.group(0), gap
        if best is None or best_gap is None:
            continue
        found.append((text[: match.start()].count("\n") + 1, int(match.group(1)), best, best_gap))
    return found


def classify(text: str) -> tuple[list[tuple[int, int, str, int]], list[tuple[int, int]]]:
    """All count claims in one document, split into (attributed, excluded).

    `attribute()` returns only the attributed half and `census()` returned only
    the SIZE of the other. Measured 2026-12-05: all four `census()` call sites
    are written `claims, _ = census()`, so the exclusion count was computed and
    thrown away at every one of them -- the instrument's own report on what it
    could not check was never read by anything.
    """
    attributed: list[tuple[int, int, str, int]] = []
    excluded: list[tuple[int, int]] = []
    for match in _CLAIM.finditer(text):
        lo = max(0, match.start() - _WINDOW)
        hi = min(len(text), match.end() + _WINDOW)
        best: str | None = None
        best_gap: int | None = None
        for ref in _FILE.finditer(text, lo, hi):
            gap = min(abs(ref.start() - match.end()), abs(match.start() - ref.end()))
            if best_gap is None or gap < best_gap:
                best, best_gap = ref.group(0), gap
        line = text[: match.start()].count("\n") + 1
        claimed = int(match.group(1))
        if best is None or best_gap is None:
            excluded.append((line, claimed))
            continue
        attributed.append((line, claimed, best, best_gap))
    return attributed, excluded


def census(docs: Path | None = None) -> tuple[list[tuple[str, int, int, str, int]], int]:
    """All attributed claims in `docs/`, plus how many were excluded.

    `docs` is overridable so a control can plant a defect in a real directory
    tree and drive this exact code, rather than reimplementing the census in a
    test that would then agree with itself.
    """
    root = DOCS if docs is None else docs
    claims: list[tuple[str, int, int, str, int]] = []
    excluded = 0
    for doc in sorted(root.glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        attributed, dropped = classify(text)
        claims.extend((doc.name, line, claimed, path, gap) for line, claimed, path, gap in attributed)
        excluded += len(dropped)
    return claims, excluded


def unverifiable_citations(
    claims: list[tuple[str, int, int, str, int]], exists
) -> list[str]:
    """Claims citing a test file that is not on disk.

    Kept as a function rather than inlined in the guard so a control can drive
    it with a synthetic claim and prove it goes RED by value.
    """
    return [
        f"{doc}:{line} cites {path} for {claimed} tests, but {path} does not exist"
        for doc, line, claimed, path, _gap in claims
        if not exists(path)
    ]


#: Any reference to a Python file under tests/, with or without a count beside
#: it. Wider than `_FILE` (which only the COUNT census uses), so a helper such as
#: `tests/prefix_snapshots.py` is checked for existence too. A glob such as
#: `tests/test_*.py` never matches: `*` is outside the character class.
_ANY_TEST_PATH = re.compile(r"(?<![\w./-])tests/[A-Za-z0-9_][A-Za-z0-9_./-]*?\.py\b")


def _owner(text: str, match: re.Match) -> tuple[re.Match | None, int | None]:
    """The `_FILE` reference nearest one count claim inside `_WINDOW`, as classify() picks it."""
    lo = max(0, match.start() - _WINDOW)
    hi = min(len(text), match.end() + _WINDOW)
    best: re.Match | None = None
    best_gap: int | None = None
    for ref in _FILE.finditer(text, lo, hi):
        gap = min(abs(ref.start() - match.end()), abs(match.start() - ref.end()))
        if best_gap is None or gap < best_gap:
            best, best_gap = ref, gap
    return best, best_gap


def doc_test_file_references(docs: Path | None = None) -> list[tuple[str, int, str, bool]]:
    """Every (doc, line, path, counted) reference to a tests/ Python file in `docs/`.

    `counted` is True when this occurrence is the one a count claim was attributed
    to. A count-less reference (`counted` False) is still skipped by the COUNT
    check, because no number is invented for it, but it is returned here so that
    its path can be checked for existence. census() never sees such a reference.
    """
    root = DOCS if docs is None else docs
    found: list[tuple[str, int, str, bool]] = []
    for doc in sorted(root.glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        owned = set()
        for match in _CLAIM.finditer(text):
            ref, _gap = _owner(text, match)
            if ref is not None:
                owned.add(ref.start())
        for ref in _ANY_TEST_PATH.finditer(text):
            line = text[: ref.start()].count("\n") + 1
            found.append((doc.name, line, ref.group(0), ref.start() in owned))
    return found


def missing_test_references(
    references: list[tuple[str, int, str, bool]], exists
) -> list[str]:
    """Every reference, counted or count-less, whose test path is not on disk.

    Kept separate from the guard so a control can drive it on a planted tree and
    require it to go RED by value.
    """
    return [
        f"{doc}:{line} references {path} ({'with' if counted else 'without'} a count), "
        f"but {path} does not exist"
        for doc, line, path, counted in references
        if not exists(path)
    ]


#: A commit-ish token and a date, the sibling instrument's dating evidence.
_RECORD_SHA = re.compile(r"\b[0-9a-f]{7,40}\b")
_RECORD_DATE = re.compile(r"\b20\d\d-\d\d-\d\d\b")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")

#: Whole-suite count phrases: the shape `tests/test_suite_counts_are_dated_records.py`
#: owns. A count of the WHOLE suite names no file by construction, so no per-file
#: owner exists to attribute it to -- it is checked there (dated or not), not here.
_SUITE_RECORD = re.compile(
    r"full\s+test\s+suite|full\s+python\s+suite|full\s+verification"
    r"|stack\s+gate|\btests?\s+pass(?:es|ed)?\b",
    re.IGNORECASE,
)


def whole_suite_record_lines(text: str) -> set[int]:
    """1-based lines that ARE a dated whole-suite count claim.

    A whole-suite count names no file by construction, so this census can never
    attribute it; the sibling instrument `tests/test_suite_counts_are_dated_records.py`
    owns that shape and requires it to be DATED (a commit sha and a date, or a
    dated heading). A dated whole-suite record is therefore not an orphan here --
    the two instruments partition the work instead of one reporting an exclusion
    the other already checks. An UNDATED whole-suite count stays excluded, so it
    cannot vanish from this check either.

    Only the ONE claim nearest the whole-suite phrase in its block is exempt: a
    block that carries a dated suite line AND a separate per-file count must
    still be orphan-checked for the per-file number.
    """
    lines = text.splitlines()
    found: set[int] = set()
    start: int | None = None
    for index, line in enumerate(lines + [""]):
        if line.strip():
            if start is None:
                start = index
            continue
        if start is None:
            continue
        block = "\n".join(lines[start:index])
        suite = _SUITE_RECORD.search(block)
        if suite:
            lo = max(0, start - 2)
            hi = min(len(lines), index + 3)
            window = "\n".join(lines[lo:hi])
            dated_here = bool(_RECORD_SHA.search(window)) and bool(_RECORD_DATE.search(window))
            dated_by_heading = False
            for back in range(start - 1, -1, -1):
                if _HEADING.match(lines[back]):
                    dated_by_heading = bool(_RECORD_DATE.search(lines[back]))
                    break
            if dated_here or dated_by_heading:
                best = None
                for match in _CLAIM.finditer(block):
                    gap = abs(match.start() - suite.start())
                    if best is None or gap < best[0]:
                        best = (gap, match.start())
                if best is not None:
                    offset = block[:best[1]].count(chr(10))
                    found.add(start + offset + 1)
        start = None
    return found


def exclusions_whose_doc_cites_a_test_file(docs: Path | None = None) -> list[tuple[str, int, int]]:
    """Excluded claims from documents that DO name some test file.

    An exclusion is legitimate when the document names no test file at all:
    there is then no owner to attribute the number to, OR when the excluded
    claim is a whole-suite record that `tests/test_suite_counts_are_dated_records.py`
    owns -- a suite-wide count names no file, so this census can never attribute
    it, and dropping it here is the two instruments partitioning the work rather
    than a claim nothing checks. Measured 2026-12-16: fixing HARD_BLOCKER_PROGRESS.md
    :147 (17 tests beside `pqct/three_transcript_extraction.py`, naming no test
    file) made that document cite a test file for the first time, and its dated
    whole-suite record at :5 (259 tests at da5149f, 2026-09-09) turned into an
    orphan exclusion although the sibling instrument already owns it. Every other
    exclusion in a doc naming a test file is still an orphan: the census failed
    to attribute a per-file claim, and dropping it reads like nothing to check.
    """
    found: list[tuple[str, int, int]] = []
    for doc in sorted((DOCS if docs is None else docs).glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        if not _FILE.search(text):
            continue
        _attributed, dropped = classify(text)
        suite = whole_suite_record_lines(text)
        found.extend(
            (doc.name, line, claimed)
            for line, claimed in dropped
            if line not in suite
        )
    return found


@pytest.fixture(scope="module")
def collected() -> dict[str, int]:
    """Collected arm counts for every cited file, in ONE pytest invocation."""
    claims, _ = census()
    files = sorted({path for _, _, _, path, _ in claims if (REPO / path).exists()})
    assert files, "the census attributed no claim to any existing test file"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", *files],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    counts: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        match = re.match(r"^(tests/test_[a-z0-9_]+\.py)::", line)
        if match:
            counts[match.group(1)] = counts.get(match.group(1), 0) + 1
    assert counts, f"collect-only produced no arms; stdout={proc.stdout[-800:]!r}"
    return counts


# --------------------------------------------------------------------------
# Guards: each must FAIL on the pre-repair docs.
# --------------------------------------------------------------------------


def test_every_documented_count_is_what_pytest_collects(collected: dict[str, int]) -> None:
    """GUARD. The pre-repair docs fail here naming ROADMAP.md:205 by value."""
    claims, _ = census()
    stale = []
    for doc, line, claimed, path, _gap in claims:
        actual = collected.get(path)
        if actual is None:
            continue
        if actual != claimed:
            stale.append(f"{doc}:{line} claims {claimed} tests for {path}, which collects {actual}")
    assert not stale, "documented test counts that pytest does not collect:\n  " + "\n  ".join(stale)


def test_the_census_reaches_a_real_population(collected: dict[str, int]) -> None:
    """GUARD. A census that parsed nothing would make the guard above vacuous."""
    claims, _ = census()
    assert len(claims) >= 16, (
        f"the census found {len(claims)} attributed count claims; "
        f"measured 2026-12-02 it finds 16. A shrunken population means the "
        f"parse broke, not that the docs got shorter."
    )
    assert len({path for _, _, _, path, _ in claims}) >= 16, (
        "the census attributed claims to too few distinct test files"
    )
    assert len(collected) >= 16, f"collection reached only {len(collected)} of the cited files"


def test_every_attribution_is_within_the_observed_window(collected: dict[str, int]) -> None:
    """GUARD. A distant file reference is a guess, and a guess can be right by luck."""
    claims, _ = census()
    loose = [
        f"{doc}:{line} -> {path} at distance {gap}"
        for doc, line, _claimed, path, gap in claims
        if gap > _MAX_OBSERVED_DISTANCE
    ]
    assert not loose, (
        "count claims attributed across more than "
        f"{_MAX_OBSERVED_DISTANCE} characters; the widest real attribution is 93:\n  "
        + "\n  ".join(loose)
    )


def test_no_claim_cites_a_test_file_that_does_not_exist() -> None:
    """GUARD. A citation of a deleted test file is a claim nobody can check.

    The population guard above reads `for line, claimed, path, _gap in claims:
    actual = collected.get(path); if actual is None: continue`. A path that is
    not on disk is therefore not "wrong", it is SKIPPED -- so a doc may cite a
    test file that does not exist, with any number beside it, and the census
    reports a clean pass. Measured 2026-12-05 by driving the shipped census with
    `Pinned by tests/test_deleted_last_week.py (42 tests)`: attribute() returns
    the claim, the fixture's `files` filter drops the path because it does not
    exist, `collected` never learns it, and the guard's own skip means stale ==
    [] and the arm passes.

    The skip exists for a real reason -- a cited file that pytest refuses to
    collect has no count -- but "refuses to collect" and "was deleted" are
    different facts and only one of them is defensible. Separating them is the
    fix: a path absent from disk is reported here, by value, with the file named.
    """
    claims, _ = census()
    missing = unverifiable_citations(claims, lambda p: (REPO / p).exists())
    assert not missing, (
        "documented test counts citing a file that is not in the tree -- the "
        "number beside it cannot be checked by anyone:\n  " + "\n  ".join(missing)
    )


def test_every_excluded_claim_is_excluded_for_the_stated_reason() -> None:
    """GUARD. `census()` calls an exclusion 'a claim nobody can check'.

    That sentence is true only when the document names no test file at all. When
    the document DOES name one and the claim still found no owner inside the
    window, the exclusion is the instrument failing, not the doc being
    unverifiable -- and because nothing ever read the count, the two were
    indistinguishable. Measured 2026-12-05: 8 exclusions over 62 docs, and all 8
    come from documents that cite no test file anywhere (AUDIT_FINDINGS.md:20,
    BALANCE_TRANSCRIPT.md:37, EXPERIMENT_LOG.md:12, FINISH_STATUS.md:32,
    HARD_BLOCKER_PROGRESS.md:5 and :146, INTEGER_WRAPAROUND_AUDIT.md:16,
    PROTOCOL5.md:35), so this arm finds 0 today. It is coverage, not a repair of
    a live wrong number, and it is stated as such rather than ticked as a fix.

    Widening `_WINDOW` was tried and rejected as the fix: 400/500/800/1200 all
    attribute the same 18 claims, because those 8 documents have no reference to
    find at any distance.
    """
    orphans = exclusions_whose_doc_cites_a_test_file()
    assert not orphans, (
        "count claims dropped although their document names a test file -- an "
        "unattributed claim reads exactly like nothing worth checking:\n  "
        + "\n  ".join(f"{doc}:{line} ({claimed} tests)" for doc, line, claimed in orphans)
    )


# --------------------------------------------------------------------------
# Controls: each must PASS on BOTH trees. A control that fails pre-repair is a
# second guard; a control that fails post-repair means the fix broke behaviour.
# --------------------------------------------------------------------------


def test_control_a_correct_claim_is_silent(collected: dict[str, int]) -> None:
    """CONTROL. The guard must not flag a doc that agrees with collection."""
    sample = "tests/test_recovery.py"
    actual = collected[sample]
    claims = attribute(f"Pinned by {actual} tests in `{sample}`.")
    assert [(line, claimed, path) for line, claimed, path, _ in claims] == [(1, actual, sample)]


def test_control_a_wrong_claim_is_caught(collected: dict[str, int]) -> None:
    """CONTROL. Proves the guard above is not vacuous -- it fails on a bad number."""
    sample = "tests/test_recovery.py"
    actual = collected[sample]
    wrong = actual + 7
    claims = attribute(f"Pinned by {wrong} tests in `{sample}`.")
    assert [(line, claimed, path) for line, claimed, path, _ in claims] == [(1, wrong, sample)]
    assert claims[0][1] != actual, "the control's own number accidentally agreed with reality"


def test_control_a_count_with_no_file_reference_is_excluded() -> None:
    """CONTROL. A bare number is not attributed to whatever file happens to be near."""
    assert attribute("The suite runs 649 tests in total.") == []


def test_control_a_distant_reference_does_not_own_the_number() -> None:
    """CONTROL. Beyond the window, a reference is not the owner of a count."""
    filler = "x" * (_WINDOW + 40)
    assert attribute(f"tests/test_recovery.py {filler} (9 tests)") == []


def test_control_both_document_phrasings_are_read(collected: dict[str, int]) -> None:
    """CONTROL. The docs use two shapes; a parser that reads one silently halves the census."""
    actual = collected["tests/test_recovery.py"]
    parenthetical = attribute(f"`tests/test_recovery.py` ({actual} tests) derives")
    pinned = attribute(f"tests/test_recovery.py. Pinned by {actual} tests.")
    assert parenthetical and pinned
    assert parenthetical[0][1] == actual and pinned[0][1] == actual


def test_the_split_is_named_as_open_rather_than_pinned() -> None:
    """MEASURED, not a guard: records why guard/control splits are out of scope.

    Asserts only that this file still says so. If someone later teaches this
    suite to pin the split, the sentence has to change with it.
    """
    doc = Path(__file__).read_text(encoding="utf-8")
    assert "NOT PINNED: the guard/control split" in doc


def test_control_a_deleted_citation_is_flagged_by_value() -> None:
    """CONTROL. Proves the deleted-citation guard is not vacuous.

    Drives `unverifiable_citations` with a synthetic claim whose file is absent
    and requires the returned message to NAME that file -- a guard that returned
    an empty list here would be the defect it exists to catch.
    """
    synthetic = [("FAKE.md", 7, 42, "tests/test_deleted_last_week.py", 1)]
    flagged = unverifiable_citations(synthetic, lambda p: (REPO / p).exists())
    assert len(flagged) == 1, f"the guard did not flag a deleted citation: {flagged}"
    assert "tests/test_deleted_last_week.py" in flagged[0]
    assert "42" in flagged[0]
    # counter-arm: a citation that DOES exist must stay silent, or the guard is
    # just a hedge that fires on everything and therefore reports nothing.
    real = [("FAKE.md", 7, 33, "tests/test_recovery.py", 1)]
    assert unverifiable_citations(real, lambda p: (REPO / p).exists()) == []


class TestPlantedDefectsAreCaughtByValue:
    """MUTATION BATTERY. This change ADDS coverage, so no pre-fix commit fails it.

    The two guards above report 0 offences against the real docs today -- they
    are coverage, not the repair of a live wrong number, and saying otherwise
    would be banking a false "fixed". So the control cannot be "check out the
    parent and watch it go red". Instead each defect is PLANTED in a real docs
    tree and these exact production functions are driven over it: if a planted
    defect does not make the guard fire, the guard is a hedge, and a hedge that
    fires on everything reports nothing.
    """

    def test_control_a_planted_deleted_citation_is_caught(self, tmp_path: Path) -> None:
        """A doc citing a test file that is not on disk must be flagged BY VALUE."""
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "PLANTED.md").write_text(
            "- Depth-review claim. Pinned by tests/test_deleted_last_week.py "
            "(42 tests: 21 guards, 21 controls).\n",
            encoding="utf-8",
        )
        claims, _excluded = census(docs)
        missing = unverifiable_citations(claims, lambda p: (REPO / p).exists())
        assert len(missing) == 1, f"planted deleted citation not flagged: {missing}"
        assert "tests/test_deleted_last_week.py" in missing[0]
        assert "42" in missing[0]

    def test_control_an_unplanted_real_citation_stays_silent(self, tmp_path: Path) -> None:
        """COUNTER-ARM. Same tree shape, a citation that exists: must NOT fire."""
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "PLANTED.md").write_text(
            "- Depth-review claim. Pinned by tests/test_recovery.py (33 tests).\n",
            encoding="utf-8",
        )
        claims, _excluded = census(docs)
        assert claims, "the planted tree produced no claim; the arm is vacuous"
        assert unverifiable_citations(claims, lambda p: (REPO / p).exists()) == []

    def test_control_a_planted_orphan_exclusion_is_caught(self, tmp_path: Path) -> None:
        """A doc that DOES name a test file, whose number found no owner."""
        docs = tmp_path / "docs"
        docs.mkdir()
        filler = "y" * (_WINDOW + 60)
        (docs / "PLANTED.md").write_text(
            f"See tests/test_recovery.py. {filler} Then unrelated prose (9 tests).\n",
            encoding="utf-8",
        )
        orphans = exclusions_whose_doc_cites_a_test_file(docs)
        assert len(orphans) == 1, f"planted orphan exclusion not caught: {orphans}"
        assert orphans[0][0] == "PLANTED.md"
        assert orphans[0][2] == 9

    def test_control_an_exclusion_with_no_test_file_anywhere_is_legitimate(self, tmp_path: Path) -> None:
        """COUNTER-ARM. The real 8 exclusions have this shape; they must stay legal."""
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "PLANTED.md").write_text(
            "- Full test suite: 48 tests passed. No file named here.\n", encoding="utf-8"
        )
        assert census(docs)[0] == []
        assert exclusions_whose_doc_cites_a_test_file(docs) == []


def test_the_pre_fix_tree_could_not_see_either_defect() -> None:
    """MEASURED, not a guard: proves the two arms above are coverage additions.

    Materialises the census from pinned blob `5710a8d` (the version at
    HEAD 3f5ac6b, pinned as a literal -- never `HEAD:`, which becomes the fix
    the moment this lands) and asserts the pre-fix source has no way to see
    either defect: no `classify`, no `unverifiable_citations`, no
    `exclusions_whose_doc_cites_a_test_file`, and a guard that still carries the
    silent `if actual is None: continue` skip.
    """
    pinned = subprocess.run(
        ["git", "cat-file", "blob", PINNED_CENSUS_BLOB],
        cwd=REPO,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    assert pinned.returncode == 0, (
        f"could not materialise the pinned pre-fix census blob {PINNED_CENSUS_BLOB}; "
        f"stderr={pinned.stderr[-400:]!r}"
    )
    src = pinned.stdout
    assert len(src) > 5_000, f"pinned blob looks truncated: {len(src)} chars"
    for absent in (
        "def classify(",
        "def unverifiable_citations(",
        "def exclusions_whose_doc_cites_a_test_file(",
        "test_no_claim_cites_a_test_file_that_does_not_exist",
    ):
        assert absent not in src, f"the pinned pre-fix blob already has {absent!r}"
    # The skip the deleted-citation guard exists to un-hide.
    assert "if actual is None:" in src, (
        "the pinned pre-fix blob no longer carries the silent skip; the pin is "
        "aimed at the wrong revision"
    )
    assert src.count("claims, _ = census()") == 4, (
        "expected four call sites discarding the exclusion count in the pre-fix tree"
    )


# --------------------------------------------------------------------------
# Count-less references. census() attributes a count to the NEAREST test-file
# reference, so a reference with no number beside it is never attributed and
# its path was never checked: a doc could cite a test file that does not exist
# and pass. `tests/test_roadmap_p5_publish_item_matches_the_register.py`
# recorded that blind spot as open; the guard and controls below close it.
# Measured 2026-12-26 over docs/*.md: census() attributes 36 references, and
# the reference scan finds 686 (159 distinct paths), so 650 count-less
# references had no existence check. 0 of the 686 are missing today.
# --------------------------------------------------------------------------


def test_no_doc_references_a_test_file_that_does_not_exist() -> None:
    """GUARD. Every tests/ path a doc names exists, whether or not a count is beside it.

    No count is invented for a count-less reference: the count check above still
    skips it. Only its existence is checked here, by value.
    """
    missing = missing_test_references(doc_test_file_references(), lambda p: (REPO / p).exists())
    assert not missing, (
        "docs reference test files that are not in the tree:\n  " + "\n  ".join(missing)
    )


def test_the_reference_scan_reaches_a_real_population() -> None:
    """GUARD. A scan that found nothing would make the guard above vacuous.

    Measured 2026-12-26: 686 references, 650 of them count-less, 159 distinct
    paths. The floors leave room for docs to shrink a little, not for the
    parse to break.
    """
    refs = doc_test_file_references()
    countless = [r for r in refs if not r[3]]
    assert len(refs) >= 600, f"the reference scan found only {len(refs)} references"
    assert len(countless) >= 550, f"only {len(countless)} count-less references found"
    assert len({r[2] for r in refs}) >= 140, "references reach too few distinct paths"


def test_control_counted_references_are_exactly_what_census_attributes() -> None:
    """CONTROL. `counted` must agree with census(), or the scan judges a different population."""
    claims, _ = census()
    from_census = {(doc, line, path) for doc, line, _claimed, path, _gap in claims}
    refs = doc_test_file_references()
    counted = {(doc, line, path) for doc, line, path, flag in refs if flag}
    # census() reports the claim's line, the scan reports the reference's line;
    # compare per (doc, path), and require every census path to be counted.
    assert {(d, p) for d, _l, p in from_census} == {(d, p) for d, _l, p in counted}
    assert counted, "no reference was marked counted"


def test_control_a_countless_citation_of_a_missing_file_is_caught_by_value(tmp_path: Path) -> None:
    """CONTROL. The blind spot, planted: census() is blind to it, the new guard is not."""
    (tmp_path / "PLANTED.md").write_text(
        "# Planted\n\nThe property is pinned by `tests/test_gone_for_good.py`.\n",
        encoding="utf-8",
    )
    exists = lambda p: (REPO / p).exists()
    claims, _ = census(tmp_path)
    assert unverifiable_citations(claims, exists) == [], "census() was expected to be blind here"
    refs = doc_test_file_references(tmp_path)
    assert refs == [("PLANTED.md", 3, "tests/test_gone_for_good.py", False)]
    assert missing_test_references(refs, exists) == [
        "PLANTED.md:3 references tests/test_gone_for_good.py (without a count), "
        "but tests/test_gone_for_good.py does not exist"
    ]


def test_control_a_countless_citation_of_an_existing_file_is_not_flagged(tmp_path: Path) -> None:
    """CONTROL. A pure reference to a real file is skipped for counts and not flagged."""
    (tmp_path / "PLANTED.md").write_text(
        "See `tests/test_recovery.py` and tests/prefix_snapshots.py for details;\n"
        "the globs tests/test_*.py and tests/test_roadmap_p5*.py are not paths.\n",
        encoding="utf-8",
    )
    refs = doc_test_file_references(tmp_path)
    assert [(r[2], r[3]) for r in refs] == [
        ("tests/test_recovery.py", False), ("tests/prefix_snapshots.py", False)]
    assert census(tmp_path)[0] == []
    assert missing_test_references(refs, lambda p: (REPO / p).exists()) == []
