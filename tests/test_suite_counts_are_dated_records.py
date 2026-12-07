"""Four docs published a whole-suite test count as present tense, unwatched.

`tests/test_documented_test_counts.py` re-derives every count the docs cite for a
NAMED test file: "`tests/test_recovery.py` (22 tests)". Measured 2026-12-06 over
all 62 docs it attributes 18 claims and every one is true, so that instrument is
sound and this file does not touch it.

What it cannot see is the other shape. A document that states the WHOLE SUITE's
size -- "259 tests pass", "the full Python suite with 45 tests", "Current full
verification runs 106 tests" -- names no file, so it falls into the census's
`excluded` list. Measured: 8 of 62 docs are excluded, and `census()`'s own
docstring justifies that by calling an exclusion "a claim nobody can check".
That is true of an unattributable per-file count. It is NOT true of a
whole-suite count, because there is something to check: pytest's own collection
total.

MEASURED 2026-12-06, `pytest --collect-only -q` on this tree: 1287 tests.

    doc:line                       says     suite now   tense
    AUDIT_FINDINGS.md:20            649      1287        present
    HARD_BLOCKER_PROGRESS.md:5      259      1287        present
    FINISH_STATUS.md:32              45      1287        present
    INTEGER_WRAPAROUND_AUDIT.md:16  106      1287        present
    EXPERIMENT_LOG.md:12             48      1287        past, under a dated heading

The first four are not stale citations of the kind the sibling guard repairs.
They are worse: each says what the suite does NOW. `AUDIT_FINDINGS.md` opens with
"Current State" and tells its reader historical findings "must not be read as
current status"; `HARD_BLOCKER_PROGRESS.md` states them under the heading
"Current verified state". A reader checking the suite and finding 1287 where the
document says 259 has no way to tell a 5x-continued project from a document that
stopped being true five months ago. A suite that grew is not a defect; a count
that never says it is a record is.

THE FIX IS TO DATE THE RECORD, NOT TO CHASE THE NUMBER. Updating 259 to 1287
would rot the same way, and the next person to run the gate would have to do it
again -- the value is not the point, the fact that it WAS measured at a moment
is. Each sentence now names the commit and the date it was true. Nothing else in
those documents changes.

WHAT IS PINNED
--------------
`undated_suite_counts()` returns every whole-suite count claim that is not
scoped by a date, either in its own window (beside a commit-ish token) or by an
enclosing dated heading. The guard drives it over the live `docs/` and requires
nothing. The negative control drives the SAME function over the four pre-fix
blobs pinned as literal shas and requires it to name each number -- so it fails
on the pre-fix tree BY VALUE, not by a missing key, an AttributeError or a skip.

EXPERIMENT_LOG.md:12 is deliberately NOT flagged: it sits under
"## 2026-09-07 — Parameter lane separation and review" and reads "48 tests
passed" in the past tense, so it is already a dated record. That arm is a
counter-example in the controls, not an exemption in the predicate -- if the
heading-date rule were dropped, this control fails and says so.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs"
REPO = DOCS.parent

#: The blobs of the docs BEFORE this fix, pinned as literal shas. Never `HEAD:`
#: -- HEAD moves past the fix the moment it is committed and a pin written that
#: way would become a pin on the repaired file.
PREFIX = {
    "AUDIT_FINDINGS.md": "1fb396aae621956be351158a948cd6c6dfde9673",
    "FINISH_STATUS.md": "ee941a9c3af9ae3b9a4da40ff1215156e0e43430",
    "HARD_BLOCKER_PROGRESS.md": "219e7a57606554f9ad6b63fe6b75e8ce16e58ca7",
    "INTEGER_WRAPAROUND_AUDIT.md": "041549ee17dba0db6ba23b4eed6ff351e625ea07",
}

#: A phrase that marks a claim about the size of the WHOLE suite rather than
#: about one named file. Each was read out of the docs, not guessed.
_SUITE = re.compile(
    r"full\s+test\s+suite|full\s+python\s+suite|full\s+verification"
    r"|stack\s+gate|\btests?\s+pass(?:es|ed)?\b",
    re.IGNORECASE,
)
_COUNT = re.compile(r"(\d+)\s+tests?\b", re.IGNORECASE)
#: A commit-ish token, as the docs spell one once it names a moment.
_SHA = re.compile(r"\b[0-9a-f]{7,40}\b")
_DATE = re.compile(r"\b20\d\d-\d\d-\d\d\b")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")

#: How far from a number its own dating evidence may sit. The repaired sentences
#: carry both the sha and the date within ~40 characters of the figure.
_WINDOW = 200


def undated_suite_counts(text: str) -> list[tuple[int, int, str]]:
    """Every whole-suite count claim with no date scoping it.

    Returns (line, claimed, quoted) so a failure names the number and the
    sentence an operator would have read.

    WORKS ON PARAGRAPHS, NOT LINES, and that is a repair to this instrument.
    The first version scanned line by line and MISSED
    INTEGER_WRAPAROUND_AUDIT.md:16, whose claim is hard-wrapped in the source:

        ...rejected by the audit. Current full verification
        runs 106 tests.

    The phrase that marks a whole-suite count and the number itself sat on
    different lines, so a per-line predicate found neither. The negative
    control below caught it -- which is the whole reason a control drives a
    pinned pre-fix blob instead of trusting the predicate's own shape.
    """
    lines = text.splitlines()

    # The nearest preceding heading, which is how a dated log entry scopes the
    # numbers beneath it.
    heading_at: dict[int, str] = {}
    current = ""
    for index, line in enumerate(lines):
        if _HEADING.match(line):
            current = line
        heading_at[index] = current

    found: list[tuple[int, int, str]] = []
    for first, last in _paragraphs(lines):
        block = "\n".join(lines[first:last])
        if not _SUITE.search(block):
            continue
        # Dated either beside the figure, or by the heading the block sits
        # under. Both are how a record says WHEN it was taken.
        lo = max(0, first - 2)
        hi = min(len(lines), last + 3)
        window = "\n".join(lines[lo:hi])
        dated_here = bool(_SHA.search(window)) and bool(_DATE.search(window))
        dated_by_heading = bool(_DATE.search(heading_at[first]))
        if dated_here or dated_by_heading:
            continue
        for offset, line in enumerate(lines[first:last]):
            count = _COUNT.search(line)
            if not count:
                continue
            found.append((first + offset + 1, int(count.group(1)),
                          " ".join(block.split())[:160]))
    return found


def _paragraphs(lines: list[str]) -> list[tuple[int, int]]:
    """(start, end) line ranges of blank-line-separated blocks.

    A heading is its own block so a heading line is never merged with the prose
    beneath it -- the heading is what dates the prose, not the other way round.
    """
    blocks: list[tuple[int, int]] = []
    start: int | None = None
    for index, line in enumerate(lines):
        if _HEADING.match(line):
            if start is not None:
                blocks.append((start, index))
                start = None
            blocks.append((index, index + 1))
            continue
        if not line.strip():
            if start is not None:
                blocks.append((start, index))
                start = None
            continue
        if start is None:
            start = index
    if start is not None:
        blocks.append((start, len(lines)))
    return blocks


def _prefix_text(name: str) -> str:
    """The pinned PRE-FIX bytes of one doc, decoded as utf-8."""
    proc = subprocess.run(
        ["git", "cat-file", "blob", PREFIX[name]],
        cwd=str(REPO),
        capture_output=True,
    )
    assert proc.returncode == 0, (
        f"cannot read pinned blob {PREFIX[name]} for {name}: "
        f"{proc.stderr.decode('utf-8', 'replace')[:300]}"
    )
    return proc.stdout.decode("utf-8")


# -- guards: these FAIL on the pre-fix docs -----------------------------------


def test_no_doc_states_a_suite_count_without_dating_it() -> None:
    """PIN -- measured: each of the four docs published a bare total."""
    stale: list[str] = []
    for doc in sorted(DOCS.glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        for line, claimed, quoted in undated_suite_counts(text):
            stale.append(f"{doc.name}:{line} states {claimed} tests with no "
                         f"date scoping it: {quoted[:120]}")
    assert not stale, (
        "a whole-suite test count that names no moment reads as current "
        "state and rots silently -- date it with the commit and day it was "
        "true, or say it is a record:\n  " + "\n  ".join(stale)
    )


def test_the_census_reaches_a_population() -> None:
    """GUARD. A predicate that matched nothing would make the pin vacuous."""
    total = 0
    for doc in sorted(DOCS.glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if _SUITE.search(line) and _COUNT.search(line):
                total += 1
    assert total >= 5, (
        f"only {total} whole-suite count claims exist in docs/; the predicate "
        f"or the phrase list broke, it is not that the docs got shorter"
    )


# -- negative control: proves the guard above is load-bearing -----------------


def test_negative_control_prefix_docs_publish_bare_counts() -> None:
    """DETAIL. The pinned pre-fix docs must FAIL, naming each number."""
    expected = {
        "AUDIT_FINDINGS.md": 649,
        "HARD_BLOCKER_PROGRESS.md": 259,
        "FINISH_STATUS.md": 45,
        "INTEGER_WRAPAROUND_AUDIT.md": 106,
    }
    for name, number in expected.items():
        findings = undated_suite_counts(_prefix_text(name))
        hit = [f for f in findings if f[1] == number]
        assert hit, (
            f"{name} at pinned blob {PREFIX[name]} did NOT reproduce the "
            f"defect (no undated {number}-test claim), so the guard is not "
            f"measuring anything: {findings}"
        )


# -- controls: these must PASS on BOTH trees ----------------------------------


def test_control_a_dated_heading_already_scopes_its_numbers() -> None:
    """CONTROL. EXPERIMENT_LOG.md was never broken; the predicate must say so.

    Its "48 tests passed" sits under "## 2026-09-07 — ...". If the heading rule
    is dropped this control fails, which is the point: an exemption in the
    predicate would hide the same defect elsewhere.
    """
    text = (
        "## 2026-09-07 — Parameter lane separation and review\n"
        "\n"
        "- Full test suite: 48 tests passed.\n"
    )
    assert undated_suite_counts(text) == []


def test_control_a_bare_count_is_caught_by_value() -> None:
    """CONTROL. Proves the predicate is not a hedge that fires on everything."""
    text = "- 259 tests pass.\n"
    findings = undated_suite_counts(text)
    assert [(line, claimed) for line, claimed, _ in findings] == [(1, 259)]


def test_control_a_sha_without_a_date_is_not_a_record() -> None:
    """CONTROL. A bare commit id is a pointer, not a moment.

    The repaired sentences carry both, so requiring both keeps a future editor
    from satisfying the guard by pasting a hash and still asserting a present
    tense total.
    """
    text = "- At commit 6493ad0 the stack gate reported 649 tests passed.\n"
    findings = undated_suite_counts(text)
    assert [f[1] for f in findings] == [649], (
        "a commit id with no date must not count as dating a count: "
        f"{findings}"
    )


def test_control_a_phrase_with_no_number_is_ignored() -> None:
    """CONTROL. "every test passes" is not a count and has nothing to date."""
    assert undated_suite_counts("- every test passes.\n") == []


def test_control_the_four_repaired_sentences_are_now_dated() -> None:
    """CONTROL. The live docs must satisfy the rule the prefix docs break."""
    for name in PREFIX:
        text = (DOCS / name).read_text(encoding="utf-8", errors="replace")
        assert undated_suite_counts(text) == [], (
            f"{name} still carries an undated whole-suite count: "
            f"{undated_suite_counts(text)}"
        )
