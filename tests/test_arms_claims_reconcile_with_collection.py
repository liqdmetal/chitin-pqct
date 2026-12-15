"""THE DOCUMENTED-COUNT CENSUS MATCHES `N tests` AND IS BLIND TO `N arms`.

THE DEFECT, MEASURED 2026-12-12 on DESKTOP-V52NF2O at HEAD (research/rust-vectors)
-------------------------------------------------------------------------------
`tests/test_documented_test_counts.py` opens by stating the population it
defends: "Sixteen places in `docs/` state a test count as evidence for a claim",
and it pins that census with `_CLAIM = re.compile(r"\\(?(\\d+)\\s+tests?\\b")`.

That regex cannot match the word `arms`. Measured over `docs/*.md`:

    38 claims of the form "N tests"      <- the instrument's whole population
    11 claims of the form "N arms"        <- matched by NOTHING

So the census's own opening sentence states a SAMPLE and calls it its POPULATION
-- the shape this repository keeps finding. A count claim is not the word
"tests"; it is a NUMBER ATTACHED TO A COUNTED THING, and `arms` is the unit this
repo's roadmap reaches for most often when the thing counted is a test case
(`(7 tests: 4 guards, 3 controls)` and `(7 arms)` name the same population).

WHAT THIS FILE PINS, AND WHAT IT DOES NOT CLAIM
-----------------------------------------------
It pins the reconciliation of the FILE-SCOPED arms claims: those whose sentence
names exactly one test file. Five such claims exist today and all five already
reconcile, so this is COVERAGE, not the repair of a live wrong number, and it is
stated as coverage rather than ticked as a fix.

It does NOT reconcile three further classes, and each exclusion is stated with
its reason rather than dropped silently:

  * SLICE claims. `the four-file range-policy slice (37 arms, 2 s)` and `the ten
    files that actually import range_policy (131 arms, 8 s)` count test cases
    across several files. `pytest --collect-only` on any single file answers a
    different question, so attributing either number to the one file the window
    happens to name would manufacture a stale citation out of a correct one.
  * DATE-SCOPED claims. A sentence carrying `MEASURED <date> at <ref>` attests
    what was collected THEN, so reconciling it against today's collection is the
    wrong question in the other direction.

    BUT A LABEL IS NOT AN EXCUSE, AND MY FIRST DRAFT USED IT AS ONE. That draft
    dropped `(35 arms)` beside `MEASURED 2026-12-06 at 5e89f1c` as "a historical
    measurement" and moved on -- which reads as an audit and asserts nothing.
    MEASURED PROPERLY: `git worktree add --detach 5e89f1c` and run pytest there
    collects **27** arms, not 35, and the blob carries 34 asserts, so 35 did not
    reproduce at its own ref either. The number was not date-scoped-and-correct,
    it was simply wrong, and the label hid it.

    It is corrected in the same commit to `(27 arms at that commit)`, and
    `test_no_dated_claim_hides_behind_the_label` now requires the real tree to
    hold ZERO date-scoped arms claims. The reason string stays because a control
    drives it by value; the population stays empty on purpose, so a future dated
    claim is a build failure that forces re-derivation rather than a free pass.

    The neighbouring `15 data rows` sentence in the same paragraph IS correct,
    and that is a measurement rather than a concession: at `5e89f1c` the register
    carried exactly 15 data rows (I counted the blob), and it carries 19 now.
  * Claims with no file in the window. There is no owner to attribute to.

A GUARD THAT WALKS WHATEVER IT FINDS IS NOT A GUARD, so the population is
asserted as a MINIMUM in both directions: too few attributed claims means the
parser broke, and a census that found zero would satisfy "no stale claims"
vacuously.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs"
REPO = DOCS.parent

#: An arms claim: "(7 arms)", "(35 arms)", "37 arms".
_ARMS_CLAIM = re.compile(r"\(?(\d+)\s+arms?\b", re.IGNORECASE)

#: A test file reference, as the docs spell it.
_FILE = re.compile(r"tests/test_[a-z0-9_]+\.py")

#: How far from a number a file reference may sit and still own it. Same window
#: the shipped census uses, so the two instruments cannot disagree about
#: attribution before they disagree about anything else.
_WINDOW = 320

#: Words that make a window describe a SLICE rather than one file.
_SLICE_HINT = re.compile(r"\bslice\b|\bfiles that\b|\bimport\b", re.IGNORECASE)

#: A date-scoped claim: a measurement attested at a commit, not a live figure.
_DATED = re.compile(r"MEASURED\s+\d{4}-\d{2}-\d{2}[^.]{0,80}?`?[0-9a-f]{7,40}`?")

#: The commit a date-scoped claim attests, so the exclusion can be MEASURED.
#:
#: THIS EXISTS BECAUSE "DATE-SCOPED" WAS DOING THE WORK OF "UNCHECKED". The
#: first draft of this file dropped every dated claim with a reason and moved on,
#: which is the shape this repository keeps finding: a label that reads as an
#: audit and asserts nothing. A dated claim is checkable -- the ref is in the
#: sentence and `git cat-file` has the bytes -- so the exclusion is only honest
#: if the number is re-derived FROM THAT REF.
_AT_REF = re.compile(r"MEASURED\s+(\d{4}-\d{2}-\d{2})\s+at\s+`?(?:commit\s+)?([0-9a-f]{7,40})`?")


def arms_claims(text: str) -> tuple[list[tuple[int, int, str]], list[tuple[int, int, str]]]:
    """Every arms claim in one document, split into (file_scoped, excluded).

    `excluded` carries each dropped claim with the reason it was dropped, so an
    exclusion is a stated fact rather than a silent omission.
    """
    file_scoped: list[tuple[int, int, str]] = []
    excluded: list[tuple[int, int, str]] = []
    for match in _ARMS_CLAIM.finditer(text):
        line = text[: match.start()].count("\n") + 1
        claimed = int(match.group(1))
        lo = max(0, match.start() - _WINDOW)
        hi = min(len(text), match.end() + _WINDOW)
        window = text[lo:hi]
        files = sorted(set(_FILE.findall(window)))
        if not files:
            excluded.append((line, claimed, "no test file in the window"))
            continue
        if len(files) > 1:
            excluded.append((line, claimed, "names %d test files" % len(files)))
            continue
        if _SLICE_HINT.search(window):
            excluded.append((line, claimed, "describes a slice, not this file"))
            continue
        if _DATED.search(window):
            excluded.append((line, claimed, "date-scoped historical measurement"))
            continue
        file_scoped.append((line, claimed, files[0]))
    return file_scoped, excluded


def all_arms_claims(docs: Path | None = None):
    root = DOCS if docs is None else docs
    scoped, excluded = [], []
    for doc in sorted(root.glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        for line, claimed, path in arms_claims(text)[0]:
            scoped.append((doc.name, line, claimed, path))
        for line, claimed, why in arms_claims(text)[1]:
            excluded.append((doc.name, line, claimed, why))
    return scoped, excluded


@pytest.fixture(scope="module")
def collected() -> dict[str, int]:
    """`pytest --collect-only` per cited file — the repo's own instrument."""
    counts: dict[str, int] = {}
    scoped, _ = all_arms_claims()
    for path in sorted({p for _, _, _, p in scoped}):
        full = REPO / path
        if not full.exists():
            continue
        out = subprocess.run(
            [sys.executable, "-m", "pytest", str(full), "-q", "--collect-only"],
            capture_output=True,
            text=True,
            cwd=str(REPO),
        )
        found = re.search(r"(\d+) tests? collected", out.stdout)
        if found:
            counts[path] = int(found.group(1))
    return counts


def test_the_census_reaches_a_real_population() -> None:
    """GUARD. A census that attributed nothing would satisfy the guard below."""
    scoped, excluded = all_arms_claims()
    assert len(excluded) >= 5, (
        "the arms census attributed nothing and excluded %d -- measured 2026-12-12 "
        "it excludes at least 5 (two slice claims and the date-scoped one). A "
        "shrunken population means the parse broke, not that the docs got "
        "shorter." % len(excluded)
    )
    assert len(scoped) >= 5, (
        "the arms census found only %d file-scoped claims; measured 2026-12-12 it "
        "finds 5. Zero would make every arm below vacuous." % len(scoped)
    )


def test_every_file_scoped_arms_claim_reconciles(collected: dict[str, int]) -> None:
    """GUARD. An arms claim is the claim's own evidence; nothing re-derived it."""
    scoped, _ = all_arms_claims()
    assert collected, "collection reached no cited file, so this guard is vacuous"
    stale = []
    for doc, line, claimed, path in scoped:
        actual = collected.get(path)
        if actual is None:
            stale.append(
                "%s:%d claims %d arms for %s, which pytest could not collect -- "
                "the number beside it is uncheckable" % (doc, line, claimed, path))
            continue
        if actual != claimed:
            stale.append("%s:%d claims %d arms for %s, which collects %d"
                         % (doc, line, claimed, path, actual))
    assert not stale, (
        "documented arm counts that pytest does not collect (an arms claim is "
        "the sentence's own evidence, and a count one too high reads as "
        "coverage that is not there):\n  " + "\n  ".join(stale))


def test_no_dated_claim_hides_behind_the_label() -> None:
    """GUARD. A reason string that can excuse a wrong number is not an audit.

    The single dated arms claim in this tree stated 35 where its own ref collects
    27. It was dropped here with the label "date-scoped historical measurement"
    and nothing looked again -- the same shape as a rendered marker asserted only
    by its absence. This arm requires the real tree to hold NONE, so the next
    dated claim is a build failure: either re-derive it at its ref or correct it.
    """
    _, excluded = all_arms_claims()
    dated = [(d, l, c) for d, l, c, why in excluded
             if why == "date-scoped historical measurement"]
    assert not dated, (
        "a dated arms claim is being excluded rather than re-derived, so its "
        "number is unchecked. Re-derive it at the ref the sentence names (a "
        "detached worktree plus pytest --collect-only answers it), correct the "
        "sentence, or delete it: %r" % (dated,))


def test_every_excluded_claim_states_a_reason() -> None:
    """GUARD. An exclusion with no reason is an omission wearing a label."""
    _, excluded = all_arms_claims()
    blank = [(d, l, c) for d, l, c, why in excluded if not why.strip()]
    assert not blank, "arms claims excluded with no stated reason: %r" % (blank,)


def test_control_the_shipped_census_regex_cannot_see_an_arms_claim() -> None:
    """CONTROL. The defect BY VALUE: the shipped regex misses, the new one sees.

    This arm fails if `_CLAIM` ever grows an `arms` alternative, because then
    the finding recorded here would be stale and this file would be measuring a
    repair that already happened.
    """
    sys.path.insert(0, str(REPO / "tests"))
    import test_documented_test_counts as shipped

    sample = "Pinned by `tests/test_limitations_register.py` (35 arms)."
    assert not shipped._CLAIM.findall(sample), (
        "the shipped census regex now matches an arms claim, so this whole file "
        "is measuring a defect that no longer exists -- delete it or repoint it")
    mine = _ARMS_CLAIM.findall(sample)
    assert mine == ["35"], "the arms census did not match its own sample: %r" % (mine,)


def test_control_a_stale_arms_claim_is_flagged_by_value() -> None:
    """CONTROL. A synthetic stale claim must be caught, and a correct one left.

    Written against the census FUNCTION rather than a copy of it, so the control
    cannot agree with itself.
    """
    good = "Pinned by `tests/test_limitations_register.py` (31 arms)."
    bad = "Pinned by `tests/test_limitations_register.py` (35 arms)."
    scoped_good, _ = arms_claims(good)
    scoped_bad, _ = arms_claims(bad)
    assert scoped_good == [(1, 31, "tests/test_limitations_register.py")], scoped_good
    assert scoped_bad == [(1, 35, "tests/test_limitations_register.py")], scoped_bad
    # The reconciliation itself, on the live collection.
    real = subprocess.run(
        [sys.executable, "-m", "pytest", str(REPO / scoped_good[0][2]),
         "-q", "--collect-only"],
        capture_output=True, text=True, cwd=str(REPO))
    found = re.search(r"(\d+) tests? collected", real.stdout)
    assert found, "pytest collected nothing for the fixture file: %s" % real.stdout
    live = int(found.group(1))
    assert scoped_good[0][1] == live, (
        "the fixture's own number does not match collection, so this control is "
        "asserting the wrong constant: %d vs %d" % (scoped_good[0][1], live))
    assert scoped_bad[0][1] != live, (
        "the planted stale number happens to equal collection, so it cannot fail")


def test_control_a_slice_claim_is_excluded_and_says_why() -> None:
    """CONTROL. A slice must not be attributed to the one file it names."""
    slicey = ("the four-file range-policy slice (37 arms, 2 s) over "
              "`tests/test_bound3_coverage_is_reported.py`")
    scoped, excluded = arms_claims(slicey)
    assert scoped == [], (
        "a slice claim was attributed to a single file, which would manufacture "
        "a stale citation out of a correct one: %r" % (scoped,))
    assert excluded and excluded[0][2] == "describes a slice, not this file", excluded


def test_control_a_date_scoped_claim_is_excluded_and_says_why() -> None:
    """CONTROL. A historical attestation is not a live figure."""
    dated = ("MEASURED 2026-12-06 at `5e89f1c`: `tests/test_limitations_register.py` "
             "pins every one of its rows (35 arms).")
    scoped, excluded = arms_claims(dated)
    assert scoped == [], (
        "a date-scoped measurement was reconciled against today's collection: "
        "%r" % (scoped,))
    assert excluded and excluded[0][2] == "date-scoped historical measurement", excluded
