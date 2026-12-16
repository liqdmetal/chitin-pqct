"""A DOC COUNT BESIDE A MODULE PATH WAS EXCLUDED, NOT CHECKED; NAMING THE TEST FILE MADE ITS DATED SUITE RECORD AN ORPHAN.

THE DEFECT, MEASURED 2026-12-16 on C:/REPOS/chitin-pqct (research/rust-vectors).

`docs/HARD_BLOCKER_PROGRESS.md:147` read:

    (`pqct/three_transcript_extraction.py`, 17 tests).

It named a MODULE path, not a test file, so the documented-count census
(`tests/test_documented_test_counts.py`) found no `tests/test_*.py` reference
inside its attribution window and EXCLUDED the claim.  Measured by value:

    classify(HARD_BLOCKER_PROGRESS.md) -> excluded [(5, 259), (147, 17)]

`tests/test_three_transcript_extraction.py` collects 17 today, so the number
was right; the sentence gave the census nothing to attribute it to.

THE SECOND HALF, WHICH ONLY APPEARS ONCE THE FIRST IS FIXED.  The document
named no test file anywhere, which is why the census's ORPHAN check
(`exclusions_whose_doc_cites_a_test_file`) stayed silent over it.  Naming
`tests/test_three_transcript_extraction.py` in the sentence makes the document
name a test file for the first time, and then the dated WHOLE-SUITE record at
:5 ("259 tests passed at commit da5149f (2026-09-09)") becomes an "orphan
exclusion" although it names no file by construction and is already owned and
checked by `tests/test_suite_counts_are_dated_records.py` (it is dated, so that
instrument passes it).  Measured: orphans -> [('HARD_BLOCKER_PROGRESS.md', 5,
259)] BEFORE the sibling rule was taught to the orphan check.

THE FIX:
  * `docs/HARD_BLOCKER_PROGRESS.md:147` now names its owning test file:
    "(`pqct/three_transcript_extraction.py`, pinned by
    `tests/test_three_transcript_extraction.py`, 17 tests)".
  * the orphan check recognises a whole-suite record (`whole_suite_record_lines`,
    the same phrase vocabulary as the sibling instrument) and does not call it an
    orphan -- a suite-wide count names no file, so this census can never
    attribute it, and the two instruments partition the work instead of one
    reporting an exclusion the other already checks.  Every other exclusion in a
    doc that names a test file is still flagged.

WHAT IS PINNED HERE
  * the sentence is ATTRIBUTED by the shipped census to
    tests/test_three_transcript_extraction.py, and the stated number equals what
    pytest collects.
  * the orphan check is silent over the real docs today.
  * by-value control on pre-fix doc blob bfa50d40: the census EXCLUDED (147, 17).
  * by-value control on pre-fix census blob 51ac5f36: with the doc fixed and the
    old orphan rule, the document's own dated suite record was reported as an
    orphan (('HARD_BLOCKER_PROGRESS.md', 5, 259)) -- the rule change is
    load-bearing, not cosmetic.
  * mutation control: changing 17 to 99 in memory is attributed with 99.
  * anti-vacuity: the census still reaches a real population (>=16 attributed
    claims); and a planted per-file orphan in a doc that also carries a suite
    record is STILL flagged (the suite rule is not a blank cheque).
"""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
DOC = DOCS / "HARD_BLOCKER_PROGRESS.md"
TEST_FILE = "tests/test_three_transcript_extraction.py"
PRE_FIX_DOC_BLOB = "bfa50d40b9c64cb373f81723a41f8175463d3e81"
PRE_FIX_CENSUS_BLOB = "51ac5f366e3244690774888967922e3860016d12"


def _census():
    spec = importlib.util.spec_from_file_location(
        "dtc_shipped_3t", REPO / "tests/test_documented_test_counts.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _blob(sha: str) -> str:
    proc = subprocess.run(["git", "cat-file", "blob", sha], cwd=REPO,
                          capture_output=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, f"cannot materialise {sha}: {proc.stderr[-300:]}"
    return proc.stdout


def _collected(path: str) -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", str(REPO / path), "-q", "--collect-only"],
        capture_output=True, text=True, cwd=str(REPO),
    )
    found = re.search(r"(\d+) tests? collected", out.stdout)
    assert found, f"pytest collected nothing for {path}: {out.stdout[-400:]}"
    return int(found.group(1))


def test_the_three_transcript_claim_is_attributed_and_matches_collection() -> None:
    """GUARD. The count is read by the census and equals pytest's own collection."""
    census = _census()
    text = DOC.read_text(encoding="utf-8", errors="replace")
    attributed, excluded = census.classify(text)
    hits = [a for a in attributed if a[2] == TEST_FILE]
    assert hits, (
        f"the census attributes nothing in HARD_BLOCKER_PROGRESS.md to "
        f"{TEST_FILE}: attributed={attributed} excluded={excluded}"
    )
    _line, claimed, path, _gap = hits[0]
    actual = _collected(path)
    assert claimed == actual, (
        f"HARD_BLOCKER_PROGRESS.md states {claimed} tests for {path}, which "
        f"collects {actual}"
    )


def test_the_dated_suite_record_is_not_called_an_orphan() -> None:
    """GUARD. The orphan check stays silent over the real docs."""
    census = _census()
    assert census.exclusions_whose_doc_cites_a_test_file() == []


def test_by_value_the_pre_fix_blob_excluded_the_claim() -> None:
    """CONTROL. The pre-fix doc carried 17 tests beside a module path only."""
    text = _blob(PRE_FIX_DOC_BLOB)
    assert TEST_FILE not in text, "pre-fix doc already names the test file"
    attributed, excluded = _census().classify(text)
    assert attributed == [], f"the pre-fix blob was attributed: {attributed}"
    assert (147, 17) in excluded, f"expected exclusion (147, 17), got {excluded}"


def test_by_value_the_old_orphan_rule_flagged_the_suite_record(tmp_path: Path) -> None:
    """CONTROL. With the doc fixed and the OLD orphan rule, the suite record."""
    old_src = _blob(PRE_FIX_CENSUS_BLOB)
    module_path = tmp_path / "old_census.py"
    module_path.write_text(old_src, encoding="utf-8")
    spec = importlib.util.spec_from_file_location("dtc_old", module_path)
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    orphans = old.exclusions_whose_doc_cites_a_test_file(DOCS)
    assert ("HARD_BLOCKER_PROGRESS.md", 5, 259) in orphans, (
        f"the old orphan rule did not flag the dated suite record: {orphans}"
    )


def test_control_a_mutated_count_is_attributed_with_the_new_number() -> None:
    """COUNTER-ARM. The census reads whatever number the sentence states."""
    census = _census()
    text = DOC.read_text(encoding="utf-8", errors="replace")
    mutated = text.replace(", 17 tests). Two transcripts", ", 99 tests). Two transcripts", 1)
    assert mutated != text, "the mutation anchor is gone from HARD_BLOCKER_PROGRESS.md"
    attributed, _excluded = census.classify(mutated)
    got = [a for a in attributed if a[2] == TEST_FILE]
    assert got and got[0][1] == 99, (
        f"a mutated count was not attributed with its new value: {attributed}"
    )


def test_control_a_per_file_orphan_beside_a_suite_record_is_still_flagged(tmp_path: Path) -> None:
    """COUNTER-ARM. The suite-record rule is not a blank cheque."""
    docs = tmp_path / "docs"
    docs.mkdir()
    filler = "y" * (400 + 60)
    (docs / "PLANTED.md").write_text(
        "Full test suite: 259 tests passed at commit da5149f (2026-09-09).\n"
        f"See tests/test_recovery.py. {filler} Then unrelated prose (9 tests).\n",
        encoding="utf-8",
    )
    orphans = _census().exclusions_whose_doc_cites_a_test_file(docs)
    assert any(o[0] == "PLANTED.md" and o[2] == 9 for o in orphans), (
        f"a planted per-file orphan beside a suite record was not flagged: {orphans}"
    )


def test_the_census_still_reaches_a_real_population() -> None:
    """ANTI-VACUITY. A census that parsed nothing would satisfy every arm above."""
    claims, _excluded = _census().census()
    assert len(claims) >= 16, f"census found only {len(claims)} attributed claims"
