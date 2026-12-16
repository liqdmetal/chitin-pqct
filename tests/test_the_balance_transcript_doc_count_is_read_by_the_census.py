"""THE BALANCE-TRANSCRIPT DOC STATED A TEST COUNT WITH NO OWNER, SO THE CENSUS DROPPED IT.

THE DEFECT, MEASURED 2026-12-16 on C:/REPOS/chitin-pqct (research/rust-vectors).

`docs/BALANCE_TRANSCRIPT.md:37` opened its "Verified behavior" section with

    7 tests: conserved 3-amount transaction composes with all proofs ...

and the document named no test file anywhere.  `tests/test_documented_test_counts.py`
reads a count as a claim only when a `tests/test_*.py` reference sits inside the
attribution window; with no reference at any distance the claim was EXCLUDED, not
checked.  Measured by value: `classify(BALANCE_TRANSCRIPT.md)` returned
`([], [(37, 7)])`, so `census()` counted the number in `excluded` and never
compared it to collection.

The same document also states the claim is about `pqct.balance_transcript`, so
the owning file is `tests/test_balance_transcript.py` (7 collected today, which
is the stated number).  The count was right; the sentence just gave the census
nothing to attribute it to, which is the same reach gap `docs/PROTOCOL5.md`
carried before its sentence named its file.

THE FIX: the sentence now names its file and its collected count
(`tests/test_balance_transcript.py` (7 tests)), which makes the census attribute
it and compare it the same way it compares every other claim.

WHAT IS PINNED HERE
  * the shipped census ATTRIBUTES a claim in BALANCE_TRANSCRIPT.md to
    tests/test_balance_transcript.py (not an exclusion), and the stated number
    equals what pytest collects.
  * no exclusion remains in that document's class, and the census's orphan check
    stays silent over the real docs.
  * by-value control on the pre-fix doc blob 0532edb3: the census saw
    `([], [(37, 7)])` -- excluded, never checked.
  * mutation control: changing the stated 7 to 99 in memory is attributed with
    99, so the arm cannot pass on a parser that stopped reading the sentence.
  * anti-vacuity: the census still reaches a real population (>=16 attributed
    claims).
"""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
DOC = DOCS / "BALANCE_TRANSCRIPT.md"
TEST_FILE = "tests/test_balance_transcript.py"
PRE_FIX_BLOB = "0532edb3b650708f815939f171e4de6ddd6b268b"


def _census():
    spec = importlib.util.spec_from_file_location(
        "dtc_shipped_bt", REPO / "tests/test_documented_test_counts.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _collected(path: str) -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", str(REPO / path), "-q", "--collect-only"],
        capture_output=True, text=True, cwd=str(REPO),
    )
    found = re.search(r"(\d+) tests? collected", out.stdout)
    assert found, f"pytest collected nothing for {path}: {out.stdout[-400:]}"
    return int(found.group(1))


def _blob(sha: str) -> str:
    proc = subprocess.run(["git", "cat-file", "blob", sha], cwd=REPO,
                          capture_output=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, f"cannot materialise {sha}: {proc.stderr[-300:]}"
    return proc.stdout


def test_the_balance_transcript_claim_is_attributed_and_matches_collection() -> None:
    """GUARD. The count is read by the census and equals pytest's own collection."""
    census = _census()
    text = DOC.read_text(encoding="utf-8", errors="replace")
    attributed, excluded = census.classify(text)
    hits = [a for a in attributed if a[2] == TEST_FILE]
    assert hits, (
        f"the census attributes nothing in BALANCE_TRANSCRIPT.md to {TEST_FILE}; "
        f"attributed={attributed} excluded={excluded}"
    )
    _line, claimed, path, _gap = hits[0]
    actual = _collected(path)
    assert claimed == actual, (
        f"BALANCE_TRANSCRIPT.md states {claimed} tests for {path}, which collects {actual}"
    )
    assert excluded == [], f"BALANCE_TRANSCRIPT.md still has excluded count claims: {excluded}"


def test_no_exclusion_is_left_in_a_doc_that_names_a_test_file() -> None:
    """GUARD. The orphan-exclusion check stays silent over the real docs."""
    census = _census()
    assert census.exclusions_whose_doc_cites_a_test_file() == []


def test_by_value_the_pre_fix_blob_was_excluded_not_read() -> None:
    """CONTROL. The pre-fix doc carried (7 tests) and the census dropped it."""
    text = _blob(PRE_FIX_BLOB)
    assert "tests/test_balance_transcript.py" not in text, (
        "pre-fix blob already names the test file; the pin is aimed at the wrong revision"
    )
    assert "7 tests:" in text, "pre-fix blob does not hold the 7 tests claim"
    attributed, excluded = _census().classify(text)
    assert attributed == [], f"the pre-fix blob was attributed: {attributed}"
    assert excluded == [(37, 7)], f"expected the (37, 7) exclusion, got {excluded}"


def test_control_a_mutated_count_is_attributed_with_the_new_number() -> None:
    """COUNTER-ARM. The census reads whatever number the sentence states."""
    census = _census()
    text = DOC.read_text(encoding="utf-8", errors="replace")
    mutated = text.replace("(7 tests): conserved 3-amount", "(99 tests): conserved 3-amount", 1)
    assert mutated != text, "the mutation anchor is gone from BALANCE_TRANSCRIPT.md"
    attributed, _excluded = census.classify(mutated)
    got = [a for a in attributed if a[2] == TEST_FILE]
    assert got and got[0][1] == 99, (
        f"a mutated count was not attributed with its new value: {attributed}"
    )


def test_the_census_still_reaches_a_real_population() -> None:
    """ANTI-VACUITY. A census that parsed nothing would satisfy every arm above."""
    claims, _excluded = _census().census()
    assert len(claims) >= 16, f"census found only {len(claims)} attributed claims"
