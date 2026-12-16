"""THE PROTOCOL5 DOC STATED A TEST COUNT WITH NO OWNER, SO THE CENSUS DROPPED IT.

THE DEFECT, MEASURED 2026-12-15 on C:/REPOS/chitin-pqct (research/rust-vectors).

`docs/PROTOCOL5.md:35` opened its evidence section with

    ## Verified discrimination (9 tests)

and named no test file anywhere in the document. `tests/test_documented_test_counts.py`
reads a count as a claim only when a `tests/test_*.py` reference sits inside the
attribution window; with no reference at any distance the claim was EXCLUDED, not
checked. Measured by value: `classify(PROTOCOL5.md)` returned `([], [(35, 9)])`,
so `census()` counted the number in `excluded` and never compared it to collection.

The figure had also drifted: at the commit that wrote the doc (68e00be) the file
`tests/test_protocol5.py` held 9 test functions, and three later commits added 4
more -- pytest collects 13 today. A count that no instrument reads is the same
shape this repo records elsewhere (a figure nothing measures), and the drift is
the same mechanism the census exists to catch: work landed, the citation did not
follow.

THE FIX: the sentence now names its file and its collected count
(`## Verified discrimination (13 tests, `tests/test_protocol5.py`)`), which makes
the census attribute it and compare it the same way it compares every other claim.

WHAT IS PINNED HERE
  * the shipped census ATTRIBUTES a claim in PROTOCOL5.md to tests/test_protocol5.py
    (not an exclusion), and the stated number equals what pytest collects.
  * no exclusion remains in that document's class, and the census's orphan check
    stays silent over the real docs.
  * by-value control on the pre-fix doc blob 9b55e4ba: the census saw `([], [(35, 9)])`
    -- excluded, never checked.
  * mutation control: changing the stated 13 to 99 in memory is attributed with 99,
    so the arm cannot pass on a parser that stopped reading the sentence.
  * anti-vacuity: the census still reaches a real population (>=16 attributed claims).
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
DOC = DOCS / "PROTOCOL5.md"
TEST_FILE = "tests/test_protocol5.py"
PRE_FIX_BLOB = "9b55e4ba67b2e25d5d585e727f6abf35e167e999"


def _census():
    spec = importlib.util.spec_from_file_location(
        "dtc_shipped", REPO / "tests/test_documented_test_counts.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _collected(path: str) -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", str(REPO / path), "-q", "--collect-only"],
        capture_output=True, text=True, cwd=str(REPO),
    )
    import re
    found = re.search(r"(\d+) tests? collected", out.stdout)
    assert found, f"pytest collected nothing for {path}: {out.stdout[-400:]}"
    return int(found.group(1))


def _blob(sha: str) -> str:
    proc = subprocess.run(["git", "cat-file", "blob", sha], cwd=REPO,
                          capture_output=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, f"cannot materialise {sha}: {proc.stderr[-300:]}"
    return proc.stdout


def test_the_protocol5_claim_is_attributed_and_matches_collection() -> None:
    """GUARD. The count is read by the census and equals pytest's own collection."""
    census = _census()
    text = DOC.read_text(encoding="utf-8", errors="replace")
    attributed, excluded = census.classify(text)
    hits = [a for a in attributed if a[2] == TEST_FILE]
    assert hits, (
        f"the census attributes nothing in PROTOCOL5.md to {TEST_FILE}; "
        f"attributed={attributed} excluded={excluded}"
    )
    _line, claimed, path, _gap = hits[0]
    actual = _collected(path)
    assert claimed == actual, (
        f"PROTOCOL5.md states {claimed} tests for {path}, which collects {actual}"
    )
    assert excluded == [], f"PROTOCOL5.md still has excluded count claims: {excluded}"


def test_no_exclusion_is_left_in_a_doc_that_names_a_test_file() -> None:
    """GUARD. The orphan-exclusion check stays silent over the real docs."""
    census = _census()
    assert census.exclusions_whose_doc_cites_a_test_file() == []


def test_by_value_the_pre_fix_blob_was_excluded_not_read() -> None:
    """CONTROL. The pre-fix doc carried (9 tests) and the census dropped it."""
    text = _blob(PRE_FIX_BLOB)
    assert "(9 tests)" in text, "pre-fix blob does not hold the (9 tests) claim"
    attributed, excluded = _census().classify(text)
    assert attributed == [], f"the pre-fix blob was attributed: {attributed}"
    assert excluded == [(35, 9)], f"expected the (35, 9) exclusion, got {excluded}"


def test_control_a_mutated_count_is_attributed_with_the_new_number() -> None:
    """COUNTER-ARM. The census reads whatever number the sentence states."""
    census = _census()
    text = DOC.read_text(encoding="utf-8", errors="replace")
    mutated = text.replace("## Verified discrimination (13 tests",
                           "## Verified discrimination (99 tests", 1)
    assert mutated != text, "the mutation anchor is gone from PROTOCOL5.md"
    attributed, _excluded = census.classify(mutated)
    got = [a for a in attributed if a[2] == TEST_FILE]
    assert got and got[0][1] == 99, (
        f"a mutated count was not attributed with its new value: {attributed}"
    )


def test_the_census_still_reaches_a_real_population() -> None:
    """ANTI-VACUITY. A census that parsed nothing would satisfy every arm above."""
    claims, _excluded = _census().census()
    assert len(claims) >= 16, f"census found only {len(claims)} attributed claims"
