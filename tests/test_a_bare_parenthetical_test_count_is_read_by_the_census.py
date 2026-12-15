"""THE DOCUMENTED-COUNT CENSUS MATCHED `N tests` AND WAS BLIND TO `(N)`.

THE DEFECT, MEASURED 2026-12-15 on DESKTOP-V52NF2O at HEAD (research/rust-vectors)
-------------------------------------------------------------------------------
`docs/MSIS_HARDNESS.md:3` states its evidence as

    Module: `pqct/msis_hardness.py`. Tests: `tests/test_msis_hardness.py` (18).

The number is CORRECT -- pytest collects 18 -- but it is written as a bare
parenthetical with no unit word. `tests/test_documented_test_counts.py` reads
count claims with

    _CLAIM = re.compile(r"\\(?(\\d+)\\s+tests?\\b", re.IGNORECASE)

which requires the word `tests` after the number. Measured 2026-12-15: the
census `attribute()` returns `[]` for that document and `classify()` counts the
claim in neither the attributed nor the excluded list -- it is invisible, not
rejected. Mutating the doc `(18)` -> `(99)` left `test_documented_test_counts.py`
17 passed, so nothing in the tree read the figure.

This is the same shape `tests/test_arms_claims_reconcile_with_collection.py`
records one unit over (`N tests` matched, `N arms` not). A count claim is a
number attached to a counted thing; the unit word is not part of the claim.

WHAT THIS FILE PINS
-------------------
1. Every bare `(N)` count claim written beside a `tests/test_*.py` reference in
   `docs/` must be READ BY THE SHIPPED CENSUS (`attribute()` / `classify()`),
   i.e. either it states the word `tests` so `_CLAIM` matches, or the census
   must learn to read the bare form. Today the population is zero after the
   doc is corrected to `(18 tests)`.
2. The corrected claim is attributed, its figure equals what pytest collects,
   and the document is non-empty in the census.
3. By-value control on the pre-fix doc blob: the shipped census could not see
   it, and the bare-form detector does.
"""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
PINNED_DOC_BLOB = "fab82212b4f3f9cf7b8c612281f5ecd3f12ef328"


def _census():
    spec = importlib.util.spec_from_file_location(
        "dtc_shipped", REPO / "tests/test_documented_test_counts.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


#: A bare parenthetical count right after a test-file reference:
#: "`tests/test_msis_hardness.py` (18)".  It deliberately requires the closing
#: paren to follow the digits, so "(18 tests)" and "(18 tests: 1 guard)" do not
#: match -- those are already the census's own population.
_BARE = re.compile(r"tests/test_[a-z0-9_]+\.py`?[ \t]*\((\d+)\)")

_FILE = re.compile(r"tests/test_[a-z0-9_]+\.py")


def _bare_claims(text: str) -> list[tuple[int, int, str]]:
    """(line, claimed, path) for every bare parenthetical count claim."""
    out: list[tuple[int, int, str]] = []
    for match in _BARE.finditer(text):
        ref = _FILE.search(text, match.start(), match.end())
        path = ref.group(0).rstrip("`") if ref else ""
        out.append((text[: match.start()].count("\n") + 1, int(match.group(1)), path))
    return out


def _unseen_bare_claims(docs: Path | None = None) -> list[str]:
    """Bare claims in docs the shipped census cannot see."""
    census = _census()
    bad: list[str] = []
    for doc in sorted((DOCS if docs is None else docs).glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        for line, claimed, path in _bare_claims(text):
            attributed = census.attribute(text)
            seen = any(p == path and c == claimed for _l, c, p, _g in attributed)
            if not seen:
                bad.append(f"{doc.name}:{line} states ({claimed}) for {path}, "
                           f"and the census cannot see it")
    return bad


def _collected(path: str) -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", str(REPO / path), "-q", "--collect-only"],
        capture_output=True, text=True, cwd=str(REPO),
    )
    found = re.search(r"(\d+) tests? collected", out.stdout)
    assert found, f"pytest collected nothing for {path}: {out.stdout[-400:]}"
    return int(found.group(1))


def test_no_bare_count_claim_is_invisible_to_the_census() -> None:
    """GUARD. A bare `(N)` beside a test file is a count claim the census drops."""
    bad = _unseen_bare_claims()
    assert not bad, "documented counts the census cannot read:\n  " + "\n  ".join(bad)


def test_the_msis_doc_claim_is_attributed_and_matches_collection() -> None:
    """GUARD. The corrected figure is read, and equals pytest's own count."""
    census = _census()
    text = (DOCS / "MSIS_HARDNESS.md").read_text(encoding="utf-8")
    attributed = census.attribute(text)
    hits = [(line, claimed, path) for line, claimed, path, _gap in attributed
            if path == "tests/test_msis_hardness.py"]
    assert hits, "the census still attributes nothing to MSIS_HARDNESS.md"
    _line, claimed, path = hits[0]
    assert claimed == _collected(path), (
        f"MSIS_HARDNESS.md states {claimed} tests for {path}, which collects "
        f"{_collected(path)}"
    )


def test_the_census_reaches_a_real_population() -> None:
    """ANTI-VACUITY. A census that parses nothing would satisfy the guard."""
    census = _census()
    claims, _excluded = census.census()
    assert len(claims) >= 16, f"census found only {len(claims)} claims"
    assert len({p for _d, _l, _c, p, _g in claims}) >= 16


def test_by_value_the_pre_fix_doc_blob_was_invisible() -> None:
    """CONTROL. The pre-fix blob carries the bare claim; the census misses it."""
    blob = subprocess.run(["git", "cat-file", "blob", PINNED_DOC_BLOB], cwd=REPO,
                          capture_output=True, encoding="utf-8", errors="replace")
    assert blob.returncode == 0, f"cannot materialise {PINNED_DOC_BLOB}: {blob.stderr[-300:]}"
    text = blob.stdout
    bare = _bare_claims(text)
    assert bare and bare[0][1] == 18 and bare[0][2] == "tests/test_msis_hardness.py", (
        f"the pre-fix blob's bare claim is not what this pin expects: {bare}"
    )
    assert _census().attribute(text) == [], (
        "the census NOW sees the pre-fix bare claim, so the defect recorded here "
        "has already been repaired by a parser change -- update this pin"
    )


def test_control_a_correct_unit_word_claim_is_still_attributed() -> None:
    """COUNTER-ARM. `(N tests)` and `N tests` stay in the census's population."""
    census = _census()
    sample = "Pinned by `tests/test_recovery.py` (33 tests).\n"
    got = census.attribute(sample)
    assert got and got[0][1] == 33 and got[0][2] == "tests/test_recovery.py", got
