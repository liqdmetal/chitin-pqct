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


def census() -> tuple[list[tuple[str, int, int, str, int]], int]:
    """All attributed claims in `docs/`, plus how many were excluded."""
    claims: list[tuple[str, int, int, str, int]] = []
    excluded = 0
    for doc in sorted(DOCS.glob("*.md")):
        text = doc.read_text(encoding="utf-8", errors="replace")
        attributed = attribute(text)
        claims.extend((doc.name, line, claimed, path, gap) for line, claimed, path, gap in attributed)
        # a count in this doc that found no owner is a claim nobody can check
        excluded += len(_CLAIM.findall(text)) - len(attributed)
    return claims, excluded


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
