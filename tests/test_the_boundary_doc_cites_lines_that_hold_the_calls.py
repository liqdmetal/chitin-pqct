"""THE BOUNDARY DOC CITED LINE NUMBERS THAT NO LONGER HOLD THE CALL.

THE DEFECT, MEASURED 2026-12-14 at 1a8c064
------------------------------------------
`docs/CONSTANT_TIME_BOUNDARY.md` §2(a) and §2(b) cite every third-party call
site by `file:line`:

    | `pqct/recovery.py:191` | `ml_kem_768.keygen()`  | produces one |
    | `pqct/recovery.py:295` | `ml_kem_768.encaps()`  | produces a shared secret |
    | `pqct/recovery.py:325` | `ml_kem_768.decaps()`  | **takes** the recovery secret |
    | `pqct/recovery.py:300` | `ChaCha20Poly1305(key).encrypt()` | **takes** the derived key |
    | `pqct/recovery.py:329` | `ChaCha20Poly1305(key).decrypt()` | **takes** the derived key |

At 1a8c064 those five lines hold, respectively: an `isinstance` guard, a comment
about a different defect, an f-string, and two other statements. The calls moved
to 198 / 346 / 381 / 351 / 385 when `pqct/recovery.py` grew, and §3's
`RecoveryKeypair.__eq__` citation moved 183 -> 190.

WHY NO EXISTING ARM CAUGHT IT
-----------------------------
`test_constant_time_boundary.py` pins the delegation surface as a SET of
`(file, module, method)` triples. That set is still exactly right: the calls
exist, in those files, on those modules. What nothing read is the LINE NUMBER,
so the document could point a reader at a guard clause and stay green.

WHAT THIS PIN CHECKS
--------------------
  1. the citation population is non-empty (vacuity guard)
  2. every `pqct/<file>.py:<line>` citation resolves to an in-range, non-blank
     line of a file that exists
  3. every §2 TABLE row's cited line actually holds the call the row names

THE CONTROLS ARE BY VALUE AND IN LINE
-------------------------------------
`PRE_FIX_ROWS` materialises the five stale rows as literals rather than reading
a blob: a blob read becomes `HEAD:` the moment this is committed, and the
mutation harness's `_copy_tree` strips `.git` from scratch copies. The control
requires the same predicate to FAIL on those literals. A same-direction control
shifts a good citation by one line and requires a failure, so an arm that
accepted every line number would fail there rather than pass.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "CONSTANT_TIME_BOUNDARY.md"

#: `pqct/<module>.py:<line>` anywhere in the document.
CITATION_RE = re.compile(r"`(pqct/[a-z0-9_]+\.py):(\d+)`")

#: A §2 table row: cited location, named call, and the secret verdict column.
TABLE_ROW_RE = re.compile(
    r"^\|\s*`(pqct/[a-z0-9_]+\.py):(\d+)`\s*\|\s*`([^`]+)`\s*\|", re.MULTILINE
)

#: The five §2 rows as `docs/CONSTANT_TIME_BOUNDARY.md` carried them at 1a8c064.
#: INLINE literal on purpose -- see the docstring's control section.
PRE_FIX_ROWS = (
    ("pqct/recovery.py", 191, "ml_kem_768.keygen()"),
    ("pqct/recovery.py", 295, "ml_kem_768.encaps()"),
    ("pqct/recovery.py", 325, "ml_kem_768.decaps()"),
    ("pqct/recovery.py", 300, "ChaCha20Poly1305(key).encrypt()"),
    ("pqct/recovery.py", 329, "ChaCha20Poly1305(key).decrypt()"),
)


def _lines(path: str) -> list[str]:
    target = REPO / path
    if not target.is_file():
        return []
    return target.read_text(encoding="utf-8").splitlines()


def _token(call: str) -> str:
    """The call as it appears in source: drop a trailing empty argument list.

    The row says `ml_kem_768.keygen()`; the source line says
    `public, secret = ml_kem_768.keygen()`. Stripping the trailing `()` makes
    the token match both the zero-argument and the argument-carrying form
    (`ChaCha20Poly1305(key).encrypt(nonce,`).
    """
    return call[:-2] if call.endswith("()") else call


def row_holds(file: str, line: int, call: str) -> bool:
    """Does the cited line hold the call the row names?"""
    src = _lines(file)
    if line < 1 or line > len(src):
        return False
    return _token(call) in src[line - 1]


def citations(text: str) -> list[tuple[str, int]]:
    return [(f, int(n)) for f, n in CITATION_RE.findall(text)]


def table_rows(text: str) -> list[tuple[str, int, str]]:
    return [(f, int(n), c) for f, n, c in TABLE_ROW_RE.findall(text)]


def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


# ------------------------------------------------------------------ guards --

def test_the_citation_population_is_not_empty():
    """A census that finds nothing is a broken census, not a clean document."""
    cites = citations(_doc())
    assert len(cites) >= 8, (
        f"the document carries only {len(cites)} `pqct/*.py:<line>` citation(s); "
        "a reflow or a rename must not silently empty this scan"
    )


def test_every_citation_resolves_to_an_in_range_line():
    wrong = []
    for file, line in citations(_doc()):
        src = _lines(file)
        if not src:
            wrong.append(f"{file}: file does not exist")
        elif line < 1 or line > len(src):
            wrong.append(f"{file}:{line}: out of range ({len(src)} lines)")
        elif not src[line - 1].strip():
            wrong.append(f"{file}:{line}: blank line")
    assert not wrong, "the boundary doc cites locations that hold nothing:\n  " + (
        "\n  ".join(wrong)
    )


def test_every_table_row_cites_the_line_that_holds_its_call():
    rows = table_rows(_doc())
    assert rows, "the §2 table rows did not parse; the scan is broken"
    wrong = []
    for file, line, call in rows:
        if not row_holds(file, line, call):
            src = _lines(file)
            got = src[line - 1].strip() if 1 <= line <= len(src) else "<out of range>"
            wrong.append(f"{file}:{line} should hold {call!r}, line is {got!r}")
    assert not wrong, "the boundary doc cites lines that do not hold the calls:\n  " + (
        "\n  ".join(wrong)
    )


# ---------------------------------------------------------------- controls --

def test_control_the_pre_fix_rows_do_not_hold_their_calls():
    """CONTROL: the five stale rows must be rejected by the same predicate.

    Passes on both trees: these are literals, so no fix to the document can
    satisfy it. If this ever goes green the predicate has stopped measuring.
    """
    held = [(f, n, c) for f, n, c in PRE_FIX_ROWS if row_holds(f, n, c)]
    assert not held, (
        "these pre-fix citations now appear to hold their calls, so the control "
        f"is no longer a control: {held}"
    )


def test_control_a_shifted_citation_is_rejected():
    """CONTROL: same-direction -- one line off must fail, not just a wrong file."""
    rows = table_rows(_doc())
    file, line, call = rows[0]
    assert row_holds(file, line, call), "the fixture row must hold on the tree"
    assert not row_holds(file, line + 1, call), (
        "shifting the citation by one line still passed, so the arm matches the "
        "file rather than the line"
    )


def test_control_a_wrong_file_is_rejected():
    """CONTROL: the call must be in the named file, not merely somewhere."""
    file, line, call = table_rows(_doc())[0]
    other = "pqct/recovery.py" if file != "pqct/recovery.py" else "pqct/authorization.py"
    assert not row_holds(other, line, call), (
        "the predicate accepted the call in a file that does not hold it"
    )
