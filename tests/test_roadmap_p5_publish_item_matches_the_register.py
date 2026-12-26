"""ROADMAP P5's tick names a pin, so that pin has to exist and has to read the
register.

THE DEFECT, MEASURED 2026-12-06 IN THE WORKING TREE
----------------------------------------------------
`docs/ROADMAP.md` P5 carried `- [ ] Publish a security document and limitations.`
The tick written for it says, in its own words, that the register's pin is
ONE-WAY and that "the one-way property is NOT closed, and
`tests/test_roadmap_p5_publish_item_matches_the_register.py` pins it in both
directions rather than reporting it done. The tick cannot survive the register's
deletion either, so it is not a tick that names a file it never reads."

That file did not exist. `ls tests/test_roadmap_p5*.py` -> No such file. So the
sentence promising the tick cannot survive the register's deletion was itself
unverifiable, which is the same failure the tick was written to record.

Worse, the build was GREEN over it: `tests/test_documented_test_counts.py` has a
guard whose whole job is "no doc may cite a test file that does not exist", and
it is driven by `census()`, which attributes a count to the NEAREST test-file
reference within `_WINDOW` characters. A reference with no number beside it is
never attributed, so it is never checked. MEASURED over all of `docs/*.md`: 79
test-file references, 1 pointing at a file that is not on disk (this one), and
the census could see 0 of the 1. This file makes that one citation TRUE rather
than merely checked; the census's blind spot for count-less references was
recorded as open here and was NOT closed by this file.

CLOSED 2026-12-26 in `tests/test_documented_test_counts.py`, by
`test_no_doc_references_a_test_file_that_does_not_exist`. That guard checks
every tests/ path a doc names for existence, with or without a count beside it,
and invents no count. Its controls catch a planted count-less citation of a
missing file by value and do not flag a count-less citation of an existing
file. Measured over `docs/*.md` that day: census() attributes 36 references and
the scan finds 686, so 650 count-less references had no existence check
before. 0 of the 686 are missing.

WHAT THIS FILE PINS, IN BOTH DIRECTIONS
---------------------------------------
  - the item is TICKED, and the tick NAMES `docs/LIMITATIONS.md`
  - that named document EXISTS and is TRACKED by git, so the tick is not a tick
    that names a file it never reads
  - every test file the tick names exists on disk, so a promise of a pin is a
    pin and not a string
  - the register's own row count agrees with the count its pin declares, so the
    "17 rows" this tick reports is not a number kept in one place only

CONTROLS, so none of the above is vacuous
----------------------------------------
  - a tick naming an ABSENT test file is caught by value, and the real tick is
    NOT caught by the same function (a checker that fires on everything reports
    nothing)
  - the tick does not survive the register's DELETION: the same function that
    passes on the real tree refuses a tree whose register is gone
  - the pre-tick ROADMAP is pinned as a LITERAL blob (`463540ed`), never
    `HEAD:`, which becomes the fixed version the moment this is committed; the
    guards are driven against it and required to report the item UNTICKED, and
    the blob is asserted to carry the `- [ ]` line so it cannot pass because a
    fixture was already fixed

NOT CLOSED, AND THIS FILE DOES NOT CLAIM IT: the register still cannot prove it
is COMPLETE. This file pins that the tick's claims about the register are true
of the register; a general completeness guarantee is the open item the tick
itself names.

    python -m pytest tests/test_roadmap_p5_publish_item_matches_the_register.py -q
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ROADMAP = REPO / "docs" / "ROADMAP.md"
REGISTER_REL = "docs/LIMITATIONS.md"
REGISTER = REPO / REGISTER_REL

#: The ROADMAP as it stood BEFORE the P5 tick, pinned as a literal blob sha.
#:
#: Never `HEAD:docs/ROADMAP.md` -- that reference becomes the fixed version the
#: moment this commit lands, and the arm that is supposed to prove the guard
#: sees an unticked item would then be inspecting its own repair.
PRE_TICK_ROADMAP_BLOB = "463540ed1e55c12ef201fdacd2a9bf4e402b6b6b"

#: The ticked item, as the roadmap spells it.
TICKED = "- [x] Publish a security document and limitations."
UNTICKED = "- [ ] Publish a security document and limitations."

#: A test file reference, as the docs spell it.
TEST_REF = re.compile(r"tests/test_[a-z0-9_]+\.py")

#: The register pin's own declared row count.
DECLARED_ROWS = re.compile(r"^REGISTER_DATA_ROWS\s*=\s*(\d+)\s*$", re.MULTILINE)


def p5_item(roadmap_text: str) -> str | None:
    """The P5 item block, or None when the ticked item is not in the document.

    An item runs from its own `- [..]` line to the next one, because the
    roadmap's items are free-form paragraphs and a fix that only read the first
    line would miss the sentence that promises the pin.
    """
    lines = roadmap_text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.startswith(TICKED):
            start = index
            break
    if start is None:
        return None
    block = [lines[start]]
    for line in lines[start + 1:]:
        if line.startswith("- ["):
            break
        block.append(line)
    return "\n".join(block)


def register_rows(register_text: str) -> int:
    """The register's DATA rows -- the same population its own pin counts.

    A data row is a `| ... |` line that is neither a header (`| limitation |`,
    `| field |`) nor a `|---|` separator. Kept here rather than imported so this
    file fails for its own reason, but the COUNT it must agree with is read from
    the pin, not restated: two places holding one number is how a census drifts.
    """
    return sum(
        1
        for line in register_text.splitlines()
        if line.startswith("| ")
        and set(line) - set("| -")
        and not line.startswith("| limitation")
        and not line.startswith("| field")
    )


def declared_row_count(pin_text: str) -> int | None:
    """`REGISTER_DATA_ROWS` as the sibling pin declares it."""
    found = DECLARED_ROWS.search(pin_text)
    return int(found.group(1)) if found else None


def missing_test_files(block: str, exists) -> list[str]:
    """Test files NAMED BY AN ITEM that are not on disk.

    A function rather than an inline comprehension so a control can drive it and
    prove it can return a non-empty list: the defect it exists to catch is a
    promise of a pin with no pin behind it.
    """
    return sorted({ref for ref in TEST_REF.findall(block) if not exists(ref)})


def unread_register(block: str, exists) -> list[str]:
    """Problems with the register the item claims to report on.

    Both directions of "a tick that reads the file it names": the document has
    to be named in the item AND to exist. An item that names no register is not
    reporting on one, and an item whose register is gone is the tick surviving
    its own subject's deletion.
    """
    problems = []
    if REGISTER_REL not in block:
        problems.append(f"the tick does not name {REGISTER_REL}")
    if not exists(REGISTER_REL):
        problems.append(f"the tick names {REGISTER_REL}, which is not on disk")
    return problems


def _tracked(path: str) -> bool:
    proc = subprocess.run(
        ["git", "ls-files", "--error-unmatch", path],
        cwd=REPO,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode == 0


def _blob(sha: str) -> str:
    proc = subprocess.run(
        ["git", "cat-file", "blob", sha],
        cwd=REPO,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, f"cannot materialise blob {sha}: {proc.stderr[-300:]!r}"
    return proc.stdout


def _exists(rel: str) -> bool:
    return (REPO / rel).exists()


# ------------------------------------------------------------------ guards


def test_the_p5_item_is_ticked() -> None:
    """GUARD. An unticked P5 item means the tick this file pins is not there."""
    block = p5_item(ROADMAP.read_text(encoding="utf-8", errors="replace"))
    assert block is not None, (
        f"`{TICKED}` is not in {ROADMAP.name}; an unticked P5 item cannot report "
        "on the register"
    )
    assert UNTICKED not in block


def test_the_tick_names_a_register_that_exists_and_is_tracked() -> None:
    """GUARD. A tick that reads the file it names, not one that never opens it."""
    block = p5_item(ROADMAP.read_text(encoding="utf-8", errors="replace"))
    assert block is not None
    assert unread_register(block, _exists) == []
    assert _tracked(REGISTER_REL), (
        f"{REGISTER_REL} is not tracked by git; an untracked register is not a "
        "published document"
    )


def test_every_test_file_the_tick_names_exists() -> None:
    """GUARD. The measured defect: the tick promised a pin that was not there."""
    block = p5_item(ROADMAP.read_text(encoding="utf-8", errors="replace"))
    assert block is not None
    named = TEST_REF.findall(block)
    assert named, (
        "the P5 tick names no test file at all; this file exists because the "
        "tick's own sentence promises one"
    )
    missing = missing_test_files(block, _exists)
    assert not missing, (
        "the P5 tick cites test files that are not in the tree, so the pin it "
        "promises cannot be read by anyone:\n  " + "\n  ".join(missing)
    )


def test_the_registers_row_count_agrees_with_the_count_its_pin_declares() -> None:
    """GUARD. The tick reports a row total; it may not live in one place only."""
    pin = (REPO / "tests" / "test_limitations_register.py").read_text(
        encoding="utf-8", errors="replace"
    )
    declared = declared_row_count(pin)
    assert declared is not None, "test_limitations_register.py declares no row count"
    actual = register_rows(REGISTER.read_text(encoding="utf-8", errors="replace"))
    assert actual == declared, (
        f"the register holds {actual} data rows and its pin declares {declared}; "
        "a count that lives in one place only is a count that drifts"
    )
    block = p5_item(ROADMAP.read_text(encoding="utf-8", errors="replace"))
    assert block is not None
    assert f"({actual} total)" in block or f"{actual} total" in block, (
        f"the P5 tick does not report the register's {actual} rows, so the "
        "number a reader is given is not the number the file holds"
    )


# ----------------------------------------------------------------- controls


def test_control_a_tick_naming_an_absent_test_file_is_caught() -> None:
    """CONTROL. Proves the citation guard is not vacuous."""
    planted = (
        f"{TICKED}\n  read `{REGISTER_REL}`, and this is pinned by\n"
        "  `tests/test_deleted_last_week.py` in both directions.\n"
    )
    missing = missing_test_files(planted, _exists)
    assert missing == ["tests/test_deleted_last_week.py"], (
        f"a tick promising a pin that is not on disk went uncaught: {missing}"
    )
    # Counter-arm: the REAL tick must stay silent through the same function, or
    # the guard is a hedge that fires on everything and therefore reports nothing.
    block = p5_item(ROADMAP.read_text(encoding="utf-8", errors="replace"))
    assert block is not None
    assert missing_test_files(block, _exists) == []


def test_control_the_tick_does_not_survive_the_registers_deletion() -> None:
    """CONTROL. The sentence this file exists for, measured rather than promised.

    `unread_register` is the function the shipped guard calls; driven with a
    tree whose register is absent it must report the deletion by name. Without
    this arm the guard's claim "it cannot survive the register's deletion" would
    be prose.
    """
    block = p5_item(ROADMAP.read_text(encoding="utf-8", errors="replace"))
    assert block is not None
    gone = unread_register(block, lambda rel: False)
    assert gone, "the register's deletion passed; the tick outlived its subject"
    assert any(REGISTER_REL in problem for problem in gone)
    # And a tick that names no register at all is a different problem, stated
    # separately so a reader can tell "wrong file" from "no file".
    unnamed = unread_register(f"{TICKED}\n  Nothing is named here.\n", _exists)
    assert unnamed and REGISTER_REL in unnamed[0]


def test_control_the_pre_tick_roadmap_reads_as_unticked() -> None:
    """CONTROL BY VALUE on a literal blob, not on `HEAD:`.

    The pre-fix document must be recognisably the PRE-fix one -- it carries the
    unticked line and no ticked one -- and the shipped reader must report it
    unticked. If it read as ticked the fixture would be the repair.
    """
    src = _blob(PRE_TICK_ROADMAP_BLOB)
    assert len(src) > 20_000, f"pinned blob looks truncated: {len(src)} chars"
    assert UNTICKED in src, (
        "the pinned blob carries no unticked P5 item; the pin is aimed at the "
        "wrong revision"
    )
    assert TICKED not in src, (
        "the pinned blob already carries the tick, so it cannot prove the guard "
        "sees an unticked item"
    )
    assert p5_item(src) is None, (
        "the shipped reader found a ticked item in the pre-tick document"
    )


def test_control_the_row_reader_can_say_no() -> None:
    """CONTROL. The row count must move when a row is added or removed."""
    text = REGISTER.read_text(encoding="utf-8", errors="replace")
    base = register_rows(text)
    assert base > 0
    planted_row = "\n| A planted limitation | planted.md | measured here |\n"
    assert register_rows(text + planted_row) == base + 1, (
        "the row reader did not count a planted row, so the guard above could "
        "pass over a register whose rows were deleted"
    )
    # And a HEADER must not be counted as a row, or the reader would report a
    # population one larger than the one its sibling pin counts.
    assert register_rows(text + "\n| limitation | owner | measured |\n") == base
