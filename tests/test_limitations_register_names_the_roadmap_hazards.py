"""THE LIMITATIONS REGISTER COULD ONLY FAIL ONE WAY, AND THE MISSING DIRECTION
IS THE ONE P5 ACTUALLY NEEDS.

THE DEFECT, MEASURED 2026-12-06 AT HEAD `5e89f1c`
-------------------------------------------------
`docs/LIMITATIONS.md` opens by answering the one question a reader asks before
any deployment -- *what does this scheme NOT claim?* -- and it answers it as a
register: 15 data rows, each quoting a verbatim sentence from the document that
OWNS the fact, with `tests/test_limitations_register.py` failing if any quoted
sentence is edited or removed upstream.

That pin is ONE-WAY, and the register's own prose already said so without
noticing: it fails when an owner sentence a row ALREADY quotes is rewritten. It
cannot fail when an owning document states a NEW limitation that no row quotes,
because `ANCHORS` is by construction a list of what the register already says.
Completeness was never checked; only consistency was.

MEASURED on this tree, with the build green (29 passed in
`tests/test_limitations_register.py`):

    ROADMAP says    "A sampler that is correct in the thread that imported it and
                     biased in a pool worker is a live hazard, not a curiosity"
    ROADMAP says    "the code's response to a degenerate stream is to LOOP rather
                     than to raise"

    LIMITATIONS.md  occurrences of "thread"   -> 0
                    occurrences of "worker"   -> 0
                    occurrences of "decimal"  -> 0
                    occurrences of "prec"     -> 0
                    occurrences of "XOF"      -> 0
                    occurrences of "loop"     -> 0

Two live hazards, both already measured and both recorded in the roadmap, and
the document whose entire job is to state them did not. That is the failure mode
the register's own closing section names -- "it is quietly staying wrong
afterwards" -- reached through the one direction its pin cannot see.

WHAT WAS CHANGED
----------------
Two rows added to §4 (15 -> 17), one anchor per row (`ANCHORS` 12 -> 14), with
the register's count pin raised in the same commit as this repo requires of a
census. `REGISTER_DATA_ROWS` is now 17 and the pre-fix control in the sibling
file states its growth arithmetically (`PREFIX_GAP + REGISTER_ROWS_ADDED_SINCE_
PREFIX`) instead of asserting the stale 3, so it keeps measuring the PRE-fix
defect while still going red when a row is added undeclared.

NOT CLOSED, AND THIS FILE DOES NOT CLAIM IT: the register still cannot prove it
is complete. This file pins the two facts that were missing and the arithmetic
that keeps the count honest. A general completeness guarantee would need an
enumeration of what the owning documents state, which is the same list problem
one level up, and it is recorded as open rather than papered over.

NEGATIVE CONTROL is a LITERAL blob rather than `HEAD:`, because `HEAD:` becomes
the fix the moment this is committed: `5f38042d416c9546e8b036d430bcd1ebed8c
246f` is `docs/LIMITATIONS.md` BEFORE the two rows, and every guard below is run
against it and required to FAIL. The control also asserts the blob really is the
pre-change state (it carries a known pre-existing row and neither hazard), so it
cannot pass because the fixture was already fixed.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
DOCS = REPO / "docs"
ROADMAP = DOCS / "ROADMAP.md"
REGISTER = DOCS / "LIMITATIONS.md"

#: `docs/LIMITATIONS.md` at `5e89f1c`, BEFORE the two hazard rows. A LITERAL
#: blob: `HEAD:` would become the fix the moment this is committed.
PRE_FIX_REGISTER_BLOB = "5f38042d416c9546e8b036d430bcd1ebed8c246f"

#: The two ROADMAP sentences the register was missing, quoted here exactly as
#: the owner document spells them after whitespace folding (both documents
#: hard-wrap at 80 columns, so a raw comparison cannot see either one).
HAZARD_ANCHORS = [
    "A sampler that is correct in the thread that imported it and biased in a "
    "pool worker is a live hazard, not a curiosity",
    "the code's response to a degenerate stream is to LOOP rather than to raise",
]

#: Words that must NOT have been the only thing checked. Each of these occurred
#: ZERO times in the pre-fix register, which is the measurement in the docstring.
PRE_FIX_ABSENT_TOKENS = ["thread", "worker", "decimal", "prec", "XOF", "loop"]

#: Data rows the register carries now, and the number it carried before. Both are
#: pinned because a set-walking census passes over a register whose rows were
#: deleted, and the count is the only thing that can tell 17 from 15.
REGISTER_DATA_ROWS = 17
PRE_FIX_REGISTER_DATA_ROWS = 15


def _norm(text: str) -> str:
    """Collapse every run of whitespace to one space.

    Both documents hard-wrap at 80 columns and the wrap point is a property of
    the file, not of the limitation, so the comparison folds whitespace. It does
    not weaken the check: a reworded sentence still fails, which the control
    below asserts rather than assumes.
    """
    return " ".join(text.split())


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def register_data_rows(text: str) -> list[str]:
    """The DATA rows of the register's tables, in file order."""
    rows = []
    for line in text.splitlines():
        if not line.startswith("| ") or not set(line) - set("| -"):
            continue
        if line.startswith("| limitation") or line.startswith("| field"):
            continue
        rows.append(line)
    return rows


def hazards_missing(register_text: str, roadmap_text: str) -> list[str]:
    """The hazard sentences the owner states and the register does not.

    Returned from one function so no two arms can disagree about what "present"
    means, and so the control can hand it the pre-fix text and require a NO.
    """
    roadmap, register = _norm(roadmap_text), _norm(register_text)
    missing = []
    for sentence in HAZARD_ANCHORS:
        needle = _norm(sentence)
        if needle not in roadmap:
            missing.append("NOT IN OWNER: " + sentence[:60])
        elif needle not in register:
            missing.append("NOT IN REGISTER: " + sentence[:60])
    return missing


def test_the_two_roadmap_hazards_are_in_the_register():
    """GUARD. The population direction the sibling pin could not check."""
    missing = hazards_missing(_read(REGISTER), _read(ROADMAP))
    assert not missing, (
        "the register no longer states a hazard its owner document names: %r. A "
        "limitations register that omits a stated limitation is worse than none,"
        " because it is read as complete." % (missing,))


def test_each_hazard_row_cites_the_roadmap_as_its_owner():
    """GUARD. A row whose owner is unstated cannot be re-checked."""
    text = _read(REGISTER)
    for sentence in HAZARD_ANCHORS:
        owner_rows = [
            row for row in register_data_rows(text)
            if _norm(sentence) in _norm(row)]
        assert owner_rows, "no register row quotes %r" % (sentence[:60],)
        for row in owner_rows:
            assert "docs/ROADMAP.md" in row, (
                "the row quoting %r names no owner document, so nothing says "
                "which file owns the fact" % (sentence[:60],))


def test_the_register_row_count_is_the_pinned_number():
    """GUARD. 17 rows, not "however many the walk found"."""
    rows = register_data_rows(_read(REGISTER))
    assert len(rows) == REGISTER_DATA_ROWS, (
        "the register carries %d data rows, not the pinned %d. If a row was "
        "ADDED, add its anchor to the sibling file's ANCHORS, raise "
        "REGISTER_DATA_ROWS there AND here, and raise "
        "REGISTER_ROWS_ADDED_SINCE_PREFIX so the pre-fix control still measures "
        "the pre-fix defect." % (len(rows), REGISTER_DATA_ROWS))


def test_the_two_hazards_are_stated_as_limitations_not_as_reassurance():
    """GUARD. Both rows must say what is NOT guaranteed, not what holds.

    This is the softening failure the sibling file polices for the negative
    phrases; these two rows are positive findings (a hazard) and the risk is a
    later edit that reads them as an assurance.
    """
    text = _norm(_read(REGISTER))
    for sentence in HAZARD_ANCHORS:
        row = [r for r in register_data_rows(_read(REGISTER))
               if _norm(sentence) in _norm(r)]
        assert row, "no row quotes %r" % (sentence[:60],)
        joined = _norm(" ".join(row))
        assert any(cue in joined for cue in (
            "hazard", "no way to bound", "biased", "loops rather than raises")), (
            "the row for %r reads as an assurance rather than a limitation: %r"
            % (sentence[:60], joined[:160]))


# ------------------------------------------------------------------ controls


def pre_fix_register() -> str:
    """`docs/LIMITATIONS.md` before the two rows, from its LITERAL blob."""
    raw = subprocess.run(
        ["git", "cat-file", "blob", PRE_FIX_REGISTER_BLOB],
        capture_output=True, cwd=str(REPO))
    assert raw.returncode == 0, (
        "the pinned pre-fix blob %s is not in this clone, so every control below"
        " would measure nothing" % PRE_FIX_REGISTER_BLOB)
    return raw.stdout.decode("utf-8")


def test_control_the_pre_fix_blob_is_really_the_pre_change_state():
    """CONTROL. The fixture must be the defect before it is trusted.

    Without this, a blob that already carried the two rows would make the
    control below pass while proving nothing.
    """
    text = pre_fix_register()
    assert _norm(HAZARD_ANCHORS[0]) not in _norm(text), (
        "the pre-fix blob already states the thread-locality hazard, so it is "
        "not the pre-fix state")
    assert _norm(HAZARD_ANCHORS[1]) not in _norm(text), (
        "the pre-fix blob already states the loop-rather-than-raise hazard")
    # and it is a real register, not an empty file that trivially lacks them
    assert len(register_data_rows(text)) == PRE_FIX_REGISTER_DATA_ROWS, (
        "the pre-fix blob carries %d data rows, not the measured %d"
        % (len(register_data_rows(text)), PRE_FIX_REGISTER_DATA_ROWS))
    assert "These are frameworks, not proofs." in _norm(text), (
        "the pre-fix blob is missing a row it definitely carried, so it is not "
        "this document")


def test_control_the_pre_fix_register_fails_this_guard_by_value():
    """CONTROL BY VALUE. The measured defect as a failing vector.

    The pre-fix register, against the SAME roadmap text, must be reported as
    missing both hazards. If it ever comes back clean, either the rows were
    reverted or this control stopped measuring the tree it names.
    """
    missing = hazards_missing(pre_fix_register(), _read(ROADMAP))
    assert len(missing) == 2, (
        "the pre-fix register is missing %d hazards, not the measured 2 -- the "
        "control no longer measures the pre-change tree: %r"
        % (len(missing), missing))
    for entry in missing:
        assert entry.startswith("NOT IN REGISTER: "), (
            "the pre-fix register was reported as missing the OWNER sentence "
            "rather than the row: %r" % (entry,))


def test_control_every_absent_token_was_absent():
    """CONTROL. The six zero-occurrence figures, measured rather than asserted.

    A token that occurred in the pre-fix register was never evidence of a gap,
    and quoting one would inflate the finding in the direction that makes it
    look larger than it was.
    """
    text = pre_fix_register()
    for token in PRE_FIX_ABSENT_TOKENS:
        assert token.lower() not in text.lower(), (
            "%r DID occur in the pre-fix register, so it is not one of the "
            "measured absences" % token)
    # the positive direction: the tokens were not absent from the OWNER, which is
    # what makes their absence from the register a gap rather than a non-fact.
    roadmap = _read(ROADMAP).lower()
    for token in ("thread", "loop"):
        assert token in roadmap, (
            "%r does not occur in ROADMAP either, so its absence from the "
            "register was not a gap" % token)


def test_control_a_reworded_owner_sentence_fails_the_anchor():
    """CONTROL. Whitespace folding must not have made the check blind.

    REWORDED IN NORMALIZED SPACE, and that is the repair rather than a
    convenience. `str.replace` on the RAW document only rewrites occurrences
    that happen to be unwrapped, and this sentence is now quoted in the owner
    TWICE -- once in the campaign paragraph and once in the P5 tick -- with
    different wrap points, so a raw reword left one full copy behind and the
    anchor still matched. That was correct behaviour from `hazards_missing` and
    a broken FIXTURE: the control means "every occurrence of the sentence is
    reworded", so it says that, and it asserts the occurrence count it is
    reworking so a future third quotation is visible here instead of quietly
    disarming the arm.
    """
    roadmap = _read(ROADMAP)
    assert hazards_missing(_read(REGISTER), roadmap) == [], (
        "precondition: the real pair is clean")
    flat = _norm(roadmap)
    phrase = "is a live hazard, not a curiosity"
    occurrences = flat.count(phrase)
    assert occurrences >= 1, (
        "the owner no longer carries the sentence this control reworks, so it "
        "would measure nothing: %r" % (phrase,))
    reworded = flat.replace(phrase, "has been measured and is negligible")
    assert reworded != flat, "the reword did not take, so this measures nothing"
    assert phrase not in reworded, (
        "a full copy of the sentence survived the reword, so the anchor could "
        "match on the copy rather than on the owner's claim")
    assert hazards_missing(_read(REGISTER), reworded), (
        "a reworded owner sentence still satisfied the anchor, so this guard "
        "would not catch an upstream edit")
