"""The limitations register must not drift from the documents that own each fact.

WHY THIS FILE EXISTS
--------------------
Roadmap P5: *"Publish a security document and limitations."* The limitations were
already measured and stated, but in NINE documents in nine vocabularies:
`SECURITY_FRAMEWORKS.md`'s "frameworks, not proofs", `SIX_FIELD_BINDING.md`'s
six-row table, `CONSTANT_TIME_BOUNDARY.md`'s "not verified by this repository",
`GAUSSIAN_CALIBRATION.md`'s three disclaimers, `BINDING_SPEC.md`'s two
zero-caller notes, `SECURITY_GAMES.md`'s "specification target, not a proof" and
`BALANCE_TRANSCRIPT.md`'s "not a security claim".

`docs/LIMITATIONS.md` consolidates them. This file exists because a register's
failure mode is not being wrong the day it is written -- it is staying WRONG
afterwards. A finding gets fixed upstream, the owning document's sentence changes,
and the register keeps asserting a limitation that is no longer true. Nothing
would notice.

WHAT IS PINNED
--------------
  - every quoted sentence still exists VERBATIM in the document that owns it, so
    an upstream fix breaks this build instead of silently leaving the register
    stale
  - the register names the owning document for every row, so a reader can check
    any single claim without reading nine files
  - the register does not UPGRADE a limitation into a claim: the specific denial
    phrases must still be present in it, not paraphrased into something weaker
  - the register is a consolidation, not an addition: every row's sentence is
    found in its owner, so no limitation was invented here

CONTROLS, so none of the above is vacuous:
  - the anchor checker must FAIL on a genuinely absent sentence, proving it
    actually looks (a checker that never fails is a checker that never looks)
  - a sentence present in the register but absent from its owner is rejected by
    the same function the guard uses
  - the register must be non-trivial: a floor on rows and on cited owners, so an
    emptied file cannot pass every assertion above by having nothing to check

    python -m pytest tests/test_limitations_register.py -q
"""
import pathlib
import re

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCS = REPO_ROOT / "docs"
REGISTER = DOCS / "LIMITATIONS.md"

#: Every limitation the register asserts, as (owner document, verbatim sentence).
#: The sentence must appear in BOTH the owner and the register.
ANCHORS = [
    ("SECURITY_FRAMEWORKS.md", "These are frameworks, not proofs."),
    ("SECURITY_FRAMEWORKS.md", "not a security claim"),
    ("SECURITY_FRAMEWORKS.md", "not a deployment recommendation"),
    ("SECURITY_GAMES.md", "It is a specification target, not a proof."),
    ("SIX_FIELD_BINDING.md", "**NOT BOUND**"),
    ("SIX_FIELD_BINDING.md", "NOT BOUND, and cannot be"),
    ("CONSTANT_TIME_BOUNDARY.md", "not verified by this repository"),
    ("GAUSSIAN_CALIBRATION.md", "It is not constant-time."),
    ("GAUSSIAN_CALIBRATION.md", "not a proof of statistical distance"),
    ("BALANCE_TRANSCRIPT.md", "not a security claim"),
    ("BINDING_SPEC.md", "zero production callers"),
    # Case-sensitive on purpose, and the case is the documents' own: ROADMAP
    # writes this one in caps and the register quotes it in caps, while
    # BINDING_SPEC writes it lowercase for the address row. `_norm` folds
    # whitespace only, so an anchor has to match the owner's actual casing --
    # which is what makes a rewrite of the sentence visible.
    ("ROADMAP.md", "ZERO production callers"),
    # The register OPENS this cell with a capital while ROADMAP carries the
    # sentence mid-paragraph, so the anchor is the segment identical in both.
    ("ROADMAP.md", "distinct valid transactions carrying the same nonce are "
                    "both accepted"),
    # Added 2026-12-06 with the two rows that closed the ONE-WAY gap §4 recorded:
    # the register could not fail when an owning document stated a NEW limitation
    # no row quoted, and these two ROADMAP facts were stated there and absent
    # here (0 occurrences of "thread", "worker", "decimal", "prec", "XOF" or
    # "loop" in the register) with the build green.
    ("ROADMAP.md", "A sampler that is correct in the thread that imported it and "
                    "biased in a pool worker is a live hazard, not a curiosity"),
    ("ROADMAP.md", "the code's response to a degenerate stream is to LOOP rather "
                    "than to raise"),
    # Added 2026-12-09 with the two rows that closed the TEST-SURFACE gap §4
    # still carried: the register named seven module-level hazards but said
    # NOTHING about the axis that measures them. MEASURED before these rows
    # existed: 0 occurrences of "test surface", "coverage", "not covered" or
    # "undefended" in the register, while ROADMAP carries 61 "campaign" and 22
    # "mutation" mentions and four explicit no-campaign denials.
    # Rewritten 2026-12-25 when the last two modules gained campaigns: the row
    # used to quote the denial list, and with no module left to deny it quotes
    # the sentence that says what a campaign on every module does NOT mean.
    ("ROADMAP.md", "campaign on every module is not coverage of every "
                    "behaviour"),
    ("ROADMAP.md", "a campaign whose control fails reports a perfect score in "
                    "exactly the direction that hides a stale instrument"),
]

#: How many DATA rows the register's tables carry. Pinned as a number because the
#: census below is a set comparison: a guard that walks whatever rows it finds
#: passes over a register whose rows were deleted, and the count is the only
#: thing that can tell 15 rows from 12. Adding a row is meant to cost one line
#: here -- that is the same deliberate friction the register applies to itself.
REGISTER_DATA_ROWS = 19

#: The denial phrases the register itself must carry. If one of these is
#: paraphrased away, the register has softened a limitation into a claim.
REGISTER_MUST_SAY = [
    "frameworks, not proofs",
    "not a deployment recommendation",
    "not verified by this repository",
    "not a security claim",
    "not a proof",
]


def _read(name):
    return (DOCS / name).read_text(encoding="utf-8")


def _norm(text):
    """Collapse every run of whitespace to one space.

    MEASURED 2026-12-06 at a312fc5, before this existed: `anchor_present`
    compared RAW text, so a sentence that the owning document HARD-WRAPS could
    not be pinned at all. `docs/ROADMAP.md` carries the nonce finding across a
    line break (`...two distinct valid transactions` / `  carrying the same
    nonce are both accepted...`), so the sentence was present in the document
    and `' '.join`-invisible at the same time. A register row that could not be
    anchored was simply left out of ANCHORS, which is how the three uncovered
    rows below came to exist.

    Normalizing whitespace does not weaken the check: it still fails on an
    upstream fix that CHANGES THE WORDS, which is the drift the pin exists to
    catch. It only stops the filing cabinet from deciding whether a sentence
    counts as present.
    """
    return " ".join(text.split())


def anchor_present(owner_text, register_text, sentence):
    """Both the owner and the register must contain the sentence verbatim.

    Verbatim in its WORDS -- whitespace runs are normalized on both sides, see
    `_norm`, because both documents hard-wrap at 80 columns and the wrap point
    is a property of the file, not of the limitation.

    Pulled out as a function so the controls can prove it can return False --
    an inlined `assert x in y` would be untestable and could be vacuous.
    """
    needle = _norm(sentence)
    return needle in _norm(owner_text) and needle in _norm(register_text)


def register_data_rows(register_text):
    """The DATA rows of the register's tables, in file order.

    A data row is a `| ... |` line that is not a header (`| limitation |`,
    `| field |`) and not the `|---|` separator. The registrar's own prose is
    not a row: a limitation stated in a paragraph and not in a table is outside
    what this pin claims to cover, and saying which lines its subject is stops
    that from being an accident.
    """
    rows = []
    for line in register_text.splitlines():
        if not line.startswith("| ") or not set(line) - set("| -"):
            continue
        if line.startswith("| limitation") or line.startswith("| field"):
            continue
        rows.append(line)
    return rows


def uncovered_rows(register_text, anchors=None):
    """Rows no anchor sentence accounts for. Empty means the population is pinned.

    This is the arm that makes ANCHORS a POPULATION rather than a hand-written
    list: a row added to the register with no matching anchor fails the build,
    so the register cannot grow a limitation that nothing verifies against its
    owner.
    """
    anchors = ANCHORS if anchors is None else anchors
    needles = [_norm(sentence) for _, sentence in anchors]
    return [row for row in register_data_rows(register_text)
            if not any(needle in _norm(row) for needle in needles)]


def cited_owners(register_text):
    """The distinct docs/*.md the register cites."""
    return {
        m.group(1)
        for m in re.finditer(r"(docs/[A-Za-z0-9_.-]+\.md)", register_text)
    }


# ------------------------------------------------------------------ guards


def test_the_register_exists():
    """GUARD. The register is the deliverable; a missing file fails here."""
    assert REGISTER.exists(), "docs/LIMITATIONS.md is missing"
    assert REGISTER.stat().st_size > 1500, (
        "the register is %d bytes, too small to carry its tables"
        % REGISTER.stat().st_size)


@pytest.mark.parametrize("owner,sentence", ANCHORS)
def test_every_quoted_limitation_is_still_true_of_its_owner(owner, sentence):
    """GUARD. Red the moment an upstream fix changes or removes the sentence."""
    assert (DOCS / owner).exists(), (
        "%s no longer exists, so the register cites a document that is gone"
        % owner)
    ok = anchor_present(_read(owner), REGISTER.read_text(encoding="utf-8"),
                        sentence)
    assert ok, (
        "the register asserts %r from %s, but that sentence is not in both. "
        "Either the owning document changed -- in which case the limitation "
        "may be FIXED and the register must be updated -- or the register "
        "paraphrased it, which is how a limitation softens into a claim."
        % (sentence, owner))


def test_the_register_does_not_soften_its_denials():
    """GUARD. The specific denial phrases must survive, not be summarised."""
    text = REGISTER.read_text(encoding="utf-8")
    missing = [p for p in REGISTER_MUST_SAY if p not in text]
    assert not missing, (
        "the register dropped these denial phrases: %r. A limitations register "
        "that paraphrases 'not a security claim' into something softer has "
        "stopped being a register." % (missing,))


def test_the_register_cites_the_documents_that_own_the_facts():
    """GUARD. Every anchor's owner must be cited, so a reader can verify."""
    text = REGISTER.read_text(encoding="utf-8")
    owners = cited_owners(text)
    for owner, _sentence in ANCHORS:
        assert "docs/" + owner in owners or owner in text, (
            "%s owns a limitation the register asserts but does not cite; a "
            "register without pointers cannot be checked" % owner)


def test_the_register_names_the_open_items_rather_than_omitting_them():
    """GUARD. Absence is the other way a limitation register lies."""
    text = REGISTER.read_text(encoding="utf-8")
    for phrase in ("migration", "legacy", "independent cryptographic review"):
        assert phrase.lower() in text.lower(), (
            "the register does not mention %r, which roadmap P4/P5 records as "
            "NOT DONE -- omitting an open item reads as it being closed"
            % phrase)


def test_the_register_stays_a_consolidation():
    """GUARD. No limitation may be invented here: each must be traceable.

    Compares through `_norm`, the same normalizer `anchor_present` uses, because
    the blindness this pin exists to catch is a property of the COMPARISON and
    not of one call site: this arm asserted raw `sentence in _read(owner)` and
    so could not see a hard-wrapped sentence either. An anchor that the guard
    above accepts and this one rejects would have been two guards disagreeing
    about what "present" means.
    """
    for owner, sentence in ANCHORS:
        assert _norm(sentence) in _norm(_read(owner)), (
            "%r is asserted by the register but does not exist in %s, so it "
            "was invented rather than consolidated" % (sentence, owner))


def test_the_register_is_non_trivial():
    """GUARD. An emptied file must not pass the arms above by having no rows."""
    text = REGISTER.read_text(encoding="utf-8")
    assert len(cited_owners(text)) >= 5, (
        "the register cites only %r; the limitations live in at least nine "
        "documents, so fewer than five means rows were dropped"
        % (sorted(cited_owners(text)),))
    assert text.count("|") >= 30, (
        "the register carries %d table cells, too few for its stated tables"
        % text.count("|"))


def test_every_register_row_is_anchored_to_an_owner_sentence():
    """GUARD. The population, not a hand-written list of it.

    MEASURED 2026-12-06 at a312fc5: the docstring above promises this file
    checks "every quoted sentence in the tables", and ANCHORS held 10 entries
    while the register carried 15 data rows. Three rows were covered by no
    anchor at all -- `next state`, the `ReplayGuard` zero-caller row and the
    same-nonce-accepted row -- so an upstream edit to ANY of those three
    sentences would have left the register stale with this build green.

    WORSE, AND THIS IS WHY THE ARM IS HERE RATHER THAN A LONGER LIST: an
    INVENTED row also passed everything. Appending

        | The scheme is **fully constant-time on every path** and has been
          **independently reviewed**. | `docs/NEVER_EXISTED.md` |

    left all five existing guards green, because each one checks a property
    the register still had. A register that can grow a limitation nobody owns
    is the opposite failure from drift and it was not covered.
    """
    text = REGISTER.read_text(encoding="utf-8")
    rows = register_data_rows(text)
    assert len(rows) == REGISTER_DATA_ROWS, (
        "the register carries %d data rows, not the pinned %d. If a row was "
        "ADDED, add its anchor to ANCHORS and raise REGISTER_DATA_ROWS; if a "
        "row was dropped, a limitation was deleted and the register no longer "
        "says everything it used to." % (len(rows), REGISTER_DATA_ROWS))
    missing = uncovered_rows(text)
    assert not missing, (
        "%d register row(s) are covered by no ANCHORS sentence, so nothing "
        "would notice if their owner sentence were rewritten upstream. Add an "
        "anchor quoting the owning document:\n  %s"
        % (len(missing), "\n  ".join(row[:110] for row in missing)))


# ---------------------------------------------------------------- controls


def test_control_the_anchor_checker_can_say_no():
    """CONTROL. A checker that never fails is a checker that never looks."""
    owner = "These are frameworks, not proofs."
    register = "These are frameworks, not proofs."
    assert anchor_present(owner, register, "These are frameworks, not proofs.")
    assert not anchor_present(owner, register, "These are proofs."), (
        "the checker accepted a sentence that is absent from both texts")
    assert not anchor_present(owner, "unrelated text",
                              "These are frameworks, not proofs."), (
        "the checker accepted a sentence missing from the REGISTER")


def test_control_a_removed_owner_sentence_is_detected():
    """CONTROL. This is the exact upstream-fix scenario the pin exists for."""
    sentence = "not a deployment recommendation"
    # Both texts agree with the owner document as it stands today.
    owner_ok = "The scheme is a research variant and %s." % sentence
    register_ok = "| the scheme | `docs/SECURITY_FRAMEWORKS.md`, " + sentence + " |"
    assert anchor_present(owner_ok, register_ok, sentence), (
        "precondition: agreeing texts must satisfy the checker")

    # The owner FIXED the finding and now says the opposite. Only the owner
    # changed; the register is untouched. The checker must go red.
    owner_fixed = "The scheme is now a deployment recommendation."
    assert not anchor_present(owner_fixed, register_ok, sentence), (
        "an owner that no longer states the limitation still satisfied the "
        "checker, so the guard would not catch an upstream fix")


def test_control_the_eventual_drift_is_caught():
    """CONTROL. If the owner edited ONLY, the guard must go red.

    This proves the guard is sensitive to the owner alone and not merely to the
    register being self-consistent.
    """
    owner_text = _read("GAUSSIAN_CALIBRATION.md")
    sentence = "It is not constant-time."
    assert sentence in owner_text, "precondition: the sentence is in the owner"
    edited_owner = owner_text.replace(sentence, "It is constant-time.")
    assert not anchor_present(edited_owner, REGISTER.read_text(encoding="utf-8"),
                              sentence), (
        "an edited owner still satisfied the checker, so the guard is reading "
        "the register only")


# ----------------------------------------------------------------- controls


def test_control_the_row_census_can_say_no():
    """CONTROL. The census that gates the population must be able to return a row.

    Without this, `test_every_register_row_is_anchored_to_an_owner_sentence`
    would pass equally on a census that returns [] because it looked and found
    nothing and one that returns [] because it never looked. The injected row is
    an INVENTED limitation -- the failure that was measured to be uncovered
    before this pin existed -- so the control is the defect itself rather than a
    neutral string.
    """
    text = REGISTER.read_text(encoding="utf-8")
    planted = (
        "\n| The scheme is **fully constant-time on every path** and has been "
        "**independently reviewed**. | `docs/NEVER_EXISTED.md` |\n")
    assert not uncovered_rows(text), (
        "precondition: the shipped register must have no uncovered row, or the "
        "guard above is failing for a different reason than the one it names")

    missing = uncovered_rows(text + planted)

    assert len(missing) == 1, (
        "the census reported %d uncovered rows over a register with exactly one "
        "planted row; it is not reading the tables" % len(missing))
    assert "independently reviewed" in missing[0]
    # and the count arm sees it independently of the anchor match
    assert len(register_data_rows(text + planted)) == REGISTER_DATA_ROWS + 1


def test_control_a_deleted_row_is_not_a_pass():
    """CONTROL. The count half: dropping a limitation must not read as green.

    The anchor census alone cannot catch this -- every remaining row still has
    its anchor, so `uncovered_rows` returns [] over a register that just lost a
    limitation. That is why REGISTER_DATA_ROWS exists, and this control proves
    the number is load-bearing rather than decorative.
    """
    text = REGISTER.read_text(encoding="utf-8")
    rows = register_data_rows(text)
    assert len(rows) == REGISTER_DATA_ROWS, "precondition: the count is exact"

    without_one = text.replace(rows[-1] + "\n", "", 1)

    assert len(register_data_rows(without_one)) == REGISTER_DATA_ROWS - 1, (
        "the row removal did not take, so this control measures nothing")
    assert not uncovered_rows(without_one), (
        "the anchor census DID catch a missing row, which it should not be able "
        "to do -- the count is the only thing that can see a deletion")


def test_control_the_normalizer_sees_what_the_raw_comparison_missed():
    """CONTROL. The hard-wrap blindness, measured on the document that had it.

    `_norm` exists because `docs/ROADMAP.md` carries the nonce finding across a
    line break. This arm asserts BOTH halves: the raw comparison cannot see the
    sentence, and the normalizer can. An arm that only asserted the second half
    would pass on a normalizer that was never needed.
    """
    owner = _read("ROADMAP.md")
    sentence = "distinct valid transactions carrying the same nonce are both accepted"

    assert sentence not in owner, (
        "ROADMAP no longer hard-wraps this sentence, so the blindness this "
        "control exists to record is gone -- re-measure before trusting either "
        "half")
    assert sentence in _norm(owner), (
        "the normalizer cannot see a sentence that IS in the document")
    assert anchor_present(owner, REGISTER.read_text(encoding="utf-8"), sentence)
    # the negative direction: a reworded owner must still fail
    assert not anchor_present(owner.replace("both accepted", "both refused"),
                              REGISTER.read_text(encoding="utf-8"), sentence), (
        "normalizing whitespace also made the checker blind to a REWORDED "
        "sentence, which is the drift this pin exists to catch")


#: The ANCHORS list as it stood at a312fc5, BEFORE this pin. Kept as a literal
#: rather than read from git so the control cannot silently follow the fix: a
#: control that loads HEAD: becomes the fix the moment the fix is committed.
PREFIX_ANCHORS = [
    ("SECURITY_FRAMEWORKS.md", "These are frameworks, not proofs."),
    ("SECURITY_FRAMEWORKS.md", "not a security claim"),
    ("SECURITY_FRAMEWORKS.md", "not a deployment recommendation"),
    ("SECURITY_GAMES.md", "It is a specification target, not a proof."),
    ("SIX_FIELD_BINDING.md", "**NOT BOUND**"),
    ("CONSTANT_TIME_BOUNDARY.md", "not verified by this repository"),
    ("GAUSSIAN_CALIBRATION.md", "It is not constant-time."),
    ("GAUSSIAN_CALIBRATION.md", "not a proof of statistical distance"),
    ("BALANCE_TRANSCRIPT.md", "not a security claim"),
    ("BINDING_SPEC.md", "zero production callers"),
]

#: The gap the pre-fix anchor list left, as measured at a312fc5.
PREFIX_GAP = 3

#: How many register data rows have been ADDED since that measurement. The gap
#: grows by exactly one per added row, because an anchor list cannot cover a row
#: it was written before. Pinning the growth rather than the total keeps the
#: control measuring the PRE-FIX defect while still going red when a row is added
#: without this file being told, which is the same deliberate friction
#: REGISTER_DATA_ROWS applies one screen above.
REGISTER_ROWS_ADDED_SINCE_PREFIX = 4


def test_control_the_pre_fix_anchor_list_leaves_three_rows_uncovered():
    """CONTROL BY VALUE. The population gap, measured on the pre-fix list.

    This is the defect stated as a failing vector rather than as prose. Run the
    SAME census against the ANCHORS list as it stood at a312fc5 and the register
    as it stands today: the three rows that existed then are covered by nothing,
    and every row added since is uncovered too -- 5 in total, which is the
    measured 3 plus REGISTER_ROWS_ADDED_SINCE_PREFIX.

    If the pre-fix list ever comes back clean here, the fix has been reverted or
    the register lost those rows -- either way this control stops measuring the
    pre-fix tree and goes red rather than passing silently.
    """
    text = REGISTER.read_text(encoding="utf-8")
    prefix_missing = uncovered_rows(text, anchors=PREFIX_ANCHORS)

    expected = PREFIX_GAP + REGISTER_ROWS_ADDED_SINCE_PREFIX
    assert len(prefix_missing) == expected, (
        "the pre-fix anchor list now leaves %d rows uncovered, not the measured "
        "%d (= %d pre-fix + %d added since); the control no longer measures the "
        "tree it names, or a row was added without being declared:\n  %s"
        % (len(prefix_missing), expected, PREFIX_GAP,
           REGISTER_ROWS_ADDED_SINCE_PREFIX,
           "\n  ".join(r[:100] for r in prefix_missing)))

    # and the three PRE-FIX ones are the ones the measurement named, by content.
    joined = " ".join(prefix_missing)
    for marker in ("next state", "ReplayGuard.check_and_record", "nonce are both"):
        assert marker in joined, (
            "row %r was covered by the pre-fix list, so the measured gap is "
            "gone" % marker)


    # the shipped list must be strictly better: same register, zero uncovered.
    assert not uncovered_rows(text), (
        "the current ANCHORS still leaves rows uncovered")
    assert len(ANCHORS) > len(PREFIX_ANCHORS), (
        "the fix did not grow the anchor population")
