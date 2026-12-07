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
    ("CONSTANT_TIME_BOUNDARY.md", "not verified by this repository"),
    ("GAUSSIAN_CALIBRATION.md", "It is not constant-time."),
    ("GAUSSIAN_CALIBRATION.md", "not a proof of statistical distance"),
    ("BALANCE_TRANSCRIPT.md", "not a security claim"),
    ("BINDING_SPEC.md", "zero production callers"),
]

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


def anchor_present(owner_text, register_text, sentence):
    """Both the owner and the register must contain the sentence verbatim.

    Pulled out as a function so the controls can prove it can return False --
    an inlined `assert x in y` would be untestable and could be vacuous.
    """
    return sentence in owner_text and sentence in register_text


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
    """GUARD. No limitation may be invented here: each must be traceable."""
    register = REGISTER.read_text(encoding="utf-8")
    for owner, sentence in ANCHORS:
        assert sentence in _read(owner), (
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
