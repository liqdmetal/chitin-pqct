"""A ROADMAP TICK THAT OUTLIVED ITS EVIDENCE, AND EVIDENCE THAT OUTLIVED ITS TICK.

THE DEFECT, MEASURED 2026-12-08 AT HEAD `930b5ae`
-------------------------------------------------
`docs/ROADMAP.md` P4 carried two open items:

    - [ ] Build a non-consensus shadow ledger.
    - [ ] Replay synthetic transfers and known-value conservation cases.

Both were already built, and had been for a while:

    pqct/experimental_node.py   263 lines, TRACKED at HEAD
      docstring: "This remains unproven research cryptography, without
                  networking or consensus."
      class AcceptedTx (records conservation_gates), class Block,
      genesis_state_root / next_state_root, validate / submit / evict,
      replay markers in guard.seen_txids

    tests/test_node_value.py:49
      SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1)
      two inputs of 10 and 6 -> one output of 16, the exact conservation
      identity exercised at concrete magnitudes

    46 collected arms over four files, all passing:
      test_experimental_node 14, test_node_value 12,
      test_node_inclusion_liveness 13, test_node_rejection_coverage 7

So a reader planning work off the P4 list would have started building a shadow
ledger that exists. That is not a cosmetic inaccuracy: it hides that the item is
actually waiting on REVIEW, which is a different and much later gate, and it
makes the list untrustworthy for every other item on it.

THE OTHER DIRECTION IS THE DANGEROUS ONE
----------------------------------------
This file pins both directions, because only one of them is obviously bad:

  * a stale `[ ]` while the artifact ships -> wasted work (what happened here);
  * a tick `[x]` while the artifact is gone -> a claim of capability that does
    not exist, which in a cryptography research repo is worse, because the tick
    is what a reader substitutes for reading the code.

A one-way census would have caught the first and blessed the second. So
`p4_offender()` answers "which direction, if any, is wrong" and every guard reads
its answer, rather than each guard testing one literal string.

WHY THIS IS NOT THE SAME AS `test_documented_test_counts.py`
------------------------------------------------------------
That file checks that a NUMBER quoted in prose matches collected reality. This one
checks whether an ITEM's checkbox matches whether the artifact exists at all. They
fail on different mistakes: a count can drift while the item is correctly ticked,
and an item can be ticked long after its count stopped being quoted.

NEGATIVE CONTROL on the literal pre-fix document, blob `871b9b4d` (never `HEAD:`,
which becomes the fix the moment this commits). The control asserts the blob
really does read `- [ ]` for both items BEFORE checking that the guard catches
it, so it cannot pass because the fixture was already fixed.

    python -m pytest tests/test_roadmap_p4_items_match_the_ledger.py -q
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
ROADMAP = REPO / "docs" / "ROADMAP.md"

#: `docs/ROADMAP.md` at 930b5ae, before the P4 ticks were corrected. A LITERAL
#: blob: `HEAD:` would become the fix the moment this is committed.
PRE_FIX_ROADMAP_BLOB = "871b9b4dd9b4d1041fd3e1c0e65bb9a06478e584"

#: The two P4 item texts, as the document spells the START of each line. Only the
#: prefix is matched, so appending the measured justification does not break the
#: census -- the whole point is that the item stays findable while its evidence
#: grows.
ITEM_LEDGER = "Build a non-consensus shadow ledger."
ITEM_REPLAY = "Replay synthetic transfers and known-value conservation cases."

#: Arms the corrected entries name by hand. Each must exist in the tree, or the
#: justification is citing something it does not have.
CITED_ARMS = {
    "tests/test_node_value.py": [
        "test_authorized_transfer_is_accepted",
        "test_mint_from_nothing_is_rejected_at_the_node",
        "test_theft_is_rejected_at_the_node",
        "test_double_spend_across_blocks_is_rejected",
        "test_rejected_spend_leaves_the_registry_untouched",
    ],
}

#: The exact known-value fixture: 10 + 6 in, 16 out.
KNOWN_VALUE_FIXTURE = "SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1)"


# ------------------------------------------------------------------- the facts


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def item_line(doc: str, item: str) -> str | None:
    """The roadmap line for one P4 item, whether ticked or not."""
    for line in doc.splitlines():
        stripped = line.strip()
        if not stripped.startswith("- ["):
            continue
        if item in stripped:
            return stripped
    return None


def item_is_ticked(doc: str, item: str) -> bool:
    line = item_line(doc, item)
    assert line is not None, "P4 no longer lists the item %r at all" % (item,)
    return line.startswith("- [x]")


def ledger_ships(module_text: str, node_value_text: str,
                 experimental_node_text: str) -> bool:
    """Does the tree actually carry item 306's artifact and item 307's cases?

    Takes the three texts as arguments rather than reading them internally, so the
    controls can hand it the pre-fix or synthetic state and prove the predicate
    can answer NO.
    """
    surface = all(token in module_text for token in (
        "class AcceptedTx",
        "class Block",
        "def genesis_state_root",
        "def next_state_root",
        "without networking or consensus",
    ))
    if not surface:
        return False
    known_value = KNOWN_VALUE_FIXTURE in node_value_text
    transfer = "def test_authorized_transfer_is_accepted" in node_value_text
    gates_read = "conservation_gates" in experimental_node_text
    return known_value and transfer and gates_read


def p4_offender(doc: str, ledger_present: bool) -> str | None:
    """Which direction of P4 disagreement exists, if any.

    Returns None when the checkboxes agree with the tree, else a sentence naming
    the defect. Both directions are reported from one place so the guards cannot
    disagree about what "correct" means.
    """
    ledger_ticked = item_is_ticked(doc, ITEM_LEDGER)
    replay_ticked = item_is_ticked(doc, ITEM_REPLAY)

    if ledger_present and not ledger_ticked:
        return ("P4 says %r is open while pqct/experimental_node.py ships it -- "
                "a stale open item sends a reader to build what exists" % ITEM_LEDGER)
    if not ledger_present and ledger_ticked:
        return ("P4 ticks %r while pqct/experimental_node.py is absent -- a tick "
                "is what a reader substitutes for reading the code" % ITEM_LEDGER)
    if ledger_present and not replay_ticked:
        return ("P4 says %r is open while tests/test_node_value.py exercises the "
                "known-value fixture -- a stale open item" % ITEM_REPLAY)
    if not ledger_present and replay_ticked:
        return ("P4 ticks %r with no ledger to replay it against" % ITEM_REPLAY)
    return None


def tree_state() -> tuple[str, str, str, bool]:
    doc = read(ROADMAP)
    module_path = REPO / "pqct" / "experimental_node.py"
    module = read(module_path) if module_path.exists() else ""
    node_value = read(REPO / "tests" / "test_node_value.py")
    experimental = read(REPO / "tests" / "test_experimental_node.py")
    return doc, module, node_value, experimental


# ---------------------------------------------------------------------- guards


def test_p4_checkboxes_agree_with_the_tree_in_both_directions():
    doc, module, node_value, experimental = tree_state()
    present = ledger_ships(module, node_value, experimental)

    offender = p4_offender(doc, present)

    assert offender is None, offender


def test_every_arm_the_corrected_entries_cite_exists():
    """A tick whose justification names an absent arm is a false justification."""
    missing = []
    for rel, arms in CITED_ARMS.items():
        text = read(REPO / rel)
        for arm in arms:
            if "def %s(" % arm not in text:
                missing.append("%s::%s" % (rel, arm))
    assert not missing, (
        "the road map entry cites arms that do not exist in the tree: %r -- a "
        "tick justified by an absent arm is worse than an unjustified tick"
        % (missing,))


def test_the_known_value_fixture_is_the_conservation_case_it_claims():
    """10 + 6 in, 16 out is the claim; the fixture must be that, not approximate."""
    text = read(REPO / "tests" / "test_node_value.py")
    assert KNOWN_VALUE_FIXTURE in text, (
        "the known-value fixture in tests/test_node_value.py is no longer %r, so "
        "the P4 entry describes a conservation case the tree does not run"
        % KNOWN_VALUE_FIXTURE)


def test_the_ledger_module_denies_consensus_where_the_item_asks_it_to():
    """The item is 'NON-consensus'. The module must say so, not merely omit it."""
    module = read(REPO / "pqct" / "experimental_node.py")
    assert "without networking or consensus" in module, (
        "pqct/experimental_node.py no longer states that it runs without "
        "networking or consensus; the P4 tick would be claiming the "
        "non-consensus property from silence")


# -------------------------------------------------------------------- controls


def pre_fix_doc() -> str:
    raw = subprocess.run(["git", "cat-file", "blob", PRE_FIX_ROADMAP_BLOB],
                         capture_output=True, cwd=REPO)
    if raw.returncode != 0:
        pytest.skip("the pre-fix roadmap blob is not available in this clone")
    return raw.stdout.decode("utf-8")


def test_control_the_pre_fix_document_read_BOTH_items_open():
    """The control fixture must really be the pre-fix state before it is trusted.

    Without this, a blob that already carried the ticks would make the control
    below pass while proving nothing.
    """
    doc = pre_fix_doc()
    assert item_line(doc, ITEM_LEDGER) is not None, (
        "the pre-fix blob does not list the ledger item at all")
    assert not item_is_ticked(doc, ITEM_LEDGER), (
        "the pre-fix blob already ticks %r, so it is not the pre-fix state and "
        "the control below is vacuous" % ITEM_LEDGER)
    assert not item_is_ticked(doc, ITEM_REPLAY), (
        "the pre-fix blob already ticks %r" % ITEM_REPLAY)


def test_control_the_pre_fix_document_is_caught_by_value():
    """On the REAL pre-fix doc plus the REAL tree, the guard must name an offender."""
    doc, module, node_value, experimental = tree_state()
    present = ledger_ships(module, node_value, experimental)
    assert present, (
        "the predicate reports the ledger absent on this tree, so it cannot "
        "demonstrate that the pre-fix tick would have been caught")

    offender = p4_offender(pre_fix_doc(), present)

    assert offender is not None, (
        "the pre-fix document produced no offender on a tree that ships the "
        "ledger, so this guard could not have failed before the fix")
    assert "stale open item" in offender, (
        "the offender named the wrong defect: %r" % offender)


def test_control_an_absent_ledger_cannot_stay_ticked():
    """The reverse direction: a tick with no artifact must be caught."""
    doc, _module, _node_value, _experimental = tree_state()

    offender = p4_offender(doc, ledger_present=False)

    assert offender is not None, (
        "a document ticking the ledger while the module is absent produced no "
        "offender; the census only polices one direction")
    assert "absent" in offender or "no ledger" in offender, (
        "the reverse-direction offender did not name the absence: %r" % offender)


def test_control_the_predicate_can_report_absent_on_an_emptied_tree():
    """A predicate that could never say NO would make every guard above vacuous."""
    doc, module, node_value, experimental = tree_state()
    assert ledger_ships(module, node_value, experimental), (
        "the predicate cannot say YES on the real tree, so its NO is untested")

    assert not ledger_ships("", node_value, experimental), (
        "an empty module text still reported the ledger as shipping")
    assert not ledger_ships(module, node_value, ""), (
        "an empty experimental_node test text still reported the gate as read")
    assert not ledger_ships(module, "SignedAmount(1, 1)", experimental), (
        "a node_value fixture without the known-value case still reported the "
        "ledger as shipping")
