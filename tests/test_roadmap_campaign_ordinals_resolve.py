"""THE ITEM COUNTED THIRTEEN CAMPAIGNS AND THEN NAMED A FOURTEENTH.

THE DEFECT, MEASURED 2026-12-22 AT 79a756b
------------------------------------------
`docs/ROADMAP.md`'s mutation item states its census in two places that must agree
and nothing made them:

  * the COUNT WORD -- "**STARTED, THIRTEEN modules covered, ...**", read by the
    count arm in `tests/test_roadmap_campaign_count_matches_the_tree.py`;
  * the ORDINALS -- "THE SEVENTH CAMPAIGN", "... EIGHTH ...", up to
    "THE THIRTEENTH CAMPAIGN", each opening the paragraph about one campaign.

Measured on the tree: `tools/` holds 13 `mutate_*.py` files, the count word says
THIRTEEN, and the ordinals run to **FOURTEENTH**:

    THE FOURTEENTH CAMPAIGN'S DISTRIBUTIONAL SURVIVORS ARE CLOSED, and one of
    them was the wrong kind of survivor. Four of the nineteen survivors were
    recorded as distributional ...

That paragraph names no `tools/mutate_*.py` at all, and the survivors it closes
are the **thirteenth** campaign's (`protocol1_sampling`, whose 27-mutant run
recorded 19 survivors). So a reader following the item is told a fourteenth
campaign exists and can look for it in `tools/` and find nothing -- the same
"a reader could not find the mutant this item named" defect the roadmap already
records twice (the two misspelled `gaussian_accepts_*` mutant names, corrected at
`719aa5d`).

WHY NO INSTRUMENT CAUGHT IT: every existing arm reads FILES. The count arm
converts a count word, arms 1 and 2 compare cited `tools/mutate_*.py` paths
against disk in both directions, and arm 4 resolves the un-campaigned denial
list. Not one of them reads an ORDINAL, so the number of campaigns the prose
CLAIMS and the number of campaigns that EXIST could differ by one with the whole
suite green. A document reporting a campaign that has no file is the same shape
as a counter reporting a total it never measured: the figure is stated, and
nothing that could contradict it is ever asked.

WHAT THIS PIN CHECKS: every ordinal the item names resolves to a campaign file.
The rule is deliberately weak and one-directional, because it must not legislate
wording -- an ordinal may repeat (the thirteenth campaign's survivors are
discussed in a later paragraph under its own number), and campaigns 1-6 are named
by the survivor pins rather than by an ordinal here, so no contiguity is
required. The single thing it forbids is an ordinal LARGER than the number of
campaigns on disk, which is exactly a claim about a campaign that does not exist.

THE CONTROL IS BY VALUE, ON BOTH SIDES: the pre-fix sentence is materialised
inline carrying FOURTEENTH against a 13-file inventory and must be rejected, and
the fixed spelling carrying THIRTEENTH against the same inventory must be
accepted -- so an arm that simply rejected every ordinal, or accepted every one,
would fail here rather than pass.

WHY NOT A `git cat-file` BLOB: the pre-fix document is one sentence away from
HEAD, and pinning a blob of the whole roadmap would make this control die the
moment any unrelated paragraph moves. The defect is a NUMBER against an
INVENTORY, so the control supplies both by value and needs no document at all.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROADMAP = REPO / "docs" / "ROADMAP.md"

#: The mutation item, as the document starts the line.
ITEM_PREFIX = "Run adversarial mutation campaigns."

#: Ordinals this pin can convert to a number. Small and explicit for the same
#: reason COUNT_WORDS is: an ordinal the pin cannot read must fail loudly rather
#: than be silently skipped, because a skipped ordinal is an unmeasured claim.
ORDINAL_WORDS = (
    "FIRST", "SECOND", "THIRD", "FOURTH", "FIFTH", "SIXTH", "SEVENTH",
    "EIGHTH", "NINTH", "TENTH", "ELEVENTH", "TWELFTH", "THIRTEENTH",
    "FOURTEENTH", "FIFTEENTH", "SIXTEENTH", "SEVENTEENTH", "EIGHTEENTH",
    "NINETEENTH", "TWENTIETH",
)

#: "THE SEVENTH CAMPAIGN" -- the ordinal that opens a campaign paragraph.
ORDINAL_RE = re.compile(r"THE ([A-Z]+) CAMPAIGN")


def item_line(doc: str) -> str:
    """The roadmap line carrying the mutation item, whatever its checkbox state."""
    for line in doc.split("\n"):
        if line.startswith("- [") and ITEM_PREFIX in line:
            return line
    raise AssertionError(
        "the roadmap no longer carries a %r line, so this pin is measuring "
        "nothing" % ITEM_PREFIX)


def campaigns_on_disk() -> list[str]:
    """Every `tools/mutate_*.py`, repo-relative and sorted."""
    return sorted(p.relative_to(REPO).as_posix()
                  for p in (REPO / "tools").glob("mutate_*.py"))


def named_ordinals(text: str) -> list[tuple[int, str]]:
    """Every `<ordinal> CAMPAIGN` claim, as (number, word).

    An ordinal this pin cannot convert is an ASSERTION, not a skip: silently
    dropping it would leave exactly the unread-claim hole this file exists to
    close, one level up.
    """
    out: list[tuple[int, str]] = []
    for m in ORDINAL_RE.finditer(text):
        word = m.group(1)
        assert word in ORDINAL_WORDS, (
            "the item names a campaign as %r, which this pin cannot convert to "
            "a number; add it to ORDINAL_WORDS rather than letting the arm pass "
            "over a claim it did not read" % (word,))
        out.append((ORDINAL_WORDS.index(word) + 1, word))
    return out


def phantom_ordinals(text: str, campaign_count: int) -> list[tuple[int, str]]:
    """Ordinals claiming a campaign number larger than the inventory holds."""
    return [(n, w) for n, w in named_ordinals(text) if n > campaign_count]


# -------------------------------------------------------------------- the arms


def test_the_item_names_no_campaign_number_the_inventory_does_not_hold():
    """A campaign numbered past the last file is a claim with no referent."""
    item = item_line(ROADMAP.read_text(encoding="utf-8"))
    on_disk = campaigns_on_disk()
    assert on_disk, "no tools/mutate_*.py found, so this arm would pass vacuously"

    phantom = phantom_ordinals(item, len(on_disk))
    assert not phantom, (
        "the roadmap's mutation item names campaign number(s) %s but only %d "
        "campaign file(s) exist in tools/, so a reader looks for a campaign "
        "that is not there: %s"
        % (sorted({w for _, w in phantom}), len(on_disk), on_disk))


def test_the_item_actually_names_an_ordinal():
    """Premise: the arm above is not passing over a document that names none."""
    item = item_line(ROADMAP.read_text(encoding="utf-8"))
    ordinals = named_ordinals(item)
    assert ordinals, (
        "the item names no '<ordinal> CAMPAIGN' at all, so the phantom arm is "
        "measuring an empty set and cannot fail for the reason it exists")


def test_control_the_pre_fix_ordinal_is_rejected_by_value():
    """The control: FOURTEENTH against a 13-file inventory must be a phantom."""
    pre_fix = (
        "about. THE FOURTEENTH CAMPAIGN'S DISTRIBUTIONAL SURVIVORS ARE CLOSED, "
        "and one of them was the wrong kind of survivor."
    )
    assert phantom_ordinals(pre_fix, 13) == [(14, "FOURTEENTH")], (
        "the phantom predicate did not flag the pre-fix sentence, so this pin "
        "would have passed over the defect it exists for: %r"
        % (phantom_ordinals(pre_fix, 13),))


def test_control_the_corrected_ordinal_is_accepted_by_value():
    """The over-correction control: THIRTEENTH against 13 must NOT be phantom.

    Without this arm the predicate could reject every ordinal and the guard
    above would still pass -- a fix that reddens on correct prose measures
    nothing about the defect.
    """
    fixed = (
        "about. THE THIRTEENTH CAMPAIGN'S DISTRIBUTIONAL SURVIVORS ARE CLOSED, "
        "and one of them was the wrong kind of survivor."
    )
    assert phantom_ordinals(fixed, 13) == [], (
        "the phantom predicate rejected a campaign number the inventory holds, "
        "so it would redden on correct prose: %r"
        % (phantom_ordinals(fixed, 13),))


def test_control_a_repeating_ordinal_is_not_a_phantom():
    """An ordinal may be discussed twice; only a number past the end is a claim."""
    twice = ("THE THIRTEENTH CAMPAIGN was the largest. "
             "THE THIRTEENTH CAMPAIGN'S SURVIVORS ARE CLOSED.")
    assert phantom_ordinals(twice, 13) == [], (
        "a campaign discussed in two paragraphs was counted as a phantom: %r"
        % (phantom_ordinals(twice, 13),))
