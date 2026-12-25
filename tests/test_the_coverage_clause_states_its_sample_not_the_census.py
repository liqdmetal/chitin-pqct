"""THE CLAUSE COUNTED ITS SAMPLE AND CALLED IT THE ITEM'S CENSUS.

THE DEFECT, MEASURED 2026-12-13 at 86dbdb0
------------------------------------------
`docs/ROADMAP.md`'s P4 mutation item opened its coverage paragraph with

    NOT COVERED, and this is most of the item: THREE of the modules that carry
    the cryptographic surface have a campaign -- `range_policy` (10 mutants, ...
    and `relations` (...)

Two numbers in one clause, and only one of them is about the thing it points at.
The clause NAMES two campaigns. `tools/` holds THIRTEEN.

WHY IT USED TO BE TRUE, and why that is the finding: at `d787ae5`, the commit
that wrote the sentence, `tools/` held exactly three `mutate_*.py` files
(`range_policy`, `relations`, `balance_composition`) and the sentence went on
"...The remaining three -- `protocol5`, `public_transaction`, `transaction_proof`
-- have no campaign at all." It was a CENSUS: three modules had a campaign of
three that existed, and three did not.

It then outlived its own honesty. Ten campaigns landed below it and nobody
revisited the clause, so a census became a sample that still read as a census,
in a document whose own headline three words earlier says "THIRTEEN modules
covered". Same line: 13 and 3 about the same population. A reader reaching this
paragraph learns that the campaign surface is two modules plus a leftover.

WHY NO EXISTING ARM CAUGHT IT
-----------------------------
Every arm in this tree that reads the item reads a DIFFERENT sentence:

  * `test_roadmap_campaign_count_matches_the_tree.py` -- the HEADLINE count word
    against the file inventory (13 vs 13, green throughout).
  * `test_roadmap_campaign_ordinals_resolve.py` -- each ORDINAL resolves to a
    campaign file.
  * `test_every_campaign_states_its_own_mutant_count.py` -- each row's stated
    mutant count against `len(MUTANTS)` in its tool.
  * `test_roadmap_states_the_uncampaigned_population.py` -- the DENIAL list,
    which is a sentence further down.

Not one reads the coverage clause. So the item could carry a census of 2 in one
paragraph and a census of 13 in another with the whole suite green: the shape
this repository records as "a document that states its SAMPLE beside a claim
about its POPULATION".

WHAT THIS PIN CHECKS
--------------------
  1. the population the clause states equals the `mutate_*.py` inventory
  2. every campaign the clause names resolves to a file on disk
  3. the clause declares which of the two things it is -- sample or census
  4. the fraction it says a reader has read matches the names it actually names

Arm 3 is load-bearing and is the reason this pin is not just arithmetic: it is
satisfied by no number, only by the sentence saying which claim it is making.
An author may later name all thirteen; arm 4 then holds the sentence together
with the shape it chose.

THE CONTROLS ARE BY VALUE AND IN LINE, ON BOTH SIDES
----------------------------------------------------
The pre-fix clause is materialised as the literal `PRE_FIX_CLAUSE` below, NOT
read from a blob: a blob read is `HEAD:` the moment this is committed, and the
mutation harness's `_copy_tree` strips `.git` from scratch copies, which is the
failure that voided `protocol5`'s first campaign. The control requires the same
predicates to FAIL on that literal. A same-direction control requires a clause
naming all thirteen to be ACCEPTED, so an arm that rejected every possible
clause would fail here rather than pass.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROADMAP = REPO / "docs" / "ROADMAP.md"
TOOLS = REPO / "tools"

ITEM_PREFIX = "Run adversarial mutation campaigns."

#: The sentence this commit replaced, as `docs/ROADMAP.md` carried it at
#: 86dbdb0. INLINE literal on purpose -- see the docstring's control section.
PRE_FIX_CLAUSE = (
    "NOT COVERED, and this is most of the item: THREE of the modules that carry"
    " the cryptographic surface have a campaign \u2014 `range_policy` (10 mutants,"
    " 9 killed, closed by the two pins above) and `relations`"
    " (`tools/mutate_relations.py`, 9 mutants, 9 killed, pinned by"
    " `tests/test_mutation_survivors_relations.py`, whose one surviving mutant"
    " `packed_shift_off_by_one` was a REAL hole: it is closed by asserting the"
    " identity on non-conserving fixtures, where it was measured 1 against 2)."
)

NUMBER_WORDS = {
    "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17,
    "eighteen": 18, "nineteen": 19, "twenty": 20, "twenty-one": 21, "twenty-two": 22, "twenty-three": 23, "twenty-four": 24, "twenty-five": 25, "twenty-six": 26, "twenty-seven": 27, "twenty-eight": 28, "twenty-nine": 29, "thirty": 30, "thirty-one": 31, "thirty-two": 32, "thirty-three": 33, "thirty-four": 34, "thirty-five": 35, "thirty-six": 36, "thirty-seven": 37, "thirty-eight": 38, "thirty-nine": 39, "forty": 40, "forty-one": 41, "forty-two": 42, "forty-three": 43, "forty-four": 44, "forty-five": 45, "forty-six": 46, "forty-seven": 47, "forty-eight": 48, "forty-nine": 49, "fifty": 50, "fifty-one": 51, "fifty-two": 52, "fifty-three": 53, "fifty-four": 54, "fifty-five": 55, "fifty-six": 56, "fifty-seven": 57, "fifty-eight": 58, "fifty-nine": 59, "sixty": 60, "sixty-one": 61, "sixty-two": 62, "sixty-three": 63, "sixty-four": 64, "sixty-five": 65, "sixty-six": 66, "sixty-seven": 67, "sixty-eight": 68, "sixty-nine": 69, "seventy": 70, "seventy-one": 71,
}


def mutation_item() -> str:
    for line in ROADMAP.read_text(encoding="utf-8").splitlines():
        if line.startswith("- [") and ITEM_PREFIX in line:
            return line
    raise AssertionError("the roadmap no longer carries the mutation item")


def coverage_clause(item: str) -> str:
    """The coverage sentence, bounded by the next campaign paragraph.

    Bounded because the item is ONE line holding fourteen paragraphs: a read
    over the whole item would pick up the headline's number instead of this
    clause's, which is the mistake this pin exists to catch one layer up.
    """
    start = item.find("NOT COVERED, and this is most of the item")
    if start < 0:
        raise AssertionError(
            "the item no longer opens a NOT COVERED paragraph -- this pin reads "
            "that sentence and cannot report anything about a missing one"
        )
    end = item.find("The sixth campaign", start)
    if end < 0:
        end = item.find("`protocol5` (`tools/mutate_protocol5.py`", start)
    if end < 0:
        raise AssertionError(
            "could not bound the coverage clause: no following campaign names it"
        )
    return item[start:end]


def campaigns_on_disk() -> set[str]:
    found = {p.stem[len("mutate_"):] for p in TOOLS.glob("mutate_*.py")}
    assert found, "tools/ carries no mutate_*.py -- a broken census, not an empty one"
    return found


def stated_population(clause: str) -> int:
    m = re.search(r"`tools/`\s+holds\s+([A-Za-z]+(?:-[A-Za-z]+)?)\s+`mutate_", clause)
    assert m, "the clause states no population for `tools/`"
    word = m.group(1).lower()
    assert word in NUMBER_WORDS, f"population stated as {word!r}, not a number word"
    return NUMBER_WORDS[word]


def named_campaigns(clause: str) -> set[str]:
    return {tok for tok in re.findall(r"`([a-z][a-z0-9_]*)`", clause)} & campaigns_on_disk()


def stated_read_fraction(clause: str) -> tuple[int, int]:
    m = re.search(r"has read ([a-z]+(?:-[a-z]+)?) of ([a-z]+(?:-[a-z]+)?)", clause)
    assert m, "the clause states no 'has read X of Y' fraction"
    a, b = m.group(1).lower(), m.group(2).lower()
    assert a in NUMBER_WORDS and b in NUMBER_WORDS, f"fraction {a}/{b} is not numeric"
    return NUMBER_WORDS[a], NUMBER_WORDS[b]


def declares_itself_a_sample(clause: str) -> bool:
    """A census and a sample are different claims. The clause must pick one."""
    return "SAMPLE of the item, not its census" in clause


# ------------------------------------------------------------------- the arms


def test_the_stated_population_is_the_population_on_disk():
    clause = coverage_clause(mutation_item())
    assert stated_population(clause) == len(campaigns_on_disk())


def test_every_campaign_the_clause_names_exists_on_disk():
    clause = coverage_clause(mutation_item())
    names = named_campaigns(clause)
    assert names, "the clause names no campaign at all -- it is not a coverage note"
    for name in names:
        assert (TOOLS / f"mutate_{name}.py").exists(), name


def test_the_clause_declares_itself_a_sample_not_a_census():
    clause = coverage_clause(mutation_item())
    assert declares_itself_a_sample(clause), (
        "the coverage clause does not say whether it is a census or a sample: "
        "it names a subset and nothing marks it as one"
    )


def test_the_read_fraction_matches_the_names_it_names():
    clause = coverage_clause(mutation_item())
    read, total = stated_read_fraction(clause)
    assert total == stated_population(clause) == len(campaigns_on_disk())
    assert read == len(named_campaigns(clause)), (
        f"the clause says a reader has read {read} campaigns but names "
        f"{len(named_campaigns(clause))}"
    )


def test_control_the_pre_fix_clause_fails_the_same_predicates():
    """BY VALUE: the sentence this commit replaced must fail, or the arms are vacuous."""
    clause = PRE_FIX_CLAUSE

    # it states no population at all, so arm 1 cannot even read it
    stated_a_population = True
    try:
        stated_population(clause)
    except AssertionError:
        stated_a_population = False
    assert not stated_a_population, "the pre-fix clause states a population -- the reader is wrong"

    # arm 3 must fail on it: it reads as a census and opens by asserting a count
    assert not declares_itself_a_sample(clause)
    assert clause.startswith("NOT COVERED, and this is most of the item: THREE"), (
        "the pre-fix literal is not the sentence this commit replaced"
    )

    # the count word and the names disagree: THREE claimed, TWO named
    assert len(named_campaigns(clause)) == 2, named_campaigns(clause)


def test_control_a_clause_naming_every_campaign_is_accepted():
    """SAME DIRECTION: the arms must not reject a clause merely for being complete."""
    disk = sorted(campaigns_on_disk())
    clause = (
        "the campaigns named here are a SAMPLE of the item, not its census -- "
        "MEASURED 2026-12-24 against this tree, `tools/` holds SEVENTY-ONE "
        "`mutate_*.py` files, and a reader who stops here has read seventy-one of "
        "seventy-one: " + ", ".join(f"`{c}`" for c in disk)
    )
    assert stated_population(clause) == len(disk)
    assert len(named_campaigns(clause)) == len(disk)
    assert declares_itself_a_sample(clause)
    assert stated_read_fraction(clause) == (len(disk), len(disk))
