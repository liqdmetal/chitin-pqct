"""A PARAGRAPH THAT NAMES THREE KILLS IS NOT A ROW THAT COUNTS TWELVE.

THE DEFECT, MEASURED 2026-12-13 at 6c23d21
------------------------------------------
`docs/ROADMAP.md`'s P4 mutation item carries thirteen campaigns, each introduced
by its own `tools/mutate_<module>.py` path and a row stating its verdicts. For
`protocol5` the row reads

    `protocol5` (`tools/mutate_protocol5.py`, 20 mutants, **12 killed / 8
    survived**)

and the prose beneath it named THREE of those twelve kills, offered one mutant as
the load-bearing survivor, and then said

    The three kills are `stated_challenge_accepted`,
    `response_tail_length_not_matched` and `commitment_d_rows_not_matched`.
    ...
    The load-bearing survivor was `conservation_always_true` ...
    The remaining 16 survivors are recorded as untested rather than claimed
    closed

3 + 16 + 1 = 20, the MUTANT count, so every number a reader can check against the
row reconciles and the paragraph looks internally consistent. It is not. The row
says TWELVE kills. Eight survived. So sixteen "remaining" less the eight the row
states is eight, and NINE killed mutants were published as "recorded as untested
rather than claimed closed".

THE SECOND HALF IS A CONTRADICTION, NOT A COUNT. Two sentences earlier the same
paragraph describes `conservation_always_true` and closes "Both are killed". Then
it names that same mutant "the load-bearing survivor". One mutant cannot be both,
and `conservation_always_true` is the mutant whose SURVIVAL is on the record with
a pin behind it: `tests/test_conservation_verdict_says_no_when_it_should.py`,
added 2026-12-10 for exactly that survival. So the paragraph calls killed the one
name a reader is told to distrust, and if it were killed that pin would be
testing a hole that does not exist.

THE DEFECT DIRECTION: nine real kills were published as unpinned survivors, so
the campaign reads as nine mutants weaker than it is.

WHY NOTHING CAUGHT IT. Three pins read this item and none reads survivor
language, so all three pass on a paragraph that miscounts its own prose:
  - `test_roadmap_campaign_count_matches_the_tree.py` reads which campaign FILES
    are named and the count word before "modules covered";
  - `test_every_campaign_states_its_own_mutant_count.py` reads the leading mutant
    count of each row against `len(MUTANTS)`;
  - `test_mutation_scores_denominator_reconciles.py` recomputes each row's OWN
    arithmetic, `killed + survived` against the row's member count.
  A row stating 12 killed / 8 survived is arithmetically perfect, so the last of
  those is satisfied by the very paragraph whose sentences miscount. The gap is
  between a row and the prose that follows it.

WHAT THIS PINS, and the census is derived rather than listed
------------------------------------------------------------
Every campaign row is parsed out of the item and attributed to the tool mention
that INTRODUCES it, so a fourteenth row is covered without editing this file:

  1. the row population is asserted as a COUNT, not a floor -- a parser that
     finds nothing must fail rather than pass every arm below vacuously;
  2. each row's arithmetic reconciles on the denominator the row itself states
     (`scored` where a row distinguishes scored from applied, else `members`);
  3. a paragraph that EXHAUSTS its kills under "the N kills are" must have N
     equal to the row's killed count -- the arm the defect trips, 3 against 12;
  4. a stated survivor remainder must equal `survived` MINUS the survivors the
     paragraph has already named -- the arm that catches 16 against 1;
  5. no mutant may be named by the kill enumeration AND offered as a survivor;
  6. every name the survivor language uses must be a mutant the campaign defines.

ARM 3 IS DELIBERATELY NARROW, and the reason is a measurement. A first draft of
this pin demanded that every sentence counting kills equal the row. MEASURED over
the item, that would have reddened an HONEST sentence: `parameters` closes with
"THE FIVE KILLS ARE THE ONES THE PARAGRAPH ABOVE NAMED", which names a SUBSET of
its five and says so. The discriminator is therefore whether the sentence claims
to EXHAUST the row ("the N kills are") or selects from it ("Three of the row's
twelve kills are named here"). Only the first is a claim about the population,
and the corrected `protocol5` paragraph now says the second.

THE ROW FORMS ARE THREE, AND THE ATTRIBUTION IS POSITIONAL. MEASURED 2026-12-13:
thirteen campaigns, thirteen rows, in three spellings -- `<N> mutants, <K> killed
/ <S> survived`, `<N> mutants applied, <K> killed, <S> survived`, and a
killed-only row such as `9 mutants, 9 killed`. A parser handling only the first
found TEN of thirteen; only the middle form found SEVEN. Both were caught by
running arm 1 rather than by reading, and both would have reported a smaller
population than the document holds while every surviving arm stayed green.

ATTRIBUTION IS BY THE NEAREST PRECEDING TOOL MENTION, and that is measured too.
A first draft searched a window opened at each mention and running PAST the next
one, which read `transaction_proof`'s row as `relations`' and `protocol5`'s as
`ring_commitment`'s -- an instrument that disagrees with itself about which
paragraph it is reading, the mistake the mutant-count pin records in its own
docstring. Bounding each row by the following mention fixed all thirteen.

THE NEGATIVE CONTROL IS BY VALUE ON BLOB 90fcd14c, the roadmap before this
correction. Arms 3, 4 and 5 must reject it and must reject it BY VALUE -- and the
control first asserts its own parse found the pre-fix row, so a control that
failed because it could not read the old text (failing by ABSENCE) is caught
rather than counted.
"""
from __future__ import annotations

import ast
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROADMAP = ROOT / "docs" / "ROADMAP.md"

ITEM_PREFIX = "Run adversarial mutation campaigns"

#: `docs/ROADMAP.md` before this correction. LITERAL, never `HEAD:` -- the moment
#: this commit lands, `HEAD:` IS the fixed document and a control reading it
#: would be measuring the fix it exists to discredit.
PRE_FIX_BLOB = "90fcd14cfb1360e2fd1ebce6400002a08dbb70c8"

#: The campaigns the item carries. A COUNT, not a floor: a parser that silently
#: stops matching rows below this number reports green over a smaller population.
CAMPAIGN_POPULATION = 14
PRE_FIX_CAMPAIGN_POPULATION = 13

TOOL_RE = re.compile(r"`tools/(mutate_[a-z0-9_]+)\.py`")

#: A verdict row, in the three spellings the item uses. Each yields at least a
#: member count and a killed count; `survived` and `scored` are optional because
#: three rows state neither.
ROW_FORMS = (
    # `<N> mutants, **<K> killed / <S> survived**`
    re.compile(
        r"\*{0,2}(?P<members>\d+)\s+mutants?,?\s*(?:applied)?,?\s*\*{0,2}"
        r"\s*\*{0,2}(?P<killed>\d+)\s+killed\s*/\s*(?P<survived>\d+)\s+survived"),
    # `<N> mutants applied, <K> killed, <S> survived,` with the unmeasured
    # counts the denominator pin already understands.
    re.compile(
        r"\*{0,2}(?P<members>\d+)\s+mutants?,?\s*(?:applied)?,?\s*"
        r"(?:(?P<scored>\d+)\s+scored,?\s*)?"
        r"\*{0,2}(?P<killed>\d+)\s+killed,\s*"
        r"(?P<survived>\d+)\s+survived"),
    # `<N> mutants, <K> killed,` -- a campaign whose survivors are not stated.
    re.compile(
        r"\*{0,2}(?P<members>\d+)\s+mutants?,?\s*(?:applied)?,?\s*\*{0,2}"
        r"(?P<killed>\d+)\s+killed\b"),
)

#: A sentence claiming to EXHAUST the row's kills. The corrected `protocol5`
#: paragraph replaces exactly this phrasing with a selection, which is why it no
#: longer matches -- and why `parameters`' honest "THE FIVE KILLS ARE THE ONES
#: THE PARAGRAPH ABOVE NAMED" is left alone by this arm.
#: MEASURED, and it cost a run: the first version wrote `[Tt][Hh][Ee]` for "The"
#: but left `KILLS?` and `ARE` as literal UPPERCASE, so it matched the item's
#: shouting headings and never the prose "The three kills are". The control was
#: the only arm that noticed, and it noticed by reporting the sentence ABSENT --
#: which is why every control here asserts its own parse before judging.
TOTALITY_KILLS_RE = re.compile(
    r"the\s+(?P<count>[A-Za-z]+)\s+kills?\s+are\b", re.IGNORECASE)

#: How many survivors the paragraph says are LEFT after whatever it has named.
#: The count may be a DIGIT or a WORD: the defect read "The remaining 16
#: survivors", the correction reads "The other seven survivors", and a parser
#: accepting only digits would have reported the corrected sentence as ABSENT --
#: passing arm 4 vacuously on the very paragraph it was written to check.
REMAINDER_RE = re.compile(
    r"the\s+(?P<which>remaining|other)\s+(?P<count>\d+|[A-Za-z]+)\s+survivors?",
    re.IGNORECASE)

#: The three ways this item offers a mutant as a survivor, none of which needs
#: the word "survivor" in first position.
#:
#: CASE-INSENSITIVE, and that cost a run: the item SHOUTS some headings, so
#: `balance_transcript` offers its survivor as "THE LOAD-BEARING SURVIVOR IS
#: `combination_check_not_compared`" while `protocol5` writes the same claim in
#: lower case. A case-sensitive pattern read the shouting paragraph as naming
#: NO survivor, computed "the other six" against a row of seven as a defect, and
#: reddened an HONEST sentence -- a false positive in the reassuring-to-accuse
#: direction, which is exactly the failure this pin exists to prevent.
NAMED_SURVIVOR_RES = (
    re.compile(r"survivor(?:s)?\s+(?:was|is|are)\s+(?P<name>`[a-z0-9_]+`)",
               re.IGNORECASE),
    re.compile(r"(?P<name>`[a-z0-9_]+`)\s+also\s+survives", re.IGNORECASE),
    re.compile(r"surviving\s+mutant\s+(?P<name>`[a-z0-9_]+`)", re.IGNORECASE),
)

COUNT_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11,
    "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
}


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def item_text(doc: str) -> str:
    """The P4 mutation item as one string, whatever its checkbox state."""
    for line in doc.split("\n"):
        if line.startswith("- [") and ITEM_PREFIX in line:
            return line
    raise AssertionError(
        "the roadmap no longer carries a %r line, so this pin is measuring "
        "nothing" % ITEM_PREFIX)


def parse_rows(item: str) -> dict[str, dict]:
    """Every campaign row, keyed by tool stem, attributed positionally.

    A row belongs to the LAST tool mention at or before it, and only if it
    starts before the NEXT mention -- the bound is what keeps one campaign's
    numbers out of its neighbour's segment.
    """
    mentions = [(m.start(), m.group(1)) for m in TOOL_RE.finditer(item)]
    assert mentions, (
        "the item names no tools/mutate_*.py path, so there is nothing to "
        "attribute a row to: %r" % (item[:200],))
    rows: dict[str, dict] = {}
    for pattern in ROW_FORMS:
        for match in pattern.finditer(item):
            previous = [m for m in mentions if m[0] <= match.start()]
            if not previous:
                continue
            position, stem = previous[-1]
            following = next((m[0] for m in mentions if m[0] > position), None)
            if following is not None and match.start() >= following:
                continue
            if stem in rows:
                continue
            groups = match.groupdict()
            rows[stem] = {
                "members": int(groups["members"]),
                "killed": int(groups["killed"]),
                "survived": (int(groups["survived"])
                             if groups.get("survived") else None),
                "scored": (int(groups["scored"])
                           if groups.get("scored") else None),
                "hung": int(groups.get("hung") or 0),
                "na": int(groups.get("na") or 0),
                "text": " ".join(match.group(0).split()),
                "span": (position, following if following is not None
                         else len(item)),
            }
    return rows


def segment(item: str, row: dict) -> str:
    """The prose belonging to one campaign row."""
    return item[row["span"][0]:row["span"][1]]


def count_of(text: str) -> int:
    """A stated count, read as a digit or as the count word it may be written as."""
    text = text.strip()
    if text.isdigit():
        return int(text)
    word = text.lower()
    assert word in COUNT_WORDS, (
        "a sentence states a count as %r, which this pin cannot convert to a "
        "number; use a digit or a count word it knows (%s)"
        % (word, ", ".join(sorted(COUNT_WORDS))))
    return COUNT_WORDS[word]


def stated_kill_count(seg: str) -> int | None:
    """The number in a sentence claiming to exhaust the row's kills."""
    match = TOTALITY_KILLS_RE.search(seg)
    if not match:
        return None
    return count_of(match.group("count"))


def enumerated_kills(seg: str) -> list[str]:
    """The names inside that exhaustive sentence."""
    match = TOTALITY_KILLS_RE.search(seg)
    if not match:
        return []
    window = seg[match.start():match.start() + 600]
    stop = window.find(".")
    if stop != -1:
        window = window[:stop]
    return re.findall(r"`([a-z0-9_]+)`", window)


def named_survivors(seg: str) -> list[str]:
    """Every bare mutant name the prose offers as a survivor."""
    names: set[str] = set()
    for pattern in NAMED_SURVIVOR_RES:
        for match in pattern.finditer(seg):
            names.add(match.group("name").strip("`"))
    return sorted(names)


def remainder_claim(seg: str) -> int | None:
    match = REMAINDER_RE.search(seg)
    return count_of(match.group("count")) if match else None


def mutant_names(stem: str) -> list[str]:
    """`MUTANTS` names from the campaign tool, read by AST rather than imported.

    Importing thirteen campaign modules would execute them; the mutant-count pin
    reads them the same way for the same reason.
    """
    path = ROOT / "tools" / ("%s.py" % stem)
    if not path.is_file():
        return []
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                getattr(target, "id", None) == "MUTANTS"
                for target in node.targets):
            if not isinstance(node.value, (ast.List, ast.Tuple)):
                return []
            names = []
            for element in node.value.elts:
                if isinstance(element, (ast.List, ast.Tuple)) and element.elts:
                    first = element.elts[0]
                    if isinstance(first, ast.Constant):
                        names.append(str(first.value))
            return names
    return []


def pre_fix_item() -> str:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, check=True)
    doc = out.stdout.decode("utf-8")
    assert "The remaining 16 survivors" in doc, (
        "the pinned blob does not carry the remainder sentence this pin was "
        "written for, so the control is measuring the wrong document")
    return item_text(doc)


# ------------------------------------------------------------------- the arms


class AKillCensusIsNotItsKillCount(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.item = item_text(read(ROADMAP))
        cls.rows = parse_rows(cls.item)

    def test_the_parser_finds_the_campaign_population(self):
        """Arm 1: a count, not a floor -- a broken parser goes red here."""
        self.assertEqual(
            len(self.rows), CAMPAIGN_POPULATION,
            "the item carries %d campaign rows and this pin expects %d; either "
            "a row changed spelling or this population moved and must be "
            "updated in the same commit: %s"
            % (len(self.rows), CAMPAIGN_POPULATION, sorted(self.rows)))

    def test_every_row_reconciles_its_own_denominator(self):
        """Arm 2: the denominator is the row's own, or arm 4 divides by a guess.

        A row that distinguishes `scored` from `members` divides by `scored`,
        because a HUNG mutant's slice never ran and the harness itself counts it
        apart from both killed and survived. A KILLED-ONLY row states no
        survivor count at all -- it names its kills and leaves the remainder
        implicit -- so it is checked only for the one thing it does claim: that
        the kills fit inside the mutation set.
        """
        checked = 0
        for stem, row in self.rows.items():
            self.assertLessEqual(
                row["killed"], row["members"],
                "%s claims %d kills of %d mutants"
                % (stem, row["killed"], row["members"]))
            if row["survived"] is None:
                continue
            checked += 1
            accounted = (row["killed"] + row["survived"]
                         + row["hung"] + row["na"])
            divisor = row["scored"] or row["members"]
            self.assertEqual(
                accounted, divisor,
                "%s divides by %d but its counts sum to %d (%d killed + %d "
                "survived + %d HUNG + %d n/a). Row: %r"
                % (stem, divisor, accounted, row["killed"], row["survived"],
                   row["hung"], row["na"], row["text"]))
        self.assertGreater(
            checked, 0,
            "no row in the item states both a kill and a survivor count, so "
            "the denominator arm measured nothing")

    def test_a_sentence_exhausting_the_kills_states_the_row_count(self):
        """Arm 3: the defect's own arm -- three named under a row of twelve."""
        checked = 0
        for stem, row in self.rows.items():
            seg = segment(self.item, row)
            stated = stated_kill_count(seg)
            if stated is None:
                continue
            checked += 1
            self.assertEqual(
                stated, row["killed"],
                "%s exhausts its kills as %d under a row stating %d killed; a "
                "paragraph naming a SUBSET must say it is a subset rather than "
                "open with 'the N kills are'. Row: %r"
                % (stem, stated, row["killed"], row["text"]))
        self.assertGreater(
            checked, 0,
            "no paragraph in the item claims to exhaust its kills, so arm 3 "
            "passes vacuously and must be re-derived")

    def test_a_stated_remainder_is_the_survivors_not_yet_named(self):
        """Arm 4: sixteen 'remaining' against a row of eight survivors."""
        checked = 0
        for stem, row in self.rows.items():
            if row["survived"] is None:
                continue
            seg = segment(self.item, row)
            stated = remainder_claim(seg)
            if stated is None:
                continue
            checked += 1
            already = len(named_survivors(seg))
            expected = row["survived"] - already
            self.assertEqual(
                stated, expected,
                "%s states %d survivors remaining after naming %d, and its row "
                "states %d survived -- so the remainder should be %d. A "
                "remainder larger than the row counts KILLED mutants as "
                "unpinned survivors. Row: %r"
                % (stem, stated, already, row["survived"], expected,
                   row["text"]))
            self.assertGreaterEqual(
                expected, 0,
                "%s names %d survivors and its row states %d survived"
                % (stem, already, row["survived"]))
        self.assertGreater(
            checked, 0,
            "no paragraph states a survivor remainder, so arm 4 passes "
            "vacuously and must be re-derived")

    def test_no_mutant_is_enumerated_killed_and_named_a_survivor(self):
        """Arm 5: a mutant cannot be in the kill list and the survivor list."""
        for stem, row in self.rows.items():
            seg = segment(self.item, row)
            overlap = sorted(set(enumerated_kills(seg))
                             & set(named_survivors(seg)))
            self.assertEqual(
                overlap, [],
                "%s lists these mutants as killed and also offers them as "
                "survivors: %s" % (stem, overlap))

    def test_every_name_the_survivor_language_uses_is_a_declared_mutant(self):
        """Arm 6: a census finding nothing is broken -- names must resolve."""
        checked = 0
        for stem, row in self.rows.items():
            seg = segment(self.item, row)
            survivors = named_survivors(seg)
            if not survivors:
                continue
            defined = set(mutant_names(stem))
            self.assertTrue(
                defined,
                "%s names survivors but defines no literal MUTANTS, so this "
                "arm cannot check it" % stem)
            unknown = [name for name in survivors if name not in defined]
            self.assertEqual(
                unknown, [],
                "%s offers %s as a survivor and the campaign does not define "
                "it" % (stem, unknown))
            checked += len(survivors)
        self.assertGreater(
            checked, 0,
            "no paragraph in the item names a survivor, so this arm passes "
            "vacuously -- every arm above measured nothing")


class TheControlIsByValueOnThePreFixRoadmap(unittest.TestCase):
    """THE NEGATIVE CONTROL: the old document, the same predicates."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.item = pre_fix_item()
        cls.rows = parse_rows(cls.item)

    def test_the_control_parses_the_old_document_before_judging_it(self):
        """A control that fails by ABSENCE is not a control."""
        self.assertEqual(
            len(self.rows), PRE_FIX_CAMPAIGN_POPULATION,
            "the pre-fix document yielded %d campaign rows, not %d, so the "
            "arms below would be judging an incomplete parse: %s"
            % (len(self.rows), PRE_FIX_CAMPAIGN_POPULATION, sorted(self.rows)))
        row = self.rows["mutate_protocol5"]
        self.assertEqual(
            (row["members"], row["killed"], row["survived"]), (20, 12, 8),
            "the pre-fix row is not the row this pin was written against: %r"
            % (row["text"],))

    def test_control_the_exhaustive_kill_sentence_fails_against_the_row(self):
        row = self.rows["mutate_protocol5"]
        stated = stated_kill_count(segment(self.item, row))
        self.assertIsNotNone(
            stated,
            "the pre-fix document carries no 'the N kills are' sentence, so "
            "arm 3 was never exercised by the control")
        self.assertEqual(
            stated, 3,
            "the pre-fix exhaustive sentence does not name three kills")
        self.assertNotEqual(
            stated, row["killed"],
            "the pre-fix exhaustive kill sentence already matched its row, so "
            "the defect arm 3 exists for was not present")

    def test_control_the_remainder_fails_against_the_row(self):
        row = self.rows["mutate_protocol5"]
        seg = segment(self.item, row)
        stated = remainder_claim(seg)
        self.assertEqual(
            stated, 16,
            "the pre-fix remainder is not the 16 this pin was written for")
        self.assertNotEqual(
            stated, row["survived"] - len(named_survivors(seg)),
            "the pre-fix remainder already reconciled, so the defect arm 4 "
            "exists for was not present")

    def test_control_a_mutant_in_both_lists_is_caught_in_memory(self):
        """Arm 5's own discriminator, proven able to fail.

        The pre-fix document does NOT put `conservation_always_true` in the
        kill enumeration -- it says "Both are killed" one sentence earlier, a
        form arm 5 deliberately does not model because separating "were killed"
        from a counterfactual "had they survived" is a reading, not a parse. So
        the control for arm 5 is by value on the LIVE segment: inject a named
        survivor into the enumeration and require the predicate to flag it.
        """
        row = self.rows["mutate_protocol5"]
        live_item = item_text(read(ROADMAP))
        live_row = parse_rows(live_item)["mutate_protocol5"]
        seg = segment(live_item, live_row)
        survivors = named_survivors(seg)
        self.assertEqual(
            survivors, ["conservation_always_true"],
            "the live paragraph does not name the load-bearing survivor, so "
            "arm 5 cannot be exercised against it")

        mutated = seg.replace(
            "Three of the row's", "The four kills are `%s` and ... the row's"
            % survivors[0], 1)
        self.assertNotEqual(
            mutated, seg,
            "the injection did not change the segment, so this control tested "
            "nothing")
        self.assertNotEqual(
            sorted(set(enumerated_kills(mutated)) & set(named_survivors(mutated))),
            [],
            "arm 5 accepted a mutant listed as killed and offered as a "
            "survivor, so it cannot fail and is dead code")

    def test_control_every_named_survivor_resolves_on_the_old_document(self):
        """Arm 6 is a guard, not the defect: it must pass on BOTH trees.

        Stated explicitly so a green here is never read as evidence the old
        document was correct.
        """
        for stem, row in self.rows.items():
            seg = segment(self.item, row)
            survivors = named_survivors(seg)
            if not survivors:
                continue
            defined = set(mutant_names(stem))
            self.assertEqual(
                [name for name in survivors if name not in defined], [],
                "%s names a survivor its campaign does not define" % stem)


if __name__ == "__main__":
    unittest.main()
