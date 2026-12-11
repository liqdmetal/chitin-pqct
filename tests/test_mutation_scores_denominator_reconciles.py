"""A mutation score's DENOMINATOR is not the number of mutants in the campaign.

WHY THIS FILE EXISTS
--------------------
One row in `docs/ROADMAP.md`, as measured at `736fd95`, read:

    27 mutants applied, 7 killed, 19 survived, 1 HUNG, 0 not-applicable,
    SCORE 0.269.

Every number in that sentence is correct and the sentence still cannot be read
correctly. The shared harness in `tools/mutate_*.py` computes:

    not_measured = sum(... == NOT_MEASURED)   # a slice that timed out
    applied      = killed + survived
    "mutants": len(results), "applied": applied,
    "score": (killed / applied) if applied and clean_passed else None

and its own comment states the rule: "A slice that never ran is counted apart
from both killed and survived. It is not folded into `applied` to lift the
score, and it is not dropped to lift it either: the campaign is stated as
incomplete, which is what it is."

So `mutants` is 27, `applied` is 26, and the HUNG mutant is the difference.
MEASURED: 7 + 19 = 26 and 7 / 26 = 0.269, so the published figure is right. But
the row offers exactly one number a reader can mistake for the divisor -- 27 --
and dividing by it gives 0.259. A row whose score is correct only if the reader
already knows the harness's private definition of `applied` is a row that hides
its own denominator.

This is the shape this repository keeps recording: a document that states its
SAMPLE beside a claim about its POPULATION. Five of the six score rows are
unambiguous because nothing was left unmeasured, and the sixth is the one where
the two populations differ.

A HUNG MUTANT IS NOT AN OBSERVATION. The harness refused to fold it into
`applied` because "the code loops forever" is a fact about the shipped sampler,
not a verdict on the mutant. A row that leaves the reader to add it back undoes
that refusal in prose while the code keeps it.

WHAT THIS FILE PINS. Not the campaign -- that is a 12-minute instrument run.
The ARITHMETIC and the LEGIBILITY of every score row, on the definition the
harness actually uses:

  1. the parser finds a population of rows, asserted as a FLOOR, because a
     parser that matches nothing passes every per-row arm below vacuously;
  2. every row reconciles: mutants == killed + survived + HUNG + not-applicable;
  3. every stated score equals round(killed / (killed + survived), 3);
  4. every row carrying a HUNG count states its SCORED denominator, so the only
     number offered as a divisor is the one the score was divided by;
  5. CONTROL, by value: the pre-fix sentence, as the exact string it was, must
     FAIL arm 4 while PASSING arms 2 and 3 -- that asymmetry is the defect, and
     it is why nobody caught it.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROADMAP = Path(__file__).resolve().parents[1] / "docs" / "ROADMAP.md"

# The sentence exactly as it stood at 736fd95, before this pin existed.
PRE_FIX_SENTENCE = (
    "27 mutants applied, 7 killed, 19 survived, 1 HUNG, 0 not-applicable, "
    "SCORE 0.269."
)

SCORE_ROW = re.compile(
    r"\*{0,2}(?P<mutants>\d+)\s+mutants?\s*(?:applied)?,?\s*"
    r"(?:(?P<scored>\d+)\s+scored,?\s*)?"
    r"(?P<killed>\d+)\s+killed,\s*"
    r"(?P<survived>\d+)\s+survived,"
    r"(?:\s*(?P<hung>\d+)\s+(?:HUNG|hung),)?"
    r"(?:\s*(?P<na>\d+)\s+not[-\s]applicable,)?"
    r"\s*(?:SCORE|score)\s+\*{0,2}(?P<score>[0-9.]+)",
    re.IGNORECASE,
)

# THE COUNT IS PINNED AT THE MEASURED POPULATION, not one below it.
#
# This read 6 while the document held 7, and the arm below states in its own
# failure message that "a per-row arm over fewer rows than the document holds
# is a sample presented as the population". A floor of 6 could not state
# that: MEASURED 2026-12-11, deleting ANY one of the seven score rows from a
# copy of the roadmap leaves 6 and the pin stays GREEN, so it admitted
# exactly the defect its own message named. A floor is the right shape only
# while the population is unknown; here it is counted, so it is counted.
#
# Raising this is part of landing a campaign: a score row that arrives without
# this number moving reddens the build, which is the point.
MINIMUM_SCORE_ROWS = 7


def parse_rows(text: str) -> list[dict]:
    rows = []
    for m in SCORE_ROW.finditer(text):
        rows.append({
            "mutants": int(m.group("mutants")),
            "killed": int(m.group("killed")),
            "survived": int(m.group("survived")),
            "hung": int(m.group("hung")) if m.group("hung") else 0,
            "na": int(m.group("na")) if m.group("na") else 0,
            "score": float(m.group("score").rstrip(".")),
            "scored_stated": (int(m.group("scored"))
                              if m.group("scored") else None),
            "text": " ".join(m.group(0).split()),
        })
    return rows


class AMutationScoresDenominatorIsNotItsCampaignSize(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = ROADMAP.read_text(encoding="utf-8")
        cls.rows = parse_rows(cls.text)

    def test_the_parser_finds_a_population_of_score_rows(self):
        """The per-row arms below are only a census if they see every row."""
        # EQUALITY, NOT A FLOOR, and the difference is the defect.
        #
        # This arm carried assertGreaterEqual against a floor of 6 while the
        # document held 7, under a message promising that "a per-row arm over
        # fewer rows than the document holds is a sample presented as the
        # population". A floor cannot promise that. MEASURED 2026-12-11:
        # deleting ANY ONE of the seven score rows from a copy of the roadmap
        # left six, and the arm stayed GREEN -- admitting precisely the sample-
        # for-population substitution its own failure message named. The
        # population here is COUNTABLE, so it is counted, the same way
        # ANCHORS_JUDGED is: a document that gains or loses a score row must
        # move this number, and that movement is the whole guard.
        self.assertEqual(
            len(self.rows), MINIMUM_SCORE_ROWS,
            "the score-row parser found %d rows and the document holds %d; a "
            "per-row arm over a different number of rows than the document "
            "holds is a sample presented as the population. Raise "
            "MINIMUM_SCORE_ROWS here when a campaign lands a row, and lower it "
            "when one is withdrawn, in the same change as the document edit."
            % (len(self.rows), MINIMUM_SCORE_ROWS),
        )

    def test_control_a_vanished_row_is_not_hidden_by_a_floor(self):
        """BY VALUE: the pre-fix floor admitted every single-row deletion.

        This is the arm that makes the equality assertion above mean
        something. Under the old `assertGreaterEqual(len(rows), 6)` every one
        of these seven deletions left six rows and the census stayed green,
        which is the sample-for-population substitution its own failure
        message forbade. Each deletion is replayed here, so the guard cannot
        be quietly relaxed back to a floor without this arm reddening.
        """
        spans = [mm.span() for mm in SCORE_ROW.finditer(self.text)]
        self.assertEqual(
            len(spans), MINIMUM_SCORE_ROWS,
            "the control indexes the score rows by a different count than the "
            "pin asserts, so it is not replaying the pinned population",
        )
        for index, (start, end) in enumerate(spans, 1):
            edited = self.text[:start] + self.text[end:]
            surviving = len(parse_rows(edited))
            self.assertEqual(
                surviving, MINIMUM_SCORE_ROWS - 1,
                "deleting score row %d left %d row(s), not %d; the control "
                "is not removing exactly one"
                % (index, surviving, MINIMUM_SCORE_ROWS - 1),
            )
            # The old floor passes here. The pinned count must not.
            self.assertGreaterEqual(
                surviving, 6,
                "the old floor would have rejected this deletion, so it does "
                "not describe the defect this arm exists to catch",
            )
            self.assertNotEqual(
                surviving, MINIMUM_SCORE_ROWS,
                "row %d was deleted and the census still reads the full "
                "population" % index,
            )

    def test_every_row_reconciles_the_whole_campaign(self):
        """mutants == killed + survived + HUNG + not-applicable, in every row."""
        failures = []
        for row in self.rows:
            total = row["killed"] + row["survived"] + row["hung"] + row["na"]
            if row["mutants"] != total:
                failures.append(
                    "%s states %d mutants but killed+survived+HUNG+n/a=%d"
                    % (row["text"], row["mutants"], total)
                )
        self.assertFalse(failures, "\n  ".join([""] + failures))

    def test_every_stated_score_is_killed_over_the_scored_count(self):
        """The published figure must be the one its own counts produce."""
        failures = []
        for row in self.rows:
            scored = row["killed"] + row["survived"]
            if scored == 0:
                continue
            expected = round(row["killed"] / scored, 3)
            if abs(expected - row["score"]) > 0.0015:
                failures.append(
                    "%s states %.3f but %d/%d=%.3f"
                    % (row["text"], row["score"], row["killed"], scored, expected)
                )
        self.assertFalse(failures, "\n  ".join([""] + failures))

    def test_a_row_with_an_unmeasured_mutant_states_its_scored_denominator(self):
        """The one number offered as a divisor must be the one divided by."""
        unmeasured = [r for r in self.rows if r["hung"]]
        self.assertTrue(
            unmeasured,
            "no row records a HUNG mutant, so this arm examined nothing: the "
            "protocol1_sampling campaign timed out one mutant and a row that "
            "dropped it would be the absence this repository reads as an "
            "instrument fault, not as a clean run",
        )
        failures = []
        for row in unmeasured:
            scored = row["killed"] + row["survived"]
            if row["scored_stated"] is None:
                failures.append(
                    "%s leaves %d as the only number a reader can divide by, "
                    "but the score divides by %d (%d killed + %d survived); "
                    "7/27 reads as %.3f against the published %.3f"
                    % (row["text"], row["mutants"], scored, row["killed"],
                       row["survived"], row["killed"] / row["mutants"],
                       row["score"])
                )
            elif row["scored_stated"] != scored:
                failures.append(
                    "%s states %d scored but killed+survived=%d"
                    % (row["text"], row["scored_stated"], scored)
                )
        self.assertFalse(failures, "\n  ".join([""] + failures))

    def test_a_fully_measured_row_needs_no_denominator_clause(self):
        """The clause is required only where the two populations differ."""
        for row in self.rows:
            if row["hung"]:
                continue
            self.assertIsNone(
                row["scored_stated"],
                "%s states a scored count with nothing unmeasured; the clause "
                "marks a divergence and would be noise here: %s"
                % (row["text"], row["text"]),
            )

    def test_control_the_pre_fix_sentence_fails_on_legibility_not_arithmetic(self):
        """CONTROL, by value: the sentence as it stood breaks arm 4 and not 2 or 3."""
        control_rows = parse_rows(PRE_FIX_SENTENCE)
        self.assertEqual(
            len(control_rows), 1,
            "the control sentence did not parse, so this control proves nothing",
        )
        control = control_rows[0]
        self.assertEqual(
            (control["mutants"], control["killed"], control["survived"],
             control["hung"], control["na"]), (27, 7, 19, 1, 0),
            "the control sentence was not read as the row it was: %r"
            % control["text"],
        )

        # Arm 2 PASSES on the control: the campaign totals reconcile.
        self.assertEqual(control["mutants"],
                         control["killed"] + control["survived"]
                         + control["hung"] + control["na"])
        # Arm 3 PASSES on the control: the published score is the right one.
        self.assertEqual(
            round(control["killed"] / (control["killed"] + control["survived"]), 3),
            0.269,
        )
        # Arm 4 FAILS on the control: no denominator is stated, and the only
        # number offered as one gives a different answer.
        self.assertIsNone(control["scored_stated"])
        self.assertEqual(
            round(control["killed"] / control["mutants"], 3), 0.259,
            "if the misreading gave the published figure there would be no "
            "defect to pin",
        )
        self.assertNotEqual(round(control["killed"] / control["mutants"], 3),
                            control["score"])


if __name__ == "__main__":
    unittest.main()
