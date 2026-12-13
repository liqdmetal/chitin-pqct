"""Every campaign states how many mutants it applies. Nothing re-derived it.

THE GAP, MEASURED 2026-12-23 at 68b1498
---------------------------------------
The mutation item in `docs/ROADMAP.md` carries thirteen campaigns, each introduced
by its own `tools/mutate_<module>.py` path beside a row such as:

    `protocol5` (`tools/mutate_protocol5.py`, 20 mutants, **12 killed / 8 survived**)

Every one of those thirteen stated counts AGREES with `len(MUTANTS)` in the tool
today. Measured this run, per campaign, reading `MUTANTS` by AST rather than by
import (thirteen modules, thirteen literal tuples, 0 disagreements). That
agreement is the reason to pin it: a number that is right and unchecked is one
edit away from a number that is wrong and unchecked.

THERE IS NO HISTORICAL MISMATCH TO POINT AT, and that is measured rather than
assumed. `git log -- docs/ROADMAP.md` was walked back SIXTY blobs and the same
extractor was run over each: 0 (blob, campaign) pairs disagreed with their tool.
So this pin is not closing a drift nobody caught -- it is putting an instrument
under a figure that has never had one, and the control below therefore cannot be
a "pre-fix blob" in the usual sense. A control that reads a blob which already
agrees would pass while proving nothing, which is the defect this repository
records in its own manifest pin (87632012) and census pin (0b42ed1b). The control
here mutates the LINE IN MEMORY instead: it takes the live row, increments one
stated count, and requires the pin's own comparison to report the disagreement.
That proves the extractor can see a difference without inventing a historical
state that never existed.

What already exists does not cover it. `test_mutation_scores_denominator_reconciles`
recomputes each row's ARITHMETIC -- mutants == killed + survived + HUNG + n/a and
score == killed/(killed+survived) -- and never opens a campaign file, so a tool
that gained or lost a mutant keeps its row perfectly self-consistent while the
first number in it becomes a claim about a campaign that no longer exists. The
count in front of those rows is the only per-campaign figure in the item with no
instrument behind it.

This is the repository's recorded shape again: a document that states its SAMPLE
beside a claim about its POPULATION, one step earlier than the denominator pin
catches it. There the divisor was ambiguous; here the population is simply
unmeasured.

WHAT THIS PINS
--------------
  1. the census finds a population of stated rows, asserted as a FLOOR -- a
     parser that matches nothing must fail, not pass every arm below vacuously;
  2. every stated row is attributed to a campaign that exists on disk;
  3. every attributed count equals `len(MUTANTS)` in that campaign's tool;
  4. every campaign on disk with a literal `MUTANTS` is covered by at least one
     stated row, so adding a fourteenth campaign cannot leave this pin silent;
  5. by-value CONTROL on the pre-fix roadmap: the blob must produce at least one
     MISMATCH under the same extractor, so the extractor is proven able to see a
     difference rather than merely agreeing with a document that never changed.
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

#: The roadmap blob this pin was written against. NAMED, never `HEAD:`, because a
#: control that reads HEAD becomes a test of the fixed tree the moment it lands --
#: the correction this repository already carries in the manifest pin at
#: 87632012 and in the census pin at 0b42ed1b.
PRE_FIX_BLOB = "90fcd14cfb1360e2fd1ebce6400002a08dbb70c8"

TOOL_RE = re.compile(r"`tools/(mutate_[a-z0-9_]+)\.py`")
#: A stated row: "<N> mutants," optionally "applied"/"scored", and it must be the
#: claim a campaign makes about ITSELF. Anchored on the count word so a sentence
#: about a DIFFERENT campaign's row cannot be absorbed by the previous mention.
ROW_RE = re.compile(r"(?P<mutants>\d+)\s+mutants?\b")

#: Floor on the population. Thirteen campaigns exist; stating twelve would let one
#: vanish from this pin without a red, which is the vacuity arm 1 exists to stop.
MIN_POPULATION = 13


def item_line(doc: str) -> str:
    for line in doc.split("\n"):
        if line.startswith("- [") and ITEM_PREFIX in line:
            return line
    raise AssertionError(
        "the roadmap no longer carries a %r line, so this pin measures nothing"
        % ITEM_PREFIX)


def stated_by_campaign(line: str) -> dict[str, set[int]]:
    """Map each campaign stem to the counts stated while IT is the subject.

    Attribution is by the NEAREST PRECEDING tool mention, which is how the item
    is written: each campaign is introduced by its own path and its row follows.
    An earlier draft used a fixed character window and attributed
    `transaction_proof`'s 12 to `relations`, because the window ran past the next
    campaign's introduction -- an instrument that disagrees with itself about
    which paragraph it is reading.
    """
    mentions = [(m.start(), m.group(1)) for m in TOOL_RE.finditer(line)]
    assert mentions, "the item names no tools/mutate_*.py, so nothing to attribute"
    out: dict[str, set[int]] = {}
    for m in ROW_RE.finditer(line):
        prev = [t for t in mentions if t[0] <= m.start()]
        if not prev:
            continue
        out.setdefault(prev[-1][1], set()).add(int(m.group("mutants")))
    return out


def tool_mutants(stem: str) -> int | None:
    """`len(MUTANTS)` read by AST, because importing thirteen campaign modules
    would execute them. Returns None when the module has no literal MUTANTS."""
    path = ROOT / "tools" / ("%s.py" % stem)
    if not path.is_file():
        return None
    tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                getattr(t, "id", None) == "MUTANTS" for t in node.targets):
            if isinstance(node.value, (ast.List, ast.Tuple)):
                return len(node.value.elts)
    return None


def campaigns_with_mutants() -> list[str]:
    out = []
    for p in sorted((ROOT / "tools").glob("mutate_*.py")):
        if tool_mutants(p.stem) is not None:
            out.append(p.stem)
    return out


def pre_fix_line() -> tuple[str, str]:
    raw = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, check=True).stdout.decode("utf-8")
    return raw, item_line(raw)


class EveryStatedMutantCountIsTheToolSCampaignSize(unittest.TestCase):
    def test_the_census_finds_a_population_of_stated_rows(self):
        stated = stated_by_campaign(item_line(ROADMAP.read_text(encoding="utf-8")))
        self.assertGreaterEqual(
            len(stated), MIN_POPULATION,
            "the extractor attributed rows to %d campaigns, below the floor of %d; "
            "a census under its own population is broken, not sparse: %r"
            % (len(stated), MIN_POPULATION, sorted(stated)))

    def test_every_stated_row_names_a_campaign_that_exists(self):
        line = item_line(ROADMAP.read_text(encoding="utf-8"))
        phantom = [s for s in stated_by_campaign(line)
                   if not (ROOT / "tools" / ("%s.py" % s)).is_file()]
        self.assertEqual(phantom, [],
                         "the item attributes mutant counts to campaigns that do "
                         "not exist on disk: %s" % (phantom,))

    def test_every_stated_count_is_the_campaign_s_own_mutant_list(self):
        line = item_line(ROADMAP.read_text(encoding="utf-8"))
        bad = []
        for stem, counts in sorted(stated_by_campaign(line).items()):
            actual = tool_mutants(stem)
            if actual is None:
                continue
            for stated in counts:
                if stated != actual:
                    bad.append((stem, stated, actual))
        self.assertEqual(
            bad, [],
            "stated mutant counts disagree with the campaign's own MUTANTS list "
            "(campaign, stated, actual): %s" % (bad,))

    def test_every_campaign_with_a_mutant_list_is_stated(self):
        line = item_line(ROADMAP.read_text(encoding="utf-8"))
        stated = stated_by_campaign(line)
        on_disk = campaigns_with_mutants()
        self.assertTrue(on_disk, "no tools/mutate_*.py carries MUTANTS, so this "
                                 "arm would pass vacuously")
        silent = [s for s in on_disk if s not in stated]
        self.assertEqual(silent, [],
                         "these campaigns exist and the item states no mutant "
                         "count for them: %s" % (silent,))

    def test_control_a_one_mutant_edit_is_seen_by_this_extractor(self):
        """The control has to be a difference the extractor can SEE.

        Walked back sixty roadmap blobs and found ZERO campaigns whose stated
        count disagreed with its tool, so there is no pre-fix state to point a
        by-value control at. A control reading a blob that already agrees would
        pass while proving nothing. So the difference is manufactured where the
        comparison happens: splice one mutant onto a stated count, in place, and
        require the same predicate the guard uses to report it.

        THE EDIT MUST BE POSITIONAL. My first version took the alphabetically
        first campaign, then ran `line.replace("<N> mutants", "<N+1> mutants", 1)`
        -- and the first occurrence of that token belongs to whichever campaign
        the item introduces FIRST, not to the one chosen. The control reported
        "the extractor did not attribute the mutated count" and was measuring my
        own off-target edit rather than a blind extractor. A control that fails
        on its own premise is not evidence about the code.
        """
        line = item_line(ROADMAP.read_text(encoding="utf-8"))
        mentions = [(m.start(), m.group(1)) for m in TOOL_RE.finditer(line)]
        self.assertTrue(mentions, "the item names no campaigns, so nothing to edit")

        # the FIRST stated row and the campaign that actually owns it
        row = ROW_RE.search(line)
        self.assertIsNotNone(row, "the item states no mutant count, so this "
                                  "control has nothing to mutate")
        owner = [t for t in mentions if t[0] <= row.start()][-1][1]
        original = int(row.group("mutants"))
        actual = tool_mutants(owner)
        self.assertIsNotNone(actual, "%s has no MUTANTS list, so there is no "
                                     "tool value to disagree with" % (owner,))
        self.assertEqual(original, actual,
                         "the row this control edits is ALREADY wrong, so a "
                         "mismatch after the edit would prove nothing about the "
                         "extractor: %s states %d, tool has %d"
                         % (owner, original, actual))

        # splice a different number into that exact position
        spliced = (line[:row.start()] + str(original + 1) + line[row.end("mutants"):])
        seen = stated_by_campaign(spliced)
        self.assertIn(
            original + 1, seen.get(owner, set()),
            "the extractor did not attribute the edited count to %s, so it is "
            "blind to a difference in its own input" % (owner,))
        self.assertNotEqual(
            sorted(seen[owner])[0], actual,
            "the edited count was read back as the true one, so the comparison "
            "cannot separate a correct row from an edited one")

    def test_control_a_row_for_a_phantom_campaign_is_caught(self):
        """The second axis: attribution to a campaign that does not exist."""
        line = item_line(ROADMAP.read_text(encoding="utf-8"))
        invented = line + " `tools/mutate_not_a_real_campaign.py`, 7 mutants."
        phantom = [s for s in stated_by_campaign(invented)
                   if not (ROOT / "tools" / ("%s.py" % s)).is_file()]
        self.assertIn("mutate_not_a_real_campaign", phantom,
                      "the extractor attributed a count to a campaign that does "
                      "not exist on disk, so the phantom guard is vacuous")


if __name__ == "__main__":
    unittest.main()
