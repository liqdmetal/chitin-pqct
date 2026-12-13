"""The balance_composition row stated its POST-pin score beside its PRE-pin survivor.

MEASURED 2026-12-13 at 0730941. One row of docs/ROADMAP.md read, flattened:

    `balance_composition` (`tools/mutate_balance_composition.py`, 12 mutants,
    12 killed, pinned by `tests/test_mutation_survivors_balance_composition.py`,
    whose one surviving mutant `response_drops_challenge` was the SAME defect
    one module over: ...)

and the pin it cites records its own numbers in its header:

    mutants 12  applied 12  killed 11  survived 1  n/a 0
    score 0.917 (killed / applied)

So "12 killed" and "one surviving mutant" are both in one sentence with nothing
reconciling them. This is NOT an arithmetic error -- after the pin closes the
survivor the campaign does stand at 12 of 12 -- it is a LEGIBILITY error of the
class this item already records: the row publishes its POST-pin total while
naming its PRE-pin survivor, so a reader cannot tell whether the score is 11/12
or 12/12 without leaving the row for the pin's header.

The SAME sample-vs-population shape appears one row over and that row does it
right. Measured on the identical pre-fix blob, the `relations` row states

    9 mutants, 9 killed, ... whose one surviving mutant `packed_shift_off_by_one`
    was a REAL hole: ... it is closed by asserting the identity on non-conserving
    fixtures, where it was measured 1 against 2

-- all-killed AND a named survivor, made readable by the two words "it is closed
by". `balance_composition` ends at the measurement and says nothing about
closure. The asymmetry is the defect: two rows of the same document use the same
shape and only one of them tells the reader which state it is describing.

WHY A COUNT ALONE CANNOT CATCH THIS. `tests/test_mutation_scores_denominator_re-
conciles.py` parses rows for `mutants == killed + survived + HUNG + n/a` and for
`score == killed / (killed + survived)`. Both hold here once you know the row is
post-pin, and the row does not say so -- so the reconciling pin has no arm that
can see this. A row's numbers can all be true while the row is unreadable.

WHAT THIS FILE PINS
  1. anti-vacuity: the parser finds at least two rows naming a survivor, asserted
     as a FLOOR, because a parser that matches nothing passes every arm below;
  2. every row that names "whose one surviving mutant" must either state a kill
     count LESS than its mutant count (a survivor is consistent with the numbers)
     or carry an explicit closure marker in the same row;
  3. CONTROL, by value: the pre-fix blob must FAIL arm 2 on `balance_composition`
     -- the row that gains the marker is the one that was wrong, and the row that
     already had it must pass on BOTH trees, so this is not a blanket assertion
     that any all-killed row is broken;
  4. the tool really holds 12 mutants, so "12 mutants" is not the stale half.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ROADMAP = REPO_ROOT / "docs" / "ROADMAP.md"
PRE_FIX_BLOB = "0730941347a34210203fcae7f3d2c8f06d3c2b4c"

# The item this file is about, bounded by the next bullet so a survivor named in
# a LATER item cannot be attributed to a campaign row in this one.
ITEM_START = "Run adversarial mutation campaigns"
ITEM_END = "- [ ] Obtain independent cryptographic review"

SURVIVOR_RE = re.compile(
    r"`([a-z0-9_]+)` \(`tools/mutate_\1\.py`(?:.{0,700}?)whose one surviving mutant",
    re.S,
)

# "it is closed by", "is now pinned", "taking the score to" -- the relations row
# uses the first, the range_policy row uses the third, and the balance_composition
# row used NONE of them before this fix.
CLOSURE_MARKERS = ("it is closed by", "is now pinned", "taking the score to",
                   "closed by asserting", "now closed")


def _flatten(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _item(text: str) -> str:
    flat = _flatten(text)
    start = flat.index(ITEM_START)
    return flat[start:flat.index(ITEM_END, start)]


def _rows(text: str):
    """(module, mutants, killed, window) for every row naming a survivor.

    The window runs from the row's opening parenthesis to the end of the
    parenthetical, so it covers the closure sentence the `relations` row writes
    AFTER its survivor's name (`... whose one surviving mutant `x` was a REAL
    hole: ... it is closed by asserting ...`). An earlier version of this file
    stopped the window AT the survivor name, which made the `relations` row read
    as unclosed even though it says so -- a parser bug that would have credited
    the fix to a row that was already correct. Caught by running
    test_the_relations_row_passed_on_both_trees.
    """
    out = []
    item = _item(text)
    for m in SURVIVOR_RE.finditer(item):
        module = m.group(1)
        # the row's own counts sit between the tool path and the survivor clause
        head = item[m.start():m.start() + 700]
        counts = re.search(r"(\d+)\s+mutants?,?\s*(?:(\d+)\s+killed)?", head)
        if counts is None:
            continue
        mutants = int(counts.group(1))
        killed = int(counts.group(2)) if counts.group(2) is not None else None
        tail = item[m.start():m.start() + 1100]
        close = tail.find(")\n")
        window = tail if close < 0 else tail[:close]
        out.append((module, mutants, killed, window))
    return out


def _git_blob(sha: str) -> str:
    proc = subprocess.run(["git", "cat-file", "blob", sha], cwd=str(REPO_ROOT),
                          capture_output=True)
    assert proc.returncode == 0, "git cat-file blob %s failed: %s" % (
        sha, proc.stderr.decode("utf-8", "replace")[:200])
    return proc.stdout.decode("utf-8", "replace")


def _closure_problem(rows):
    """Rows that name a survivor while claiming every mutant was killed, and
    never say the survivor was closed. Returns the offending module names."""
    bad = []
    for module, mutants, killed, window in rows:
        if killed is None or killed < mutants:
            continue                      # a survivor is consistent here
        if any(marker in window for marker in CLOSURE_MARKERS):
            continue                      # the row says it is closed
        bad.append(module)
    return bad


class TheRowReadsInOneState(unittest.TestCase):
    def test_the_parser_finds_rows_and_really_parses_them(self):
        """ANTI-VACUITY: a parser that matches nothing passes every arm below."""
        rows = _rows(ROADMAP.read_text(encoding="utf-8"))
        self.assertGreaterEqual(
            len(rows), 2,
            "expected at least two campaign rows naming a survivor; the parser "
            "found %d, so every per-row arm is vacuous" % len(rows))
        named = {r[0] for r in rows}
        self.assertIn("relations", named)
        self.assertIn("balance_composition", named)
        for module, mutants, killed, _w in rows:
            self.assertGreater(mutants, 0, module)
            if killed is not None:
                self.assertLessEqual(killed, mutants,
                                     "%s states more kills than mutants" % module)

    def test_no_row_names_a_survivor_while_claiming_it_killed_all(self):
        """GUARD: a named survivor and an all-killed count need a reconciler."""
        bad = _closure_problem(_rows(ROADMAP.read_text(encoding="utf-8")))
        self.assertEqual(
            bad, [],
            "these rows state every mutant was killed AND name a surviving "
            "mutant without saying the survivor was closed, so the row cannot "
            "be read in one state: %r" % (bad,))

    def test_the_tool_really_holds_the_mutant_count_the_row_states(self):
        """GUARD: '12 mutants' must come from the tool, not from a memory."""
        src = (REPO_ROOT / "tools" / "mutate_balance_composition.py"
               ).read_text(encoding="utf-8")
        start = src.index("MUTANTS = (")
        end = src.index("\n)\n", start)
        ids = re.findall(r'\n        "([a-z0-9_]+)",', src[start:end])
        self.assertEqual(len(ids), 12,
                         "the campaign holds %d mutants, not 12" % len(ids))
        self.assertIn("response_drops_challenge", ids,
                      "the survivor the row names is not one of the mutants")

    def test_the_cited_pin_records_a_survivor_and_a_sub_one_score(self):
        """GUARD: the pin the row credits is the witness for the pre-pin state."""
        header = _flatten((REPO_ROOT / "tests"
                           / "test_mutation_survivors_balance_composition.py"
                           ).read_text(encoding="utf-8"))[:1200]
        m = re.search(r"killed (\d+)\s+survived (\d+)", header)
        self.assertIsNotNone(m, "the pin no longer records its own counts")
        killed, survived = int(m.group(1)), int(m.group(2))
        self.assertEqual((killed, survived), (11, 1),
                         "the pin's own header changed: %r" % ((killed, survived),))
        self.assertIn("0.917", header,
                      "the pin's own score is the 11/12 figure")


class TheControlFailsOnThePreFixTree(unittest.TestCase):
    """BY VALUE. The arms above are only worth having if the pre-fix text fails
    them -- and if the row that already read correctly passes on BOTH trees."""

    def test_pre_fix_row_fails_the_closure_rule(self):
        pre = _git_blob(PRE_FIX_BLOB)
        bad = _closure_problem(_rows(pre))
        self.assertIn(
            "balance_composition", bad,
            "the pre-fix blob no longer demonstrates the defect, so the guard "
            "above is vacuous: %r" % (bad,))

    def test_the_relations_row_passed_on_both_trees(self):
        """The asymmetry is the finding: relations already said 'it is closed by'."""
        pre_bad = _closure_problem(_rows(_git_blob(PRE_FIX_BLOB)))
        now_bad = _closure_problem(_rows(ROADMAP.read_text(encoding="utf-8")))
        self.assertNotIn("relations", pre_bad,
                         "relations did NOT carry the defect; the fix must not "
                         "be credited to a row that was already correct")
        self.assertNotIn("relations", now_bad)

    def test_the_fix_is_a_real_change(self):
        """A control that cannot fail is dead code."""
        pre = _git_blob(PRE_FIX_BLOB)
        self.assertNotEqual(
            _flatten(pre), _flatten(ROADMAP.read_text(encoding="utf-8")),
            "docs/ROADMAP.md is unchanged from the pre-fix blob %s"
            % PRE_FIX_BLOB[:8])


if __name__ == "__main__":
    unittest.main()
