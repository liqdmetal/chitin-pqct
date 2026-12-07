"""The amount-bound site count was a figure nobody could re-check.

`docs/ROADMAP.md` states, as the evidence for rule 3 of `docs/AMOUNT_CEILING.md`:

    Measured 21 amount-bound call sites, **0** reading `params.k`.

The ZERO is enforced. `tests/test_amount_ceiling_rule3.py` walks `pqct/` and
`tools/`, resolves each amount-bound call's width argument through local aliases,
and fails on any site deriving it from `params.k`. That census returns
`(found, walked)` -- violations, and files parsed -- so it can answer "is the
rule broken" and "did I read anything", and it cannot answer "how many sites did
I judge". The 19 was measured once, by hand, in prose, with no instrument able to
disagree with it later.
MEASURED 2026-11-29 by running the same walk and counting EVERY amount-bound call
rather than only the violating ones: **19** sites -- `pqct/` 18, `tools/` 1 --
across 5 callees (`decompose_unsigned` 8, `amount_fits` 5, `amount_upper_bound`
3, `modulus_covers_amounts` 2, `collision_witness` 1). RE-MEASURED 2026-12-03 at
`8954e16`: **21** sites -- `pqct/` 20, `tools/` 1 -- with
`modulus_covers_amounts` 3 and `collision_witness` 2, the two extra being
`pqct/parameter_validation.py`'s new coverage report. The count MOVED because a
commit legitimately added sites, and it is pinned as a number precisely so that
motion is a deliberate restatement rather than an unnoticed drift: the guards
going red is the instrument working, not a problem with the change. So the
document's number
is TRUE, and that is exactly the state this repo has decided to stop accepting:
`f7b2530` fixed a true "54 HMCKey sites" that was a count nobody could re-check,
and `e94004b` fixed a true site count left stale in five other documents. A true
number with no instrument is one refactor away from a false one, and nothing goes
red when it drifts.

WHY THE COUNT MATTERS AT ALL, and it is not bookkeeping: rule 3's guarantee is
"no amount bound is ever read off the ring-parameter header". The strength of
that guarantee is a property of the POPULATION it was checked over -- if the walk
silently stops reaching a package, or a callee is added to the tree without being
added to `WIDTH_POSITION`, the rule keeps reporting zero violations over a
smaller and smaller set. A count that is pinned turns an unmeasured population
into a measured one. `walked` (files) already pinned the first half of that; this
pins the second.

THE COUNT IS PINNED AS A NUMBER *AND AS A PER-CALLEE BREAKDOWN*, because a bare
total hides the failure that matters most: a new amount-bound callee arriving
while an existing one's sites disappear leaves 21 reading as 21. The breakdown
makes a substitution visible, and the failure message names every site so a
legitimate addition is diagnosed in one step rather than by re-deriving the walk.

NEGATIVE CONTROL is a fabrication, not a pre-fix tree: nothing was repaired, so
there is no broken tree to fail against. The controls below drive the SAME
counter over synthetic sources and prove it counts a site it is shown, counts
zero for a source with no amount-bound call, and separates a violation from a
merely-counted site (a site reading `params.k` is counted here AND flagged by
rule 3's census -- the two instruments must agree about what a site is). Without
those, a counter that returned 21 for any input would pass this file.
"""

import ast
import collections
import os
import sys
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO / "tests"))

import test_amount_ceiling_rule3 as rule3  # noqa: E402

#: The figure `docs/ROADMAP.md` states, and the breakdown that makes a
#: substitution visible where a bare total would hide it.
DOCUMENTED_TOTAL = 23
DOCUMENTED_BY_CALLEE = {
    "decompose_unsigned": 8,
    "amount_fits": 5,
    "amount_upper_bound": 3,
    "modulus_covers_amounts": 4,
    "collision_witness": 3,
}
DOCUMENTED_BY_PACKAGE = {"pqct": 22, "tools": 1}


def _amount_bound_sites(text, filename="<memory>"):
    """Every amount-bound call in `text`, violating or not.

    Deliberately the SAME traversal rule 3's census uses -- same `WIDTH_POSITION`
    lookup, same `_callee_name`, same argument position -- so the two instruments
    cannot disagree about what an amount-bound site is.
    """
    sites = []
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = rule3._callee_name(node)
        position = rule3.WIDTH_POSITION.get(name)
        if position is None or len(node.args) <= position:
            continue
        sites.append((filename, node.lineno, name,
                      ast.unparse(node.args[position])))
    return sites


def _walk_sites():
    """Count amount-bound sites over the packages the rule-3 census walks."""
    by_callee = collections.Counter()
    by_package = collections.Counter()
    sites = []
    for package in rule3._PACKAGES:
        root = _REPO / package
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for filename in sorted(filenames):
                if not filename.endswith(".py"):
                    continue
                path = Path(dirpath) / filename
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                    ast.parse(text)
                except SyntaxError:
                    continue
                relative = str(path.relative_to(_REPO)).replace(os.sep, "/")
                for site in _amount_bound_sites(text, relative):
                    by_callee[site[2]] += 1
                    by_package[package] += 1
                    sites.append(site)
    return sites, by_callee, by_package


class AmountBoundSiteCount(unittest.TestCase):
    """The figure in `docs/ROADMAP.md`, measured rather than recited."""

    def test_the_documented_total_is_what_the_walk_counts(self):
        sites, by_callee, by_package = _walk_sites()
        self.assertEqual(
            DOCUMENTED_TOTAL, len(sites),
            "docs/ROADMAP.md states %d amount-bound call sites; the walk counts "
            "%d. Either the document drifted or a callee entered the tree "
            "without entering WIDTH_POSITION. Sites: %r"
            % (DOCUMENTED_TOTAL, len(sites),
               sorted((s[0], s[1], s[2]) for s in sites)))

    def test_the_documented_breakdown_matches_per_callee(self):
        _sites, by_callee, _pkgs = _walk_sites()
        self.assertEqual(DOCUMENTED_BY_CALLEE, dict(by_callee),
                         "per-callee breakdown drifted: %r" % (dict(by_callee),))

    def test_the_documented_package_split_matches(self):
        _sites, _callee, by_package = _walk_sites()
        self.assertEqual(DOCUMENTED_BY_PACKAGE, dict(by_package),
                         "package split drifted: %r" % (dict(by_package),))

    def test_the_walk_reaches_both_packages(self):
        """A walk that stopped reaching a package cannot support a total."""
        _sites, _callee, by_package = _walk_sites()
        self.assertEqual(set(rule3._PACKAGES), set(by_package),
                         "the walk found no site in %r"
                         % (set(rule3._PACKAGES) - set(by_package),))

    # ------------------------------------------------------------- controls --

    def test_control_the_counter_counts_a_site_it_is_shown(self):
        """CONTROL: a counter returning 21 for any input would pass above."""
        source = "y = decompose_unsigned(7, width)\n"
        sites = _amount_bound_sites(source)
        self.assertEqual(1, len(sites))
        self.assertEqual("decompose_unsigned", sites[0][2])
        self.assertEqual("width", sites[0][3])

    def test_control_a_source_with_no_amount_bound_call_counts_zero(self):
        self.assertEqual([], _amount_bound_sites("y = len(open('x').read())\n"))

    def test_control_a_violation_is_counted_here_and_flagged_there(self):
        """The two instruments must agree about what an amount-bound site is.

        A site reading `params.k` is ONE site for this file and ONE violation for
        rule 3's census. If this file counted it as zero the total would shrink
        while the rule still passed, which is the exact blind spot a bare count
        is supposed to close.
        """
        source = "y = decompose_unsigned(7, params.k)\n"
        self.assertEqual(1, len(_amount_bound_sites(source)))
        self.assertEqual(1, len(rule3.violations_in_source(source)))


if __name__ == "__main__":
    unittest.main()
