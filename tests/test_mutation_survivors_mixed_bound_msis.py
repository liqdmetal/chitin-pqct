"""Tests that close the survivors of the `pqct/mixed_bound_msis.py` campaign.

The tests that name the module read the paper report through substrings
("unreachable", "92-117", "OPEN") and inequalities (slack below -10000,
equivalent bound strictly between 1 and 2), and never compare a summary
dictionary or the interval sentence whole. So the rounding of every
published figure, the tight bound line, which verdict the interval attaches
to the tight extreme, the high-low order of a cost range, the precision of
the off-scale delta, the relaxed fallback text, and the "-1" in the
equivalent bound (without it the paper figure becomes 1.92, still inside the
band) can all change unseen. Every instance those tests build has negative
slack, so the published abundance flag could be a constant False. The default relaxed bound is never compared
to a figure, so the gamma arguments it is built from can move, and the
paper modulus is only seen through rounded figures. The ring gate is
tripped only with arguments that also trip the same-worded gate inside
`analyze_msis`, so loosening the module's own gate is invisible; a zero
degree and a modulus of 1 are never tried. No test reaches zero slack,
positive slack, a relaxed bound equal to q, an unresolved relaxed estimate,
or an explicit relaxed bound of 0 for the paper entry.

Here every figure is checked against a closed form written in the test or a
pinned literal: a small two-block instance (n_module=2, d=4, so product and
sum differ) where both extremes resolve to cost ranges, an instance with
positive slack and far more columns than integer rank, an instance off the
top of every cost model, the boundaries of each gate with its own message,
and the paper profile with its summary compared whole. The cost ranges of
`analyze_msis` are pinned as measured strings; the tests pin them, they do
not vouch for the cost models.
"""

import math
import unittest

from pqct.mixed_bound_msis import (
    ColumnBlock,
    MixedBoundReport,
    analyze_mixed_bounds,
    paper_mixed_bounds,
)
from pqct.msis_hardness import HardnessError

Q_PAPER = 2 ** 49 - 2 ** 18 + 2 ** 9 + 1
#: 2 * gamma_bin_reduced(p=8, d=64, w=56, k=64, S=2, phi=15, 15, B=1, m=60),
#: pinned as a literal.
PAPER_RELAXED = 286358118134970.8
STATUS = (
    "OPEN -- the interval is bounded but not narrowed. Needs an "
    "estimator supporting per-block bounds, or a hand analysis. "
    "slack_bits is a COUNTING statement and is deliberately not "
    "converted into bits of security."
)
OFF_SCALE = (
    "delta={:.10f} is unreachable by any bounded BKZ block size, so this "
    "extreme is off-scale hard (no finite bit figure applies)"
)
DEGENERATE_ONE = (
    "bound 1 <= 1: a vector this short is a degenerate target and no "
    "root-Hermite factor is defined for it"
)

# Small instance where every term shows: two blocks with different bounds
# and column counts, n_module=2, d=4 (product 8, sum 6), q=12289.
RING = dict(n_module=2, d=4, q=12289)
# Cost ranges of msis_hardness.analyze_msis on that ring, pinned: beta=3
# gives 104.8..131.9 bits, beta=100 gives 0.53..17.9 bits.
TIGHT3 = "105-132 bits"
RELAXED100 = "1-18 bits"


def blocks_a():
    return (ColumnBlock("a", 5, 1.0, "ra"), ColumnBlock("b", 3, 3.0, "rb"))


def off_scale_delta(n_int, q, beta):
    """delta needed for length beta: log2 delta = log2(beta)^2/(4 n log2 q)."""
    return 2.0 ** (math.log2(beta) ** 2 / (4.0 * n_int * math.log2(q)))


class ColumnBlockTests(unittest.TestCase):
    def test_box_volume_is_columns_times_log2_of_2b_plus_1(self):
        self.assertAlmostEqual(
            ColumnBlock("x", 7, 2.5, "r").log2_box_volume, 7 * math.log2(6.0),
            places=12)

    def test_zero_columns_refused_by_name(self):
        with self.assertRaisesRegex(HardnessError,
                                    r"^x: column count must be positive$"):
            ColumnBlock("x", 0, 1.0, "r")

    def test_zero_bound_refused_by_name(self):
        with self.assertRaisesRegex(HardnessError,
                                    r"^x: bound must be positive$"):
            ColumnBlock("x", 3, 0.0, "r")


class AbundanceTests(unittest.TestCase):
    def report(self, slack):
        return MixedBoundReport(
            blocks=(ColumnBlock("a", 2, 1.0, "r"), ColumnBlock("b", 5, 1.0, "r")),
            n_int=1, log2_q=1.0, tight_bound=1.0, relaxed_bound=1.0,
            tight_verdict="t", relaxed_verdict="r",
            equivalent_uniform_bound=1.0, slack_bits=slack)

    def test_abundant_only_for_strictly_positive_slack(self):
        self.assertTrue(self.report(0.5).solutions_abundant_by_counting)
        self.assertFalse(self.report(0.0).solutions_abundant_by_counting)
        self.assertFalse(self.report(-0.5).solutions_abundant_by_counting)

    def test_total_columns_sums_block_columns(self):
        self.assertEqual(self.report(0.0).total_columns, 7)


class SmallInstanceTests(unittest.TestCase):
    def setUp(self):
        self.report = analyze_mixed_bounds(
            blocks=blocks_a(), relaxed_bound=100.0, **RING)

    def test_fields(self):
        r = self.report
        self.assertEqual(r.n_int, 8)
        self.assertEqual(r.log2_q, math.log2(12289))
        self.assertEqual(r.tight_bound, 3.0)
        self.assertEqual(r.relaxed_bound, 100.0)
        self.assertEqual(r.tight_verdict, TIGHT3)
        self.assertEqual(r.relaxed_verdict, RELAXED100)
        volume = 5 * math.log2(3.0) + 3 * math.log2(7.0)
        self.assertAlmostEqual(r.slack_bits, volume - 8 * math.log2(12289),
                               places=9)
        self.assertAlmostEqual(r.equivalent_uniform_bound,
                               ((3 ** 5 * 7 ** 3) ** (1 / 8) - 1) / 2, places=9)

    def test_interval_sentence(self):
        self.assertEqual(
            self.report.interval_description,
            "the true instance sits between a uniform bound of 3 (overstates "
            "security: 105-132 bits) and 1.000e+02 (understates: 1-18 bits)")

    def test_summary_whole(self):
        slack = 5 * math.log2(3.0) + 3 * math.log2(7.0) - 8 * math.log2(12289)
        self.assertEqual(round(slack, 1), -92.3)
        equivalent = ((3 ** 5 * 7 ** 3) ** (1 / 8) - 1) / 2
        self.assertEqual(self.report.summary(), {
            "blocks": [
                {"name": "a", "columns": 5, "bound": 1.0,
                 "log2_box_volume": 7.9, "rationale": "ra"},
                {"name": "b", "columns": 3, "bound": 3.0,
                 "log2_box_volume": 8.4, "rationale": "rb"},
            ],
            "total_columns": 8,
            "n_int": 8,
            "tight_uniform_bound": 3.0,
            "tight_verdict": TIGHT3,
            "relaxed_uniform_bound": "1.000e+02",
            "relaxed_verdict": RELAXED100,
            "equivalent_uniform_bound": round(equivalent, 4),
            "slack_bits_counting": -92.3,
            "solutions_abundant_by_counting": False,
            "interval": (
                "the true instance sits between a uniform bound of 3 "
                "(overstates security: 105-132 bits) and 1.000e+02 "
                "(understates: 1-18 bits)"),
            "status": STATUS,
        })
        self.assertEqual(round(equivalent, 4), 1.561)


class PositiveSlackTests(unittest.TestCase):
    def test_abundant_instance_is_published_as_abundant(self):
        # 40 bit columns against n_int = 1*2 and q = 17. The tight bound is 1
        # and the relaxed bound is q, so neither extreme reaches the estimator.
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 40, 1.0, "r"),),
            n_module=1, d=2, q=17, relaxed_bound=17.0)
        slack = 40 * math.log2(3.0) - 2 * math.log2(17.0)
        self.assertGreater(slack, 50.0)
        self.assertAlmostEqual(r.slack_bits, slack, places=9)
        self.assertAlmostEqual(r.equivalent_uniform_bound, 1.0, places=12)
        s = r.summary()
        self.assertIs(s["solutions_abundant_by_counting"], True)
        self.assertEqual(s["n_int"], 2)
        self.assertEqual(s["total_columns"], 40)
        self.assertEqual(s["slack_bits_counting"], round(slack, 1))


class BranchTests(unittest.TestCase):
    def test_point_interval_is_accepted(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("b", 3, 3.0, "r"),), relaxed_bound=3.0, **RING)
        self.assertEqual(r.tight_verdict, TIGHT3)
        self.assertEqual(r.relaxed_verdict, TIGHT3)

    def test_crossed_extremes_refused_by_name(self):
        with self.assertRaisesRegex(
                HardnessError,
                r"^relaxed_bound 1\.5 is below the tight uniform bound 2 "
                r"\(the largest per-block bound\), so the two extremes cross"):
            analyze_mixed_bounds(
                blocks=(ColumnBlock("a", 4, 1.0, "r"),
                        ColumnBlock("b", 4, 2.0, "r")),
                relaxed_bound=1.5, **RING)

    def test_tight_bound_exactly_one_is_degenerate(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 1.0, "r"),), relaxed_bound=12289.0,
            **RING)
        self.assertEqual(r.tight_verdict, DEGENERATE_ONE)

    def test_relaxed_equal_to_q_is_flagged(self):
        r = analyze_mixed_bounds(
            blocks=blocks_a(), relaxed_bound=12289.0, **RING)
        self.assertEqual(
            r.relaxed_verdict,
            "bound 1.229e+04 >= q, so Eq.(2) cannot hold and no estimate is "
            "meaningful")
        self.assertEqual(r.tight_verdict, TIGHT3)

    def test_off_scale_tight_and_unresolved_relaxed(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 1.0, "r"),
                    ColumnBlock("b", 4, 2.0, "r")),
            n_module=64, d=8, q=12289, relaxed_bound=2.0)
        delta = off_scale_delta(512, 12289, 2.0)
        self.assertEqual(f"{delta:.10f}", "1.0000249137")
        self.assertEqual(r.tight_verdict, OFF_SCALE.format(delta))
        self.assertEqual(r.relaxed_verdict, "no cost models resolved")


class GateTests(unittest.TestCase):
    MSG = r"^invalid ring/modulus parameters$"

    def run_one(self, **ring):
        return analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 1.0, "r"),), relaxed_bound=2.0, **ring)

    def test_control_a_valid_ring_passes_the_gate(self):
        self.assertEqual(self.run_one(n_module=1, d=1, q=2).n_int, 1)

    def test_empty_blocks_refused_by_name(self):
        with self.assertRaisesRegex(HardnessError,
                                    r"^at least one column block is required$"):
            analyze_mixed_bounds(blocks=(), relaxed_bound=2.0, **RING)

    def test_zero_module_rank(self):
        with self.assertRaisesRegex(HardnessError, self.MSG):
            self.run_one(n_module=0, d=4, q=2)

    def test_zero_degree(self):
        with self.assertRaisesRegex(HardnessError, self.MSG):
            self.run_one(n_module=4, d=0, q=2)

    def test_modulus_one(self):
        with self.assertRaisesRegex(HardnessError, self.MSG):
            analyze_mixed_bounds(blocks=(ColumnBlock("a", 4, 1.0, "r"),),
                                 relaxed_bound=1.0, n_module=1, d=1, q=1)


class PaperTests(unittest.TestCase):
    def test_paper_summary_whole(self):
        r = paper_mixed_bounds()
        self.assertEqual(r.relaxed_bound, PAPER_RELAXED)
        self.assertEqual(r.log2_q, math.log2(Q_PAPER))
        n_int = 29 * 64
        msg_vol = 4096 * math.log2(3.0)
        rnd_vol = 3840 * math.log2(5.0)
        slack = msg_vol + rnd_vol - n_int * math.log2(Q_PAPER)
        self.assertAlmostEqual(r.slack_bits, slack, places=6)
        equivalent = ((3.0 ** (4096 / 7936)) * (5.0 ** (3840 / 7936)) - 1) / 2
        self.assertAlmostEqual(r.equivalent_uniform_bound, equivalent,
                               places=9)
        tight = OFF_SCALE.format(off_scale_delta(n_int, Q_PAPER, 2.0))
        self.assertIn("delta=1.0000019054 ", tight)
        self.assertEqual(r.summary(), {
            "blocks": [
                {"name": "message (dm)", "columns": 4096, "bound": 1.0,
                 "log2_box_volume": 6492.0,
                 "rationale": ("bit commitments: each m_i in {0,1}, so dm = "
                               "m1-m0 has entries in {-1,0,1}")},
                {"name": "randomness (dr)", "columns": 3840, "bound": 2.0,
                 "log2_box_volume": 8916.2,
                 "rationale": "r sampled from {-B..B} with B=1, so |dr| <= 2B = 2"},
            ],
            "total_columns": 7936,
            "n_int": 1856,
            "tight_uniform_bound": 2.0,
            "tight_verdict": tight,
            "relaxed_uniform_bound": "2.864e+14",
            "relaxed_verdict": "92-117 bits",
            "equivalent_uniform_bound": 1.4206,
            "slack_bits_counting": -75535.8,
            "solutions_abundant_by_counting": False,
            "interval": (
                "the true instance sits between a uniform bound of 2 "
                "(overstates security: " + tight + ") and 2.864e+14 "
                "(understates: 92-117 bits)"),
            "status": STATUS,
        })
        self.assertEqual(round(msg_vol, 1), 6492.0)
        self.assertEqual(round(rnd_vol, 1), 8916.2)
        self.assertEqual(round(slack, 1), -75535.8)
        self.assertEqual(round(equivalent, 4), 1.4206)

    def test_explicit_relaxed_bound_passes_through(self):
        r = paper_mixed_bounds(1000.0)
        self.assertEqual(r.relaxed_bound, 1000.0)
        self.assertEqual(r.summary()["relaxed_uniform_bound"], "1.000e+03")

    def test_explicit_zero_relaxed_bound_is_refused_not_defaulted(self):
        with self.assertRaisesRegex(
                HardnessError,
                r"^relaxed_bound 0 is below the tight uniform bound 2 "):
            paper_mixed_bounds(0.0)


if __name__ == "__main__":
    unittest.main()
