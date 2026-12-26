"""The four review findings on `pqct/mixed_bound_msis.py`, each pinned.

1. The module docstring gave the equivalent uniform bound as
   prod(2b_j+1)^(1/N) / 2, which is 0.5 above what the code computes,
   (prod(2b_j+1)^(1/N) - 1) / 2 (paper profile 1.4206 against 1.9206).
   The docstring now states the code's formula; the figure is pinned to it.
2. A relaxed bound of 1.0 over blocks of bound 1.0 is a legal point
   interval, but the relaxed branch had no degenerate guard and raised
   'log2(beta) must be positive' from the estimator. It now gets the same
   degenerate verdict the tight branch gives.
3. The tight extreme was never compared with q: a block bound of 20000 at
   q = 12289 got a cost-range verdict while a relaxed bound of 30000 in the
   same call was flagged 'Eq.(2) cannot hold'. Both extremes now get the
   same q check.
4. A NaN relaxed bound passed every gate (NaN compares false) and was
   published as an interval end with a cost-range verdict; a NaN block
   bound passed the positive-bound gate. Non-finite bounds are now refused
   by name on both paths.
"""

import math
import unittest

import pqct.mixed_bound_msis as mbm
from pqct.mixed_bound_msis import ColumnBlock, analyze_mixed_bounds, paper_mixed_bounds
from pqct.msis_hardness import HardnessError

RING = dict(n_module=2, d=4, q=12289)


class DocstringFormulaTests(unittest.TestCase):
    def test_docstring_states_the_minus_one(self):
        doc = mbm.__doc__
        self.assertIn(
            "equivalent_uniform_bound = ( prod_j (2 b_j + 1)^(1/(total columns)) - 1 ) / 2",
            doc)
        self.assertNotIn("^(1/(total columns)) / 2", doc)

    def test_code_matches_the_stated_formula_on_the_paper_profile(self):
        r = paper_mixed_bounds()
        prod_root = (3.0 ** (4096 / 7936)) * (5.0 ** (3840 / 7936))
        self.assertAlmostEqual(r.equivalent_uniform_bound,
                               (prod_root - 1.0) / 2.0, places=9)
        self.assertEqual(round(r.equivalent_uniform_bound, 4), 1.4206)
        # The old docstring formula would have given 1.9206.
        self.assertEqual(round(prod_root / 2.0, 4), 1.9206)


class RelaxedDegenerateTests(unittest.TestCase):
    def test_point_interval_at_one_is_not_an_estimator_error(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 1.0, "r"),), relaxed_bound=1.0, **RING)
        degenerate = (
            "bound 1 <= 1: a vector this short is a degenerate target and no "
            "root-Hermite factor is defined for it")
        self.assertEqual(r.tight_verdict, degenerate)
        self.assertEqual(r.relaxed_verdict, degenerate)


class TightAgainstQTests(unittest.TestCase):
    def test_tight_bound_at_or_above_q_is_flagged_like_the_relaxed(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 20000.0, "r"),),
            relaxed_bound=30000.0, **RING)
        self.assertEqual(
            r.tight_verdict,
            "bound 2.000e+04 >= q, so Eq.(2) cannot hold and no estimate is "
            "meaningful")
        self.assertEqual(
            r.relaxed_verdict,
            "bound 3.000e+04 >= q, so Eq.(2) cannot hold and no estimate is "
            "meaningful")

    def test_tight_bound_equal_to_q_is_flagged(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 12289.0, "r"),),
            relaxed_bound=12289.0, **RING)
        self.assertIn(">= q, so Eq.(2) cannot hold", r.tight_verdict)

    def test_tight_bound_just_below_q_is_still_estimated(self):
        r = analyze_mixed_bounds(
            blocks=(ColumnBlock("a", 4, 12288.0, "r"),),
            relaxed_bound=12289.0, **RING)
        self.assertNotIn("Eq.(2)", r.tight_verdict)


class NonFiniteBoundTests(unittest.TestCase):
    def test_nan_relaxed_bound_is_refused_by_name(self):
        with self.assertRaisesRegex(
                HardnessError, r"^relaxed_bound nan is not a finite number$"):
            analyze_mixed_bounds(
                blocks=(ColumnBlock("a", 4, 2.0, "r"),),
                relaxed_bound=math.nan, **RING)

    def test_infinite_relaxed_bound_is_refused_by_name(self):
        with self.assertRaisesRegex(
                HardnessError, r"^relaxed_bound inf is not a finite number$"):
            analyze_mixed_bounds(
                blocks=(ColumnBlock("a", 4, 2.0, "r"),),
                relaxed_bound=math.inf, **RING)

    def test_nan_block_bound_is_refused_by_name(self):
        with self.assertRaisesRegex(
                HardnessError, r"^x: bound must be a finite number$"):
            ColumnBlock("x", 3, math.nan, "r")

    def test_infinite_block_bound_is_refused_by_name(self):
        with self.assertRaisesRegex(
                HardnessError, r"^x: bound must be a finite number$"):
            ColumnBlock("x", 3, math.inf, "r")

    def test_finite_control_passes(self):
        self.assertEqual(ColumnBlock("x", 3, 2.0, "r").bound, 2.0)


if __name__ == "__main__":
    unittest.main()
