"""Kill the survivors of the `security_budget` mutation campaign.

`tools/mutate_security_budget.py` scored 26 killed / 7 survived. The survivors
are the parts of the ledger the SHIPPED budget never exercises: it is NO CLAIM
with a residual far below zero, its ZK leak is positive, and no test reads the
HIGH end of the range. So the zero-residual boundary, the clamp on the ZK leak
and the whole high side could be wrong without any test noticing. These tests
build small budgets that sit on each of those.
"""

import types
import unittest
from unittest import mock

import pqct.security_budget as B
import pqct.shvzk_bound as shvzk

EXACT = B.Certification.COMPUTED_EXACT


def component(name, low, high):
    return B.Component(name, low, high, EXACT, "test fixture")


def budget(components, loss=0.0):
    return B.SecurityBudget(tuple(components), (B.Loss("loss", loss, "test fixture", True),))


class HighSide(unittest.TestCase):
    def setUp(self):
        # The cap on the low side is `wide`; the cap on the high side is `narrow`.
        self.budget = budget([component("wide", 10.0, 50.0), component("narrow", 20.0, 30.0)], 5.0)

    def test_the_high_minimum_is_the_smallest_high_bound(self):
        self.assertEqual(self.budget.minimum_low, 10.0)
        self.assertEqual(self.budget.minimum_high, 30.0)

    def test_losses_come_off_the_high_residual_too(self):
        self.assertEqual(self.budget.residual_low, 5.0)
        self.assertEqual(self.budget.residual_high, 25.0)
        self.assertEqual(self.budget.summary()["residual_bits"], "5.0-25.0")


class PointFigure(unittest.TestCase):
    def test_a_point_figure_is_not_a_range(self):
        point = component("point", 7.0, 7.0)
        self.assertFalse(point.is_range)
        self.assertTrue(component("range", 7.0, 8.0).is_range)
        self.assertEqual(budget([point]).summary()["components"][0]["bits"], "7.0")


class ZeroResidual(unittest.TestCase):
    """Exactly zero bits left is nothing left."""

    def setUp(self):
        self.budget = budget([component("only", 10.0, 10.0)], 10.0)

    def test_it_is_not_claimable(self):
        self.assertEqual(self.budget.residual_low, 0.0)
        self.assertFalse(self.budget.claimable)

    def test_the_verdict_says_so(self):
        self.assertTrue(self.budget.verdict.startswith("NO CLAIM"), self.budget.verdict)
        self.assertIn("residual is non-positive (0.0 bits)", self.budget.verdict)

    def test_one_bit_more_is_claimable(self):
        above = budget([component("only", 11.0, 11.0)], 10.0)
        self.assertTrue(above.claimable)
        self.assertFalse(above.verdict.startswith("NO CLAIM"))


class ZkLeakClamp(unittest.TestCase):
    def test_a_bound_better_than_the_target_is_no_loss_not_a_gain(self):
        better = lambda sigma: types.SimpleNamespace(total_log2=-150.0)
        with mock.patch.object(shvzk, "paper_profile_bound", better):
            self.assertEqual(B._zk_leak_figures()["leak_bits"], 0.0)
            self.assertEqual(B._truncation_zk_loss_bits(), 0.0)

    def test_a_bound_short_of_the_target_is_its_shortfall(self):
        short = lambda sigma: types.SimpleNamespace(total_log2=-60.0)
        with mock.patch.object(shvzk, "paper_profile_bound", short):
            self.assertEqual(B._zk_leak_figures()["leak_bits"], 40.0)


if __name__ == "__main__":
    unittest.main()
