"""Tests that close the survivors of `tools/mutate_multiround_qrom.py`.

The campaign's first measurement left 14 of 35 mutants alive, and eleven of
them are lines of `LossComparison.summary()`: the tests that name the module
read the comparison's properties and a few summary keys, and nothing compared
the assumed and actual blocks line by line, so each block could carry the
other's figures.

The comparison here is built with an assumed structure of four branches, not
the shipped three. On the shipped three-move structure the forking loss
(3 - 1) * log2(Q) and the QROM loss 2 * 1 * log2(Q) are the same number, so
a forking line that carried the QROM loss could not be seen there.
"""

import math
import unittest

from pqct.multiround_qrom import (
    LossComparison,
    RoundStructure,
    RoundStructureError,
    chitin_round_structure,
    compare_losses,
    round_reduction_options,
)

QUERIES = 3 * 2 ** 40
LOG_Q = math.log2(QUERIES)
SOUNDNESS = 600.37


class SummaryLines(unittest.TestCase):
    def setUp(self):
        self.comparison = LossComparison(
            queries=QUERIES,
            soundness_bits=SOUNDNESS,
            assumed=RoundStructure(1, (4,), "one challenge, four branches"),
            actual=chitin_round_structure(),
        )
        self.summary = self.comparison.summary()

    def test_the_top_lines_keep_one_decimal(self):
        self.assertEqual(self.summary["queries_log2"], 41.6)
        self.assertEqual(self.summary["soundness_bits"], 600.4)

    def test_the_assumed_block_is_the_assumed_structure(self):
        self.assertEqual(
            self.summary["assumed_structure"],
            {
                "moves": 3,
                "challenges": 1,
                "extraction_leaves": 4,
                "forking_bits": round(3 * LOG_Q, 1),
                "qrom_bits": round(2 * LOG_Q, 1),
                "residual": round(SOUNDNESS - 5 * LOG_Q, 1),
            },
        )

    def test_the_actual_block_is_the_actual_structure(self):
        self.assertEqual(
            self.summary["actual_structure"],
            {
                "moves": 5,
                "challenges": 2,
                "extraction_leaves": 6,
                "forking_bits": round(5 * LOG_Q, 1),
                "qrom_bits": round(4 * LOG_Q, 1),
                "residual": round(SOUNDNESS - 9 * LOG_Q, 1),
            },
        )

    def test_the_correction_is_the_difference_of_the_two_residuals(self):
        self.assertEqual(self.summary["correction_bits"], round(4 * LOG_Q, 1))
        self.assertNotEqual(
            self.summary["correction_bits"],
            self.summary["actual_structure"]["residual"],
        )

    def test_the_verdict_quotes_the_actual_residual(self):
        actual = SOUNDNESS - 9 * LOG_Q
        assumed = SOUNDNESS - 5 * LOG_Q
        self.assertNotEqual(f"{actual:.0f}", f"{assumed:.0f}")
        self.assertIn(
            f"the true optimistic residual is {actual:.0f} bits, "
            f"{4 * LOG_Q:.0f} bits worse than reported",
            self.summary["verdict"],
        )


class Entry(unittest.TestCase):
    def test_the_comparison_records_the_query_count_it_was_given(self):
        self.assertEqual(compare_losses(queries=QUERIES).queries, QUERIES)

    def test_zero_queries_is_refused_by_the_qrom_loss(self):
        with self.assertRaisesRegex(RoundStructureError, "query count must be positive"):
            chitin_round_structure().qrom_loss_bits(0)

    def test_accepting_two_rounds_saves_nothing(self):
        (option,) = [
            o for o in round_reduction_options() if o["option"] == "accept mu = 2"
        ]
        self.assertEqual(option["saving_bits_at_2_64"], 0.0)
        self.assertEqual(option["status"], "current state")


if __name__ == "__main__":
    unittest.main()
