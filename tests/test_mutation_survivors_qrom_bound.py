"""Tests that close the survivors of `tools/mutate_qrom_bound.py`.

The campaign's first measurement left 18 of 35 mutants alive. The tests that
name the module check the loss at the default query count and round count,
where 2q dwarfs n, so a base of 2q + 1 and a base of 2q + n + 1 round to the
same figure; and they read a few keys of the report, not the report. Here the
formulas are checked at small arguments, where every term shows, and both
published dictionaries are compared whole with figures computed in the test
at a query count and a round count that are not the defaults.
"""

import math
import unittest

from pqct.forking_bound import chitin_tree, interactive_knowledge_error
from pqct.qrom_bound import (
    dfm20_additive_error_bits,
    dfm20_multiround_loss_bits,
    one_round_alternative,
    placeholder_loss_bits,
    qrom_report,
)

QUERIES = 3 * 2 ** 40
LOG_SIZE = math.log2(chitin_tree().challenge_sizes[0])
SOUNDNESS = -interactive_knowledge_error(chitin_tree())


class FormulasAtSmallArguments(unittest.TestCase):
    def test_the_loss_base_is_2q_plus_n_plus_1(self):
        self.assertEqual(dfm20_multiround_loss_bits(3, 1), 6.0)
        self.assertAlmostEqual(
            dfm20_multiround_loss_bits(1, 2), 4 * math.log2(5) - 1.0, places=12
        )

    def test_the_placeholder_base_is_2q_plus_1(self):
        self.assertAlmostEqual(placeholder_loss_bits(1, 1), 2 * math.log2(3), places=12)
        self.assertAlmostEqual(placeholder_loss_bits(1, 2), 4 * math.log2(3), places=12)

    def test_the_additive_term_is_n_factorial_over_the_set(self):
        self.assertAlmostEqual(
            dfm20_additive_error_bits(2 ** 10, 3), math.log2(6) - 10.0, places=12
        )


class ReportAtThreeRounds(unittest.TestCase):
    def setUp(self):
        self.report = qrom_report(QUERIES, rounds=3)
        self.loss = 6 * math.log2(2 * QUERIES + 4) - math.log2(6)
        self.placeholder = 6 * math.log2(2 * QUERIES + 1)

    def test_the_report_records_what_it_was_given(self):
        self.assertEqual(self.report.queries, QUERIES)
        self.assertEqual(self.report.rounds, 3)

    def test_the_summary_is_the_report(self):
        residual = SOUNDNESS - self.loss
        figures = [SOUNDNESS, self.loss, self.placeholder, residual]
        self.assertEqual(len({round(f, 1) for f in figures}), 4)
        improvement = self.placeholder - self.loss
        self.assertNotEqual(round(improvement, 2), round(improvement, 0))
        summary = self.report.summary()
        summary.pop("theorem")
        self.assertEqual(
            summary,
            {
                "rounds": 3,
                "log2_queries": 41.6,
                "interactive_soundness_bits": round(SOUNDNESS, 1),
                "qrom_loss_bits": round(self.loss, 1),
                "placeholder_loss_bits": round(self.placeholder, 1),
                "improvement_over_placeholder_bits": round(improvement, 2),
                "residual_bits": round(residual, 1),
                "additive_error_log2": round(math.log2(6) - LOG_SIZE, 1),
                "established": True,
                "tight": True,
            },
        )
        self.assertLess(summary["additive_error_log2"], 0)


class OneRoundAlternative(unittest.TestCase):
    def test_every_line_is_computed_at_the_given_query_count(self):
        one_soundness = LOG_SIZE - 1.0
        one_loss = 2 * math.log2(2 * QUERIES + 2)
        two_loss = 4 * math.log2(2 * QUERIES + 3) - 1.0
        two_residual = SOUNDNESS - two_loss
        default_two_loss = 4 * math.log2(2 * 2 ** 64 + 3) - 1.0
        self.assertNotEqual(round(two_loss, 1), round(default_two_loss, 1))
        self.assertNotEqual(round(one_loss, 1), round(two_loss, 1))
        answer = one_round_alternative(QUERIES)
        answer.pop("dependency")
        self.assertEqual(
            answer,
            {
                "one_round_soundness_bits": round(one_soundness, 1),
                "one_round_qrom_loss_bits": round(one_loss, 1),
                "one_round_residual_bits": round(one_soundness - one_loss, 1),
                "two_round_residual_bits": round(two_residual, 1),
                "gain_bits": round((one_soundness - one_loss) - two_residual, 1),
            },
        )


if __name__ == "__main__":
    unittest.main()
