"""Tests that close the survivors of `tools/mutate_forking_bound.py`.

The campaign's first measurement left 14 of 40 mutants alive. Nine are in
`ForkingReport.summary()` and the report's own `queries` field: the tests
that name the module read the report's properties, and nothing compared the
published lines with them, so the classical and QROM lines could carry each
other's figures. One survivor is an accident of the shipped tree: (2, 3) has
six leaves whether the branchings are multiplied or added to one, so the leaf
count is checked here on shapes where the two differ.
"""

import math
import unittest

from pqct.forking_bound import (
    ForkingError,
    TreeShape,
    forking_report,
    fs_knowledge_error_classical,
    fs_knowledge_error_qrom_conservative,
    interactive_knowledge_error,
)

QUERIES = 3 * 2 ** 40


class Shape(unittest.TestCase):
    def test_leaves_are_the_product_of_the_branchings(self):
        self.assertEqual(TreeShape((2, 2), (10, 10)).leaves, 4)
        self.assertEqual(TreeShape((3, 4, 5), (10, 10, 10)).leaves, 60)
        self.assertEqual(TreeShape((2,), (10,)).leaves, 2)

    def test_a_tree_with_no_rounds_is_refused(self):
        with self.assertRaisesRegex(ForkingError, "at least one round"):
            TreeShape((), ())

    def test_a_challenge_set_exactly_as_large_as_its_branching_is_built(self):
        shape = TreeShape((2, 3), (2, 3))
        self.assertEqual(shape.challenge_sizes, (2, 3))


class Bounds(unittest.TestCase):
    def setUp(self):
        self.shape = TreeShape((2, 3), (2 ** 80, 2 ** 80))

    def test_the_classical_loss_is_log2_of_queries_plus_one(self):
        interactive = interactive_knowledge_error(self.shape)
        self.assertEqual(fs_knowledge_error_classical(self.shape, 1), interactive + 1.0)
        self.assertEqual(
            fs_knowledge_error_classical(self.shape, 7), interactive + 3.0
        )

    def test_zero_queries_is_refused_by_the_qrom_bound(self):
        with self.assertRaisesRegex(ForkingError, "queries must be positive"):
            fs_knowledge_error_qrom_conservative(self.shape, 0)


class ReportLines(unittest.TestCase):
    def setUp(self):
        self.report = forking_report(QUERIES)
        self.summary = self.report.summary()

    def test_the_report_records_the_query_count_it_was_given(self):
        self.assertEqual(self.report.queries, QUERIES)
        self.assertEqual(self.summary["log2_queries"], round(math.log2(QUERIES), 1))
        self.assertEqual(self.summary["log2_queries"], 41.6)

    def test_the_tree_line_reports_leaves_not_rounds(self):
        self.assertEqual(self.summary["tree"]["leaves"], 6)
        self.assertEqual(self.summary["tree"]["rounds"], 2)

    def test_each_line_carries_its_own_figure(self):
        report = self.report
        figures = {
            "interactive": round(report.soundness_bits, 1),
            "classical_residual": round(report.classical_fs_bits, 1),
            "qrom_residual": round(report.qrom_fs_bits, 1),
            "classical_loss": round(report.soundness_bits - report.classical_fs_bits, 1),
            "qrom_loss": round(report.soundness_bits - report.qrom_fs_bits, 1),
        }
        self.assertEqual(len(set(figures.values())), 5, figures)
        summary = self.summary
        self.assertEqual(summary["interactive_soundness_bits"], figures["interactive"])
        self.assertEqual(summary["classical_fs"]["loss_bits"], figures["classical_loss"])
        self.assertEqual(
            summary["classical_fs"]["residual_bits"], figures["classical_residual"]
        )
        self.assertEqual(
            summary["qrom_fs_conservative"]["loss_bits"], figures["qrom_loss"]
        )
        self.assertEqual(
            summary["qrom_fs_conservative"]["residual_bits"], figures["qrom_residual"]
        )

    def test_the_placeholder_error_is_measured_against_the_classical_figure(self):
        report = self.report
        expected = round(report.classical_fs_bits - report.placeholder_residual_bits, 1)
        other = round(report.qrom_fs_bits - report.placeholder_residual_bits, 1)
        self.assertNotEqual(expected, other)
        self.assertEqual(
            self.summary["placeholder"]["error_vs_classical_bits"], expected
        )


if __name__ == "__main__":
    unittest.main()
