import inspect
import threading
import unittest
from dataclasses import fields
from decimal import Context, Decimal, localcontext
from typing import Iterable, get_type_hints

from pqct import shvzk_empirical_stats as S
from pqct.shvzk_empirical_stats import (
    EmpiricalStatsError,
    collision_aware_digest_stats,
    collision_aware_stats,
    marginal_integer_stats,
)


class SHVZKEmpiricalStatsTests(unittest.TestCase):
    def test_prefix_binning_reveals_collisions(self):
        left = (b"aa0", b"aa1", b"ab0", b"ab1")
        right = (b"aa2", b"aa3", b"ab2", b"ab3")
        stats = collision_aware_stats(left, right, prefix_bytes=2)
        self.assertEqual(stats.bins, 2)
        self.assertEqual(stats.left_distinct, 2)
        self.assertEqual(stats.right_distinct, 2)
        self.assertEqual(stats.exact_histogram_tv, 1)
        self.assertEqual(stats.collision_probability_left, stats.collision_probability_right)

    def test_empty_input_rejected(self):
        with self.assertRaises(EmpiricalStatsError):
            collision_aware_stats((), (b"x",))

    def test_entropy_bound_is_nonnegative(self):
        stats = collision_aware_stats((b"a", b"a", b"b"), (b"a", b"b", b"b"))
        self.assertGreaterEqual(stats.left_min_entropy_lower_bound, 0)
        self.assertGreaterEqual(stats.right_min_entropy_lower_bound, 0)


class CodeFindingsClosed(unittest.TestCase):
    """Pins for the code findings of the 2026-12-24 campaign, fixed 2026-12-25."""

    LEFT = (b"a1", b"a1", b"a2", b"b1", b"c1")
    RIGHT = (b"a1", b"b2", b"b3", b"d1", b"e1")

    def _run_all(self):
        return (
            collision_aware_stats(self.LEFT, self.RIGHT, prefix_bytes=1),
            collision_aware_digest_stats(self.LEFT, self.RIGHT, digest_bytes=1),
            marginal_integer_stats([0, 1, 1], [1, 2, 2, 2, 5, 7]),
        )

    def test_there_is_no_pooled_distinct_field_duplicating_bins(self):
        names = {field.name for field in fields(S.CollisionAwareStats)}
        self.assertIn("bins", names)
        self.assertNotIn("pooled_distinct", names)

    def test_the_chi_square_divisor_carries_no_dead_guard(self):
        # Every key of the union holds at least one sample, so a max(1, ...)
        # floor on the divisor could never take effect.
        self.assertNotIn("max(1,", inspect.getsource(S))

    def test_unreachable_empty_branches_are_gone(self):
        source = inspect.getsource(S)
        self.assertNotIn("histograms cannot be empty", source)
        self.assertNotIn("if count == 0", source)

    def test_the_module_docstring_says_the_exact_tv_is_unbinned(self):
        doc = S.__doc__
        self.assertNotIn("They avoid the trivial", doc)
        self.assertIn("exact_histogram_tv", doc)
        # 1000 against 1000 samples sharing their two-byte prefix, distinct
        # tails: the binned statistics see one shared bin, the exact TV is 1.
        left = tuple(b"ab" + i.to_bytes(2, "big") for i in range(1000))
        right = tuple(b"ab" + i.to_bytes(2, "big") for i in range(1000, 2000))
        stats = collision_aware_stats(left, right)
        self.assertEqual(stats.bins, 1)
        self.assertEqual(stats.chi_square_distance, 0)
        self.assertEqual(stats.exact_histogram_tv, 1)

    def test_results_do_not_depend_on_the_callers_decimal_context(self):
        expected = self._run_all()
        with localcontext(Context(prec=10)):
            self.assertEqual(self._run_all(), expected)
        box = []
        worker = threading.Thread(target=lambda: box.append(self._run_all()))
        worker.start()
        worker.join()
        self.assertEqual(box, [expected])

    def test_values_are_computed_at_80_digits(self):
        with localcontext(Context(prec=80)):
            want = -(Decimal(3) / Decimal(5)).ln() / Decimal(2).ln()
            third = Decimal(1) / Decimal(3)
        with localcontext(Context(prec=28)):
            stats = collision_aware_stats(self.LEFT, self.RIGHT, prefix_bytes=1)
            marginal = marginal_integer_stats([0, 0, 1], [0])
        self.assertEqual(stats.left_min_entropy_lower_bound, want)
        self.assertEqual(marginal.left_mean, third)

    def test_min_entropy_fields_are_documented_as_plug_in_estimates(self):
        doc = S.CollisionAwareStats.__doc__
        self.assertIn("plug-in estimate", " ".join(doc.split()))
        self.assertIn("no sample-size or confidence term", " ".join(doc.split()))
        stats = collision_aware_stats((b"a", b"a", b"b"), (b"a", b"b", b"b"))
        with localcontext(Context(prec=80)):
            want = -(Decimal(2) / Decimal(3)).ln() / Decimal(2).ln()
        self.assertEqual(stats.left_min_entropy_lower_bound, want)

    def test_sample_sets_are_typed_as_iterables(self):
        for function in (collision_aware_stats, collision_aware_digest_stats):
            hints = get_type_hints(function)
            self.assertEqual(hints["left"], Iterable[bytes], function.__name__)
            self.assertEqual(hints["right"], Iterable[bytes], function.__name__)
        self.assertEqual(
            collision_aware_stats(iter(self.LEFT), (x for x in self.RIGHT), prefix_bytes=1),
            collision_aware_stats(self.LEFT, self.RIGHT, prefix_bytes=1),
        )


if __name__ == "__main__":
    unittest.main()
