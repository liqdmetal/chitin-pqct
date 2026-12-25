"""Tests that close the survivors of `tools/mutate_quantum_rewinding.py`.

The campaign's first measurement left 18 of 20 mutants alive. The tests that
name the module run the six hypothesis checks against this codebase, where
all six hold, and assert that they hold. A check that answers True whatever
the code says passes every one of those tests. Each test here shows a check
the situation in which it must answer False.

H5 was the odd one. `check_h5_query_bound` computed `queries > 0`, but its
evidence string took `math.log2(queries)`, which raises for zero and for a
negative count, so for every NUMBER the check either held or raised, and the
only input that reached `holds=False` was NaN. FIXED 2026-12-25: H5 holds
only for an integer (not a bool) of at least 1; zero, negative counts, NaN,
infinity, other floats, bools and non-numbers all return `holds=False` with
an evidence string naming the rejected value, and nothing raises. Like the
other five checks it answers with a verdict, so one bad parameter fails the
report rather than aborting it. `H5QueryBound` below pins each branch.
"""

import types
import unittest
from unittest import mock

from pqct import binary_protocol1_ring, quantum_rewinding as Q, ring_challenge
from pqct.forking_bound import TreeShape


def _derive_x_without_zeta(statement, x, commitments):
    """A stand-in whose source binds another value, not zeta."""
    return derive(statement, prior=(x.encode(),))  # noqa: F821


class EachCheckCanFail(unittest.TestCase):
    def test_h1_fails_on_a_three_round_tree(self):
        tree = TreeShape((2, 2, 2), (10, 10, 10))
        with mock.patch.object(Q, "chitin_tree", return_value=tree):
            self.assertIs(Q.check_h1_public_coin().holds, False)

    def test_h1_fails_on_a_challenge_set_of_one_element(self):
        tree = types.SimpleNamespace(rounds=2, challenge_sizes=(1, 10))
        with mock.patch.object(Q, "chitin_tree", return_value=tree):
            self.assertIs(Q.check_h1_public_coin().holds, False)

    def test_h2_fails_when_x_does_not_hash_zeta(self):
        with mock.patch.object(
            binary_protocol1_ring, "_derive_x", _derive_x_without_zeta
        ):
            self.assertIs(Q.check_h2_ordered_hashing().holds, False)
        self.assertIs(Q.check_h2_ordered_hashing().holds, True)

    def test_h3_fails_when_either_mapping_function_is_missing(self):
        for name in ("derive_ring_challenge", "challenge_ring_element"):
            original = getattr(ring_challenge, name)
            delattr(ring_challenge, name)
            try:
                self.assertIs(Q.check_h3_range_is_challenge_set().holds, False, name)
            finally:
                setattr(ring_challenge, name, original)
        self.assertIs(Q.check_h3_range_is_challenge_set().holds, True)

    def test_h4_fails_when_the_additive_error_is_above_the_threshold(self):
        """21! is about 2^65.5, so 21!/|C| is about 2^-190.6: small, and not
        below the 2^-200 the check asks for."""
        failing = Q.check_h4_additive_error(rounds=21)
        self.assertIs(failing.holds, False)
        self.assertEqual(failing.evidence, "log2(n!/|C|) = -190.6")
        self.assertIs(Q.check_h4_additive_error(rounds=2).holds, True)

    def test_h6_fails_when_special_soundness_has_a_counterexample(self):
        report = {"all_hold": False, "counterexamples": 1}
        with mock.patch(
            "pqct.special_soundness.special_soundness_report", return_value=report
        ):
            failing = Q.check_h6_interactive_knowledge_soundness()
        self.assertIs(failing.holds, False)
        self.assertIn("all_hold=False, counterexamples=1", failing.evidence)


class H5QueryBound(unittest.TestCase):
    """H5 holds iff the query count is an integer >= 1, and never raises."""

    def _assert_fails(self, queries, shown):
        h = Q.check_h5_query_bound(queries)
        self.assertIs(h.holds, False, repr(queries))
        self.assertEqual(
            h.evidence,
            f"model parameter Q = {shown} is not a positive integer query "
            "count; Cor.13 needs a finite bound q >= 1",
        )

    def test_zero_queries_fails_without_raising(self):
        self._assert_fails(0, "0")

    def test_a_negative_count_fails_without_raising(self):
        self._assert_fails(-1, "-1")
        self._assert_fails(-(2 ** 64), str(-(2 ** 64)))

    def test_infinity_is_no_bound(self):
        self._assert_fails(float("inf"), "inf")
        self._assert_fails(float("-inf"), "-inf")

    def test_nan_fails_with_the_same_evidence(self):
        self._assert_fails(float("nan"), "nan")

    def test_a_float_is_not_a_query_count(self):
        self._assert_fails(2.0 ** 64, repr(2.0 ** 64))
        self._assert_fails(2.5, "2.5")

    def test_a_bool_is_not_a_query_count(self):
        self._assert_fails(True, "True")
        self._assert_fails(False, "False")

    def test_a_non_number_fails_without_raising(self):
        self._assert_fails("2**64", "'2**64'")
        self._assert_fails(None, "None")

    def test_positive_integers_hold(self):
        for queries, shown in ((1, "2^0"), (2 ** 40, "2^40"), (2 ** 64, "2^64")):
            h = Q.check_h5_query_bound(queries)
            self.assertIs(h.holds, True, queries)
            self.assertIn(f"Q = {shown},", h.evidence)

    def test_a_failed_h5_fails_the_report(self):
        report = Q.quantum_rewinding_report(0)
        self.assertIs(report["all_hold"], False)
        self.assertEqual(
            [h["holds"] for h in report["hypotheses"]],
            [True, True, True, True, False, True],
        )


class TheReport(unittest.TestCase):
    def test_the_six_hypotheses_are_six_different_checks(self):
        names = [h.name[:2] for h in Q.all_hypotheses()]
        self.assertEqual(names, ["H1", "H2", "H3", "H4", "H5", "H6"])

    def test_the_query_count_reaches_h5(self):
        self.assertIn("Q = 2^40,", Q.all_hypotheses(2 ** 40)[4].evidence)
        listed = Q.quantum_rewinding_report(2 ** 40)["hypotheses"][4]
        self.assertIn("Q = 2^40,", listed["evidence"])

    def test_one_failed_hypothesis_fails_the_report_and_is_listed_as_failed(self):
        failed = Q.Hypothesis("H3 oracle range = C", "s", False, "e")
        with mock.patch.object(
            Q, "check_h3_range_is_challenge_set", return_value=failed
        ):
            report = Q.quantum_rewinding_report()
        self.assertIs(report["all_hold"], False)
        self.assertEqual(
            [h["holds"] for h in report["hypotheses"]],
            [True, True, False, True, True, True],
        )


if __name__ == "__main__":
    unittest.main()
