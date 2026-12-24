"""Tests that close the survivors of `tools/mutate_quantum_rewinding.py`.

The campaign's first measurement left 18 of 20 mutants alive. The tests that
name the module run the six hypothesis checks against this codebase, where
all six hold, and assert that they hold. A check that answers True whatever
the code says passes every one of those tests. Each test here shows a check
the situation in which it must answer False.

H5 is the odd one. `check_h5_query_bound` computes `queries > 0`, but its
evidence string takes `math.log2(queries)`, which raises for zero and for a
negative count, so for every NUMBER the check either holds or raises. The
only input that reaches `holds=False` is NaN. Both facts are pinned below as
what the code does, not as what it should do.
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

    def test_h5_raises_on_zero_and_negative_and_fails_only_on_nan(self):
        for queries in (0, -1):
            with self.assertRaises(ValueError):
                Q.check_h5_query_bound(queries)
        self.assertIs(Q.check_h5_query_bound(float("nan")).holds, False)
        self.assertIs(Q.check_h5_query_bound(2 ** 64).holds, True)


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
