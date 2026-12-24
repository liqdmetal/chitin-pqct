"""Tests that close the survivors of `tools/mutate_fiat_shamir_framework.py`.

The campaign's first measurement left 14 of 50 mutants alive. Half of them
are in `summary()`: the tests that name the module read the properties, and
nothing compared the summary's own figures with them, so the summary could
report one loss under the other's name, count every obligation as discharged,
or name no open obligation. The rest are two gates nobody tripped, the round
dependence of the QROM bookkeeping loss, two dataclass defaults, the
NOT_ATTEMPTED status, and the old-tail figure in the SHVZK evidence string.
"""

import math
import unittest

from pqct.fiat_shamir_framework import (
    OBLIGATIONS,
    FiatShamirFramework,
    FrameworkError,
    Obligation,
    Status,
    paper_challenge_space_bits,
    paper_framework,
    qrom_reprogramming_loss_bits,
)
from pqct.forking_bound import forking_report
from pqct.protocol1_sampling import ZK_TAIL_SIGMAS
from pqct.shvzk_bound import paper_profile_bound

QUERIES = 2 ** 40


class StatusAndGates(unittest.TestCase):
    def test_only_two_statuses_discharge_an_obligation(self):
        answers = {
            status: Obligation("n", "r", status, "e").discharged for status in Status
        }
        self.assertEqual(
            answers,
            {
                Status.CODE_EVIDENCED: True,
                Status.COMPUTED: True,
                Status.OPEN: False,
                Status.NOT_ATTEMPTED: False,
            },
        )

    def test_a_negative_rounding_is_refused(self):
        with self.assertRaisesRegex(FrameworkError, "nonnegative"):
            paper_challenge_space_bits(decimals=-1)

    def test_zero_qrom_rounds_is_refused(self):
        with self.assertRaisesRegex(FrameworkError, "at least one"):
            qrom_reprogramming_loss_bits(2 ** 10, rounds=0)

    def test_the_qrom_loss_compounds_per_round(self):
        self.assertEqual(qrom_reprogramming_loss_bits(2 ** 10, rounds=1), 20.0)
        self.assertEqual(qrom_reprogramming_loss_bits(2 ** 10, rounds=2), 40.0)
        self.assertEqual(qrom_reprogramming_loss_bits(2 ** 10, rounds=3), 60.0)


class Defaults(unittest.TestCase):
    def test_the_default_tree_is_six_leaves_over_two_rounds(self):
        framework = FiatShamirFramework(
            weight=1, coefficient_bound=1, degree=1, quantum_queries=2
        )
        self.assertEqual(framework.transcripts_needed, 6)
        self.assertEqual(framework.challenge_rounds, 2)
        self.assertEqual(paper_framework().transcripts_needed, 6)
        self.assertEqual(paper_framework().challenge_rounds, 2)


class ShvzkEvidence(unittest.TestCase):
    def test_the_old_tail_figure_is_the_six_sigma_bound(self):
        old = paper_profile_bound(6.0).total_log2
        shipped = paper_profile_bound(float(int(ZK_TAIL_SIGMAS))).total_log2
        self.assertNotEqual(f"{old:.0f}", f"{shipped:.0f}")
        (entry,) = [o for o in OBLIGATIONS if o.name == "transcript-simulation-shvzk"]
        self.assertIn(f"The OLD 6-sigma toy tail gave 2^{old:.0f} --", entry.evidence)
        self.assertIn(f"the bound is 2^{shipped:.0f}, at the Lemma-6", entry.evidence)


class SummaryFigures(unittest.TestCase):
    def setUp(self):
        self.framework = paper_framework(QUERIES)
        self.summary = self.framework.summary()
        self.report = forking_report(QUERIES)

    def test_soundness_keeps_two_decimals(self):
        exact = math.log2(math.comb(64, 56) * 16 ** 56)
        self.assertEqual(self.summary["soundness_bits_per_repetition"], round(exact, 2))
        self.assertEqual(self.summary["soundness_bits_per_repetition"], 256.04)

    def test_each_loss_is_reported_under_its_own_name(self):
        classical = self.report.classical_loss_bits
        beyond = self.report.qrom_loss_bits - classical
        self.assertNotEqual(round(classical, 2), round(beyond, 2))
        self.assertEqual(self.summary["forking_loss_bits"], round(classical, 2))
        self.assertEqual(self.summary["qrom_reprogramming_loss_bits"], round(beyond, 2))

    def test_the_residual_is_soundness_minus_both_losses(self):
        exact = math.log2(math.comb(64, 56) * 16 ** 56)
        residual = exact - self.report.qrom_loss_bits
        self.assertEqual(self.summary["residual_bits_optimistic"], round(residual, 2))
        self.assertNotEqual(
            self.summary["residual_bits_optimistic"],
            self.summary["soundness_bits_per_repetition"],
        )

    def test_the_obligation_counts_are_the_ledger(self):
        open_names = [o.name for o in OBLIGATIONS if o.status is Status.OPEN]
        self.assertEqual(open_names, ["protocol5-composition-soundness"])
        self.assertEqual(self.summary["obligations_open"], open_names)
        self.assertEqual(self.summary["obligations_total"], len(OBLIGATIONS))
        self.assertEqual(
            self.summary["obligations_discharged"], len(OBLIGATIONS) - len(open_names)
        )

    def test_the_query_count_is_the_one_given(self):
        self.assertEqual(self.summary["quantum_queries_assumed"], QUERIES)


if __name__ == "__main__":
    unittest.main()
