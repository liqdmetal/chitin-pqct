"""Tests that close the survivors of the `pqct/nonadaptive_zeta.py` campaign.

The tests that name the module compare the statement-bound zeta only with
itself (one statement twice, two statements unequal), so the domain tag, its
position, and the empty commitment tuple passed to the hash can all change
unseen. Their adaptive probes use twenty distinct variants, one variant, or
copies of one variant, never exactly two, so the `>= 2` boundary of
`probe_answered` is not reached; and the distinct-variant count of the
twenty-variant fixture is never read, so a count that lumps together variants
of equal length passes. Every variant there is one row whose commitments all
differ from those of the next variant, so hashing or comparing only the first
row, or only the first commitment of a row, goes unseen. `GrindingReport` is
never built directly, so its defaults and the verdict for a steerable report
whose probe was not answered are never reached. The summary is read a few
keys at a time: its `attempts`, `statement_fixed`, `probe_answered` and
`distinct_variants` lines are never read from it, and its `distinct_zetas`
line only on a run where it equals `attempts`. Verdicts are matched by a
prefix or a phrase, so the rest of each sentence and the two counts of the
degenerate verdict may change. Refusals are caught by exception type alone,
and the empty-statement refusal is only tried on the derivation, never
through the probe. The saving is always called with an explicit budget, so
the shipped default is never exercised; at 2^64 every total is whole and only
the counts and the saving are read, the saving inside a one-bit band, so
neither total is checked.

Here zeta is compared with pinned coefficients and with a second derivation
written directly against `ring_challenge`; the report is built at each
boundary and its summary compared whole against verdict strings written out
in this file; variants are built that differ only in a later row or in a
later commitment of a row; refusals are matched by message; and the saving
is compared with closed forms in log2(Q) at a budget where rounding shows. A
single variant, through both branches of the probe, and the phrases of the
residual question are read here too, so that this file stands on its own;
the slice reads the phrases and puts a single variant through the adaptive
branch.
"""

import math
import unittest

from pqct.hmc import bounded_ring_element
from pqct.nonadaptive_zeta import (
    ZETA_DOMAIN,
    GrindingReport,
    NonAdaptiveZetaError,
    derive_statement_bound_zeta,
    grinding_resistance,
    residual_soundness_question,
    round_reduction_saving,
)
from pqct.ring_challenge import RingChallengeParameters, derive_ring_challenge
from pqct.ring_commitment import RingElement, ToyParameters

PARAMS = ToyParameters(n=8, q=12289, k=1)
CP = RingChallengeParameters(4, 2)
DOMAIN = b"CHITIN-ZETA-STATEMENT-BOUND-V1"

GRINDABLE = ("GRINDABLE: zeta moves when commitments move, so it is "
             "adaptive and mu cannot be reduced")
NOT_GRINDABLE = ("NOT GRINDABLE: zeta is determined by the statement alone, "
                 "so it is a public parameter rather than an adaptive challenge")


def degenerate(attempts, variants):
    return ("PROBE DEGENERATE: %d attempt(s) over %d distinct commitment "
            "variant(s), so the question was never put -- supply at least two "
            "DISTINCT variants. NOT a finding about the derivation."
            % (attempts, variants))


def summary(attempts, zetas, fixed, steer, verdict, answered, variants):
    return {
        "attempts": attempts,
        "distinct_zetas": zetas,
        "statement_fixed": fixed,
        "steerable": steer,
        "verdict": verdict,
        "probe_answered": answered,
        "distinct_variants": variants,
    }


def ring(*coeffs):
    return bounded_ring_element(coeffs + (0,) * (PARAMS.n - len(coeffs)), PARAMS)


def variant(i):
    return ((ring(i), ring(i + 1)),)


class StatementBoundZetaValues(unittest.TestCase):
    def test_domain_constant(self):
        self.assertEqual(ZETA_DOMAIN, DOMAIN)

    def test_pinned_coefficients(self):
        q = PARAMS.q
        self.assertEqual(derive_statement_bound_zeta(b"stmt", PARAMS, CP).coeffs,
                         (q - 2, 0, 0, 0, 2, 0, 2, q - 2))
        self.assertEqual(
            derive_statement_bound_zeta(b"tx-envelope", PARAMS, CP).coeffs,
            (2, 0, q - 2, 0, 0, q - 2, 0, q - 2))

    def test_matches_a_direct_derivation(self):
        for stmt in (b"stmt", b"tx-envelope", b"\x00"):
            expected = derive_ring_challenge(
                DOMAIN + stmt, PARAMS, CP, ()).as_ring_element()
            got = derive_statement_bound_zeta(stmt, PARAMS, CP)
            self.assertIsInstance(got, RingElement)
            self.assertEqual(got, expected)

    def test_empty_statement_refused_by_message(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^statement must not be empty$"):
            derive_statement_bound_zeta(b"", PARAMS, CP)


class ReportBuiltDirectly(unittest.TestCase):
    def test_defaults(self):
        report = GrindingReport(1, 1)
        self.assertEqual(report.summary(),
                         summary(1, 1, True, False, NOT_GRINDABLE, True, 0))

    def test_steerable_but_unanswered_is_still_grindable(self):
        report = GrindingReport(3, 2, 1, adaptive=True)
        self.assertEqual(report.summary(),
                         summary(3, 2, False, True, GRINDABLE, False, 1))

    def test_two_variants_answer_the_question(self):
        report = GrindingReport(5, 1, 2, adaptive=True)
        self.assertEqual(report.summary(),
                         summary(5, 1, False, False, NOT_GRINDABLE, True, 2))

    def test_one_variant_is_degenerate(self):
        report = GrindingReport(5, 1, 1, adaptive=True)
        self.assertEqual(report.summary(),
                         summary(5, 1, False, False, degenerate(5, 1), False, 1))

    def test_two_zetas_are_steerable_one_is_not(self):
        self.assertTrue(GrindingReport(2, 2, 2, adaptive=True).steerable)
        self.assertFalse(GrindingReport(2, 1, 2, adaptive=True).steerable)


class GrindingProbe(unittest.TestCase):
    def setUp(self):
        self.distinct = [variant(i) for i in range(20)]

    def test_adaptive_over_distinct_variants(self):
        report = grinding_resistance(b"stmt", PARAMS, CP, self.distinct,
                                     adaptive=True)
        self.assertIs(report.adaptive, True)
        self.assertEqual(report.summary(),
                         summary(20, 20, False, True, GRINDABLE, True, 20))

    def test_statement_bound_over_distinct_variants(self):
        report = grinding_resistance(b"stmt", PARAMS, CP, self.distinct)
        self.assertEqual(report.summary(),
                         summary(20, 1, True, False, NOT_GRINDABLE, True, 20))

    def test_repeated_variants_counted_once(self):
        fixture = [variant(0)] * 4 + [variant(1)] * 2
        report = grinding_resistance(b"stmt", PARAMS, CP, fixture,
                                     adaptive=True)
        self.assertEqual(report.summary(),
                         summary(6, 2, False, True, GRINDABLE, True, 2))

    def test_copies_of_one_variant_are_degenerate(self):
        report = grinding_resistance(b"stmt", PARAMS, CP, [variant(3)] * 3,
                                     adaptive=True)
        self.assertEqual(report.summary(),
                         summary(3, 1, False, False, degenerate(3, 1), False, 1))

    def test_single_variant_is_reported_not_refused(self):
        one = self.distinct[:1]
        self.assertEqual(
            grinding_resistance(b"stmt", PARAMS, CP, one, adaptive=True).summary(),
            summary(1, 1, False, False, degenerate(1, 1), False, 1))
        self.assertEqual(
            grinding_resistance(b"stmt", PARAMS, CP, one).summary(),
            summary(1, 1, True, False, NOT_GRINDABLE, True, 1))

    def test_variants_differing_only_in_a_later_row(self):
        # Same first row; the second row differs in its last commitment.
        fixture = [((ring(1), ring(2)), (ring(7), ring(i))) for i in (3, 4)]
        report = grinding_resistance(b"stmt", PARAMS, CP, fixture,
                                     adaptive=True)
        self.assertEqual(report.summary(),
                         summary(2, 2, False, True, GRINDABLE, True, 2))

    def test_variants_differing_only_in_a_later_commitment(self):
        # One row each; the rows share their first commitment.
        fixture = [((ring(1), ring(2, i)),) for i in (3, 4)]
        report = grinding_resistance(b"stmt", PARAMS, CP, fixture,
                                     adaptive=True)
        self.assertEqual(report.summary(),
                         summary(2, 2, False, True, GRINDABLE, True, 2))

    def test_empty_variants_refused_by_message(self):
        with self.assertRaisesRegex(
                NonAdaptiveZetaError,
                "^at least one commitment variant is required$"):
            grinding_resistance(b"stmt", PARAMS, CP, [])

    # The empty-statement refusal through the probe is read, under both
    # derivations, by ReviewFindingsFixed below.


class Saving(unittest.TestCase):
    @staticmethod
    def expected(queries):
        lq = math.log2(queries)
        # before: 6 leaves, 2 challenges -> 5 lq forking + 4 lq QROM
        # after:  3 leaves, 1 challenge  -> 2 lq forking + 2 lq QROM
        return {
            "before": {"challenges": 2, "leaves": 6,
                       "total_loss_bits": round(9 * lq, 1)},
            "after": {"challenges": 1, "leaves": 3,
                      "total_loss_bits": round(4 * lq, 1)},
            "saving_bits": round(5 * lq, 1),
        }

    def test_default_budget(self):
        self.assertEqual(round_reduction_saving(), {
            "before": {"challenges": 2, "leaves": 6, "total_loss_bits": 576.0},
            "after": {"challenges": 1, "leaves": 3, "total_loss_bits": 256.0},
            "saving_bits": 320.0,
        })

    def test_budget_where_rounding_shows(self):
        got = round_reduction_saving(1000)
        self.assertEqual(got, self.expected(1000))
        self.assertEqual(got["before"]["total_loss_bits"], 89.7)
        self.assertEqual(got["after"]["total_loss_bits"], 39.9)
        self.assertEqual(got["saving_bits"], 49.8)


class Residual(unittest.TestCase):
    def test_published_fields(self):
        q = residual_soundness_question()
        self.assertEqual(set(q), {"question", "why_it_might_be_fine",
                                  "why_it_might_not_be", "status", "who",
                                  "value_if_resolved_bits",
                                  "value_if_resolved_queries"})
        self.assertEqual(q["status"], "OPEN -- soundness argument required")
        self.assertEqual(q["who"], "lattice/ZK cryptographer")
        self.assertEqual(q["value_if_resolved_bits"], 320.0)

    def test_both_sides_name_their_mechanism(self):
        q = residual_soundness_question()
        self.assertIn("cross-account cancellation attack", q["question"])
        self.assertIn("hash-inversion problem", q["why_it_might_be_fine"])
        self.assertIn("relation-specific", q["why_it_might_not_be"])


class ReviewFindingsFixed(unittest.TestCase):
    """The three code findings of the adversarial review, FIXED 2026-12-25.

    Before the fix an empty statement was refused by the statement-bound
    probe and accepted by the adaptive one (which then published GRINDABLE
    about it); a report built directly could say statement_fixed and steerable
    together, or count five distinct zetas in one attempt; and the residual
    question stated 320.0 bits whatever the query budget.
    """

    EMPTY = "^statement must not be empty under either derivation$"

    def setUp(self):
        self.two = [variant(i) for i in range(2)]

    def test_empty_statement_refused_under_the_adaptive_probe(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError, self.EMPTY):
            grinding_resistance(b"", PARAMS, CP, self.two, adaptive=True)

    def test_empty_statement_refused_under_the_statement_bound_probe(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError, self.EMPTY):
            grinding_resistance(b"", PARAMS, CP, self.two, adaptive=False)

    def test_statement_fixed_and_steerable_together_refused(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^a statement-bound report reaches at "
                                    "most one zeta, got 2$"):
            GrindingReport(2, 2, 2)

    def test_more_zetas_than_attempts_refused(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^distinct_zetas 5 exceeds attempts 1$"):
            GrindingReport(1, 5, adaptive=True)

    def test_more_variants_than_attempts_refused(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^distinct_variants 2 exceeds attempts 1$"):
            GrindingReport(1, 1, 2, adaptive=True)

    def test_a_report_of_no_attempts_refused(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^attempts must be at least 1, got 0$"):
            GrindingReport(0, 0)

    def test_an_attempt_reaches_at_least_one_zeta(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^distinct_zetas must be at least 1, got 0$"):
            GrindingReport(3, 0, adaptive=True)

    def test_negative_variant_count_refused(self):
        with self.assertRaisesRegex(NonAdaptiveZetaError,
                                    "^distinct_variants must not be negative, "
                                    "got -1$"):
            GrindingReport(3, 1, -1)

    def test_counts_must_be_integers(self):
        for args in ((True, 1), (2.0, 1), (2, 1, "2")):
            with self.subTest(args=args):
                with self.assertRaisesRegex(NonAdaptiveZetaError,
                                            "must be an int"):
                    GrindingReport(*args)

    def test_residual_value_follows_the_query_budget(self):
        q = residual_soundness_question(1000)
        self.assertEqual(q["value_if_resolved_bits"], 49.8)
        self.assertEqual(q["value_if_resolved_queries"], 1000)
        self.assertEqual(q["value_if_resolved_bits"],
                         round_reduction_saving(1000)["saving_bits"])

    def test_residual_value_default_is_the_2_64_saving(self):
        q = residual_soundness_question()
        self.assertEqual(q["value_if_resolved_bits"], 320.0)
        self.assertEqual(q["value_if_resolved_queries"], 2 ** 64)


if __name__ == "__main__":
    unittest.main()
