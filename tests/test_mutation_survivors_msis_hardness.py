"""Tests that close the survivors of the `pqct/msis_hardness.py` campaign.

The tests that name the module check the root-Hermite formula against loose
published anchors and round trips, check that Eq.(2)'s optimum is a real
minimum, and run the analyzer on the paper profile with tolerance bands
(margin under 2 bits, costs between 60 and 128 bits, dimension inside the
estimator's band). Those bands admit a cost coefficient or the paper delta
off by under one percent, the MATZOV model without its log2(k) term, and an
optimal dimension taken at the paper's delta instead of the required one
(both land inside the estimator's band).

What they never do: compare a cost model or a report field with an
independently computed value; pass a `paper_delta` other than the default,
so Eq.(2) could ignore the argument; reach the case beta == q, where the
q cap, the strict comparison and both beta-versus-q tests decide the answer;
probe a gate at its boundary value (delta = 1, q = 1, log2(delta) = 0,
rank 0, log2(beta) = 0) or read its message, so a gate that lets the input
through to a later gate or crash goes unseen (the n_module = 0 rejection
test uses beta = 1, which the log2(beta) gate refuses first); or look at the
unreachable-delta message, the default search ceiling, the fragile-beta
note, or the number printed in the Gaussian-heuristic note. They also never
evaluate the formula below block size 2, put beta exactly at q/4, pass a
beta in (0, 1], or reach the small-block-size path at all.

Every expected value here is computed from the closed forms written below,
or by a second bisection over a second copy of the Chen-Nguyen formula.
`SearchFloor` is the exception: it pins the search floor of 2.0 as a
literal. delta(k) is not monotone (it peaks near k = 36 at about 1.01261).
For a delta at or above the peak value every block size reaches it, so the
floor is the right answer. A delta just below the peak used to collapse onto
the floor too, because the bisection treated delta(k) as monotone; the
module now bisects on the falling branch only, and `InversionBelowThePeak`
pins that.
"""

import math
import unittest

from pqct.msis_hardness import (
    COST_MODELS,
    HardnessError,
    PAPER_DELTA,
    achievable_length_log2,
    analyze_msis,
    blocksize_for_root_hermite,
    optimal_sublattice_dimension,
    required_root_hermite,
    root_hermite_from_blocksize,
)

Q_PAPER = 2 ** 49 - 2 ** 18 + 2 ** 9 + 1
MODEL_CHOICE_PROSE = (
    "delta -> bits is a MODEL CHOICE. The paper inherits "
    "delta=1.0045 <-> 128-bit from MatRiCT [EZS+19]; modern core-SVP "
    "models give a different bit count for the same delta. Eq.(2) "
    "holding is NOT the same as a certified bit-security level."
)


def ref_delta(k):
    """Chen-Nguyen: ((k/(2 pi e)) (pi k)^(1/k))^(1/(2(k-1)))."""
    base = k / (2.0 * math.pi * math.e) * math.exp(math.log(math.pi * k) / k)
    return math.exp(math.log(base) / (2.0 * (k - 1.0)))


def ref_blocksize(delta):
    """Bisection on the decreasing branch only (k >= 50)."""
    lo, hi = 50.0, 100_000.0
    for _ in range(200):
        mid = (lo + hi) / 2.0
        if ref_delta(mid) > delta:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def ref_costs(k):
    return {
        "ADPS16_classical": 0.292 * k,
        "ADPS16_quantum": 0.265 * k,
        "BDGL16_classical": 0.292 * k + 16.4,
        "MATZOV22_quantum": 0.2645 * k + 16.4 + math.log(k) / math.log(2.0),
        "legacy_delta_1_0045_is_128bit": None,
    }


def gaussian_note(dim):
    return (
        "A Gaussian-heuristic check at the FULL column count is the wrong "
        "dimension: attackers drop columns, so hardness is governed by the "
        "optimal sub-dimension (~%d here), not m_total." % round(dim)
    )


def fragile_note(ratio_text):
    return (
        "beta is within a small factor of q (beta/q = %s); "
        "q-ary structure dominates and estimates are fragile here" % ratio_text
    )


class RootHermite(unittest.TestCase):
    def test_formula_matches_a_second_copy(self):
        for k in (60.0, 250.0, 1000.0, 7.5, 2.0, 1.5):
            with self.subTest(k=k):
                self.assertAlmostEqual(
                    root_hermite_from_blocksize(k), ref_delta(k), places=13
                )

    def test_block_size_one_is_refused_by_its_gate(self):
        with self.assertRaisesRegex(HardnessError, "^BKZ block size must exceed 1$"):
            root_hermite_from_blocksize(1)


class BlocksizeInversion(unittest.TestCase):
    def test_inversion_matches_a_second_bisection(self):
        for delta in (1.0045, 1.003, 1.008, 1.0002):
            with self.subTest(delta=delta):
                self.assertAlmostEqual(
                    blocksize_for_root_hermite(delta), ref_blocksize(delta),
                    delta=1e-6,
                )

    def test_delta_one_is_refused_by_its_own_gate(self):
        with self.assertRaisesRegex(
            HardnessError, "^root-Hermite factor must exceed 1$"
        ):
            blocksize_for_root_hermite(1.0)

    def test_default_ceiling_is_one_hundred_thousand(self):
        target = ref_delta(20000.0)
        self.assertAlmostEqual(blocksize_for_root_hermite(target), 20000.0, delta=1e-6)
        with self.assertRaisesRegex(
            HardnessError, r"^delta=1\.00001 unreachable below block size 100000$"
        ):
            blocksize_for_root_hermite(1.00001)

    def test_unreachable_message_names_the_ceiling(self):
        with self.assertRaisesRegex(
            HardnessError, r"^delta=1\.0001 unreachable below block size 1000$"
        ):
            blocksize_for_root_hermite(1.0001, hi=1000.0)

    def test_delta_reached_exactly_at_the_ceiling_is_not_refused(self):
        target = root_hermite_from_blocksize(1000.0)
        self.assertAlmostEqual(
            blocksize_for_root_hermite(target, hi=1000.0), 1000.0, delta=1e-6
        )


class SublatticeAlgebra(unittest.TestCase):
    def test_optimal_dimension_closed_form(self):
        self.assertAlmostEqual(
            optimal_sublattice_dimension(12, 27.0, 0.03), math.sqrt(10800.0), places=9
        )

    def test_optimal_dimension_gates(self):
        with self.assertRaisesRegex(HardnessError, r"^log2\(delta\) must be positive$"):
            optimal_sublattice_dimension(10, 1.0, 0.0)
        for n_int, log2_q in ((0, 1.0), (10, 0.0)):
            with self.subTest(n_int=n_int, log2_q=log2_q):
                with self.assertRaisesRegex(
                    HardnessError, r"^n_int and log2\(q\) must be positive$"
                ):
                    optimal_sublattice_dimension(n_int, log2_q, 0.1)

    def test_achievable_length_closed_form(self):
        self.assertAlmostEqual(
            achievable_length_log2(12, 27.0, 0.03), 2.0 * math.sqrt(9.72), places=12
        )

    def test_required_delta_closed_form(self):
        self.assertAlmostEqual(
            required_root_hermite(30.0, 1856, 49.0),
            2.0 ** (900.0 / (4.0 * 1856 * 49.0)), places=14,
        )
        self.assertAlmostEqual(
            required_root_hermite(10.0, 2, 5.0), 2.0 ** 2.5, places=12
        )

    def test_required_delta_gate(self):
        with self.assertRaisesRegex(HardnessError, r"^log2\(beta\) must be positive$"):
            required_root_hermite(0.0, 10, 10.0)


class PublishedConstants(unittest.TestCase):
    def test_paper_delta(self):
        self.assertEqual(PAPER_DELTA, 1.0045)

    def test_cost_models_line_by_line(self):
        self.assertEqual(set(COST_MODELS), set(ref_costs(1.0)))
        self.assertIsNone(COST_MODELS["legacy_delta_1_0045_is_128bit"])
        for k in (37.5, 400.0):
            expected = ref_costs(k)
            for name, fn in COST_MODELS.items():
                if fn is None:
                    continue
                with self.subTest(k=k, name=name):
                    self.assertAlmostEqual(fn(k), expected[name], places=10)


class AnalyzerGates(unittest.TestCase):
    def test_ring_and_modulus_gate(self):
        for kwargs in (
            dict(n_module=0, d=64, q=Q_PAPER, beta=4.0),
            dict(n_module=29, d=0, q=Q_PAPER, beta=4.0),
            dict(n_module=29, d=64, q=1, beta=4.0),
        ):
            with self.subTest(**kwargs):
                with self.assertRaisesRegex(
                    HardnessError, "^invalid ring/modulus parameters$"
                ):
                    analyze_msis(**kwargs)

    def test_beta_gate(self):
        with self.assertRaisesRegex(HardnessError, "^beta must be positive$"):
            analyze_msis(n_module=29, d=64, q=Q_PAPER, beta=0.0)


class AnalyzerPaperLikeProfile(unittest.TestCase):
    """n_module=29, d=64, q=Q_PAPER, beta=2^48, default paper delta."""

    def setUp(self):
        self.report = analyze_msis(n_module=29, d=64, q=Q_PAPER, beta=2.0 ** 48)
        self.n = 29 * 64
        self.log2_q = math.log(Q_PAPER) / math.log(2.0)
        self.l2d = 48.0 * 48.0 / (4.0 * self.n * self.log2_q)
        self.k = ref_blocksize(2.0 ** self.l2d)

    def test_every_field(self):
        r = self.report
        self.assertEqual(r.n_int, 1856)
        self.assertAlmostEqual(r.log2_q, self.log2_q, places=12)
        self.assertEqual(r.log2_beta, 48.0)
        self.assertTrue(r.beta_lt_q)
        self.assertAlmostEqual(r.required_delta, 2.0 ** self.l2d, places=14)
        self.assertAlmostEqual(r.required_log2_delta, self.l2d, places=12)
        self.assertAlmostEqual(r.required_blocksize, self.k, delta=1e-6)
        dim = math.sqrt(self.n * self.log2_q / self.l2d)
        self.assertAlmostEqual(r.optimal_dimension, dim, delta=1e-6)
        # About 48.54, below log2(q) (about 49.0), so the q cap does not bind.
        rhs = 2.0 * math.sqrt(self.n * self.log2_q * math.log(1.0045, 2))
        self.assertAlmostEqual(r.eq2_rhs_log2_at_paper_delta, rhs, places=9)
        self.assertTrue(r.eq2_holds_at_paper_delta)

    def test_costs_dict_whole_and_minimum(self):
        expected = ref_costs(self.k)
        self.assertEqual(set(self.report.costs_bits), set(expected))
        self.assertIsNone(self.report.costs_bits["legacy_delta_1_0045_is_128bit"])
        for name, value in expected.items():
            if value is None:
                continue
            with self.subTest(name=name):
                self.assertAlmostEqual(self.report.costs_bits[name], value, delta=1e-5)
        self.assertAlmostEqual(self.report.min_cost_bits, 0.265 * self.k, delta=1e-5)

    def test_notes_whole(self):
        # The block size is about 346, so no small-block-size note is due.
        dim = math.sqrt(self.n * self.log2_q / self.l2d)
        self.assertEqual(
            self.report.notes,
            (fragile_note("0.500"), MODEL_CHOICE_PROSE, gaussian_note(dim)),
        )

    def test_paper_delta_argument_is_used(self):
        report = analyze_msis(
            n_module=29, d=64, q=Q_PAPER, beta=2.0 ** 48, paper_delta=1.003
        )
        rhs = 2.0 * math.sqrt(self.n * self.log2_q * math.log(1.003, 2))
        self.assertAlmostEqual(report.eq2_rhs_log2_at_paper_delta, rhs, places=9)
        self.assertFalse(report.eq2_holds_at_paper_delta)


class BetaEqualsQ(unittest.TestCase):
    """beta == q exactly, with a paper delta large enough to hit the q cap."""

    def setUp(self):
        self.report = analyze_msis(
            n_module=29, d=64, q=2 ** 49, beta=2.0 ** 49, paper_delta=1.02
        )

    def test_cap_and_strict_comparison(self):
        # Uncapped, 2*sqrt(1856 * 49 * log2(1.02)) is about 102, far above 49.
        self.assertEqual(self.report.eq2_rhs_log2_at_paper_delta, 49.0)
        self.assertEqual(self.report.log2_beta, 49.0)
        self.assertFalse(self.report.eq2_holds_at_paper_delta)
        self.assertFalse(self.report.beta_lt_q)

    def test_notes_open_with_cannot_hold_then_fragile(self):
        self.assertEqual(
            self.report.notes[:2],
            (
                "beta >= q: Eq.(2) cannot hold; a norm-q vector always exists",
                fragile_note("1.000"),
            ),
        )


class FragileBand(unittest.TestCase):
    def test_beta_a_third_of_q_is_flagged(self):
        report = analyze_msis(n_module=29, d=64, q=3 * 2 ** 40, beta=float(2 ** 40))
        self.assertEqual(report.notes[0], fragile_note("0.333"))

    def test_beta_exactly_a_quarter_of_q_is_not_flagged(self):
        report = analyze_msis(n_module=29, d=64, q=2 ** 40, beta=2.0 ** 38)
        l2d = 38.0 * 38.0 / (4.0 * 1856 * 40.0)
        dim = math.sqrt(1856 * 40.0 / l2d)
        self.assertEqual(report.notes, (MODEL_CHOICE_PROSE, gaussian_note(dim)))


class SmallBeta(unittest.TestCase):
    def test_beta_up_to_one_is_refused_by_the_log2_beta_gate(self):
        for beta in (0.5, 1.0):
            with self.subTest(beta=beta):
                with self.assertRaisesRegex(
                    HardnessError, r"^log2\(beta\) must be positive$"
                ):
                    analyze_msis(n_module=29, d=64, q=Q_PAPER, beta=beta)


class SearchFloor(unittest.TestCase):
    """Above the peak of delta(k) every block size reaches delta, so the
    search floor is returned (see this file's docstring)."""

    def test_delta_above_the_peak_returns_the_floor(self):
        self.assertEqual(blocksize_for_root_hermite(1.5), 2.0)

    def test_report_prices_the_floor_and_says_so(self):
        # log2(delta) = 15^2 / (4 * 64 * 20), so delta is about 1.031.
        report = analyze_msis(n_module=4, d=16, q=2 ** 20, beta=2.0 ** 15)
        self.assertEqual(report.required_blocksize, 2.0)
        expected = ref_costs(2.0)
        self.assertEqual(set(report.costs_bits), set(expected))
        for name, value in expected.items():
            with self.subTest(name=name):
                if value is None:
                    self.assertIsNone(report.costs_bits[name])
                else:
                    self.assertAlmostEqual(report.costs_bits[name], value, places=12)
        dim = math.sqrt(64 * 20.0 / (225.0 / (4.0 * 64 * 20.0)))
        self.assertEqual(
            report.notes,
            (
                "block size 2 < 50: outside BKZ's asymptotic regime, "
                "core-SVP costs are not meaningful",
                MODEL_CHOICE_PROSE,
                gaussian_note(dim),
            ),
        )


def ref_peak_blocksize():
    """The block size where ref_delta peaks, by a grid scan then refinement."""
    best = max((k / 10.0 for k in range(15, 2000)), key=ref_delta)
    lo, hi = best - 0.1, best + 0.1
    for _ in range(200):
        a, b = lo + (hi - lo) / 3.0, hi - (hi - lo) / 3.0
        if ref_delta(a) < ref_delta(b):
            lo = a
        else:
            hi = b
    return (lo + hi) / 2.0


class InversionBelowThePeak(unittest.TestCase):
    """delta(k) rises to a peak near k = 36 and then falls. A delta just
    below the peak value is reached on the rising branch at small k and
    again on the falling branch; the block size BKZ needs is the falling
    branch's, past which every larger block size also reaches delta."""

    def test_peak_location_and_value(self):
        peak = ref_peak_blocksize()
        self.assertAlmostEqual(peak, 35.75, delta=0.05)
        self.assertAlmostEqual(ref_delta(peak), 1.01261, delta=1e-5)
        self.assertLess(root_hermite_from_blocksize(20.0), ref_delta(peak))
        self.assertLess(root_hermite_from_blocksize(60.0), ref_delta(peak))

    def test_delta_just_below_the_peak_inverts_on_the_falling_branch(self):
        peak = ref_peak_blocksize()
        for delta in (1.0121, 1.0123, 1.0125, 1.0119, 1.012):
            with self.subTest(delta=delta):
                k = blocksize_for_root_hermite(delta)
                self.assertGreater(k, peak)
                self.assertAlmostEqual(ref_delta(k), delta, places=10)

    def test_block_size_never_rises_with_delta(self):
        previous = None
        for step in range(0, 64):
            delta = 1.0100 + step * 0.00004
            k = blocksize_for_root_hermite(delta)
            if previous is not None:
                self.assertLessEqual(k, previous, "delta=%r" % delta)
            previous = k


class NonFiniteBeta(unittest.TestCase):
    def test_nan_and_infinite_beta_are_refused(self):
        for beta in (float("nan"), float("inf")):
            with self.subTest(beta=beta):
                with self.assertRaisesRegex(
                    HardnessError, "^beta must be a finite number$"
                ):
                    analyze_msis(n_module=4, d=16, q=2 ** 20, beta=beta)


class UnresolvedBlocksize(unittest.TestCase):
    def test_unresolved_report(self):
        report = analyze_msis(n_module=8, d=64, q=2 ** 49, beta=2.0)
        delta = 2.0 ** (1.0 / (4.0 * 512 * 49.0))
        self.assertEqual(report.costs_bits, {})
        self.assertTrue(math.isnan(report.required_blocksize))
        self.assertTrue(math.isnan(report.min_cost_bits))
        self.assertEqual(
            report.notes[0],
            "block size unresolved: delta=%r unreachable below block size 100000"
            % delta,
        )
        self.assertEqual(len(report.notes), 3)


if __name__ == "__main__":
    unittest.main()
