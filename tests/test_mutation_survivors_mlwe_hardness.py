"""Tests that close the survivors of the `pqct/mlwe_hardness.py` campaign.

The tests that name the module check the paper profile, where the sample
limit binds both at the required delta and at the paper's delta and where the
criterion holds whichever length is used, so the choice between the limited
and the unconstrained length is never seen to matter. They read the report's
flags, log2(beta) to six places and a few figures by inequality (bits
between 80 and 130, block size above 50), never the summary dictionary,
never the limited or unconstrained length, never the optimal sample count
against a value, and never a non-default `paper_delta`. Every instance they analyse uses B=1 and they never
call the sigma function without an argument, so the bound could stop reaching
the sigma and the default bound could change. They never pass a zero ring
degree, and the paper modulus is only seen through rounded or bounded figures,
so a modulus two lower goes unnoticed.

Here every figure is recomputed in the test from closed forms, on instances
chosen so that each branch shows:

  * a small instance (rank 7, d=16, q=257, B=3) where the criterion holds
    ONLY because the sample cap forces the attacker off-optimum;
  * a wide instance with more columns than either optimum wants;
  * a middle instance whose column count lies between the optimum at the
    required delta and the optimum at the paper's delta, which separates the
    two sample-limit tests;
  * a one-dimensional instance whose truncated optimum fits, so the limited
    length is evaluated at a known integer sample count;
  * a non-default paper delta (2^0.55) at which the optimum fits but the
    length at its floor would cross log2(beta), so only the unconstrained
    length gives the right verdict;
  * a paper delta of 8, whose optimum is below one sample, so the floor of
    one sample is what the limited length uses;
  * a block size between 50 and 60, and an instance whose block size cannot
    be resolved at all.

Two code findings of the campaign are pinned here as well (fixed
2026-12-25). The costs used to come only from the block size at the required
delta, which ignores the sample cap, so the SAMPLE-LIMITED note's "HARDER"
reached no published figure: the report now also carries the delta, block
size and costs the attacker needs at the capped sample count. And the
paper-delta note printed its two lengths to two decimals, where on the paper
profile both read 2^50.19: it now prints four decimals and the gap.
"""

import math
import unittest

from pqct.mlwe_hardness import (
    PAPER_DELTA,
    achievable_length_log2_at,
    analyze_mlwe,
    distinguishing_beta,
    optimal_samples,
    paper_mlwe_report,
    uniform_ternary_sigma,
)
from pqct.msis_hardness import HardnessError

Q_PAPER = 562949953159681  # 2^49 - 2^18 + 2^9 + 1, written out
DELTA = 1.0045

PAPER = dict(secret_rank=31, samples_rank=60, d=64, q=Q_PAPER, bound=1)
SMALL = dict(secret_rank=7, samples_rank=7, d=16, q=257, bound=3)
WIDE = dict(secret_rank=31, samples_rank=120, d=64, q=Q_PAPER, bound=1)
MIDDLE = dict(secret_rank=31, samples_rank=61, d=64, q=Q_PAPER, bound=1)
ONE = dict(secret_rank=1, samples_rank=16, d=1, q=3, bound=1)
EDGE = dict(secret_rank=8, samples_rank=8, d=16, q=257, bound=1)
EMPTY = dict(secret_rank=256, samples_rank=256, d=256, q=12289, bound=1)

BETA_NOTE = (
    "beta = q/sigma_e is the DISTINGUISHING threshold for the dual "
    "attack, not a solution-norm bound as in M-SIS. Same Eq.(2) form, "
    "different meaning."
)
TERNARY_NOTE = (
    "Ternary secrets (B=1) may admit hybrid/combinatorial attacks that "
    "beat this generic dual-attack estimate; not modelled here."
)
MODEL_NOTE = (
    "delta -> bits is a MODEL CHOICE, as for M-SIS. No certified "
    "bit-security level is claimed."
)


def chen_nguyen_delta(k):
    return ((k / (2 * math.pi * math.e)) * (math.pi * k) ** (1 / k)) ** (1 / (2 * (k - 1)))


def blocksize_on_the_decreasing_branch(delta):
    lo, hi = 50.0, 100000.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if chen_nguyen_delta(mid) > delta:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def expected(secret_rank, samples_rank, d, q, bound, paper_delta=DELTA):
    """The whole analysis, written from the closed forms in the docstring."""
    n = secret_rank * d
    columns = samples_rank * d
    log_q = math.log2(q)
    sigma = math.sqrt(bound * (bound + 1) / 3)
    log_beta = math.log2(q / sigma)
    log_required = log_beta ** 2 / (4 * n * log_q)
    required = 2 ** log_required
    optimum = math.sqrt(n * log_q / log_required)
    log_paper = math.log2(paper_delta)
    optimum_at_paper = math.sqrt(n * log_q / log_paper)
    unconstrained = 2 * math.sqrt(n * log_q * log_paper)
    used = min(columns, max(1, math.floor(optimum_at_paper)))
    limited = used * log_paper + log_q * n / used
    operative = limited if optimum_at_paper > columns else unconstrained
    k = blocksize_on_the_decreasing_branch(required)
    costs = closed_form_costs(k)
    # The attacker held to `columns` samples needs
    # columns*log2(delta) + log2(q)*n/columns == log2(beta).
    if optimum > columns:
        log_capped = (log_beta - log_q * n / columns) / columns
        capped = 2 ** log_capped if log_capped > 0 else None
    else:
        capped = required
    k_capped = None if capped is None else blocksize_on_the_decreasing_branch(capped)
    costs_capped = {} if k_capped is None else closed_form_costs(k_capped)
    return dict(
        n=n, columns=columns, sigma=sigma, log_beta=log_beta,
        required=required, optimum=optimum, optimum_at_paper=optimum_at_paper,
        unconstrained=unconstrained, limited=limited,
        limiting=optimum > columns, holds=operative > log_beta,
        blocksize=k, costs=costs,
        capped=capped, blocksize_capped=k_capped, costs_capped=costs_capped,
    )


def closed_form_costs(k):
    return {
        "ADPS16_classical": 0.292 * k,
        "ADPS16_quantum": 0.265 * k,
        "BDGL16_classical": 0.292 * k + 16.4,
        "MATZOV22_quantum": 0.2645 * k + 16.4 + math.log2(k),
        "legacy_delta_1_0045_is_128bit": None,
    }


def expected_summary(e):
    numbers = [v for v in e["costs"].values() if v is not None]
    return {
        "n_int_secret_dimension": e["n"],
        "available_samples": e["columns"],
        "optimal_samples": round(e["optimum"], 1),
        "samples_are_limiting": e["limiting"],
        "sigma_e": round(e["sigma"], 6),
        "log2_beta": round(e["log_beta"], 3),
        "required_delta": round(e["required"], 7),
        "required_blocksize": round(e["blocksize"], 1),
        "criterion_holds_at_paper_delta": e["holds"],
        "bits_range": f"{min(numbers):.1f}-{max(numbers):.1f}",
        "costs_bits": {name: (None if v is None else round(v, 1))
                       for name, v in e["costs"].items()},
        "required_delta_sample_limited": (
            None if e["capped"] is None else round(e["capped"], 7)),
        "required_blocksize_sample_limited": (
            None if e["blocksize_capped"] is None
            else round(e["blocksize_capped"], 1)),
        "costs_bits_sample_limited": {
            name: (None if v is None else round(v, 1))
            for name, v in e["costs_capped"].items()},
    }


def sample_limited_note(e):
    head = (
        f"SAMPLE-LIMITED: the optimal dual dimension {e['optimum']:.0f} "
        f"exceeds the {e['columns']} columns the HMC exposes, so the attacker "
        "is forced off-optimum and the instance is HARDER than the "
        "unconstrained formula suggests."
    )
    if e["capped"] is None:
        return head + (
            f" At {e['columns']} samples no root-Hermite factor above 1 "
            "reaches beta, so this dual attack fails at any block size; "
            "costs_bits keeps the unconstrained, conservative figures."
        )
    return head + (
        f" At {e['columns']} samples the attack needs delta "
        f"{e['capped']:.7f} (block size {e['blocksize_capped']:.1f}) instead "
        f"of {e['required']:.7f}; "
        "costs_bits_sample_limited carries those costs, costs_bits keeps the "
        "unconstrained, conservative ones."
    )


def paper_delta_note(e):
    return (
        f"at the paper's delta the optimum wants {e['optimum_at_paper']:.0f} "
        f"samples but only {e['columns']} exist; the limited length "
        f"2^{e['limited']:.4f} is used instead of 2^{e['unconstrained']:.4f} "
        f"(exponent {e['limited'] - e['unconstrained']:+.2e})."
    )


def summary_without_notes(report):
    summary = report.summary()
    summary.pop("notes")
    return summary


class Gates(unittest.TestCase):
    def test_the_sigma_gate_and_formula(self):
        with self.assertRaisesRegex(HardnessError, "bound must be at least 1"):
            uniform_ternary_sigma(0)
        self.assertEqual(uniform_ternary_sigma(3), 2.0)
        self.assertAlmostEqual(uniform_ternary_sigma(2), math.sqrt(2.0), places=14)
        self.assertAlmostEqual(uniform_ternary_sigma(), math.sqrt(2 / 3), places=14)

    def test_the_beta_gates_and_formula(self):
        with self.assertRaisesRegex(HardnessError, "modulus must exceed 1"):
            distinguishing_beta(1, 1.0)
        with self.assertRaisesRegex(HardnessError, "error sigma must be positive"):
            distinguishing_beta(1000, 0.0)
        self.assertEqual(distinguishing_beta(1000, 4.0), 250.0)

    def test_the_length_gate_and_formula(self):
        with self.assertRaisesRegex(HardnessError, "sample count must be positive"):
            achievable_length_log2_at(10, 8.0, 0.5, 0)
        # 4 * 0.5 + 8 * 10 / 4 = 2 + 20
        self.assertEqual(achievable_length_log2_at(10, 8.0, 0.5, 4), 22.0)

    def test_the_optimum_gate_and_formula(self):
        with self.assertRaisesRegex(HardnessError, r"log2\(delta\) must be positive"):
            optimal_samples(1984, 49.0, 0.0)
        # sqrt(8 * 2 / 1)
        self.assertEqual(optimal_samples(8, 2.0, 1.0), 4.0)

    def test_the_rank_gates(self):
        with self.assertRaisesRegex(HardnessError, "ranks and degree must be positive"):
            analyze_mlwe(secret_rank=31, samples_rank=60, d=0, q=Q_PAPER)
        with self.assertRaisesRegex(HardnessError, "ranks and degree must be positive"):
            analyze_mlwe(secret_rank=0, samples_rank=60, d=64, q=Q_PAPER)
        with self.assertRaisesRegex(HardnessError, "samples_rank must be at least secret_rank"):
            analyze_mlwe(secret_rank=61, samples_rank=60, d=64, q=Q_PAPER)
        report = analyze_mlwe(secret_rank=7, samples_rank=7, d=16, q=257, bound=3)
        self.assertEqual(report.n_int, 112)


class PaperProfile(unittest.TestCase):
    def setUp(self):
        self.report = paper_mlwe_report()
        self.e = expected(**PAPER)

    def test_the_hand_written_dimensions(self):
        self.assertEqual(self.report.n_int, 1984)
        self.assertEqual(self.report.available_samples, 3840)
        self.assertEqual(PAPER_DELTA, 1.0045)

    def test_the_modulus_is_exactly_the_papers(self):
        """A modulus two lower rounds to the same summary; log2(q) is
        compared exactly (the two differ in the last bit)."""
        self.assertEqual(self.report.log2_q, math.log2(Q_PAPER))
        self.assertEqual(self.report.log2_q, math.log2(2 ** 49 - 2 ** 18 + 2 ** 9 + 1))

    def test_the_summary_is_the_closed_form_analysis(self):
        self.assertEqual(summary_without_notes(self.report), expected_summary(self.e))

    def test_min_and_max_cost_are_the_quantum_and_sieving_figures(self):
        k = self.e["blocksize"]
        self.assertAlmostEqual(self.report.min_cost_bits, 0.265 * k, places=6)
        self.assertAlmostEqual(self.report.max_cost_bits, 0.292 * k + 16.4, places=6)

    def test_the_notes_in_full(self):
        e = self.e
        self.assertEqual(
            list(self.report.notes),
            [
                sample_limited_note(e),
                paper_delta_note(e),
                BETA_NOTE,
                TERNARY_NOTE,
                MODEL_NOTE,
            ],
        )
        self.assertEqual(self.report.summary()["notes"], list(self.report.notes))

    def test_the_paper_delta_note_tells_its_two_lengths_apart(self):
        """Finding, fixed 2026-12-25: the note printed both lengths as
        2^50.19. Read back from the note text, they must differ."""
        import re
        note = next(n for n in self.report.notes
                    if n.startswith("at the paper's delta"))
        printed = re.findall(r"2\^([0-9]+\.[0-9]+)", note)
        self.assertEqual(len(printed), 2)
        self.assertNotEqual(printed[0], printed[1])
        self.assertEqual(printed, [f"{self.e['limited']:.4f}",
                                   f"{self.e['unconstrained']:.4f}"])
        self.assertGreater(self.e["limited"], self.e["unconstrained"])

    def test_the_sample_limited_costs_are_published(self):
        """Finding, fixed 2026-12-25: the HARDER of the SAMPLE-LIMITED note
        now reaches a published figure. At the 3840 columns the attacker
        needs a smaller delta, so a larger block size and every cost higher."""
        e = self.e
        r = self.report
        log_capped = (e["log_beta"] - math.log2(Q_PAPER) * 1984 / 3840) / 3840
        self.assertAlmostEqual(r.required_delta_sample_limited, 2 ** log_capped,
                               places=14)
        self.assertLess(r.required_delta_sample_limited, r.required_delta)
        self.assertAlmostEqual(r.required_blocksize_sample_limited,
                               e["blocksize_capped"], places=6)
        self.assertGreater(r.required_blocksize_sample_limited,
                           r.required_blocksize)
        self.assertEqual(set(r.costs_bits_sample_limited), set(r.costs_bits))
        for name, value in r.costs_bits.items():
            capped = r.costs_bits_sample_limited[name]
            if value is None:
                self.assertIsNone(capped)
                continue
            self.assertAlmostEqual(capped, e["costs_capped"][name], places=6)
            self.assertGreater(capped, value)
        # costs_bits stays the unconstrained, conservative figure
        for name, value in r.costs_bits.items():
            if value is not None:
                self.assertAlmostEqual(value, e["costs"][name], places=6)


class CriterionHoldsOnlyThroughTheSampleCap(unittest.TestCase):
    """Rank 7 over d=16, q=257, B=3: the unconstrained length is below
    log2(beta), the length at the 112 available columns is above it."""

    def setUp(self):
        self.report = analyze_mlwe(**SMALL)
        self.e = expected(**SMALL)

    def test_the_two_lengths_straddle_the_threshold(self):
        log_q = math.log2(257)
        log_paper = math.log2(DELTA)
        unconstrained = 2 * math.sqrt(112 * log_q * log_paper)
        limited = 112 * log_paper + log_q
        log_beta = math.log2(257 / 2)
        self.assertLess(unconstrained, log_beta)
        self.assertGreater(limited, log_beta)
        self.assertAlmostEqual(self.report.achievable_log2_at_paper_delta, unconstrained, places=12)
        self.assertAlmostEqual(self.report.achievable_log2_limited, limited, places=12)
        self.assertAlmostEqual(self.report.log2_beta, log_beta, places=12)
        self.assertEqual(self.report.sigma_e, 2.0)
        self.assertIs(self.report.criterion_holds_at_paper_delta, True)
        self.assertIs(self.report.samples_are_limiting, True)

    def test_the_summary_is_the_closed_form_analysis(self):
        self.assertGreater(self.e["blocksize"], 60)
        self.assertEqual(summary_without_notes(self.report), expected_summary(self.e))

    def test_the_notes_in_full(self):
        """Here the two lengths differ at four decimals, so a swap of them in
        the note shows. At 112 samples q^(n/m) = 257 already exceeds beta, so
        no delta reaches beta and the note says the attack fails."""
        e = self.e
        self.assertNotEqual(f"{e['limited']:.4f}", f"{e['unconstrained']:.4f}")
        self.assertIsNone(e["capped"])
        self.assertEqual(
            list(self.report.notes),
            [
                sample_limited_note(e),
                paper_delta_note(e),
                BETA_NOTE,
                TERNARY_NOTE,
                MODEL_NOTE,
            ],
        )

    def test_no_delta_reaches_beta_at_the_capped_samples(self):
        r = self.report
        self.assertIsNone(r.required_delta_sample_limited)
        self.assertTrue(math.isnan(r.required_blocksize_sample_limited))
        self.assertEqual(r.costs_bits_sample_limited, {})
        self.assertNotEqual(r.costs_bits, {})

    def test_a_non_default_paper_delta_is_used(self):
        report = analyze_mlwe(**SMALL, paper_delta=1.01)
        log_q = math.log2(257)
        log_paper = math.log2(1.01)
        self.assertAlmostEqual(
            report.achievable_log2_at_paper_delta,
            2 * math.sqrt(112 * log_q * log_paper), places=12,
        )
        self.assertAlmostEqual(
            report.achievable_log2_limited, 112 * log_paper + log_q, places=12
        )


class WideInstance(unittest.TestCase):
    """7680 columns: more than either optimum wants."""

    def setUp(self):
        self.report = analyze_mlwe(**WIDE)
        self.e = expected(**WIDE)

    def test_not_limited_but_the_criterion_holds(self):
        self.assertIs(self.e["limiting"], False)
        self.assertIs(self.e["holds"], True)
        self.assertEqual(summary_without_notes(self.report), expected_summary(self.e))

    def test_unlimited_means_the_sample_limited_figures_are_the_same(self):
        r = self.report
        self.assertEqual(r.required_delta_sample_limited, r.required_delta)
        self.assertEqual(r.required_blocksize_sample_limited, r.required_blocksize)
        self.assertEqual(r.costs_bits_sample_limited, r.costs_bits)

    def test_only_the_three_standing_notes(self):
        self.assertEqual(list(self.report.notes), [BETA_NOTE, TERNARY_NOTE, MODEL_NOTE])


class MiddleInstance(unittest.TestCase):
    """3904 columns: below the ~3944 the required delta wants, above the
    ~3874 the paper's delta wants."""

    def setUp(self):
        self.report = analyze_mlwe(**MIDDLE)
        self.e = expected(**MIDDLE)

    def test_the_column_count_lies_between_the_two_optima(self):
        self.assertGreater(self.e["optimum"], 3904)
        self.assertLess(self.e["optimum_at_paper"], 3904)
        self.assertIs(self.report.samples_are_limiting, True)
        self.assertEqual(summary_without_notes(self.report), expected_summary(self.e))

    def test_only_the_sample_limited_note_appears(self):
        self.assertEqual(
            list(self.report.notes),
            [
                sample_limited_note(self.e),
                BETA_NOTE,
                TERNARY_NOTE,
                MODEL_NOTE,
            ],
        )


class TruncatedOptimumFits(unittest.TestCase):
    """n=1, q=3: the paper-delta optimum is ~15.6 and 16 columns exist, so
    the limited length is taken at exactly 15 samples."""

    def test_the_limited_length_is_at_fifteen_samples(self):
        report = analyze_mlwe(**ONE)
        log_paper = math.log2(DELTA)
        self.assertEqual(math.floor(math.sqrt(math.log2(3) / log_paper)), 15)
        self.assertAlmostEqual(
            report.achievable_log2_limited,
            15 * log_paper + math.log2(3) / 15, places=12,
        )
        self.assertAlmostEqual(
            report.achievable_log2_at_paper_delta,
            2 * math.sqrt(math.log2(3) * log_paper), places=12,
        )
        self.assertIs(report.criterion_holds_at_paper_delta, False)

    def test_a_tiny_block_size_is_flagged(self):
        # The block size itself is not pinned: the bisection it comes from
        # assumes delta(k) decreasing, which fails below k ~ 50.
        report = analyze_mlwe(**ONE)
        self.assertLess(report.required_blocksize, 50)
        flagged = [
            note for note in report.notes
            if note.endswith(" < 50: outside BKZ's asymptotic regime, core-SVP "
                             "costs are not meaningful")
        ]
        self.assertEqual(flagged, [f"block size {report.required_blocksize:.0f} < 50: "
                                   "outside BKZ's asymptotic regime, core-SVP "
                                   "costs are not meaningful"])


class OptimumFitsButIsTruncated(unittest.TestCase):
    """n=1, q=3, two columns, paper_delta = 2^0.55. The paper-delta optimum
    (~1.70) fits the two columns, so the criterion must use the unconstrained
    length, which lies BELOW log2(beta); the length at the truncated optimum
    (one sample) lies above it."""

    def test_the_unconstrained_length_decides(self):
        log_q = math.log2(3)
        log_paper = 0.55
        log_beta = math.log2(3 / math.sqrt(2 / 3))
        unconstrained = 2 * math.sqrt(log_q * log_paper)
        at_one_sample = log_paper + log_q
        self.assertLess(math.sqrt(log_q / log_paper), 2)
        self.assertLess(unconstrained, log_beta)
        self.assertGreater(at_one_sample, log_beta)
        report = analyze_mlwe(secret_rank=1, samples_rank=2, d=1, q=3, bound=1,
                              paper_delta=2 ** 0.55)
        self.assertAlmostEqual(report.achievable_log2_at_paper_delta, unconstrained, places=12)
        self.assertAlmostEqual(report.achievable_log2_limited, at_one_sample, places=12)
        self.assertIs(report.criterion_holds_at_paper_delta, False)


class OptimumBelowOneSample(unittest.TestCase):
    """paper_delta = 8 over n=1, q=2: the paper-delta optimum is sqrt(1/3),
    so the limited length is taken at the floor of one sample."""

    def test_the_limited_length_is_at_one_sample(self):
        self.assertLess(math.sqrt(1 / 3), 1)
        report = analyze_mlwe(secret_rank=1, samples_rank=1, d=1, q=2, bound=1,
                              paper_delta=8.0)
        # 1 * log2(8) + log2(2) * 1 / 1
        self.assertEqual(report.achievable_log2_limited, 4.0)
        self.assertAlmostEqual(report.achievable_log2_at_paper_delta, 2 * math.sqrt(3), places=12)
        self.assertIs(report.criterion_holds_at_paper_delta, True)


class CappedBlockSizeUnresolved(unittest.TestCase):
    """Rank 8 over d=1024, q=257: the required delta resolves, but at the
    8192 capped samples the attacker needs delta 2^(log2(1/sigma)/8192),
    which no block size below 100000 reaches."""

    def test_the_capped_delta_is_published_without_costs(self):
        report = analyze_mlwe(secret_rank=8, samples_rank=8, d=1024, q=257, bound=1)
        log_capped = math.log2(1 / math.sqrt(2 / 3)) / 8192
        self.assertIs(report.samples_are_limiting, True)
        self.assertNotEqual(report.costs_bits, {})
        self.assertAlmostEqual(report.required_delta_sample_limited,
                               2 ** log_capped, places=14)
        self.assertTrue(math.isnan(report.required_blocksize_sample_limited))
        self.assertEqual(report.costs_bits_sample_limited, {})
        self.assertEqual(
            report.notes[0].split("suggests.", 1)[1],
            f" At 8192 samples the attack needs delta {2 ** log_capped:.7f}, "
            f"whose block size is unresolved (delta={2 ** log_capped} "
            "unreachable below block size 100000); costs_bits keeps the "
            "unconstrained, conservative figures.",
        )
        summary = report.summary()
        self.assertEqual(summary["required_delta_sample_limited"],
                         round(2 ** log_capped, 7))
        self.assertIsNone(summary["required_blocksize_sample_limited"])


class SampleLimitedRootHermite(unittest.TestCase):
    def test_the_gate_and_the_closed_form(self):
        from pqct.mlwe_hardness import sample_limited_root_hermite
        with self.assertRaisesRegex(HardnessError, "sample count must be positive"):
            sample_limited_root_hermite(10.0, 4, 2.0, 0)
        # (10 - 2*4/4) / 4 = 2
        self.assertEqual(sample_limited_root_hermite(10.0, 4, 2.0, 4), 4.0)
        # (2 - 2*4/4) / 4 = 0: nothing above 1 reaches beta
        self.assertIsNone(sample_limited_root_hermite(2.0, 4, 2.0, 4))


class BlockSizeJustAboveFifty(unittest.TestCase):
    def test_no_regime_note_and_the_costs_follow_the_block_size(self):
        report = analyze_mlwe(**EDGE)
        e = expected(**EDGE)
        self.assertTrue(50 < e["blocksize"] < 60)
        self.assertFalse(any("< 50" in note for note in report.notes))
        self.assertEqual(summary_without_notes(report), expected_summary(e))


class UnresolvedBlockSize(unittest.TestCase):
    def test_an_unresolved_report_has_no_costs_and_says_why(self):
        report = analyze_mlwe(**EMPTY)
        self.assertEqual(report.costs_bits, {})
        self.assertTrue(math.isnan(report.required_blocksize))
        self.assertTrue(math.isnan(report.min_cost_bits))
        self.assertTrue(math.isnan(report.max_cost_bits))
        summary = report.summary()
        self.assertEqual(summary["bits_range"], "n/a")
        self.assertEqual(summary["costs_bits"], {})
        self.assertEqual(report.costs_bits_sample_limited, {})
        self.assertEqual(summary["costs_bits_sample_limited"], {})
        self.assertIsNone(summary["required_blocksize_sample_limited"])
        self.assertTrue(
            any(note.startswith("block size unresolved: delta=")
                for note in report.notes)
        )


if __name__ == "__main__":
    unittest.main()
