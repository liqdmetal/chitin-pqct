"""Tests that close the survivors of the `pqct/cancellation_bound.py` campaign.

The tests that name the module read the refuted heuristic only through one
inequality (measured over heuristic below 0.10 at n = 4, q = 12289), so the
account count, the root-determinant exponent and the pi in the prefactor can
move unseen; `summary` is never read, so its dimension line, its default
budget, its budget flag and its margin clamp are free, and `paper_bound` is
only asked whether it is refuted, so its modulus and its accounts argument
are free. The brute force is checked by its shortest norm on sparse
challenges and by "the witness is nonzero", never by which witness it
returns, so a search that never tries the coefficient +radius, lets a later
tie replace the witness, ignores the d block or measures the zeta*d block on
uncentred residues still passes; the centring boundary at q//2 and the
default radius are never reached. The size limit is only met far above it,
never just under or just over three million. The degeneracy check is only fed
non-degenerate elements, so the annihilator list, its truncation and the set
of monomials tried are never seen. Of `assessment` they read the corrected
peak, the blocked flag at budgets 1 and 8 and a few phrases of prose, never at
a non-default account count or a budget below 1, and never the numbers inside
the refuted heuristic, so neither argument need reach it.

Here every figure is compared with a closed form written in this file or with
a second implementation of the brute force (integer negacyclic product,
centred reduction, lexicographically first witness of least norm), at
arguments chosen so that each term shows: three accounts, a budget of one
half, a budget equal to the heuristic, a dense zeta at q = 17 whose
lexicographically first minimal witness uses the coefficient +radius, the zero
element, which at odd q is the only element the degeneracy check can flag, and
the zero divisor 3 at q = 9, which its monomial screen must not flag (its
exact zero-divisor test must). The size limit is tested on
both sides of three million with `itertools.product` replaced by an empty
iterator, so no large search actually runs.
"""

import itertools
import math
import unittest
from unittest import mock

from pqct import cancellation_bound as CB
from pqct.cancellation_bound import (
    BoundError,
    LatticeBound,
    assessment,
    degenerate_challenge_check,
    exhaustive_shortest,
    paper_bound,
)
from pqct.ring_commitment import RingElement, ToyParameters

PAPER_Q = 562949953159681          # 2^49 - 2^18 + 2^9 + 1, written out
TWO_PI_E = 2.0 * math.pi * math.e


def heuristic(n, q, accounts):
    """sqrt(S*n / (2 pi e)) * q^(1/S), the closed form for det = q^n."""
    return math.sqrt(accounts * n / TWO_PI_E) * q ** (1.0 / accounts)


def expected_summary(n, q, accounts, budget):
    gh = heuristic(n, q, accounts)
    return {
        "ring_degree": n,
        "modulus": q,
        "accounts": accounts,
        "lattice_dimension": accounts * n,
        "log2_determinant": round(n * math.log2(q), 1),
        "shortest_cancellation_estimate": round(gh, 2),
        "log2_shortest": round(math.log2(gh), 2),
        "norm_budget": budget,
        "budget_exceeded": gh > budget,
        "margin_bits": round(math.log2(gh) - math.log2(max(budget, 1)), 2),
    }


def negacyclic(a, b, n):
    """Integer product in Z[x]/(x^n + 1), no reduction."""
    out = [0] * n
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < n:
                out[i + j] += x * y
            else:
                out[i + j - n] -= x * y
    return out


def centre(v, q):
    """Representative of v mod odd q in [-(q-1)/2, (q-1)/2]."""
    h = q // 2
    return ((v + h) % q) - h


def brute(zeta, n, q, radius):
    """(least norm, lexicographically first witness) by a second route."""
    norms = {}
    for d in itertools.product(range(-radius, radius + 1), repeat=n):
        if any(d):
            forced = [centre(v, q) for v in negacyclic(zeta, d, n)]
            norms[d] = max(max(map(abs, d)), max(map(abs, forced)))
    best = min(norms.values())
    return best, min(d for d, v in norms.items() if v == best)


class LatticeBoundFormula(unittest.TestCase):
    def test_three_accounts_match_the_closed_form(self):
        b = LatticeBound(ring_degree=4, modulus=12289, accounts=3)
        self.assertEqual(b.dimension, 12)
        self.assertAlmostEqual(b.log2_determinant, 4 * math.log2(12289), places=9)
        self.assertAlmostEqual(b.gaussian_heuristic, heuristic(4, 12289, 3), places=9)
        self.assertAlmostEqual(b.log2_gaussian_heuristic,
                               math.log2(heuristic(4, 12289, 3)), places=9)

    def test_two_accounts_match_the_closed_form(self):
        b = LatticeBound(ring_degree=8, modulus=97, accounts=2)
        # sqrt(16 / (2 pi e)) * sqrt(97)
        self.assertAlmostEqual(b.gaussian_heuristic,
                               math.sqrt(16 / TWO_PI_E) * math.sqrt(97), places=9)

    def test_refuted_by_default(self):
        self.assertIs(LatticeBound(4, 97, 2).refuted, True)

    def test_exceeds_budget_is_strict(self):
        b = LatticeBound(4, 12289, 3)
        gh = heuristic(4, 12289, 3)
        self.assertFalse(b.exceeds_budget(b.gaussian_heuristic))
        self.assertTrue(b.exceeds_budget(gh * 0.999))
        self.assertFalse(b.exceeds_budget(gh * 1.001))

    def test_summary_whole_at_three_accounts_and_budget_four(self):
        b = LatticeBound(4, 12289, 3)
        self.assertEqual(b.summary(4.0), expected_summary(4, 12289, 3, 4.0))

    def test_summary_budget_above_heuristic(self):
        b = LatticeBound(4, 97, 2)
        s = b.summary(50.0)
        self.assertEqual(s, expected_summary(4, 97, 2, 50.0))
        self.assertFalse(s["budget_exceeded"])

    def test_summary_budget_below_one_is_clamped(self):
        b = LatticeBound(4, 12289, 3)
        self.assertEqual(b.summary(0.5), expected_summary(4, 12289, 3, 0.5))

    def test_summary_default_budget_is_one(self):
        b = LatticeBound(4, 12289, 3)
        self.assertEqual(b.summary(), expected_summary(4, 12289, 3, 1.0))


class PaperBound(unittest.TestCase):
    def test_paper_profile_written_out(self):
        b = paper_bound()
        self.assertEqual((b.ring_degree, b.modulus, b.accounts), (64, PAPER_Q, 2))

    def test_paper_profile_passes_accounts(self):
        b = paper_bound(3)
        self.assertEqual((b.ring_degree, b.modulus, b.accounts), (64, PAPER_Q, 3))


class Helpers(unittest.TestCase):
    def test_negacyclic_product_on_dense_elements(self):
        q = 97
        a = (1, 5, 96, 1, 0, 2, 1, 40)
        b = (1, 1, 3, 0, 95, 1, 7, 1)
        want = tuple(v % q for v in negacyclic(a, b, 8))
        self.assertEqual(CB._negacyclic_multiply(a, b, 8, q), want)

    def test_negacyclic_wraps_with_a_minus_sign(self):
        # x^3 * x = x^4 = -1 in Z_17[x]/(x^4 + 1)
        self.assertEqual(CB._negacyclic_multiply((0, 0, 0, 1), (0, 1, 0, 0), 4, 17),
                         (16, 0, 0, 0))

    def test_centered_boundary(self):
        self.assertEqual(CB._centered((0, 1, 48, 49, 96), 97), (0, 1, 48, -48, -1))


class BruteForce(unittest.TestCase):
    def test_dense_zeta_first_witness_uses_the_top_coefficient(self):
        # Least norm 3; of the minimal witnesses the lexicographically first
        # is (-2, -1, 2, -1), which uses +2, so a search without +radius
        # returns a different first witness.
        zeta = (0, 16, 7, 14)
        got = exhaustive_shortest(zeta, 4, 17, search_radius=2)
        self.assertEqual(got["searched_radius"], 2)
        self.assertEqual(got["shortest_found"], 3)
        self.assertEqual(got["witness_d"], (-2, -1, 2, -1))

    def test_matches_second_implementation(self):
        cases = [((3, 1, 0, 5), 4, 17, 1), ((1, 2, 3), 3, 41, 2),
                 ((95, 0, 2, 1), 4, 97, 2), ((0, 0, 0, 0), 4, 97, 1),
                 ((1, 0, 0, 0), 4, 97, 1), ((10, 7), 2, 41, 3)]
        for zeta, n, q, r in cases:
            with self.subTest(zeta=zeta, q=q, r=r):
                best, witness = brute(zeta, n, q, r)
                got = exhaustive_shortest(zeta, n, q, search_radius=r)
                self.assertEqual((got["shortest_found"], got["witness_d"]),
                                 (best, witness))

    def test_zero_zeta_gives_norm_one_first_witness(self):
        got = exhaustive_shortest((0, 0, 0, 0), 4, 97, search_radius=1)
        self.assertEqual((got["shortest_found"], got["witness_d"]),
                         (1, (-1, -1, -1, -1)))

    def test_default_radius_is_one(self):
        got = exhaustive_shortest((3, 1, 0, 5), 4, 17)
        self.assertEqual(got["searched_radius"], 1)
        self.assertEqual((got["shortest_found"], got["witness_d"]),
                         brute((3, 1, 0, 5), 4, 17, 1))


class BruteForceGates(unittest.TestCase):
    def test_zero_degree_refused_by_message(self):
        with self.assertRaisesRegex(BoundError, r"need n > 0 and q > 1"):
            exhaustive_shortest((1,), 0, 97)

    def test_unit_modulus_refused_by_message(self):
        with self.assertRaisesRegex(BoundError, r"need n > 0 and q > 1"):
            exhaustive_shortest((1,), 1, 1)

    def test_smallest_legal_arguments_accepted(self):
        got = exhaustive_shortest((1,), 1, 2, search_radius=1)
        self.assertEqual(got["shortest_found"], 1)

    def test_zero_radius_refused_by_message(self):
        with self.assertRaisesRegex(BoundError, r"search_radius must be at least 1"):
            exhaustive_shortest((1, 0), 2, 97, search_radius=0)

    def test_just_over_the_limit_refused_with_its_size(self):
        # 3^14 = 4782969 > 3000000
        with mock.patch.object(CB.itertools, "product", lambda *a, **k: iter(())):
            with self.assertRaisesRegex(BoundError,
                                        r"^search space 4782969 too large; "
                                        r"lower n or search_radius$"):
                exhaustive_shortest((1,) + (0,) * 13, 14, 97, search_radius=1)

    def test_just_under_the_limit_accepted(self):
        # 3^13 = 1594323 and 5^9 = 1953125 are both under 3000000
        with mock.patch.object(CB.itertools, "product", lambda *a, **k: iter(())):
            for n, r in ((13, 1), (9, 2)):
                got = exhaustive_shortest((1,) + (0,) * (n - 1), n, 97,
                                          search_radius=r)
                self.assertIsNone(got["shortest_found"])


class Degeneracy(unittest.TestCase):
    P = ToyParameters(n=4, q=97, k=1)

    def test_zero_divisor_without_monomial_annihilator_not_flagged(self):
        # q = 9 = 1 mod 8: 3 is a zero divisor (3 * 3 = 9 = 0), but every
        # monomial c x^i with c in {1, -1, 2, -2} is a unit mod 9.
        params = ToyParameters(n=4, q=9, k=1)
        report = degenerate_challenge_check(
            RingElement.from_coeffs((3, 0, 0, 0), params))
        self.assertEqual((report["zero_divisor_found"], report["annihilators"]),
                         (False, []))
        # The exact test, unlike the monomial screen, does see it.
        self.assertIs(report["is_zero_divisor"], True)

    def test_zero_element_is_flagged(self):
        report = degenerate_challenge_check(RingElement.zero(self.P))
        self.assertTrue(report["zero_divisor_found"])
        self.assertEqual(report["annihilators"], [(0, 1), (0, -1), (0, 2), (0, -2)])
        self.assertTrue(report["verdict"].startswith("DEGENERATE: zeta annihilates"))

    def test_monomial_with_zero_coefficients_not_flagged(self):
        zeta = RingElement.from_coeffs((1, 0, 0, 0), self.P)
        report = degenerate_challenge_check(zeta)
        self.assertEqual(report["annihilators"], [])
        self.assertFalse(report["zero_divisor_found"])
        self.assertTrue(report["verdict"].startswith("non-degenerate against unit"))

    def test_sparse_element_not_flagged(self):
        zeta = RingElement.from_coeffs((95, 0, 0, 95), self.P)
        report = degenerate_challenge_check(zeta)
        self.assertEqual((report["zero_divisor_found"], report["annihilators"]),
                         (False, []))


class Assessment(unittest.TestCase):
    def test_corrected_margin_whole_at_half_budget(self):
        m = assessment(norm_budget=0.5)["corrected_margin"]
        self.assertEqual(m, {
            "shortest_cancellation": 8,
            "basis": "challenge peak coefficient p, measured not derived",
            "norm_budget": 0.5,
            "blocked": True,
            "margin_factor": 16.0,
        })

    def test_corrected_margin_at_budget_equal_to_peak(self):
        m = assessment(norm_budget=8.0)["corrected_margin"]
        self.assertEqual((m["norm_budget"], m["blocked"], m["margin_factor"]),
                         (8.0, False, 1.0))

    def test_corrected_margin_at_budget_three(self):
        m = assessment(norm_budget=3.0)["corrected_margin"]
        self.assertEqual((m["norm_budget"], m["blocked"], m["margin_factor"]),
                         (3.0, True, 2.67))

    def test_refuted_heuristic_passes_budget_and_accounts(self):
        report = assessment(norm_budget=4.0, accounts=3)
        self.assertEqual(report["refuted_heuristic"],
                         expected_summary(64, PAPER_Q, 3, 4.0))
        self.assertIn("ratio p/budget = 8/4.0, not", report["consequence"])

    def test_defaults(self):
        report = assessment()
        self.assertEqual(report["refuted_heuristic"],
                         expected_summary(64, PAPER_Q, 2, 1.0))
        self.assertEqual(report["corrected_margin"]["norm_budget"], 1.0)
        self.assertEqual(report["corrected_margin"]["margin_factor"], 8.0)
        log2_gh = round(math.log2(heuristic(64, PAPER_Q, 2)), 2)
        self.assertTrue(report["refutation"].startswith(
            "The q-ary Gaussian heuristic predicts 2^%.1f but" % log2_gh))


if __name__ == "__main__":
    unittest.main()
