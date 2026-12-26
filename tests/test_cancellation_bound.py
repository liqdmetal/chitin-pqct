"""Tests pinning the REFUTATION of the sqrt(q) cancellation bound.

These exist to stop the refuted argument being resurrected. The sqrt(q)
bound is attractive and wrong, and the only thing that showed it was wrong
was brute force, so the brute force is what gets pinned.
"""

from __future__ import annotations

import unittest

from pqct.cancellation_bound import (
    BoundError,
    LatticeBound,
    assessment,
    degenerate_challenge_check,
    exhaustive_shortest,
    paper_bound,
)
from pqct.challenge import sample_sparse_challenge
from pqct.hmc import bounded_ring_element
from pqct.ring_challenge import challenge_ring_element
from pqct.ring_commitment import ToyParameters


def sparse_zeta(n: int, q: int, peak: int, seed: bytes = b"bf"):
    params = ToyParameters(n=n, q=q, k=2)
    weight = max(1, min(4, n // 2))
    return challenge_ring_element(
        sample_sparse_challenge(seed, params, weight, peak)
    )


class RefutationTests(unittest.TestCase):
    """The measured behaviour that kills the determinant argument."""

    def test_shortest_cancellation_is_flat_in_modulus(self):
        """THE finding: the minimum does not grow with q, while the
        heuristic grows as sqrt(q). Flat across a 127x range."""
        results = []
        for q in (97, 257, 769, 3329, 12289):
            zeta = sparse_zeta(4, q, 2)
            found = exhaustive_shortest(
                tuple(zeta.coeffs), 4, q, search_radius=3
            )
            results.append(found["shortest_found"])
        self.assertEqual(len(set(results)), 1, f"expected flat, got {results}")
        self.assertEqual(results[0], 2)

    def test_heuristic_overestimates_by_orders_of_magnitude(self):
        """Ratio degrades as q grows -- 0.03 at q = 12289, n = 4."""
        q = 12289
        zeta = sparse_zeta(4, q, 2)
        heuristic = LatticeBound(
            ring_degree=4, modulus=q, accounts=2
        ).gaussian_heuristic
        measured = exhaustive_shortest(
            tuple(zeta.coeffs), 4, q, search_radius=3
        )["shortest_found"]
        self.assertLess(measured / heuristic, 0.10)

    def test_shortest_equals_challenge_peak(self):
        """The corrected margin: the minimum tracks p, not q."""
        for peak in (2, 4):
            zeta = sparse_zeta(4, 12289, peak)
            measured = exhaustive_shortest(
                tuple(zeta.coeffs), 4, 12289, search_radius=max(3, peak)
            )["shortest_found"]
            self.assertEqual(measured, peak)

    def test_lattice_bound_is_marked_refuted(self):
        """No caller may mistake the dead hypothesis for a live bound."""
        self.assertTrue(paper_bound().refuted)
        self.assertTrue(LatticeBound(64, 12289, 2).refuted)


class BruteForceGuardTests(unittest.TestCase):
    def test_rejects_infeasible_search_space(self):
        with self.assertRaises(BoundError):
            exhaustive_shortest((1, 0, 0, 0), 32, 97, search_radius=3)

    def test_rejects_bad_parameters(self):
        with self.assertRaises(BoundError):
            exhaustive_shortest((1, 0), 0, 97)
        with self.assertRaises(BoundError):
            exhaustive_shortest((1, 0), 2, 1)
        with self.assertRaises(BoundError):
            exhaustive_shortest((1, 0, 0, 0), 4, 97, search_radius=0)

    def test_witness_is_nonzero(self):
        zeta = sparse_zeta(4, 97, 2)
        found = exhaustive_shortest(tuple(zeta.coeffs), 4, 97,
                                    search_radius=2)
        self.assertTrue(any(v != 0 for v in found["witness_d"]))


class DegeneracyTests(unittest.TestCase):
    def test_sparse_challenges_are_not_zero_divisors(self):
        for q in (97, 12289):
            report = degenerate_challenge_check(sparse_zeta(8, q, 2))
            self.assertFalse(report["zero_divisor_found"])
            self.assertIn("non-degenerate", report["verdict"])

    def test_detects_an_actual_annihilator(self):
        """x^4 + 1 splits mod 17 (2^4 = 16 = -1), so x - 2 is a zero divisor:
        (x - 2)(x^3 + 2x^2 + 4x + 8) = x^4 - 16 = x^4 + 1 = 0. Every monomial
        c*x^i with c in {1, -1, 2, -2} is a unit at odd q, so the monomial
        screen cannot see it; the exact test must."""
        params = ToyParameters(n=4, q=17, k=2)
        zeta = bounded_ring_element((-2, 1, 0, 0), params)
        partner = bounded_ring_element((8, 4, 2, 1), params)
        self.assertTrue(all(c == 0 for c in zeta.mul(partner).coeffs))
        report = degenerate_challenge_check(zeta)
        self.assertTrue(report["is_zero_divisor"])
        self.assertFalse(report["zero_divisor_found"])
        self.assertEqual(report["annihilators"], [])

    def test_unit_is_not_a_zero_divisor(self):
        """(1 + x^2)(1 - x^2) = 1 - x^4 = 2, a unit mod 97: no annihilator."""
        params = ToyParameters(n=4, q=97, k=2)
        candidate = bounded_ring_element((1, 0, 1, 0), params)
        report = degenerate_challenge_check(candidate)
        self.assertFalse(report["zero_divisor_found"])
        self.assertFalse(report["is_zero_divisor"])

    def test_composite_modulus_zero_divisor_is_seen(self):
        """3 is a zero divisor mod 9 (3 * 3 = 0) with no monomial annihilator."""
        params = ToyParameters(n=4, q=9, k=1)
        report = degenerate_challenge_check(
            bounded_ring_element((3, 0, 0, 0), params))
        self.assertTrue(report["is_zero_divisor"])
        self.assertFalse(report["zero_divisor_found"])

    def test_zero_element_is_a_zero_divisor(self):
        params = ToyParameters(n=4, q=97, k=1)
        report = degenerate_challenge_check(
            bounded_ring_element((0, 0, 0, 0), params))
        self.assertTrue(report["is_zero_divisor"])
        self.assertTrue(report["zero_divisor_found"])

    def test_exact_test_agrees_with_brute_force_at_tiny_size(self):
        """At n = 2, q = 5 every zeta is checked against an exhaustive search
        for a nonzero d with zeta*d = 0 (x^2 + 1 = (x - 2)(x + 2) mod 5)."""
        import itertools
        params = ToyParameters(n=2, q=5, k=1)
        seen = set()
        for zeta in itertools.product(range(5), repeat=2):
            element = bounded_ring_element(zeta, params)
            brute = any(
                all(c == 0 for c in element.mul(
                    bounded_ring_element(d, params)).coeffs)
                for d in itertools.product(range(5), repeat=2) if any(d)
            )
            report = degenerate_challenge_check(element)
            self.assertEqual(report["is_zero_divisor"], brute, zeta)
            seen.add(brute)
        self.assertEqual(seen, {True, False})

    def test_docstrings_state_the_monomial_limit(self):
        """At odd q the monomial screen can flag only zeta = 0; the docs must
        say so rather than claim an explicit zero-divisor search."""
        import pqct.cancellation_bound as module
        self.assertIn("can flag only zeta = 0", " ".join(module.__doc__.split()))
        self.assertIn("can flag only zeta = 0",
                      " ".join(degenerate_challenge_check.__doc__.split()))


class DocumentedClaimTests(unittest.TestCase):
    """Claims in the module text that a reader would otherwise trust."""

    def test_heuristic_shrinks_as_accounts_grow(self):
        """q^(1/S) dominates, so more accounts give a SMALLER estimate."""
        estimates = [paper_bound(s).gaussian_heuristic for s in (2, 3, 4)]
        self.assertGreater(estimates[0], estimates[1])
        self.assertGreater(estimates[1], estimates[2])
        import pqct.cancellation_bound as module
        text = " ".join(module.__doc__.split())
        self.assertNotIn("only improves", text)
        self.assertIn("shrinks as S grows", text)

    def test_refuted_cannot_be_overridden(self):
        import dataclasses
        with self.assertRaises(TypeError):
            LatticeBound(64, 12289, 2, refuted=False)
        with self.assertRaises(TypeError):
            LatticeBound(64, 12289, 2, False)
        with self.assertRaises(ValueError):
            dataclasses.replace(paper_bound(), refuted=False)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            paper_bound().refuted = False
        self.assertIs(LatticeBound(64, 12289, 2).refuted, True)

    def test_brute_force_note_calls_its_result_the_box_minimum(self):
        note = exhaustive_shortest((3, 1, 0, 5), 4, 17)["note"]
        self.assertIn("exact minimum", note)
        self.assertIn("upper bound on the true minimum", note)
        self.assertNotIn("upper bound on the minimum over this box", note)

    def test_every_import_is_used(self):
        import ast
        import pathlib
        import pqct.cancellation_bound as module
        tree = ast.parse(pathlib.Path(module.__file__).read_text("utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if getattr(node, "module", None) == "__future__":
                    continue
                for alias in node.names:
                    imported.add((alias.asname or alias.name).split(".")[0])
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertEqual(sorted(imported - used), [])


class HonestyTests(unittest.TestCase):
    def test_assessment_reports_the_refutation_not_the_bound(self):
        report = assessment(norm_budget=1.0)
        self.assertIn("refutation", report)
        self.assertIn("does not apply", report["refutation"])
        self.assertIn("NOT RESOLVED", report["status"])

    def test_assessment_states_the_corrected_margin(self):
        report = assessment(norm_budget=1.0)
        margin = report["corrected_margin"]
        self.assertEqual(margin["shortest_cancellation"], 8)
        self.assertTrue(margin["blocked"])
        self.assertIn("measured not derived", margin["basis"])

    def test_loose_budget_loses_the_aggregate_check(self):
        report = assessment(norm_budget=8.0)
        self.assertFalse(report["corrected_margin"]["blocked"])

    def test_residual_gaps_name_the_unmeasured_regime(self):
        gaps = assessment()["residual_gaps"]
        self.assertIn("n = 64 is unmeasured", gaps)
        self.assertIn("LLL/BKZ", gaps)

    def test_status_warns_against_banking_the_saving(self):
        self.assertIn("should not be banked", assessment()["status"])


if __name__ == "__main__":
    unittest.main()
