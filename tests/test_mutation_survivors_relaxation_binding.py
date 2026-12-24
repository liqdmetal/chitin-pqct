"""Tests that close the survivors of `tools/mutate_relaxation_binding.py`.

The campaign's first measurement left 26 of 38 mutants alive. The tests that
name the module measure sampled challenges and one spliced transcript and
assert inequalities: a norm is at most a bound, an inflation is at most
4p^2. An inequality that holds with room to spare cannot tell which vector
was measured, so the collision norm could be taken over the wrong openings
and `within_paper_accounting` could answer True to anything.

Every figure here is an equality on elements written out by hand.
"""

import unittest
from decimal import Decimal
from unittest import mock

from pqct import relaxation_binding as R
from pqct.paper_bounds import gamma_bin_reduced
from pqct.relaxation_binding import (
    CollisionNorm,
    RelaxationBound,
    collision_norm_from_relaxed_openings,
    inf_norm,
    paper_scale_accounting,
    relaxation_bound,
    weight,
)
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=8, q=12289, k=1)


def el(*coeffs):
    return RingElement.from_coeffs(coeffs + (0,) * (P.n - len(coeffs)), P)


class Norms(unittest.TestCase):
    def test_the_coefficient_at_half_q_is_not_negative(self):
        self.assertEqual(P.q // 2, 6144)
        self.assertEqual(inf_norm(el(6144)), 6144)
        self.assertEqual(inf_norm(el(6145)), 6144)

    def test_a_negative_coefficient_counts_toward_the_norm_and_the_weight(self):
        self.assertEqual(inf_norm(el(-5, 2)), 5)
        self.assertEqual(weight(el(-5, 2, 0)), 2)


class StructuralBound(unittest.TestCase):
    def test_within_needs_both_bounds(self):
        self.assertIs(RelaxationBound(2, 4, 1, 4, 8).within_structural, True)
        self.assertIs(RelaxationBound(2, 4, 1, 5, 8).within_structural, False)
        self.assertIs(RelaxationBound(2, 4, 1, 4, 9).within_structural, False)

    def test_the_bound_is_the_maximum_over_differences_of_all_pairs(self):
        """x0 - x1 = (0, 2, 1): norm 2, weight 2. x1 - x2 = 0, the LAST pair.
        Any sum of two of these has first coefficient 4."""
        challenges = [el(2, 1, 1), el(2, -1, 0), el(2, -1, 0)]

        def sample(seed, params, weight_w, peak_p):
            return challenges[int.from_bytes(seed[len(b"relax"):], "big")]

        with mock.patch.object(R, "sample_sparse_challenge", sample), \
                mock.patch.object(R, "challenge_ring_element", lambda value: value):
            bound = relaxation_bound(P, 3, 2, samples=3)
        self.assertEqual(bound, RelaxationBound(2, 3, 3, 2, 2))


class Collision(unittest.TestCase):
    def test_the_derived_figures_of_a_collision_norm(self):
        norm = CollisionNorm(
            honest_message_inf=3,
            honest_randomness_inf=5,
            relaxation_inf=2,
            collision_message_inf=40,
            collision_randomness_inf=80,
        )
        self.assertEqual(norm.honest_inf, 5)
        self.assertEqual(norm.collision_inf, 80)
        self.assertEqual(norm.inflation_factor, 16.0)
        self.assertEqual(norm.paper_factor(2), 16)
        self.assertIs(norm.within_paper_accounting(2), True)
        above = CollisionNorm(3, 5, 2, 40, 81)
        self.assertIs(above.within_paper_accounting(2), False)

    def test_each_field_is_measured_over_its_own_vector(self):
        """y_ij = 1, y_jk = 2. Messages 1 and 3 give 2*1 - 1*3 = -1.
        Randomness 5x and x give 2*5x - 1*x = 9x."""
        norm = collision_norm_from_relaxed_openings(
            el(1), el(2),
            (el(1),), (el(0, 5),),
            (el(3),), (el(0, 1),),
        )
        self.assertEqual(
            norm,
            CollisionNorm(
                honest_message_inf=3,
                honest_randomness_inf=5,
                relaxation_inf=2,
                collision_message_inf=1,
                collision_randomness_inf=9,
            ),
        )


class Accounting(unittest.TestCase):
    def test_gamma_bin_is_computed_at_the_arguments_given(self):
        def reference(peak, weight_w):
            return float(
                gamma_bin_reduced(
                    peak, 64, weight_w, 64, 2, Decimal(15), Decimal(15), 1, 60
                )
            )

        self.assertGreater(reference(8, 56), 0.0)
        self.assertNotEqual(reference(4, 20), reference(8, 56))
        self.assertEqual(paper_scale_accounting()["gamma_bin_reduced"], reference(8, 56))
        self.assertEqual(
            paper_scale_accounting(peak_p=4, weight_w=20)["gamma_bin_reduced"],
            reference(4, 20),
        )


class Assessment(unittest.TestCase):
    def test_the_structural_block_is_the_measurement_on_the_ring_given(self):
        measured = RelaxationBound(2, 4, 48, 5, 7)
        ring = ToyParameters(n=16, q=12289, k=1)
        with mock.patch.object(R, "relaxation_bound", return_value=measured) as call:
            report = R.assessment(ring)
        self.assertIs(call.call_args.args[0], ring)
        self.assertEqual(
            report["structural"],
            {
                "max_y_inf_seen": 5,
                "bound_2p": 4,
                "max_y_weight_seen": 7,
                "bound_2w": 8,
                "within": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
