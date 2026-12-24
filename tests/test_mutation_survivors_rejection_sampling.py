"""Tests that close the survivors of `tools/mutate_rejection_sampling.py`.

The campaign's first measurement left 14 of 23 mutants alive. The tests that
name the module pin one probability and one accepted candidate, which kills
every wrong term in the ratio. What they never did is reject: no candidate
was ever turned away, so `accept_candidate` could return every candidate it
was shown, and no gate but two was tripped. The decision boundary was not
tested either, so a uniform value EQUAL to the probability could accept.
"""

import math
import unittest

from pqct.rejection_sampling import (
    RejectionSamplingError,
    accept_candidate,
    acceptance_probability,
    accepts,
    log_acceptance_ratio,
    squared_norm,
)

MASK = (2, 1)
SHIFT = (1, -1)
RESPONSE = (3, 0)
SIGMA = 4.0
MAJORANT = 3.0


class Gates(unittest.TestCase):
    def test_a_bool_is_not_a_norm_coordinate(self):
        with self.assertRaisesRegex(TypeError, "norm coordinates must be integers"):
            squared_norm((True,))

    def test_the_ratio_refuses_mismatched_and_empty_inputs(self):
        for response, shift in (((1, 2), (1,)), ((), ())):
            with self.assertRaisesRegex(RejectionSamplingError, "dimensions must match"):
                log_acceptance_ratio(response, shift, 1.0, 2.0)

    def test_sigma_must_be_finite_and_positive(self):
        for sigma in (0.0, -1.0, math.inf, math.nan):
            with self.assertRaisesRegex(RejectionSamplingError, "sigma must be finite"):
                log_acceptance_ratio((1,), (0,), sigma, 2.0)

    def test_the_majorant_must_be_finite_and_at_least_one(self):
        for majorant in (0.5, math.inf, math.nan):
            with self.assertRaisesRegex(RejectionSamplingError, "majorant must be finite"):
                log_acceptance_ratio((1,), (0,), 1.0, majorant)

    def test_a_majorant_too_small_for_the_response_is_refused(self):
        """(||0 - 3||^2 - ||0||^2) / 2 = 4.5, so the ratio is e^4.5 at M = 1."""
        self.assertEqual(log_acceptance_ratio((0,), (3,), 1.0, 1.0), 4.5)
        with self.assertRaisesRegex(RejectionSamplingError, "majorant is too small"):
            acceptance_probability((0,), (3,), 1.0, 1.0)

    def test_a_negative_uniform_value_is_refused(self):
        with self.assertRaisesRegex(RejectionSamplingError, r"must lie in \[0, 1\)"):
            accepts(RESPONSE, SHIFT, SIGMA, MAJORANT, -0.1)

    def test_the_candidate_refuses_mismatched_and_empty_inputs(self):
        for mask, shift in (((1, 2), (1,)), ((), ())):
            with self.assertRaisesRegex(
                RejectionSamplingError, "mask and shift dimensions must match"
            ):
                accept_candidate(mask, shift, SIGMA, MAJORANT, 0.0)


class Decision(unittest.TestCase):
    def setUp(self):
        self.probability = acceptance_probability(RESPONSE, SHIFT, SIGMA, MAJORANT)
        self.assertGreater(self.probability, 0.0)
        self.assertLess(self.probability, 1.0)

    def test_a_uniform_value_equal_to_the_probability_rejects(self):
        self.assertIs(accepts(RESPONSE, SHIFT, SIGMA, MAJORANT, self.probability), False)
        below = math.nextafter(self.probability, 0.0)
        self.assertIs(accepts(RESPONSE, SHIFT, SIGMA, MAJORANT, below), True)

    def test_a_candidate_above_the_probability_is_turned_away(self):
        self.assertIsNone(accept_candidate(MASK, SHIFT, SIGMA, MAJORANT, 0.99))
        self.assertIsNone(
            accept_candidate(MASK, SHIFT, SIGMA, MAJORANT, self.probability)
        )

    def test_an_accepted_sample_records_its_shift_and_its_probability(self):
        sample = accept_candidate(MASK, SHIFT, SIGMA, MAJORANT, 0.0)
        self.assertEqual(sample.response, RESPONSE)
        self.assertEqual(sample.shift, SHIFT)
        self.assertNotEqual(SHIFT, MASK)
        self.assertEqual(sample.acceptance_probability, self.probability)


if __name__ == "__main__":
    unittest.main()
