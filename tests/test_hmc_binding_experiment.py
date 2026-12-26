import dataclasses
import unittest

from pqct.hmc import HMCKey, bounded_ring_element
from pqct.hmc_binding_experiment import BindingExperimentError, search_relaxed_collisions
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import ToyParameters

PARAMS = ToyParameters(n=2, q=17, k=1)


def ring(values):
    return bounded_ring_element(values, PARAMS)


# x + 4 and x - 4: their product is x^2 - 16 = x^2 + 1 = 0 in Z_17[x]/(x^2+1).
X_PLUS_4 = ring((4, 1))
X_MINUS_4 = ring((-4, 1))


class HMCBindingExperimentTests(unittest.TestCase):
    def test_zero_relaxation_is_refused(self):
        # A zero relaxation sends every difference to zero, so it says nothing
        # about binding; the search refuses it instead of reporting collisions.
        one = ring((1, 0))
        key = HMCKey(((one,),), ((one,),), PARAMS)
        with self.assertRaisesRegex(BindingExperimentError, r"^relaxation must be nonzero$"):
            search_relaxed_collisions(key, ring((0, 0)), 1, 1, max_collisions=1)

    def test_zero_divisor_relaxation_finds_nonzero_collision(self):
        # G_m = G_r = x + 4 and y = x - 4: every difference is sent to zero.
        key = dataclasses.replace(generate_hmc_key(b"hbe-test|all", PARAMS, 1, 1, ring_rows=1),
                                  G_r=((X_PLUS_4,),), G_m=((X_PLUS_4,),))
        result = search_relaxed_collisions(key, X_MINUS_4, 1, 1, max_collisions=1)
        self.assertFalse(result.binding_holds_in_box)
        self.assertEqual(len(result.collisions), 1)
        self.assertNotEqual(result.collisions[0].delta_message, (ring((0, 0)),))

    def test_zero_message_difference_is_not_a_collision(self):
        # y * G_r = 0, so every opening difference vanishes. With the message
        # difference zero the two commitments open to the SAME message, which
        # is not a binding break: nothing may be reported, nothing is checked.
        key = dataclasses.replace(generate_hmc_key(b"hbe-test|open", PARAMS, 1, 1, ring_rows=1),
                                  G_r=((X_PLUS_4,),), G_m=((ring((1, 0)),),))
        result = search_relaxed_collisions(key, X_MINUS_4, 0, 1)
        self.assertTrue(result.binding_holds_in_box)
        self.assertEqual(result.checked, 0)
        # With message differences in the box, only nonzero ones are checked.
        result = search_relaxed_collisions(key, X_MINUS_4, 1, 1, max_collisions=100)
        self.assertEqual(result.checked, 8 * 9)
        zero = (ring((0, 0)),)
        self.assertTrue(all(c.delta_message != zero for c in result.collisions))

    def test_result_publishes_both_bounds(self):
        one = ring((1, 0))
        key = dataclasses.replace(generate_hmc_key(b"hbe-test|unit", PARAMS, 1, 1, ring_rows=1),
                                  G_r=((ring((3, 0)),),), G_m=((one,),))
        a = search_relaxed_collisions(key, one, 1, 2)
        b = search_relaxed_collisions(key, one, 2, 1)
        self.assertEqual((a.message_bound, a.randomness_bound), (1, 2))
        self.assertEqual((b.message_bound, b.randomness_bound), (2, 1))
        self.assertNotEqual(a, b)

    def test_identity_key_has_no_small_collision(self):
        params = ToyParameters(n=2, q=17, k=1)
        r = lambda values: bounded_ring_element(values, params)
        one = r((1, 0))
        generator_three = r((3, 0))
        key = HMCKey(((one,),), ((generator_three,),), params)
        result = search_relaxed_collisions(key, one, 1, 1, max_collisions=1)
        self.assertTrue(result.binding_holds_in_box)
        self.assertGreater(result.checked, 0)


if __name__ == "__main__":
    unittest.main()
