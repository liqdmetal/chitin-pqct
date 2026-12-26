"""Tests that close the survivors of the `pqct/cycle_masking.py` campaign.

The tests that name the module check one derived mask by value and check a
masked response only through the module's own zero check. Because the mask
itself has a zero weighted sum, a response that subtracts the mask, ignores
the challenge, or adds the sampled vector (whose weighted sum is also zero
in that test) still passes; no masked response is compared with a number.
Every refusal is caught as a bare ValueError, so it does not matter which
gate refuses: `derive_cycle_mask`'s own endpoint and length gates can vanish
or tighten because `CycleMask` refuses the same inputs with another message.
Only a column vector shorter than the mask is offered, so a gate that
accepts a longer one goes unseen. `CycleMask` is never built directly, so
its length, endpoint and weighted-sum gates are never reached on their own;
`weighted_sum` is only ever read as zero, `max_abs` and `sampled_values` are
never read, the challenge type gate is never tripped, an empty response or
tail is never passed, no one-coordinate tail is passed, no response with a
negative weighted sum is checked, no input needs the int conversion, and
nothing checks that a mask cannot be changed after its gates have run.

Here each value is compared with a number worked out by hand in this file,
each gate is tripped directly by its own message, and `weighted_sum` is
evaluated on a nonzero vector through the unbound method, because every
`CycleMask` that passes its own gates has a weighted sum of zero.

Since the fixes of 2026-12-25 the weighted-sum gate is gone: `CycleMask`
now checks that its values are derived from its sampled values, and the
sum then telescopes to zero. `Findings20261225` pins those fixes.
"""

import dataclasses
import itertools
import types
import unittest

from pqct.cycle_masking import (
    CycleMask,
    derive_cycle_mask,
    mask_relation,
    reconstruct_first_response,
    relation_response_is_exactly_zero,
)

# d'=(0,3,-2,5,0): d_j = d'_j - 2 d'_(j+1) = (0-6, 3+4, -2-10, 5-0).
SAMPLED = (0, 3, -2, 5, 0)
DERIVED = (-6, 7, -12, 5)          # -6 + 14 - 48 + 40 = 0
# d'=(0,2,0): d = (0-4, 2-0) = (-4, 2); -4 + 4 = 0.
SMALL_SAMPLED = (0, 2, 0)
SMALL = (-4, 2)


class Derivation(unittest.TestCase):
    def test_derived_values_and_recorded_samples(self):
        mask = derive_cycle_mask(SAMPLED)
        self.assertEqual(mask.values, DERIVED)
        self.assertEqual(mask.sampled_values, SAMPLED)
        self.assertEqual(mask.weighted_sum(), 0)

    def test_the_smallest_mask_has_two_coordinates(self):
        mask = derive_cycle_mask(SMALL_SAMPLED)
        self.assertEqual(mask.values, SMALL)
        self.assertEqual(mask.sampled_values, SMALL_SAMPLED)

    def test_sampled_values_are_converted_to_int(self):
        mask = derive_cycle_mask(("0", "3", "0"))
        self.assertEqual(mask.values, (-6, 3))
        self.assertEqual(mask.sampled_values, (0, 3, 0))

    def test_a_single_sample_is_refused_by_derive_itself(self):
        with self.assertRaisesRegex(ValueError, "^at least three sampled coordinates are required$"):
            derive_cycle_mask((0,))
        with self.assertRaisesRegex(ValueError, "^at least three sampled coordinates are required$"):
            derive_cycle_mask(())

    def test_each_nonzero_endpoint_is_refused_by_derive_itself(self):
        for sampled in ((1, 2, 0), (0, 2, 1)):
            with self.assertRaisesRegex(ValueError, "^sampled endpoints must be zero$"):
                derive_cycle_mask(sampled)


class MaskGates(unittest.TestCase):
    def test_a_direct_two_coordinate_mask_is_accepted(self):
        mask = CycleMask(SMALL, SMALL_SAMPLED)
        self.assertEqual(mask.values, SMALL)

    def test_one_coordinate_is_refused(self):
        with self.assertRaisesRegex(ValueError, "^cycle mask needs at least two coordinates$"):
            CycleMask((0,), (0, 0))

    def test_sampled_length_must_be_exactly_one_more(self):
        for sampled in ((0, 0), (0, 2, 0, 0)):
            with self.assertRaisesRegex(ValueError,
                                        "^sampled mask must have one endpoint beyond derived mask$"):
                CycleMask(SMALL, sampled)

    def test_each_nonzero_endpoint_is_refused(self):
        for sampled in ((1, 2, 0), (0, 2, 1)):
            with self.assertRaisesRegex(ValueError, "^cycle endpoints must be zero$"):
                CycleMask(SMALL, sampled)

    def test_a_mask_cannot_be_changed_after_its_gates_ran(self):
        mask = CycleMask(SMALL, SMALL_SAMPLED)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            mask.values = (1, 1)
        self.assertEqual(mask.values, SMALL)


class MaskMeasures(unittest.TestCase):
    def test_weighted_sum_on_a_nonzero_vector(self):
        fake = types.SimpleNamespace(values=(1, 2, 3))
        self.assertEqual(CycleMask.weighted_sum(fake), 1 + 4 + 12)

    def test_max_abs_is_the_largest_magnitude(self):
        self.assertEqual(derive_cycle_mask(SAMPLED).max_abs(), 12)


class MaskRelation(unittest.TestCase):
    def test_response_is_challenge_times_column_plus_mask(self):
        mask = derive_cycle_mask(SAMPLED)
        # 9*(2,-1,0,3) + (-6,7,-12,5)
        self.assertEqual(mask_relation((2, -1, 0, 3), 9, mask), (12, -2, -12, 32))

    def test_dimension_mismatch_is_refused_both_ways(self):
        mask = derive_cycle_mask(SMALL_SAMPLED)
        for columns in ((1,), (1, 2, 3)):
            with self.assertRaisesRegex(ValueError, "^relation and mask dimensions differ$"):
                mask_relation(columns, 2, mask)

    def test_non_integer_challenges_are_a_type_error(self):
        mask = derive_cycle_mask(SMALL_SAMPLED)
        for challenge in (True, 2.0):
            with self.assertRaisesRegex(TypeError, "^challenge must be an integer$"):
                mask_relation((1, 2), challenge, mask)


class Reconstruction(unittest.TestCase):
    def test_first_response_values(self):
        # -(2*4 + 4*(-3) + 8*1) = -4
        self.assertEqual(reconstruct_first_response((4, -3, 1)), -4)
        self.assertEqual(reconstruct_first_response((5,)), -10)

    def test_tail_is_converted_to_int(self):
        self.assertEqual(reconstruct_first_response(("3",)), -6)

    def test_empty_tail_is_refused(self):
        with self.assertRaisesRegex(ValueError, "^response tail cannot be empty$"):
            reconstruct_first_response(())


class ZeroCheck(unittest.TestCase):
    def test_power_of_two_weights(self):
        # -4*1 + 0*2 + 1*4 = 0, but -4 + 0 + 3 != 0 with weights j+1.
        self.assertIs(relation_response_is_exactly_zero((-4, 0, 1)), True)

    def test_nonzero_sums_of_either_sign(self):
        self.assertIs(relation_response_is_exactly_zero((17, 0, 0)), False)
        self.assertIs(relation_response_is_exactly_zero((-1,)), False)

    def test_response_is_converted_to_int(self):
        # -2*1 + 1*2 = 0
        self.assertIs(relation_response_is_exactly_zero(("-2", "1")), True)

    def test_empty_response_is_not_a_relation(self):
        self.assertIs(relation_response_is_exactly_zero(()), False)


class Findings20261225(unittest.TestCase):
    """The code findings recorded with the campaign, each pinned here."""

    def test_a_non_integer_response_is_refused_not_called_zero(self):
        # int() used to truncate (0.5, 0.25) to (0, 0) and report exactly zero.
        for response in ([0.5, 0.25], (1.5, -0.75)):
            with self.assertRaisesRegex(ValueError, "^response coordinates must be integers$"):
                relation_response_is_exactly_zero(response)
        # An integral float is still an integer value: 2*1 + (-1)*2 = 0.
        self.assertIs(relation_response_is_exactly_zero((2.0, -1.0)), True)

    def test_values_must_be_derived_from_sampled_values(self):
        # (0,0,0) derives (0,0), not (1,1); (0,1,0) derives (-2,1), not (-4,2).
        for values, sampled in (((1, 1), (0, 0, 0)), ((-1, 0), (0, 0, 0)),
                                (SMALL, (0, 1, 0))):
            with self.assertRaisesRegex(
                    ValueError, "^cycle mask values are not derived from its sampled values$"):
                CycleMask(values, sampled)

    def test_every_derived_mask_has_zero_weighted_sum(self):
        # The sum telescopes: sum 2^j (s_j - 2 s_(j+1)) = s_0 - 2^k s_k = 0,
        # so no separate weighted-sum gate is needed.
        for k in (2, 3, 4):
            for inner in itertools.product(range(-2, 3), repeat=k - 1):
                mask = derive_cycle_mask((0, *inner, 0))
                self.assertEqual(len(mask.values), k)
                self.assertEqual(mask.weighted_sum(), 0)

    def test_two_samples_are_refused_by_derive_itself(self):
        with self.assertRaisesRegex(ValueError, "^at least three sampled coordinates are required$"):
            derive_cycle_mask((0, 0))

    def test_a_mask_built_from_lists_is_hashable_and_not_mutable(self):
        values, sampled = list(SMALL), list(SMALL_SAMPLED)
        mask = CycleMask(values, sampled)
        self.assertEqual(mask.values, SMALL)
        self.assertEqual(mask.sampled_values, SMALL_SAMPLED)
        hash(mask)
        values[0] = 99
        sampled[1] = 99
        self.assertEqual(mask.values, SMALL)
        self.assertEqual(mask.sampled_values, SMALL_SAMPLED)


if __name__ == "__main__":
    unittest.main()
