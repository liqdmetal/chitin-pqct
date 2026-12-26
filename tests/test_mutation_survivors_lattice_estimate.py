"""Tests that close the survivors of the `pqct/lattice_estimate.py` campaign.

The tests that name the module check the estimator only by ordering and
sign: delta falls as the blocksize grows, a round trip through
`beta_from_delta` lands within half a unit, classical bits exceed quantum
bits exceed paranoid bits, and the toy estimates are positive. None of the
three sieve constants is read against its cited value, no term of the
Chen-Nguyen root Hermite factor or of the Eq.(2) inversion is checked
against a closed form, and no published `SISHardnessEstimate` field is
compared with an expected value. The capped branch (required blocksize above
the search ceiling) and its lower-bound flag are never reached, nor is the
weak-parameter refusal, nor an instance whose blocksize lies between 50 and
60. The solver's search bounds, its defaults and its precision are never
probed. Only two gates are met at their boundary (a zero norm bound, and a
bound equal to q, whose "trivially easy" message is read); a rank of 0 is
refused without its message being read, so any LatticeEstimateError passes.
A modulus of 2, a
blocksize of 1 or 0, a delta of 1.0, a search floor below 50, and a delta
equal to the factor at a search bound are never tried, and the out-of-domain
delta that is tried is matched without its message. The default model of
`core_svp_bits` is never used. With the module intact nothing reaches a
norm bound of 1, a modulus of 3, a norm bound of q-1, or a required delta
that ties the factor at blocksize 200000 or 50, and nothing tries to
assign to a field of the frozen dataclass.

Here every figure is compared with a second implementation written in the
test (the Chen-Nguyen formula, an independent bisection, the Eq.(2)
inversion) or with hand-written constants, on instances chosen so that each
branch shows:

  * an asymmetric instance (n=16, d=40, q=12289, bound 600) solved well
    inside the valid domain, so n*d differs from n+d and each sieve
    constant shows in its own field;
  * a capped instance (n=24, d=40, q=12289, bound 2) whose required delta
    lies below the factor at blocksize 200000, with n and d unequal so an
    exchange of the two shows;
  * a norm bound of 1, whose required delta is exactly 1.0, so the instance
    is capped whatever its size;
  * a required delta that equals, bit for bit, the factor at blocksize
    200000 (which is capped) or at blocksize 50 (which is refused); the
    ranks are integers, so the tie is made by serving the module a
    delta_from_beta that returns the instance's own required delta at that
    one blocksize, and a nan or fractional norm bound, which the integer
    gate refuses;
  * an instance (n=d=4, q=12289, bound 14) whose blocksize lies between
    50 and 60, and one (n=d=4, q=257, bound 8) whose blocksize lies between
    40 and 50 and must be refused;
  * every gate at its boundary, matched by its own message, including a
    modulus of 3 and a norm bound of q-1, which must both be accepted.
"""

import dataclasses
import inspect
import math
import unittest
from unittest import mock

from pqct import lattice_estimate as _module
from pqct.lattice_estimate import (
    LatticeEstimateError,
    SISHardnessEstimate,
    beta_from_delta,
    core_svp_bits,
    delta_from_beta,
    estimate_sis_hardness,
)

CLASSICAL = 0.292
QUANTUM = 0.265
PARANOID = 0.2075


def cn_delta(beta):
    """Chen-Nguyen 2011 root Hermite factor, written out independently."""
    base = (math.pi * beta) ** (1.0 / beta) * beta / (2.0 * math.pi * math.e)
    return math.exp(math.log(base) / (2.0 * (beta - 1.0)))


def cn_beta(delta, lo=50.0, hi=200000.0):
    """Independent bisection for cn_delta(beta) == delta (decreasing in beta)."""
    for _ in range(400):
        mid = 0.5 * (lo + hi)
        if cn_delta(mid) > delta:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def eq2_delta(n, d, q, bound):
    """Gao Eq.(2) solved for delta: 2*sqrt(n*d*log2 q*log2 delta) = log2 bound."""
    return 2.0 ** (math.log2(bound) ** 2 / (4.0 * n * d * math.log2(q)))


class RootHermiteFactorTests(unittest.TestCase):
    def test_matches_closed_form_at_several_blocksizes(self):
        for beta in (2.0, 3.5, 50.0, 100.0, 377.0, 1000.0, 200000.0):
            self.assertAlmostEqual(delta_from_beta(beta) / cn_delta(beta), 1.0,
                                   places=12, msg=beta)

    def test_pinned_values(self):
        # Reference values computed with 50-digit decimal arithmetic.
        self.assertAlmostEqual(delta_from_beta(50.0), 1.0120648635548, places=12)
        self.assertAlmostEqual(delta_from_beta(100.0), 1.0092587210363, places=12)

    def test_gate_at_one(self):
        with self.assertRaisesRegex(LatticeEstimateError, "beta must exceed 1"):
            delta_from_beta(1)
        with self.assertRaisesRegex(LatticeEstimateError, "beta must exceed 1"):
            delta_from_beta(0.5)


class BetaFromDeltaTests(unittest.TestCase):
    def test_precise_inversion(self):
        for beta in (60.0, 300.0, 1000.0, 5000.0):
            got = beta_from_delta(cn_delta(beta))
            self.assertLess(abs(got - beta), 1e-8 * beta, msg=beta)
            self.assertLess(abs(got - cn_beta(cn_delta(beta))), 1e-8 * beta)

    def test_default_floor_is_fifty(self):
        self.assertAlmostEqual(beta_from_delta(delta_from_beta(55.0)), 55.0, places=6)
        # A delta equal to the factor at the floor is solved, not refused.
        self.assertAlmostEqual(beta_from_delta(delta_from_beta(50.0)), 50.0, places=6)

    def test_default_ceiling_is_two_hundred_thousand(self):
        got = beta_from_delta(delta_from_beta(150000.0))
        self.assertLess(abs(got - 150000.0), 150.0)

    def test_delta_equal_to_ceiling_factor_is_solved(self):
        got = beta_from_delta(delta_from_beta(1000.0), hi=1000.0)
        self.assertAlmostEqual(got, 1000.0, places=6)

    def test_explicit_bounds(self):
        got = beta_from_delta(cn_delta(300.0), lo=100.0, hi=1000.0)
        self.assertLess(abs(got - 300.0), 1e-8 * 300.0)

    def test_gate_delta_one(self):
        with self.assertRaisesRegex(LatticeEstimateError, "delta must exceed 1.0"):
            beta_from_delta(1.0)

    def test_gate_lo_below_fifty(self):
        for lo in (49.0, 45.0):
            with self.assertRaisesRegex(LatticeEstimateError, "lo must be >= 50"):
                beta_from_delta(1.01, lo=lo)

    def test_gate_beyond_ceiling(self):
        with self.assertRaisesRegex(LatticeEstimateError, "increase hi"):
            beta_from_delta(1.00001)

    def test_gate_below_floor(self):
        with self.assertRaisesRegex(LatticeEstimateError, "would need beta<50"):
            beta_from_delta(1.2)


class CoreSVPTests(unittest.TestCase):
    def test_constants_times_beta(self):
        self.assertAlmostEqual(core_svp_bits(1000.0, model="classical"), 292.0, places=9)
        self.assertAlmostEqual(core_svp_bits(1000.0, model="quantum"), 265.0, places=9)
        self.assertAlmostEqual(core_svp_bits(1000.0, model="paranoid"), 207.5, places=9)
        self.assertAlmostEqual(core_svp_bits(2.0, model="paranoid"), 0.415, places=12)

    def test_default_model_is_classical(self):
        self.assertAlmostEqual(core_svp_bits(1000.0), 292.0, places=9)

    def test_gate_zero(self):
        with self.assertRaisesRegex(LatticeEstimateError, "beta must be positive"):
            core_svp_bits(0)

    def test_unknown_model(self):
        with self.assertRaisesRegex(LatticeEstimateError, "unknown model: bogus"):
            core_svp_bits(10.0, model="bogus")


class EstimateTests(unittest.TestCase):
    def assertEstimate(self, got, expected):
        self.assertIs(type(got), SISHardnessEstimate)
        for field in ("n", "d", "q", "beta_bound", "is_lower_bound"):
            self.assertEqual(getattr(got, field), getattr(expected, field), field)
        for field in ("required_delta", "bkz_blocksize", "classical_bits",
                      "quantum_bits", "paranoid_bits"):
            g, e = getattr(got, field), getattr(expected, field)
            self.assertLess(abs(g - e), 1e-9 * abs(e), field)

    def expected_solved(self, n, d, q, bound):
        delta = eq2_delta(n, d, q, bound)
        beta = cn_beta(delta)
        return SISHardnessEstimate(
            n=n, d=d, q=q, beta_bound=bound, required_delta=delta,
            bkz_blocksize=beta, classical_bits=CLASSICAL * beta,
            quantum_bits=QUANTUM * beta, paranoid_bits=PARANOID * beta,
            is_lower_bound=False)

    def test_asymmetric_solved_instance(self):
        got = estimate_sis_hardness(16, 40, 12289, 600)
        self.assertEstimate(got, self.expected_solved(16, 40, 12289, 600))
        self.assertGreater(got.bkz_blocksize, 200.0)
        self.assertFalse(got.is_lower_bound)

    def test_blocksize_between_fifty_and_sixty(self):
        expected = self.expected_solved(4, 4, 12289, 14)
        self.assertTrue(50.0 < expected.bkz_blocksize < 60.0)
        self.assertEstimate(estimate_sis_hardness(4, 4, 12289, 14), expected)

    def capped(self, n, d, q, bound, delta):
        return SISHardnessEstimate(
            n=n, d=d, q=q, beta_bound=bound, required_delta=delta,
            bkz_blocksize=200000.0, classical_bits=58400.0,
            quantum_bits=53000.0, paranoid_bits=41500.0, is_lower_bound=True)

    def test_capped_instance(self):
        delta = eq2_delta(24, 40, 12289, 2)
        self.assertLess(delta, cn_delta(200000.0))
        self.assertGreater(delta, cn_delta(10 ** 7))
        self.assertEstimate(estimate_sis_hardness(24, 40, 12289, 2),
                            self.capped(24, 40, 12289, 2, delta))

    def test_norm_bound_one_is_capped(self):
        # log2(1) = 0, so Eq.(2) asks for delta = 1.0, below every factor.
        self.assertEstimate(estimate_sis_hardness(3, 5, 257, 1),
                            self.capped(3, 5, 257, 1, 1.0))

    def tie_at(self, beta, tie):
        """Serve a delta_from_beta that returns `tie` exactly at `beta`."""
        real = _module.delta_from_beta

        def served(b):
            return tie if b == beta else real(b)
        return mock.patch.object(_module, "delta_from_beta", served)

    def test_required_delta_tying_the_cap_is_capped(self):
        tie = eq2_delta(16, 40, 12289, 600)
        self.assertGreater(tie, delta_from_beta(200000.0))
        with self.tie_at(200000.0, tie):
            got = estimate_sis_hardness(16, 40, 12289, 600)
        self.assertEstimate(got, self.capped(16, 40, 12289, 600, tie))

    def test_required_delta_tying_the_floor_is_refused(self):
        tie = eq2_delta(16, 40, 12289, 600)
        self.assertLess(tie, delta_from_beta(50.0))
        with self.tie_at(50.0, tie):
            with self.assertRaisesRegex(LatticeEstimateError, "beta_bound too large"):
                estimate_sis_hardness(16, 40, 12289, 600)

    def test_non_integer_norm_bound_is_refused(self):
        for bound in (math.nan, 10.5, 10.0):
            with self.assertRaisesRegex(LatticeEstimateError,
                                        "^beta_bound must be an integer"):
                estimate_sis_hardness(16, 40, 12289, bound)

    def test_smallest_modulus_and_largest_bound_are_accepted(self):
        self.assertEstimate(estimate_sis_hardness(3, 5, 3, 2),
                            self.expected_solved(3, 5, 3, 2))
        self.assertEstimate(estimate_sis_hardness(40, 40, 257, 256),
                            self.expected_solved(40, 40, 257, 256))

    def test_weak_instance_refused(self):
        delta = eq2_delta(4, 4, 257, 8)
        self.assertTrue(cn_delta(50.0) < delta < cn_delta(40.0))
        with self.assertRaisesRegex(LatticeEstimateError, "beta_bound too large"):
            estimate_sis_hardness(4, 4, 257, 8)

    def test_input_gates(self):
        msg = "n, d, q must be positive with q>2"
        for args in ((0, 5, 257, 10), (5, 0, 257, 10), (-1, 5, 257, 10),
                     (3, 5, 2, 1)):
            with self.assertRaisesRegex(LatticeEstimateError, msg):
                estimate_sis_hardness(*args)
        with self.assertRaisesRegex(LatticeEstimateError, "beta_bound must be positive"):
            estimate_sis_hardness(3, 5, 257, 0)
        for bound in (257, 300):
            with self.assertRaisesRegex(LatticeEstimateError, "trivially easy"):
                estimate_sis_hardness(3, 5, 257, bound)
        with self.assertRaisesRegex(LatticeEstimateError,
                                    r"^beta_bound \(300\) >= q \(257\)"):
            estimate_sis_hardness(3, 5, 257, 300)

    def test_dataclass_default_flag(self):
        e = SISHardnessEstimate(n=1, d=1, q=3, beta_bound=1, required_delta=1.0,
                                bkz_blocksize=1.0, classical_bits=0.0,
                                quantum_bits=0.0, paranoid_bits=0.0)
        self.assertIs(e.is_lower_bound, False)

    def test_estimate_is_frozen(self):
        got = estimate_sis_hardness(16, 40, 12289, 600)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            got.bkz_blocksize = 1.0


class ReviewFindingsTests(unittest.TestCase):
    """Defects the 2026-12-25 review measured, each pinned after its fix."""

    def test_nan_rank_is_refused_not_estimated(self):
        # Before the fix this returned required delta nan, blocksize 50,
        # 14.6 classical bits, not flagged as a lower bound.
        with self.assertRaisesRegex(LatticeEstimateError, "n must be an integer"):
            estimate_sis_hardness(n=math.nan, d=64, q=12289, beta_bound=100)

    def test_nan_norm_bound_is_refused(self):
        with self.assertRaisesRegex(LatticeEstimateError,
                                    "beta_bound must be an integer"):
            estimate_sis_hardness(n=8, d=64, q=12289, beta_bound=math.nan)

    def test_fractional_and_bool_inputs_are_refused(self):
        cases = (
            ((2.5, 64, 12289, 100), "^n must be an integer"),
            ((8, 64.0, 12289, 100), "^d must be an integer"),
            ((8, 64, 12289.0, 100), "^q must be an integer"),
            ((8, 64, 12289, 100.5), "^beta_bound must be an integer"),
            ((True, 64, 12289, 100), "^n must be an integer"),
            ((8, 64, 12289, True), "^beta_bound must be an integer"),
            ((1e-200, 1e-200, 257, 10), "^n must be an integer"),
        )
        for args, msg in cases:
            with self.assertRaisesRegex(LatticeEstimateError, msg, msg=args):
                estimate_sis_hardness(*args)

    def test_nan_delta_is_refused_by_the_solver(self):
        # Before the fix the bisection returned blocksize 50 for a nan delta.
        with self.assertRaisesRegex(LatticeEstimateError, "delta must exceed 1.0"):
            beta_from_delta(math.nan)

    def test_delta_below_ceiling_factor_is_called_too_small(self):
        # This delta is SMALLER than the factor at hi; the message used to
        # call it "too large".
        delta = delta_from_beta(400000.0)
        with self.assertRaises(LatticeEstimateError) as caught:
            beta_from_delta(delta)
        message = str(caught.exception)
        self.assertIn("delta too small", message)
        self.assertNotIn("too large", message)
        self.assertIn("increase hi", message)

    def test_blocksize_between_fifty_and_lo_names_lo(self):
        # Block size 70 lies in the valid domain but below a caller's lo=100.
        delta = delta_from_beta(70.0)
        with self.assertRaises(LatticeEstimateError) as caught:
            beta_from_delta(delta, lo=100.0)
        message = str(caught.exception)
        self.assertNotIn("beta<50", message)
        self.assertIn("decrease lo", message)
        # A delta that needs beta < 50 still gets the domain message.
        with self.assertRaisesRegex(LatticeEstimateError, "would need beta<50"):
            beta_from_delta(1.2, lo=100.0)

    def test_integer_ranks_cannot_reach_a_non_positive_denominator(self):
        # The old `denominator <= 0` guard was reachable only through
        # underflowing float ranks; with integer ranks the smallest
        # denominator is 4*1*1*log2(3) > 0, and the guard is gone.
        source = inspect.getsource(_module.estimate_sis_hardness)
        self.assertNotIn("denominator <= 0", source)
        # The smallest admissible instance reaches the weak-parameter gate.
        with self.assertRaisesRegex(LatticeEstimateError, "beta_bound too large"):
            estimate_sis_hardness(1, 1, 3, 2)


if __name__ == "__main__":
    unittest.main()
