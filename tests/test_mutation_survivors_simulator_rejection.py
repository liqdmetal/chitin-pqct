"""Tests that close the survivors of the `pqct/simulator_rejection.py` campaign.

The tests that name the module compare the acceptance probability with
`1/policy.mu` computed through the same policy object, check monotonicity in
phi, and otherwise read empirical rates through wide deltas (0.03, 0.05), so a
per-draw seed built differently, or an acceptance count that starts one too
high, stays inside the band. No
decision is ever checked field by field: `accepted` and `draw` are only
compared between two runs of the same seed, and `acceptance_probability`, `policy_mu` and
`target_rate` of a decision are never read. The gate in `simulate_rejection`
is never reached, its boundary at exactly one is never exercised, a draw equal
to the probability is never produced, and the zero-sample refusal is checked
with a bare `assertRaises`, so its message and the boundary at one sample are
free. Of `RejectionRateComparison` only `within` on clearly passing or clearly
failing inputs and `rate_gap` against a loose bound are read, always with
equal attempt counts on both sides; the zero-attempt refusal (zero attempts
read as a rate of 0 until 2026-12-25), each boundary of
`within`, each term of `within` taken one at a time, and
every line of `summary` are free.

Here the acceptance probability is pinned to 1/e at the declared 80-digit
precision (phi = 1, so log mu = 1) and to its closed form at phi = 2; the
decision is driven with an injected byte source that yields the exact draws
1/2 and 1/4 against a policy whose mu is fixed at 2; the gate is tripped, and
its message and exception class checked, through a policy subclass whose mu is
0.8 or infinite (a genuine RejectionPolicy has phi > 0, so mu >= 1, and a phi
small enough to push 1/mu towards zero overflows inside `policy.mu` before the
gate runs, and is refused by name as SimulatorRejectionError); its upper boundary is met with phi = 1e90, where mu rounds to
exactly 1; the draw of a real decision and the acceptance counts are compared
with a second implementation of the XOF stream written here; and comparison
rates are built from fractions whose decimal values are exact, with each term
of `within` met exactly at its boundary.
"""

import math
import unittest
from dataclasses import dataclass
from decimal import Context, Decimal, localcontext
from hashlib import shake_256

from pqct.protocol1_sampling import RejectionPolicy, XofByteSource
from pqct.simulator_rejection import (
    RejectionRateComparison,
    SimulatorRejection,
    SimulatorRejectionError,
    measure_simulator_rate,
    simulate_rejection,
    simulator_acceptance_probability,
)

# 1/e to 80 significant digits, written out.
INV_E = Decimal(
    "0.36787944117144232159552377016146086744581113103176783450783680169746149574489980"
)


def prec80():
    return localcontext(Context(prec=80))


@dataclass(frozen=True)
class FixedMu(RejectionPolicy):
    """A policy whose mu is pinned, to reach values no real phi produces."""

    fixed: Decimal = Decimal(2)

    @property
    def mu(self):
        return self.fixed


class FixedBytes(XofByteSource):
    """A byte source that returns the same bytes on every read."""

    def __init__(self, data: bytes):
        super().__init__(b"fixed")
        self.data = data

    def read(self, count):
        return (self.data + bytes(count))[:count]


HALF = bytes([0x80]) + bytes(31)      # draw exactly 1/2
QUARTER = bytes([0x40]) + bytes(31)   # draw exactly 1/4


def reference_draw(inner: bytes) -> Decimal:
    """The first unit draw of the XOF stream on `inner`, written out here."""
    block = shake_256(
        b"PQCT-PROTOCOL1-RNG-V2" + len(inner).to_bytes(4, "big") + inner
        + (0).to_bytes(8, "big")
    ).digest(128)
    with prec80():
        return Decimal(int.from_bytes(block[:32], "big")) / Decimal(1 << 256)


def reference_count(seed: bytes, probability: Decimal, samples: int) -> int:
    """Count draws below `probability` over the per-index seeds."""
    accepts = 0
    for index in range(samples):
        accepts += reference_draw(seed + b"|sim-rej|" + index.to_bytes(8, "big")) < probability
    return accepts


class AcceptanceProbability(unittest.TestCase):
    def test_phi_one_is_one_over_e(self):
        with prec80():
            got = simulator_acceptance_probability(
                RejectionPolicy(phi=Decimal(1), T=Decimal(3)))
        self.assertEqual(got, INV_E)

    def test_phi_two_matches_closed_form(self):
        # log mu = 1/4 + 1/8 = 0.375
        with prec80():
            got = simulator_acceptance_probability(
                RejectionPolicy(phi=Decimal(2), T=Decimal(5)))
        self.assertAlmostEqual(float(got), math.exp(-0.375), delta=1e-15)


class Decision(unittest.TestCase):
    def test_draw_equal_to_probability_aborts(self):
        got = simulate_rejection(FixedBytes(HALF), FixedMu(phi=Decimal(1), T=Decimal(1)))
        self.assertEqual(
            got, SimulatorRejection(False, Decimal("0.5"), Decimal("0.5"), Decimal(2)))
        self.assertEqual(got.target_rate, Decimal("0.5"))

    def test_draw_below_probability_accepts(self):
        got = simulate_rejection(FixedBytes(QUARTER), FixedMu(phi=Decimal(1), T=Decimal(1)))
        self.assertEqual(
            got, SimulatorRejection(True, Decimal("0.5"), Decimal("0.25"), Decimal(2)))

    def test_real_policy_decision_fields(self):
        policy = RejectionPolicy(phi=Decimal(1), T=Decimal(1))
        with prec80():
            got = simulate_rejection(XofByteSource(b"a"), policy)
            expected_mu = Decimal(1).exp()
        self.assertEqual(got.acceptance_probability, INV_E)
        self.assertEqual(got.policy_mu, expected_mu)
        draw = reference_draw(b"a")
        self.assertEqual(got.draw, draw)
        self.assertLess(draw, INV_E)
        self.assertTrue(got.accepted)

    def test_probability_exactly_one_is_admitted(self):
        policy = RejectionPolicy(phi=Decimal("1e90"), T=Decimal(1))
        with prec80():
            got = simulate_rejection(XofByteSource(b"a"), policy)
        self.assertEqual(got.acceptance_probability, Decimal(1))
        self.assertTrue(got.accepted)

    def test_probability_above_one_is_refused_by_message(self):
        policy = FixedMu(phi=Decimal(1), T=Decimal(1), fixed=Decimal("0.8"))
        with self.assertRaisesRegex(
                SimulatorRejectionError,
                r"^acceptance probability 1\.25 outside \(0,1\]$"):
            simulate_rejection(FixedBytes(QUARTER), policy)

    def test_probability_zero_is_refused_by_message(self):
        policy = FixedMu(phi=Decimal(1), T=Decimal(1), fixed=Decimal("Infinity"))
        with self.assertRaisesRegex(
                SimulatorRejectionError,
                r"^acceptance probability 0(E-\d+)? outside \(0,1\]$"):
            simulate_rejection(FixedBytes(QUARTER), policy)


class MeasuredRate(unittest.TestCase):
    def setUp(self):
        self.policy = RejectionPolicy(phi=Decimal(1), T=Decimal(1))

    def test_counts_match_a_second_implementation(self):
        for seed in (b"s", b"t", b"u"):
            with prec80():
                got = measure_simulator_rate(seed, self.policy, 100)
            self.assertEqual(got, (100, reference_count(seed, INV_E, 100)), seed)

    def test_single_sample_is_allowed(self):
        with prec80():
            got = measure_simulator_rate(b"s", self.policy, 1)
        self.assertEqual(got, (1, reference_count(b"s", INV_E, 1)))

    def test_zero_and_negative_samples_refused_by_message(self):
        for samples in (0, -1):
            with self.assertRaisesRegex(
                    SimulatorRejectionError, r"^samples must be positive$"):
                measure_simulator_rate(b"s", self.policy, samples)


def cmp(ha, hk, sa, sk, target="0.5"):
    return RejectionRateComparison(
        honest_attempts=ha, honest_accepts=hk,
        simulator_attempts=sa, simulator_accepts=sk,
        target_rate=Decimal(target))


class Comparison(unittest.TestCase):
    TOL = Decimal("0.25")

    def test_rates_and_summary(self):
        c = cmp(4, 3, 8, 2)
        self.assertEqual(c.honest_rate, Decimal("0.75"))
        self.assertEqual(c.simulator_rate, Decimal("0.25"))
        self.assertEqual(c.rate_gap, Decimal("0.5"))
        self.assertEqual(c.summary(), {
            "target_rate_1_over_mu": "0.5",
            "honest_rate": "0.75",
            "simulator_rate": "0.25",
            "rate_gap": "0.50",
            "honest": "3/4",
            "simulator": "2/8",
        })

    def test_summary_distinct_rates(self):
        c = cmp(8, 1, 4, 3, target="0.125")
        self.assertEqual(c.summary(), {
            "target_rate_1_over_mu": "0.125",
            "honest_rate": "0.125",
            "simulator_rate": "0.75",
            "rate_gap": "0.625",
            "honest": "1/8",
            "simulator": "3/4",
        })

    def test_gap_is_unsigned(self):
        self.assertEqual(cmp(4, 1, 4, 3).rate_gap, Decimal("0.5"))

    def test_zero_attempts_are_refused(self):
        # Zero attempts used to read as a rate of 0; they are now refused.
        for args in ((0, 0, 4, 2), (4, 2, 0, 0)):
            with self.assertRaisesRegex(
                    SimulatorRejectionError, r"attempts must be positive, got 0$"):
                cmp(*args)

    def test_within_at_every_boundary(self):
        # honest exactly tol from target, gap exactly tol
        self.assertTrue(cmp(4, 3, 4, 2).within(self.TOL))
        # honest too far below, simulator and gap fine
        self.assertFalse(cmp(8, 1, 8, 3).within(self.TOL))
        # simulator too far below, honest and gap fine
        self.assertFalse(cmp(8, 3, 8, 1).within(self.TOL))
        # both on target edge, opposite sides: gap 2*tol
        self.assertFalse(cmp(4, 3, 4, 1).within(self.TOL))
        # honest on target, simulator and gap both 2*tol off
        self.assertFalse(cmp(4, 2, 4, 0).within(self.TOL))
        # simulator exactly tol above target, honest on target, gap exactly tol
        self.assertTrue(cmp(4, 2, 4, 3).within(self.TOL))
        # simulator exactly tol below target, honest on target, gap exactly tol
        self.assertTrue(cmp(4, 2, 4, 1).within(self.TOL))


if __name__ == "__main__":
    unittest.main()
