"""Pins for the five code findings the `simulator_rejection` campaign recorded.

Each test here failed on the code at 1417fc8 and passes after the fix:

* a phi small enough to overflow mu(phi) raised a bare `decimal.Overflow`
  from inside `policy.mu`; it now raises `SimulatorRejectionError` naming phi;
* `simulator_acceptance_probability` and `SimulatorRejection.target_rate`
  divided at the calling thread's precision, so a worker thread (28 digits)
  and the main thread (80 digits) disagreed; both now divide at the declared
  80-digit precision, the same one the draw uses;
* `RejectionRateComparison.within`'s docstring claimed a check against 1/mu,
  but the code only reads the caller's `target_rate`; the docstring now says so;
* zero attempts reported a rate of 0 instead of being refused;
* counts were unchecked, so negative attempts or accepts above attempts gave
  rates outside [0, 1].
"""

import threading
import unittest
from decimal import Context, Decimal, localcontext

from pqct.protocol1_sampling import RejectionPolicy, XofByteSource
from pqct.simulator_rejection import (
    RejectionRateComparison,
    SimulatorRejection,
    SimulatorRejectionError,
    simulate_rejection,
    simulator_acceptance_probability,
)

# 1/e to 80 significant digits, written out.
INV_E = Decimal(
    "0.36787944117144232159552377016146086744581113103176783450783680169746149574489980"
)
# e to 80 significant digits, written out.
E = Decimal(
    "2.7182818284590452353602874713526624977572470936999595749669676277240766303535476"
)


def in_fresh_thread(func):
    """Run `func` in a new thread, whose decimal context is DefaultContext."""
    box = {}

    def run():
        try:
            box["value"] = func()
        except BaseException as exc:  # pragma: no cover - reported below
            box["error"] = exc

    worker = threading.Thread(target=run)
    worker.start()
    worker.join()
    if "error" in box:
        raise box["error"]
    return box["value"]


class OverflowIsNamed(unittest.TestCase):
    def test_tiny_phi_raises_simulator_rejection_error(self):
        policy = RejectionPolicy(phi=Decimal("0.0001"), T=Decimal(1))
        with self.assertRaisesRegex(
                SimulatorRejectionError, r"^mu\(phi\) overflows at phi=0\.0001"):
            simulator_acceptance_probability(policy)

    def test_tiny_phi_decision_raises_simulator_rejection_error(self):
        policy = RejectionPolicy(phi=Decimal("0.0001"), T=Decimal(1))
        with self.assertRaises(SimulatorRejectionError):
            simulate_rejection(XofByteSource(b"a"), policy)

    def test_smallest_measured_working_phi_still_works(self):
        policy = RejectionPolicy(phi=Decimal("0.0005"), T=Decimal(1))
        got = simulator_acceptance_probability(policy)
        self.assertGreater(got, 0)
        self.assertLess(got, Decimal("1e-800000"))


class PrecisionIsDeclared(unittest.TestCase):
    policy = RejectionPolicy(phi=Decimal(1), T=Decimal(3))

    def test_probability_in_worker_thread_has_80_digits(self):
        got = in_fresh_thread(lambda: simulator_acceptance_probability(self.policy))
        self.assertEqual(got, INV_E)

    def test_probability_under_low_caller_precision_has_80_digits(self):
        with localcontext(Context(prec=10)):
            got = simulator_acceptance_probability(self.policy)
        self.assertEqual(got, INV_E)

    def test_target_rate_in_worker_thread_has_80_digits(self):
        decision = SimulatorRejection(True, INV_E, Decimal("0.25"), E)
        got = in_fresh_thread(lambda: decision.target_rate)
        self.assertEqual(got, INV_E)

    def test_target_rate_under_low_caller_precision_has_80_digits(self):
        decision = SimulatorRejection(True, INV_E, Decimal("0.25"), E)
        with localcontext(Context(prec=10)):
            got = decision.target_rate
        self.assertEqual(got, INV_E)

    def test_worker_thread_decision_matches_main_thread(self):
        main = simulate_rejection(XofByteSource(b"t"), self.policy)
        worker = in_fresh_thread(
            lambda: simulate_rejection(XofByteSource(b"t"), self.policy))
        self.assertEqual(worker, main)
        self.assertEqual(worker.target_rate, main.target_rate)
        self.assertEqual(worker.acceptance_probability, main.target_rate)


class WithinDocstringIsAccurate(unittest.TestCase):
    def test_docstring_names_the_caller_supplied_target(self):
        doc = " ".join(RejectionRateComparison.within.__doc__.split())
        self.assertIn("the caller's `target_rate` field", doc)
        self.assertIn("does not compute 1/mu", doc)
        self.assertNotIn("of 1/mu AND", doc)

    def test_within_reads_target_rate_not_any_mu(self):
        # 0.9 is no 1/mu of any policy in play here; within judges against it.
        c = RejectionRateComparison(10, 9, 10, 9, Decimal("0.9"))
        self.assertTrue(c.within(Decimal(0)))


def cmp(ha, hk, sa, sk):
    return RejectionRateComparison(
        honest_attempts=ha, honest_accepts=hk,
        simulator_attempts=sa, simulator_accepts=sk,
        target_rate=Decimal("0.5"))


class CountsAreChecked(unittest.TestCase):
    def test_zero_honest_attempts_refused(self):
        with self.assertRaisesRegex(
                SimulatorRejectionError, r"^honest attempts must be positive, got 0$"):
            cmp(0, 0, 4, 2)

    def test_zero_simulator_attempts_refused(self):
        with self.assertRaisesRegex(
                SimulatorRejectionError,
                r"^simulator attempts must be positive, got 0$"):
            cmp(4, 2, 0, 0)

    def test_empty_comparison_refused(self):
        with self.assertRaises(SimulatorRejectionError):
            cmp(0, 0, 0, 0)

    def test_accepts_with_zero_attempts_refused(self):
        with self.assertRaises(SimulatorRejectionError):
            cmp(4, 2, 0, 3)

    def test_negative_attempts_refused(self):
        # The recorded case: rates 2.25 and -0.25, summary 9/4 and 1/-4.
        with self.assertRaises(SimulatorRejectionError):
            RejectionRateComparison(4, 9, -4, 1, Decimal("0.5"))
        with self.assertRaisesRegex(
                SimulatorRejectionError,
                r"^simulator attempts must be positive, got -4$"):
            cmp(4, 2, -4, 1)

    def test_accepts_above_attempts_refused(self):
        with self.assertRaisesRegex(
                SimulatorRejectionError, r"^honest accepts 9 outside \[0, 4\]$"):
            cmp(4, 9, 4, 1)
        with self.assertRaisesRegex(
                SimulatorRejectionError, r"^simulator accepts 5 outside \[0, 4\]$"):
            cmp(4, 1, 4, 5)

    def test_negative_accepts_refused(self):
        with self.assertRaisesRegex(
                SimulatorRejectionError, r"^honest accepts -1 outside \[0, 4\]$"):
            cmp(4, -1, 4, 1)
        with self.assertRaisesRegex(
                SimulatorRejectionError, r"^simulator accepts -1 outside \[0, 4\]$"):
            cmp(4, 1, 4, -1)

    def test_non_integer_counts_refused(self):
        for bad in (True, 2.0, Decimal(2), "2"):
            with self.assertRaisesRegex(
                    SimulatorRejectionError, r"counts must be integers", msg=repr(bad)):
                cmp(4, bad, 4, 1)
            with self.assertRaisesRegex(
                    SimulatorRejectionError, r"counts must be integers", msg=repr(bad)):
                cmp(4, 1, bad, 1)

    def test_boundaries_admitted(self):
        self.assertEqual(cmp(1, 0, 1, 1).honest_rate, Decimal(0))
        self.assertEqual(cmp(1, 0, 1, 1).simulator_rate, Decimal(1))
        self.assertEqual(cmp(3, 3, 2, 0).honest_rate, Decimal(1))


if __name__ == "__main__":
    unittest.main()
