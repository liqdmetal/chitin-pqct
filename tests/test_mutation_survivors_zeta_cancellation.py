"""Tests that close the survivors of the `pqct/zeta_cancellation.py` campaign.

The tests that name the module draw every zeta from the sparse-challenge
sampler, whose largest positive coefficient already equals the peak, and use
only the default or a far-off budget (1 and 64). So the budget boundary, where
the peak equals the budget, is never reached, and a peak that ignores negative
coefficients reads the same. The deviations are never compared with -zeta and
1, only checked for being nonzero; with four accounts only `found` and the
account count are read, so a deviation tuple of the wrong length goes unseen.
`CancellationResult` is never built with `found` false, so `exploitable` and
the verdict cannot be told apart from the budget test. The refusal of one
account is accepted on any `CancellationError` without its message, and the
result's `zeta_known` flag is never read. Of the published dictionaries only
the verdict phrases, the status, a few phrases of the gap prose, two
inflation fields and the sparsity count are read: the summary's numeric lines,
`unit_infinity_norm`, `inflation`, the whole `finding` text, the rest of the
gap prose, the accounts and budget `assessment` passes to the search, and both
default budgets can carry any value.

Here zeta is written out by hand with mixed signs (and once with all
positive coefficients), the expected deviations, peaks, dictionaries
and prose texts are written in this file, the cancellation is re-checked
with a negacyclic product written in this file, the result dataclass is built
directly for the cases the search never produces, and each refusal is matched
by its message.
"""

import unittest

from pqct.ring_commitment import RingElement, ToyParameters
from pqct.zeta_cancellation import (
    CancellationError,
    CancellationResult,
    assessment,
    norm_inflation_factor,
    trivial_cancellation,
)

P = ToyParameters(n=8, q=97, k=1)
# Mixed signs: centred peak 5 sits on a NEGATIVE coefficient; 4 nonzero, 3 positive.
ZMIX = RingElement.from_coeffs((3, 0, -5, 0, 2, 0, 0, 1), P)
# All nonnegative: the negation has no positive coefficient at all.
ZPOS = RingElement.from_coeffs((4, 0, 0, 7, 0, 0, 0, 0), P)

UNIT = (1, 0, 0, 0, 0, 0, 0, 0)
ZERO = (0,) * 8

VERDICT_YES = (
    "AGGREGATE CHECK CONTRIBUTES NO SOUNDNESS once zeta is "
    "known: small deviations cancel in the aggregate, so "
    "security rests entirely on the per-account equations"
)
VERDICT_NO = (
    "the constructed cancellation d_0 = -zeta*d_1 does not pass "
    "the norm gate here; the aggregate check retains some "
    "soundness against it even with zeta known (NOT a proof -- "
    "only this one construction was tried, and a shorter "
    "cancellation may exist)"
)
INTERPRETATION = (
    "a forced cancellation d_0 = -zeta*d_1 inflates the deviation "
    "by the challenge's peak coefficient, so with a small verifier "
    "norm budget the forced value is REJECTED by the norm gate even "
    "though it cancels algebraically"
)
RESIDUAL_GAP = (
    "SUPERSEDED IN PART -- see pqct/cancellation_bound.py. This "
    "module tests only the CHEAPEST cancellation (unit deviation on "
    "one account), which is inflated to the challenge peak p. A "
    "follow-up brute-force search over ALL small deviations found "
    "the minimum is ALSO p (flat across q from 97 to 12289), so "
    "this module's conclusion happens to hold -- but for a "
    "different reason than a sqrt(q) lattice bound, which was "
    "tested and REFUTED. The real open question is the shortest "
    "vector of the negacyclic circulant lattice at the paper's "
    "n = 64, which exhaustive search cannot reach and which needs "
    "LLL/BKZ. Do not bank the 320-bit saving on either module."
)
ZMIX_INFLATION = {
    "zeta_nonzero_coefficients": 4,
    "zeta_peak_coefficient": 5,
    "unit_infinity_norm": 1,
    "product_infinity_norm": 5,
    "inflation": 5,
    "interpretation": INTERPRETATION,
}


def negacyclic(a, b, q):
    """Product modulo x^n + 1, written out here."""
    n = len(a)
    out = [0] * n
    for i in range(n):
        for j in range(n):
            if i + j < n:
                out[i + j] += a[i] * b[j]
            else:
                out[i + j - n] -= a[i] * b[j]
    return [c % q for c in out]


def aggregate(zeta, deviations, q):
    """sum_i zeta^i d_i, computed independently of the module."""
    total = [0] * len(zeta)
    power = list(UNIT)
    for d in deviations:
        total = [(x + y) % q for x, y in zip(total, negacyclic(power, d, q))]
        power = negacyclic(power, zeta, q)
    return total


def coeffs(result):
    return [d.coeffs for d in result.deviations]


def expected_finding(inflated, budget, within):
    return (
        "Cancellations always EXIST for known zeta (solve "
        "d_0 = -zeta*d_1), so the question is purely whether one fits "
        "inside the verifier's norm budget. Multiplying by a sparse "
        "challenge inflates an infinity-norm-1 deviation to "
        "%d, versus a budget of %d. On this instance the forced deviation is "
        % (inflated, budget)
        + ("WITHIN budget, so the aggregate check adds no soundness."
           if within else
           "OUTSIDE budget, so the norm gate blocks the cheapest "
           "cancellation.")
    )


class ResultLogic(unittest.TestCase):
    def test_the_budget_boundary_is_inclusive_and_nothing_found_is_not_exploitable(self):
        r = CancellationResult(accounts=3, zeta_known=False, found=False,
                               deviations=(), max_coefficient=2, norm_budget=2)
        self.assertTrue(r.within_budget)
        self.assertFalse(r.exploitable)
        self.assertEqual(r.summary(), {
            "accounts": 3,
            "zeta_known": False,
            "found_cancellation": False,
            "max_coefficient": 2,
            "norm_budget": 2,
            "within_norm_budget": True,
            "exploitable": False,
            "verdict": VERDICT_NO,
        })

    def test_a_found_cancellation_over_budget_is_not_exploitable(self):
        r = CancellationResult(accounts=5, zeta_known=True, found=True,
                               deviations=(), max_coefficient=3, norm_budget=2)
        self.assertFalse(r.within_budget)
        self.assertFalse(r.exploitable)
        self.assertEqual(r.summary(), {
            "accounts": 5,
            "zeta_known": True,
            "found_cancellation": True,
            "max_coefficient": 3,
            "norm_budget": 2,
            "within_norm_budget": False,
            "exploitable": False,
            "verdict": VERDICT_NO,
        })

    def test_found_and_within_is_exploitable(self):
        r = CancellationResult(accounts=2, zeta_known=True, found=True,
                               deviations=(), max_coefficient=1, norm_budget=4)
        self.assertTrue(r.exploitable)
        self.assertEqual(r.summary()["verdict"], VERDICT_YES)


class AccountGate(unittest.TestCase):
    def test_fewer_than_two_accounts_are_refused_by_message(self):
        for accounts in (1, 0):
            with self.subTest(accounts=accounts):
                with self.assertRaisesRegex(
                    CancellationError, r"^need at least two accounts to cancel$"
                ):
                    trivial_cancellation(ZMIX, accounts)

    def test_two_accounts_are_accepted(self):
        self.assertEqual(trivial_cancellation(ZMIX, 2).accounts, 2)


class TrivialCancellation(unittest.TestCase):
    def test_deviations_are_minus_zeta_then_the_unit(self):
        r = trivial_cancellation(ZMIX, accounts=2, norm_budget=5)
        self.assertEqual(coeffs(r), [(94, 0, 5, 0, 95, 0, 0, 96), UNIT])
        self.assertEqual(aggregate(ZMIX.coeffs, coeffs(r), 97), [0] * 8)
        self.assertTrue(r.found)
        self.assertTrue(r.zeta_known)
        self.assertEqual(r.max_coefficient, 5)
        self.assertEqual(r.norm_budget, 5)
        # The peak equals the budget: inclusive, so exploitable.
        self.assertTrue(r.within_budget)
        self.assertTrue(r.exploitable)

    def test_more_accounts_are_padded_with_zeros_to_the_count(self):
        r = trivial_cancellation(ZMIX, accounts=4, norm_budget=3)
        self.assertEqual(
            coeffs(r), [(94, 0, 5, 0, 95, 0, 0, 96), UNIT, ZERO, ZERO]
        )
        self.assertEqual(aggregate(ZMIX.coeffs, coeffs(r), 97), [0] * 8)
        self.assertTrue(r.found)
        self.assertEqual(r.max_coefficient, 5)
        self.assertFalse(r.within_budget)

    def test_a_positive_zeta_peaks_on_its_negated_coefficient(self):
        r = trivial_cancellation(ZPOS, accounts=3, norm_budget=7)
        self.assertEqual(coeffs(r), [(93, 0, 0, 90, 0, 0, 0, 0), UNIT, ZERO])
        self.assertEqual(r.max_coefficient, 7)
        self.assertTrue(r.found)

    def test_default_budget_is_one(self):
        self.assertEqual(trivial_cancellation(ZMIX, 2).norm_budget, 1)


class Inflation(unittest.TestCase):
    def test_mixed_sign_zeta_report_whole(self):
        self.assertEqual(norm_inflation_factor(ZMIX), ZMIX_INFLATION)

    def test_positive_zeta_report_whole(self):
        self.assertEqual(norm_inflation_factor(ZPOS), {
            "zeta_nonzero_coefficients": 2,
            "zeta_peak_coefficient": 7,
            "unit_infinity_norm": 1,
            "product_infinity_norm": 7,
            "inflation": 7,
            "interpretation": INTERPRETATION,
        })


class Assessment(unittest.TestCase):
    def _expected(self, budget, within):
        return {
            "accounts": 2,
            "zeta_known": True,
            "found_cancellation": True,
            "max_coefficient": 5,
            "norm_budget": budget,
            "within_norm_budget": within,
            "exploitable": within,
            "verdict": VERDICT_YES if within else VERDICT_NO,
        }

    def _check(self, report, budget, within):
        self.assertEqual(report["cancellation"], self._expected(budget, within))
        self.assertEqual(report["inflation"], ZMIX_INFLATION)
        self.assertEqual(report["finding"], expected_finding(5, budget, within))
        self.assertEqual(report["residual_gap"], RESIDUAL_GAP)
        self.assertEqual(report["status"], "NARROWED, not closed")
        self.assertEqual(
            set(report), {"cancellation", "inflation", "finding",
                          "residual_gap", "status"}
        )

    def test_budget_at_the_peak_is_within(self):
        self._check(assessment(ZMIX, norm_budget=5), 5, True)

    def test_tight_budget_is_outside(self):
        self._check(assessment(ZMIX, norm_budget=1), 1, False)

    def test_default_budget_is_one(self):
        self._check(assessment(ZMIX), 1, False)


if __name__ == "__main__":
    unittest.main()
