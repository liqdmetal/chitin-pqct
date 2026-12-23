"""Kill the survivors of the `zeta_grinding` mutation campaign.

`tools/mutate_zeta_grinding.py` scored 18 killed / 10 survived. The report's
refusals were well pinned; what survived was the SIMULATION feeding it. The
shipped sampler emits exactly +-peak at exactly `weight` positions and never a
zero divisor, so on honest runs the minimum-tracking, the peak flag, the probe
count and the per-attempt seed are all dead code: a simulation that recorded
nothing would return the same report. These tests feed the simulation a
sampler that DOES produce a favourable zeta and require the report to say so.
"""

import hashlib
import unittest
from unittest import mock

import pqct.zeta_grinding as Z


def _reference(seed, n, weight, peak, prefix):
    digest = hashlib.shake_256(prefix + seed).digest(4 * n)
    out, placed, cursor = [0] * n, 0, 0
    while placed < weight:
        if cursor + 4 > len(digest):
            digest, cursor = hashlib.shake_256(digest).digest(4 * n), 0
        word = int.from_bytes(digest[cursor:cursor + 4], "big")
        cursor += 4
        if out[word % n]:
            continue
        out[word % n] = peak if (word >> 16) & 1 else -peak
        placed += 1
    return tuple(out)


class Sampler(unittest.TestCase):
    def test_the_sampler_is_domain_separated(self):
        got = Z.sample_challenge(b"statement", 16, 4, 1)
        self.assertEqual(got, _reference(b"statement", 16, 4, 1, b"CHITIN-ZETA-GRIND|"))
        self.assertNotEqual(got, _reference(b"statement", 16, 4, 1, b""))

    def test_both_signs_occur(self):
        seen = {c for i in range(8) for c in Z.sample_challenge(bytes([i]), 16, 4, 3)}
        self.assertEqual(seen, {-3, 0, 3})


class Measures(unittest.TestCase):
    def test_the_peak_is_a_magnitude(self):
        self.assertEqual(Z.effective_peak((-3, 0, 1)), 3)

    def test_the_probe_multiplies_in_the_negacyclic_ring(self):
        # (1 + X)(1 - X) = 1 - X^2 = 2 mod (X^2 + 1): non-zero mod 5.
        # In the cyclic ring X^2 = 1 and the product would vanish.
        self.assertFalse(Z.is_zero_divisor_cheap((1, 1), 2, 5))

    def test_the_probe_tries_adjacent_pairs(self):
        # The same product is 2 = 0 mod 2, and no unit vector annihilates 1 + X.
        self.assertTrue(Z.is_zero_divisor_cheap((1, 1), 2, 2))


class Simulation(unittest.TestCase):
    N, WEIGHT, PEAK = 8, 3, 2

    def run_with(self, zetas, **kw):
        seeds = []

        def sampler(seed, n, weight, peak):
            seeds.append(seed)
            return zetas[len(seeds) - 1]

        with mock.patch.object(Z, "sample_challenge", sampler):
            report = Z.simulate_grinding(
                len(zetas), n=self.N, weight=self.WEIGHT, peak=self.PEAK, **kw)
        return report, seeds

    nominal = (2, -2, 2, 0, 0, 0, 0, 0)

    def test_every_attempt_derives_its_own_zeta(self):
        _, seeds = self.run_with([self.nominal] * 5)
        self.assertEqual(len(set(seeds)), 5)

    def test_a_reduced_peak_is_recorded_and_flagged(self):
        report, _ = self.run_with([self.nominal, (1, -1, 1, 0, 0, 0, 0, 0), self.nominal])
        self.assertEqual(report.minimum_peak_seen, 1)
        self.assertIs(report.peak_ever_below_nominal, True)
        self.assertEqual(report.bound_unavailable, "favourable_zeta_found")
        self.assertIsNone(report.grinding_advantage_bound)

    def test_a_thin_challenge_is_recorded(self):
        report, _ = self.run_with([self.nominal, (2, 0, 0, 0, 0, 0, 0, 0), self.nominal])
        self.assertEqual(report.minimum_weight_seen, 1)

    def test_zero_divisors_are_counted_only_when_probed(self):
        with mock.patch.object(Z, "is_zero_divisor_cheap", return_value=True):
            probed, _ = self.run_with([self.nominal] * 3)
            unprobed, _ = self.run_with([self.nominal] * 3, zero_divisor_probe=False)
        self.assertEqual(probed.zero_divisors_found, 3)
        self.assertEqual(probed.bound_unavailable, "favourable_zeta_found")
        self.assertEqual(unprobed.zero_divisors_found, 0)


if __name__ == "__main__":
    unittest.main()
