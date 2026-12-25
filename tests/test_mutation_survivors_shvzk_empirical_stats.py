"""Tests that close the survivors of the `pqct/shvzk_empirical_stats.py` campaign.

Of the test files that name the module, one only lists its hashlib import in
a census; the other calls only `collision_aware_stats`, on one data set
binned by an explicit two-byte prefix. It reads the bin and distinct
counts and an exact TV of 1, compares the two collision probabilities with
each other (so the same wrong formula on both sides passes), and checks only
that the min-entropy bounds are nonnegative. The empty-input check accepts any
`EmpiricalStatsError`, so a gate that lets the empty set through and fails
later on another message still passes, and only an empty left set is tried.
The chi-square distance, the pooled collision probability, the sample counts
and any TV below 1 are never read, so neither is the TV's halving or its cap
at 1; the one- and two-sample collision branches, the zero-width prefix, the
default prefix width and the nonnegative-prefix gate are never exercised, and
the private TV's own empty-histogram gate is not reachable through the public
functions. `collision_aware_digest_stats`
and `marginal_integer_stats` are never called at all, so the digest width,
its 1..32 gate, the hash prefix it keeps, the marginal means, variances,
distinct count, TV and gate can all be wrong unseen.

Here every published field is compared, whole, with values written by hand
in this file (fractions worked out from the bucket counts, SHA-256 prefixes
pinned as hex), at widths other than the defaults; each default is checked
on input where the widths one below and one above give different answers;
the sample counts are read on sets of unequal size; generators are accepted
as sample sets, since the module copies them before binning; each gate is
tripped by its own message on both sides of its boundary; and the TV cap at 1
is checked on input where unclamped Decimal rounding lands above 1.
"""

import math
import unittest
from collections import Counter
from dataclasses import asdict
from decimal import Context, Decimal, localcontext
from fractions import Fraction
from hashlib import sha256

from pqct import shvzk_empirical_stats as S
from pqct.shvzk_empirical_stats import (
    EmpiricalStatsError,
    MarginalIntegerStats,
    collision_aware_digest_stats,
    collision_aware_stats,
    marginal_integer_stats,
)

# Prefix data set, binned on one byte:
#   left  buckets a:3 b:1 c:1          (5 samples, exact a1:2 a2 b1 c1)
#   right buckets a:1 b:2 d:1 e:1      (5 samples, exact a1 b2 b3 d1 e1)
P_LEFT = (b"a1", b"a1", b"a2", b"b1", b"c1")
P_RIGHT = (b"a1", b"b2", b"b3", b"d1", b"e1")
P_EXPECTED = {
    "samples_left": 5,
    "samples_right": 5,
    "bins": 5,
    "left_distinct": 3,
    "right_distinct": 4,
    "pooled_distinct": 5,
    # exact: |2-1|/5 + 3 left-only/5 + 4 right-only/5 = 8/5, halved
    "exact_histogram_tv": Fraction(4, 5),
    # a: 2^2/4, b: 1^2/3, c, d, e: 1^2/1 each
    "chi_square_distance": Fraction(1) + Fraction(1, 3) + 3,
    # 3*2 / (5*4)
    "collision_probability_left": Fraction(3, 10),
    # 2*1 / (5*4)
    "collision_probability_right": Fraction(1, 10),
    # pooled a:4 b:3 c d e, 10 samples: (12 + 6) / 90
    "pooled_collision_probability": Fraction(1, 5),
    "left_min_entropy_lower_bound": -math.log2(3 / 5),
    "right_min_entropy_lower_bound": -math.log2(2 / 5),
}

# Digest data set at one byte. SHA-256 prefixes, pinned:
#   b"1" -> 6b86..., b"12" -> 6b51..., b"x" -> 2d71...
# so at one byte b"1" and b"12" share bucket 6b, and at two bytes they do not.
#   left  b"1", b"12", b"1"   -> bucket 6b:3
#   right b"12", b"x"         -> 6b:1, 2d:1
D_LEFT = (b"1", b"12", b"1")
D_RIGHT = (b"12", b"x")
D_EXPECTED = {
    "samples_left": 3,
    "samples_right": 2,
    "bins": 2,
    "left_distinct": 1,
    "right_distinct": 2,
    "pooled_distinct": 2,
    # exact: |2/3 - 0| + |1/3 - 1/2| + |0 - 1/2| = 4/3, halved
    "exact_histogram_tv": Fraction(2, 3),
    # 6b: (3-1)^2/4, 2d: (0-1)^2/1
    "chi_square_distance": Fraction(2),
    "collision_probability_left": Fraction(1),
    "collision_probability_right": Fraction(0),
    # pooled 6b:4 2d:1, 5 samples: 12 / 20
    "pooled_collision_probability": Fraction(3, 5),
    "left_min_entropy_lower_bound": 0.0,
    "right_min_entropy_lower_bound": 1.0,
}


class StatsAssertions(unittest.TestCase):
    def assertStats(self, stats, expected):
        got = asdict(stats)
        self.assertEqual(set(got), set(expected))
        for key, want in expected.items():
            value = got[key]
            if isinstance(want, int) and not isinstance(want, bool):
                self.assertIs(type(value), int, key)
                self.assertEqual(value, want, key)
            elif isinstance(want, Fraction):
                self.assertIsInstance(value, Decimal, key)
                self.assertLess(abs(Fraction(value) - want), Fraction(1, 10 ** 24), key)
            else:
                self.assertIsInstance(value, Decimal, key)
                self.assertAlmostEqual(float(value), want, places=12, msg=key)


class PinnedHashes(unittest.TestCase):
    def test_the_sha256_prefixes_the_digest_tests_rely_on(self):
        self.assertEqual(sha256(b"1").digest()[:2].hex(), "6b86")
        self.assertEqual(sha256(b"12").digest()[:2].hex(), "6b51")
        self.assertEqual(sha256(b"x").digest()[:2].hex(), "2d71")
        self.assertNotEqual(sha256(b"1").digest()[-1:], sha256(b"12").digest()[-1:])
        # b"157" and b"251" share two digest bytes and differ in the third.
        self.assertEqual(sha256(b"157").digest()[:3].hex(), "c75de2")
        self.assertEqual(sha256(b"251").digest()[:3].hex(), "c75d3f")


class PrefixStats(StatsAssertions):
    def test_every_field_at_a_one_byte_prefix(self):
        self.assertStats(collision_aware_stats(P_LEFT, P_RIGHT, prefix_bytes=1), P_EXPECTED)

    def test_the_default_prefix_is_two_bytes(self):
        # three bytes would split abc from abd
        stats = collision_aware_stats((b"abc", b"abd"), (b"abc",))
        self.assertEqual((stats.bins, stats.left_distinct, stats.right_distinct), (1, 1, 1))
        # one byte would merge ab with ac
        stats = collision_aware_stats((b"ab",), (b"ac",))
        self.assertEqual(stats.bins, 2)

    def test_sample_counts_on_unequal_sets(self):
        stats = collision_aware_stats((b"a",), (b"a", b"b"), prefix_bytes=1)
        self.assertEqual((stats.samples_left, stats.samples_right), (1, 2))

    def test_generators_are_accepted(self):
        stats = collision_aware_stats((v for v in P_LEFT), (v for v in P_RIGHT), prefix_bytes=1)
        self.assertStats(stats, P_EXPECTED)

    def test_a_zero_byte_prefix_is_one_bin(self):
        stats = collision_aware_stats(P_LEFT, P_RIGHT, prefix_bytes=0)
        self.assertEqual(stats.bins, 1)
        self.assertEqual(stats.chi_square_distance, 0)

    def test_a_negative_prefix_is_refused(self):
        with self.assertRaisesRegex(EmpiricalStatsError, r"^prefix_bytes must be nonnegative$"):
            collision_aware_stats(P_LEFT, P_RIGHT, prefix_bytes=-1)

    def test_empty_sets_are_refused_by_name(self):
        with self.assertRaisesRegex(EmpiricalStatsError, r"^left sample set cannot be empty$"):
            collision_aware_stats((), (b"x",))
        with self.assertRaisesRegex(EmpiricalStatsError, r"^right sample set cannot be empty$"):
            collision_aware_stats((b"x",), ())

    def test_single_samples_have_zero_collision_probability(self):
        stats = collision_aware_stats((b"a",), (b"b",))
        self.assertEqual(stats.collision_probability_left, 0)
        self.assertEqual(stats.collision_probability_right, 0)
        self.assertEqual(stats.pooled_collision_probability, 0)

    def test_a_colliding_pair_has_collision_probability_one(self):
        stats = collision_aware_stats((b"aa", b"ab"), (b"b",), prefix_bytes=1)
        self.assertEqual(stats.collision_probability_left, 1)
        self.assertEqual(stats.collision_probability_right, 0)
        # pooled a:2 b:1 -> 2 / 6
        self.assertLess(abs(Fraction(stats.pooled_collision_probability) - Fraction(1, 3)),
                        Fraction(1, 10 ** 24))


class DigestStats(StatsAssertions):
    def test_every_field_at_a_one_byte_digest(self):
        self.assertStats(collision_aware_digest_stats(D_LEFT, D_RIGHT, digest_bytes=1), D_EXPECTED)

    def test_the_default_digest_is_two_bytes(self):
        # one byte would merge the 6b86 and 6b51 buckets
        stats = collision_aware_digest_stats((b"1",), (b"12",))
        self.assertEqual(stats.bins, 2)
        self.assertEqual(stats.chi_square_distance, 2)
        # three bytes would split c75de2 from c75d3f
        stats = collision_aware_digest_stats((b"157",), (b"251",))
        self.assertEqual(stats.bins, 1)
        self.assertEqual(stats.chi_square_distance, 0)

    def test_generators_are_accepted(self):
        stats = collision_aware_digest_stats((v for v in D_LEFT), (v for v in D_RIGHT), digest_bytes=1)
        self.assertStats(stats, D_EXPECTED)

    def test_the_full_32_byte_digest_is_accepted(self):
        stats = collision_aware_digest_stats((b"1", b"12"), (b"x",), digest_bytes=32)
        self.assertEqual((stats.bins, stats.left_distinct, stats.right_distinct), (3, 2, 1))

    def test_widths_outside_1_to_32_are_refused(self):
        for width in (0, 33, -1):
            with self.subTest(width=width):
                with self.assertRaisesRegex(EmpiricalStatsError, r"^digest_bytes must be in 1\.\.32$"):
                    collision_aware_digest_stats(D_LEFT, D_RIGHT, digest_bytes=width)

    def test_empty_sets_are_refused_by_name(self):
        with self.assertRaisesRegex(EmpiricalStatsError, r"^left sample set cannot be empty$"):
            collision_aware_digest_stats((), (b"x",))
        with self.assertRaisesRegex(EmpiricalStatsError, r"^right sample set cannot be empty$"):
            collision_aware_digest_stats((b"x",), ())


class MarginalStats(unittest.TestCase):
    def test_every_field(self):
        # left 1,2,2,5: mean 10/4, variance (2.25+0.25+0.25+6.25)/4
        # right 2,3,3,4,-2: mean 10/5, variance (0+1+1+4+16)/5
        # TV: 1/4 + |1/2-1/5| + 1/4 + 2/5 + 1/5 + 1/5 = 8/5, halved
        stats = marginal_integer_stats([1, 2, 2, 5], [2, 3, 3, 4, -2])
        self.assertEqual(stats, MarginalIntegerStats(
            left_count=4,
            right_count=5,
            left_mean=Decimal("2.5"),
            right_mean=Decimal("2"),
            left_variance=Decimal("2.25"),
            right_variance=Decimal("4.4"),
            distinct_values=6,
            exact_tv=Decimal("0.8"),
        ))

    def test_either_empty_side_is_refused(self):
        for left, right in (([1], []), ([], [1])):
            with self.subTest(left=left, right=right):
                with self.assertRaisesRegex(EmpiricalStatsError,
                                            r"^marginal sample sets cannot be empty$"):
                    marginal_integer_stats(left, right)


class TotalVariation(unittest.TestCase):
    def test_the_tv_is_capped_at_exactly_one(self):
        # One value against 28 disjoint ones: at Decimal's default 28 digits
        # the sum of 1/2 and 28 halves of 1/28 rounds to
        # 1.000000000000000000000000001. The module computes in the caller's
        # thread-local context, which importing pqct raises to 80 digits in
        # the importing thread, so the 28-digit context is set here.
        with localcontext(Context(prec=28)):
            self.assertEqual(marginal_integer_stats([0], list(range(1, 29))).exact_tv,
                             Decimal(1))
            stats = collision_aware_stats((b"L",), tuple(b"%02d" % i for i in range(28)))
            self.assertEqual(stats.exact_histogram_tv, Decimal(1))

    def test_an_empty_histogram_is_refused_by_message(self):
        with self.assertRaisesRegex(EmpiricalStatsError, r"^histograms cannot be empty$"):
            S._tv(Counter(), Counter({b"a": 1}))
        with self.assertRaisesRegex(EmpiricalStatsError, r"^histograms cannot be empty$"):
            S._tv(Counter({b"a": 1}), Counter())


if __name__ == "__main__":
    unittest.main()
