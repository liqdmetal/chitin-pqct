"""Tests that close the survivors of `tools/mutate_ring_challenge.py`.

The campaign's first measurement left 12 of 21 mutants alive. The tests that
name the module change the statement and a commitment and see the challenge
change. They never changed the DOMAIN, so the challenge could stop binding
it; they never moved an element from one commitment row to the next; and
with commitments present the ring degree and modulus are also carried inside
every encoded element, so dropping the explicit `n` and `q` fields from the
hash changed nothing those tests could see.

The seed is checked against a second implementation written here.
"""

import unittest
from hashlib import shake_256

from pqct import ring_challenge as R
from pqct.challenge import sample_sparse_challenge
from pqct.ring_challenge import (
    RingChallengeError,
    RingChallengeParameters,
    derive_ring_challenge,
)
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=8, q=12289, k=1)
CP = RingChallengeParameters(3, 5)
STATEMENT = b"statement"


def el(*coeffs, params=P):
    return RingElement.from_coeffs(coeffs + (0,) * (params.n - len(coeffs)), params)


def frame(*parts):
    out = b"PQCT-RING-FS-V1"
    for part in parts:
        out += len(part).to_bytes(8, "big") + part
    return out


def reference_seed(statement, params, challenge_params, commitments):
    encoded = frame(
        challenge_params.domain,
        statement,
        params.n.to_bytes(4, "big"),
        params.q.to_bytes(8, "big"),
        params.k.to_bytes(4, "big"),
        *(frame(*(element.encode() for element in row)) for row in commitments),
    )
    return shake_256(encoded).digest(32)


class ParameterGates(unittest.TestCase):
    def test_weight_and_bound_must_each_be_positive(self):
        for weight, bound in ((0, 5), (3, 0)):
            with self.assertRaisesRegex(RingChallengeError, "must be positive"):
                RingChallengeParameters(weight, bound)

    def test_the_domain_is_one_to_255_bytes(self):
        for domain in (b"", b"x" * 256):
            with self.assertRaisesRegex(RingChallengeError, "1..255 bytes"):
                RingChallengeParameters(3, 5, domain)
        self.assertEqual(len(RingChallengeParameters(3, 5, b"x" * 255).domain), 255)
        self.assertEqual(RingChallengeParameters(3, 5, b"x").domain, b"x")


class Seed(unittest.TestCase):
    def test_a_frame_is_the_tag_then_length_prefixed_parts(self):
        self.assertEqual(R._frame(b"ab", b"c"), frame(b"ab", b"c"))
        self.assertNotEqual(R._frame(b"ab", b"c"), R._frame(b"a", b"bc"))

    def test_the_seed_matches_a_second_implementation(self):
        a, b, c = el(1), el(0, 2), el(0, 0, 3)
        other_domain = RingChallengeParameters(3, 5, b"another-domain")
        cases = [
            (STATEMENT, P, CP, ()),
            (STATEMENT, P, other_domain, ()),
            (STATEMENT, ToyParameters(n=16, q=12289, k=1), CP, ()),
            (STATEMENT, ToyParameters(n=8, q=257, k=1), CP, ()),
            (STATEMENT, ToyParameters(n=8, q=12289, k=2), CP, ()),
            (STATEMENT, P, CP, ((a, b), (c,))),
            (STATEMENT, P, CP, ((a,), (b, c))),
            (STATEMENT, P, other_domain, ((a, b), (c,))),
        ]
        seeds = [R._hash_seed(*case) for case in cases]
        self.assertEqual(seeds, [reference_seed(*case) for case in cases])
        self.assertEqual(len(set(seeds)), len(seeds))

    def test_a_different_domain_is_a_different_challenge(self):
        commitments = ((el(1), el(0, 2)),)
        other_domain = RingChallengeParameters(3, 5, b"another-domain")
        self.assertNotEqual(
            derive_ring_challenge(STATEMENT, P, CP, commitments),
            derive_ring_challenge(STATEMENT, P, other_domain, commitments),
        )


class Derivation(unittest.TestCase):
    def test_the_challenge_is_the_sampler_on_the_seed_and_its_tagged_extension(self):
        commitments = ((el(1), el(0, 2)), (el(0, 0, 3),))
        seed = reference_seed(STATEMENT, P, CP, commitments)
        expected = sample_sparse_challenge(
            seed + shake_256(seed + b"/retry").digest(32), P, 3, 5
        )
        self.assertEqual(
            derive_ring_challenge(STATEMENT, P, CP, commitments), expected
        )

    def test_a_sampler_failure_is_reported_as_a_ring_challenge_error(self):
        too_heavy = RingChallengeParameters(P.n + 1, 5)
        with self.assertRaises(RingChallengeError):
            derive_ring_challenge(STATEMENT, P, too_heavy, ())


if __name__ == "__main__":
    unittest.main()
