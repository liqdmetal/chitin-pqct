"""Tests that close the survivors of the `pqct/protocol1_sampled.py` campaign.

The tests that name the module run the wrapper end to end and never call its
helpers. `test_protocol1_sampled.py` runs one square fixture (two vectors of
two bits, randomness width one) and checks only that two runs with the same
seed agree, that the rejection plan accepted and that at least one attempt
was used. The balance-transcript spy checks that some streams start with
the module's domain tag, that no untagged stream equals a tagged one and
that no two streams of one run share bytes, and the transaction-proof tests
build one-vector proofs through the wrapper with its default budget and one
key in all four key positions. None of them pins a stream byte for byte, an
attempt number, a published zeta or x, or a mask or rejection plan against
anything but the module itself, so a change to the length or attempt
encoding in the stream framing, to the mask stream's label, to the order in
which p and w or r_e and r_f are passed, to which challenge feeds the
rejection step or to which commitments x is hashed over moves every run
alike. With key_e equal to key_f the verifier cannot tell r_e from r_f, and
the wrapper's own x feeds only the rejection step and the result, not the
proof. A result that reports the budget instead of the accepted attempt, a
loop that skips the last attempt, a search that stops at the first norm
failure and a check of the first rejection stage alone all go unseen. The
only refusal exercised is a zero budget, with any `SampledProtocol1Error`
counting, so no gate message is read: the gates for an empty seed or
statement, a budget of one, empty or ragged witnesses, mismatched commitment
or opening counts, non-bit witnesses and opening widths are never pinned,
the shipped default of 128 is never observed, and the branch that reports a
transcript the verifier refuses is never taken.

Here the wrapper is compared against a second implementation of the attempt
loop written in this file, whose attempt streams are framed by hand and
whose bit and opening scalars are written as literals; the stream framing
is also checked byte for byte against SHAKE-256 computed here. A seed is
chosen so that an attempt rejected only at the second stage comes before the
accepted one, and a tightened g bound makes an attempt whose responses
exceed a norm bound come before the accepted one. The opening helper is
checked on negative coefficients, so a flattening in [0, q) instead of
centered values is seen. A
non-square fixture (one vector, two bits, randomness width three) separates
the dimensions. The same fixture with a key_f that differs from key_e used to
reach the verifier refusal without a mock; since 2026-12-26 the key contract
(key_f == key_e, key_g == base_key) is refused before any attempt is sampled,
and that test pins the up-front refusal instead (see KEY CONTRACT below).
Every refusal is tripped by its own message.

KEY CONTRACT (2026-12-26): the wrapper checked key shapes only, so a key_f
other than key_e ran the sampling loop and failed late as "accepted transcript
failed independent verification", and a key_g that differed from base_key only
on G_m columns whose committed bit is 0 was ACCEPTED, so the outcome revealed
which bits were zero. Both are now refused up front with a named
`SampledProtocol1Error`.

FIXED 2026-12-25 (`WitnessDefectsAreNamedTests` below): the wrapper used to
catch every `RingProtocol1Error` from the equation prover and retry it, so a
deterministic witness defect such as commitments given in reverse order spent
the whole default budget and was reported as "no accepted Protocol 1
transcript in 128 deterministic attempts"; `max_attempts=True` was accepted
as a budget of one and reported "in True deterministic attempts", 2.5
escaped as a raw `TypeError`, and a sampling failure such as p = 0 escaped
as a raw `SamplingError`. The wrapper now checks the key shapes, the
witness against its commitments and the vector count once, before the
loop, and the distribution once for p and w, and names each defect in a
`SampledProtocol1Error`; inside the loop it retries only the three response
norm failures and a rejection, and raises any other prover refusal at once;
and it refuses a budget that is not an int, or is a bool. Every test in that
class except `test_each_norm_failure_is_retried` (which already passed) fails
on the module as it stood at fcb83c1.
"""

import unittest
from dataclasses import replace
from decimal import Decimal
from hashlib import shake_256
from unittest import mock

from pqct import protocol1_sampled as M
from pqct.binary_protocol1_ring import (
    RingProtocol1Error,
    RingProtocol1Parameters,
    _derive_x,
    _derive_zeta,
    prove_protocol1_ring,
    verify_protocol1_ring,
)
from pqct.hmc import centered_coefficients
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampled import (
    SampledProtocol1Error,
    SampledProtocol1Result,
    prove_protocol1_ring_sampled,
)
from pqct.protocol1_sampling import (
    Protocol1DistributionParameters,
    XofByteSource,
    build_rejection_plan,
    sample_protocol1_masks,
)
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.special_soundness import toy_fixture

P8 = ToyParameters(n=8, q=12289, k=1)
Q = P8.q
STATEMENT = b"sampled-statement"
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
PAPER = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=2, challenge_coefficient_bound=1,
    B=1, p=1, k=2, m=1, d=8, phi1=2, phi2=8,
)
# Same bounds with the g bound tightened to 10: attempt 1 of b"sampled-seed"
# fails the g norm check, attempt 2 is accepted.
TIGHT = RingProtocol1Parameters(2, 1, 10, PAPER.zg_bound, PAPER.zb_bound)
# A g bound of one half admits only g = 0, which no attempt produces.
NONE_PASS = RingProtocol1Parameters(2, 1, Decimal("0.5"), PAPER.zg_bound, PAPER.zb_bound)
# Attempt 1 of b"sampled-seed" has |z_g| about 12.9 and |z_b| about 36.2,
# attempt 2 about 10.7 and 22.2: each bound below fails attempt 1 alone.
TIGHT_ZG = RingProtocol1Parameters(2, 1, PAPER.g_bound, 11, PAPER.zb_bound)
TIGHT_ZB = RingProtocol1Parameters(2, 1, PAPER.g_bound, PAPER.zg_bound, 30)


def el(*coeffs, params=P8):
    return RingElement.from_coeffs(
        tuple(c % params.q for c in coeffs) + (0,) * (params.n - len(coeffs)), params)


def material(seed, label, attempt):
    """The attempt-stream seed, framed by hand."""
    return (b"PQCT-PROTOCOL1-SAMPLED-V1" + len(seed).to_bytes(4, "big") + seed
            + len(label).to_bytes(2, "big") + label + attempt.to_bytes(8, "big"))


def first_block(seed, label, attempt):
    """The first 128 bytes an attempt stream yields, from SHAKE-256 directly."""
    m = material(seed, label, attempt)
    return shake_256(b"PQCT-PROTOCOL1-RNG-V2" + len(m).to_bytes(4, "big") + m
                     + (0).to_bytes(8, "big")).digest(128)


class Square:
    """The fixture of the existing tests: two vectors of two bits, m = 1."""

    def __init__(self):
        fx = toy_fixture()
        self.keys = (fx.base, fx.e, fx.f, fx.g)
        self.bits = fx.bits
        self.openings = fx.openings
        self.commitments = fx.commitments()
        self.bit_scalars = ((0, 1), (1, 0))
        self.opening_scalars = ((2, 0, 0, 0, 0, 0, 0, 0), (3, 0, 0, 0, 0, 0, 0, 0))
        self.count, self.width, self.m = 2, 2, 1


class NonSquare:
    """One vector of two bits, randomness width three, generated keys."""

    def __init__(self, distinct_f=False):
        base = generate_hmc_key(b"ns-base", P8, 3, 2, ring_rows=1)
        e = generate_hmc_key(b"ns-e", P8, 3, 2, ring_rows=1)
        # The verifier checks x*E + F against one commitment under key_e and
        # x*(weighted bit commitments) + G against one under key_g, so F must
        # share key_e and G must share the base key.
        f = generate_hmc_key(b"ns-f", P8, 3, 2, ring_rows=1) if distinct_f else e
        g = base
        self.keys = (base, e, f, g)
        self.bits = ((el(1), el(0)),)
        self.openings = ((el(1), el(-1), el(0, 2)),)
        self.commitments = (base.commit(self.bits[0], self.openings[0]),)
        self.bit_scalars = ((1, 0),)
        self.opening_scalars = ((1, 0, 0, 0, 0, 0, 0, 0,
                                 -1, 0, 0, 0, 0, 0, 0, 0,
                                 0, 2, 0, 0, 0, 0, 0, 0),)
        self.count, self.width, self.m = 1, 2, 3


NS_PARAMS = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=2, challenge_coefficient_bound=1,
    B=1, p=1, k=2, m=3, d=8, phi1=2, phi2=8,
)


def reference(fx, seed, p, w, params, max_attempts):
    """A second implementation of the wrapper's attempt loop."""
    base, e, f, g = fx.keys
    zeta = _derive_zeta(STATEMENT, base, e, f, g, fx.commitments, params)
    for attempt in range(1, max_attempts + 1):
        masks = sample_protocol1_masks(
            XofByteSource(material(seed, b"masks", attempt)), P8,
            fx.count, fx.width, fx.m, p, w, DIST)
        try:
            proof = prove_protocol1_ring(
                STATEMENT, base, e, f, g, fx.commitments, fx.bits, fx.openings,
                masks.t, masks.r_e, masks.r_f, masks.r_t, params, zeta=zeta)
        except RingProtocol1Error:
            continue
        x = _derive_x(STATEMENT, base, e, f, g, fx.commitments,
                      (proof.commitment_e, proof.commitment_f, proof.commitment_g),
                      zeta, params)
        plan = build_rejection_plan(
            XofByteSource(material(seed, b"rejection", attempt)), masks,
            centered_coefficients(x), fx.bit_scalars, fx.opening_scalars, DIST)
        if plan.accepted:
            assert verify_protocol1_ring(STATEMENT, base, e, f, g, fx.commitments, proof, params)
            return SampledProtocol1Result(proof, masks, plan, zeta, x, attempt)
    return None


def run(fx, seed=b"sampled-seed", p=1, w=2, params=PAPER, **kwargs):
    return prove_protocol1_ring_sampled(
        seed, STATEMENT, *fx.keys, fx.commitments, fx.bits, fx.openings,
        p, w, DIST, params, **kwargs)


def run_with(fx, statement=STATEMENT, seed=b"sampled-seed", commitments=None,
             bits=None, openings=None, **kwargs):
    return prove_protocol1_ring_sampled(
        seed, statement, *fx.keys,
        fx.commitments if commitments is None else commitments,
        fx.bits if bits is None else bits,
        fx.openings if openings is None else openings,
        1, 2, DIST, PAPER, **kwargs)


class AttemptSourceTests(unittest.TestCase):
    def test_stream_framing_byte_for_byte(self):
        for seed, label, attempt in ((b"seed", b"lab", 0),
                                     (b"abc", b"rejection", 258),
                                     (b"s" * 300, b"masks", 2 ** 40 + 7)):
            with self.subTest(seed=seed[:8], label=label, attempt=attempt):
                self.assertEqual(M._attempt_source(seed, label, attempt).read(128),
                                 first_block(seed, label, attempt))

    def test_each_input_is_refused_by_message(self):
        for args in ((b"", b"masks", 1), (b"seed", b"", 1), (b"seed", b"masks", -1)):
            with self.subTest(args=args):
                with self.assertRaisesRegex(SampledProtocol1Error,
                                            "^invalid attempt source inputs$"):
                    M._attempt_source(*args)


class BitScalarTests(unittest.TestCase):
    def test_bits_become_scalars_in_order(self):
        bits = ((el(1), el(1), el(0)), (el(0), el(0), el(1)))
        self.assertEqual(M._bit_scalars(bits), ((1, 1, 0), (0, 0, 1)))

    def test_non_bits_are_refused_by_message(self):
        for bad in (el(2), el(-1), el(0, 1), el(1, 0, 0, 0, 0, 0, 0, 1), el(2, 1)):
            with self.subTest(bad=bad.coeffs):
                with self.assertRaisesRegex(
                        SampledProtocol1Error,
                        "^bits must be constant ring polynomials equal to 0 or 1$"):
                    M._bit_scalars(((el(0), bad),))


class OpeningScalarTests(unittest.TestCase):
    def test_openings_flatten_to_centered_coefficients(self):
        rows = ((el(1, -1), el(0, 0, 0, 0, 0, 0, 0, 5)), (el(-3), el(4, 2)))
        self.assertEqual(M._opening_scalars(rows, 2), (
            (1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5),
            (-3, 0, 0, 0, 0, 0, 0, 0, 4, 2, 0, 0, 0, 0, 0, 0),
        ))

    def test_wrong_width_is_refused_by_message(self):
        for rows in (((el(1),),), ((el(1), el(2), el(3)),)):
            with self.subTest(width=len(rows[0])):
                with self.assertRaisesRegex(
                        SampledProtocol1Error,
                        "^opening width differs from HMC randomness width$"):
                    M._opening_scalars(rows, 2)


class WrapperAgainstReferenceTests(unittest.TestCase):
    def setUp(self):
        self.sq = Square()

    def test_default_seed_accepts_at_attempt_two(self):
        # attempt 1 is refused at the first rejection stage
        got = run(self.sq, max_attempts=512)
        self.assertEqual(got, reference(self.sq, b"sampled-seed", 1, 2, PAPER, 512))
        self.assertEqual(got.attempts, 2)
        self.assertEqual(got.masks.t1, Decimal(8).sqrt())   # p*sqrt(2*w*k), p=1 w=2 k=2
        self.assertTrue(got.rejection.accepted)

    def test_budget_of_exactly_the_accepted_attempt(self):
        got = run(self.sq, max_attempts=2)
        self.assertEqual(got.attempts, 2)
        self.assertEqual(got, reference(self.sq, b"sampled-seed", 1, 2, PAPER, 2))

    def test_budget_one_short_is_refused_by_message(self):
        with self.assertRaisesRegex(
                SampledProtocol1Error,
                "^no accepted Protocol 1 transcript in 1 deterministic attempts$"):
            run(self.sq, max_attempts=1)

    def test_p_and_w_are_passed_in_order(self):
        got = run(self.sq, p=2, w=1, max_attempts=1)
        self.assertEqual(got, reference(self.sq, b"sampled-seed", 2, 1, PAPER, 1))
        self.assertEqual(got.attempts, 1)
        self.assertEqual(got.masks.t1, Decimal(4))          # 2*sqrt(2*1*2)

    def test_second_stage_rejection_is_retried(self):
        # b"seed-3": attempt 1 passes the first stage only, attempt 2 accepts
        got = run(self.sq, seed=b"seed-3", max_attempts=8)
        self.assertEqual(got.attempts, 2)
        self.assertEqual(got, reference(self.sq, b"seed-3", 1, 2, PAPER, 8))

    def test_norm_failure_is_retried(self):
        got = run(self.sq, params=TIGHT, max_attempts=8)
        self.assertEqual(got.attempts, 2)
        self.assertEqual(got, reference(self.sq, b"sampled-seed", 1, 2, TIGHT, 8))

    def test_shipped_default_budget_is_128(self):
        with self.assertRaisesRegex(
                SampledProtocol1Error,
                "^no accepted Protocol 1 transcript in 128 deterministic attempts$"):
            run(self.sq, params=NONE_PASS)

    def test_non_square_fixture(self):
        ns = NonSquare()
        expected = reference(ns, b"ns-seed", 1, 2, NS_PARAMS, 64)
        self.assertIsNotNone(expected)
        got = run(ns, seed=b"ns-seed", params=NS_PARAMS, max_attempts=64)
        self.assertEqual(got, expected)
        self.assertEqual(len(got.masks.t), 1)
        self.assertEqual(len(got.masks.t[0]), 2)
        self.assertEqual(len(got.masks.r_e), 3)

    def test_distinct_e_and_f_keys_are_refused_before_any_attempt(self):
        # PIN CHANGED 2026-12-26 because the contract moved: this used to pin
        # the late "accepted transcript failed independent verification". The
        # key contract is now checked once, before the loop samples anything.
        with mock.patch.object(M, "sample_protocol1_masks",
                               side_effect=AssertionError("sampled")) as sampler:
            with self.assertRaisesRegex(
                    SampledProtocol1Error,
                    "^Protocol 1 key contract refused: F key must equal E key$"):
                run(NonSquare(distinct_f=True), seed=b"ns-seed", params=NS_PARAMS,
                    max_attempts=64)
        self.assertEqual(sampler.call_count, 0)

    def test_a_g_key_off_base_only_on_a_zero_bit_column_is_refused(self):
        # NonSquare commits the bits (1, 0). A key_g equal to base_key except in
        # G_m column 1, whose bit is 0, used to prove successfully, while
        # column 0 failed: the outcome told which committed bit was zero.
        ns = NonSquare()
        base, e, f, _ = ns.keys
        other = generate_hmc_key(b"ns-other", P8, 3, 2, ring_rows=1)
        for column in (0, 1):
            rows = tuple(
                tuple(other.G_m[r][c] if c == column else base.G_m[r][c]
                      for c in range(len(base.G_m[r])))
                for r in range(len(base.G_m)))
            ns.keys = (base, e, f, replace(base, G_m=rows))
            with self.subTest(column=column):
                with self.assertRaisesRegex(
                        SampledProtocol1Error,
                        "^Protocol 1 key contract refused: G key must equal base key$"):
                    run(ns, seed=b"ns-seed", params=NS_PARAMS, max_attempts=64)

    def test_verifier_refusal_is_reported(self):
        with mock.patch.object(M, "verify_protocol1_ring", lambda *a, **k: False):
            with self.assertRaisesRegex(
                    SampledProtocol1Error,
                    "^accepted transcript failed independent verification$"):
                run(self.sq, max_attempts=512)


class WrapperGateTests(unittest.TestCase):
    def setUp(self):
        self.sq = Square()

    def refused(self, message, **kwargs):
        kwargs.setdefault("max_attempts", 1)
        with self.assertRaisesRegex(SampledProtocol1Error, message):
            run_with(self.sq, **kwargs)

    def test_empty_seed_and_statement(self):
        self.refused("^seed and statement cannot be empty$", seed=b"")
        self.refused("^seed and statement cannot be empty$", statement=b"")

    def test_non_positive_budget(self):
        self.refused("^max_attempts must be positive$", max_attempts=0)
        self.refused("^max_attempts must be positive$", max_attempts=-1)

    def test_empty_witness(self):
        one = el(1)
        self.refused("^bit witness cannot be empty$",
                     bits=((),), commitments=((one,),), openings=((one,),))
        self.refused("^bit witness cannot be empty$",
                     bits=(), commitments=(), openings=())

    def test_counts_must_match(self):
        sq = self.sq
        self.refused("^witness and commitment dimensions differ$",
                     commitments=sq.commitments[:1])
        self.refused("^witness and commitment dimensions differ$",
                     openings=sq.openings[:1])

    def test_ragged_bits(self):
        sq = self.sq
        self.refused("^bit widths differ$", bits=(sq.bits[0], sq.bits[1][:1]))
        self.refused("^bit widths differ$", bits=(sq.bits[0][:1], sq.bits[1]))

    def test_non_bit_and_wide_opening_through_the_wrapper(self):
        sq = self.sq
        self.refused("^bits must be constant ring polynomials equal to 0 or 1$",
                     bits=(sq.bits[0], (el(2), el(0))))
        self.refused("^opening width differs from HMC randomness width$",
                     openings=(sq.openings[0], (el(3), el(0))))


class WitnessDefectsAreNamedTests(unittest.TestCase):
    """Deterministic defects are named once; only norm failures and rejections retry."""

    def setUp(self):
        self.sq = Square()

    def test_reversed_commitments_are_named_without_spending_the_budget(self):
        reversed_commitments = tuple(reversed(self.sq.commitments))
        with self.assertRaisesRegex(
                SampledProtocol1Error,
                "^Protocol 1 witness refused: bit commitment 0 does not match witness$"):
            run_with(self.sq, commitments=reversed_commitments)
        calls = []
        with mock.patch.object(M, "sample_protocol1_masks",
                               side_effect=lambda *a, **k: calls.append(1)):
            with self.assertRaises(SampledProtocol1Error):
                run_with(self.sq, commitments=reversed_commitments)
        self.assertEqual(calls, [])

    def test_mismatched_key_shapes_are_named(self):
        sq = self.sq
        wide = generate_hmc_key(b"wide-e", P8, 2, 4, ring_rows=1)
        with self.assertRaisesRegex(
                SampledProtocol1Error,
                "^Protocol 1 witness refused: all Protocol 1 commitment keys must "
                "share ring, row, and randomness shapes$"):
            prove_protocol1_ring_sampled(
                b"sampled-seed", STATEMENT, sq.keys[0], wide, sq.keys[2], sq.keys[3],
                sq.commitments, sq.bits, sq.openings, 1, 2, DIST, PAPER)

    def test_too_many_vectors_is_named(self):
        with self.assertRaisesRegex(
                SampledProtocol1Error,
                "^Protocol 1 witness refused: unsupported vector count$"):
            run(self.sq, params=replace(PAPER, max_vectors=1))

    def test_other_prover_refusal_is_raised_on_the_first_attempt(self):
        # key_e with the right shape but message width 3 instead of S*width = 2.
        # key_f is the same key: since 2026-12-26 key_f != key_e is refused up
        # front, and this test is about a refusal raised inside the loop.
        ns = NonSquare()
        base, _, _, g = ns.keys
        e3 = generate_hmc_key(b"ns-e3", P8, 3, 3, ring_rows=1)
        f = e3
        calls = []
        real = M.sample_protocol1_masks

        def counted(*args, **kwargs):
            calls.append(1)
            return real(*args, **kwargs)

        with mock.patch.object(M, "sample_protocol1_masks", side_effect=counted):
            with self.assertRaisesRegex(
                    SampledProtocol1Error,
                    "^Protocol 1 prover refused: E/F message width must equal S "
                    "times bit width$"):
                prove_protocol1_ring_sampled(
                    b"ns-seed", STATEMENT, base, e3, f, g, ns.commitments, ns.bits,
                    ns.openings, 1, 2, DIST, NS_PARAMS)
        self.assertEqual(calls, [1])

    def test_each_norm_failure_is_retried(self):
        for params in (TIGHT, TIGHT_ZG, TIGHT_ZB):
            with self.subTest(params=params):
                got = run(self.sq, params=params, max_attempts=8)
                self.assertEqual(got.attempts, 2)
                self.assertEqual(got, reference(self.sq, b"sampled-seed", 1, 2, params, 8))

    def test_budget_must_be_an_int_and_not_a_bool(self):
        for budget in (True, False, 2.5, 2.0, "2", None, Decimal(2)):
            with self.subTest(budget=budget):
                with self.assertRaisesRegex(SampledProtocol1Error,
                                            "^max_attempts must be an int$"):
                    run_with(self.sq, max_attempts=budget)

    def test_sampling_failure_is_the_module_error(self):
        for p, w in ((0, 2), (1, 0), (-1, 2)):
            with self.subTest(p=p, w=w):
                with self.assertRaisesRegex(
                        SampledProtocol1Error,
                        "^Protocol 1 sampling refused: p, w and k must be positive$"):
                    run(self.sq, p=p, w=w)


class PublishedChallengesAreVerifiedTests(unittest.TestCase):
    """The verifier's verdict covers the published zeta and x.

    From the adversarial review: the wrapper derived x a second time, fed it
    to the rejection step and published it, but never handed it to the
    verifier, so a wrapper-side x that differed from the x inside the proof
    was published and used for the rejection decision unseen. The wrapper now
    passes its zeta and x to the verifier, which refuses either one if it
    differs from its own Fiat-Shamir derivation. Both tests fail on the module
    as it stood at 1417fc8.
    """

    def setUp(self):
        self.sq = Square()

    def test_verifier_is_handed_the_published_zeta_and_x(self):
        seen = []

        def spy(*args, **kwargs):
            seen.append(kwargs)
            return verify_protocol1_ring(*args, **kwargs)

        with mock.patch.object(M, "verify_protocol1_ring", side_effect=spy):
            got = run(self.sq, max_attempts=512)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].get("zeta"), got.zeta)
        self.assertEqual(seen[0].get("challenge_x"), got.x)
        self.assertNotIn("enforce_fiat_shamir", seen[0])

    def test_a_wrapper_x_that_differs_from_the_proof_is_refused(self):
        real = M._derive_x

        def off_by_one(*args, **kwargs):
            return real(*args, **kwargs).add(el(1))

        with mock.patch.object(M, "_derive_x", side_effect=off_by_one):
            with self.assertRaisesRegex(
                    SampledProtocol1Error,
                    "^accepted transcript failed independent verification$"):
                run(self.sq, max_attempts=512)


if __name__ == "__main__":
    unittest.main()
