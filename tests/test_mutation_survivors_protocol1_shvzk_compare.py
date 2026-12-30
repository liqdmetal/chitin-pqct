"""Tests that close the survivors of the `pqct/protocol1_shvzk_compare.py` campaign.

The tests that name the module run `compare_fixed_challenge` on one fixture
with zeta = x = 1 and read it through bands: both total-variation figures lie
in [0, 1], a rejection rate is nonnegative, a mean log acceptance is finite
and at most 0, a marginal has a positive count, two runs on the same seed are
equal, and two g positions give different samples. Nothing is compared with
an independent value. With zeta = 1 every zeta power is 1, so a weighting that
never advances the power or a power that starts at zeta changes nothing they
look at; with x = 1 the challenge never scales a term. The witness is two
rows by two columns, so exchanging the row count and the bit width anywhere
goes unseen, and F and G always share the keys the public equations need, so
the honest verifier never refuses and ignoring its verdict goes unseen too. No histogram, rate, mean, published
statistic or sample tuple is checked against a figure worked out elsewhere,
so a wrong byte-source label, a wrong divisor, a swapped argument or a
published field filled from the wrong counter goes unseen; only ignoring the
honest rejection decision outright is noticed. The response encoding is only
compared with itself, and the transcript encoding never directly. Of the
input gates only the zero sample count and an out-of-range g position are
tried, and with `assertRaises` alone, so any `SHVZKComparisonError` counts:
the zero count is refused later by the distance helper even with its own gate
gone, and the out-of-range position is (5, 5), far from the boundary. The
framing, the byte source, the histogram ordering, both distance helpers, the
constant-bit check, `_rejection_for_masks`, the dataclass defaults and its
`binned_stats`, `digest_stats` and rate properties are never called directly,
and nothing they return is compared with a value of its own.

Here the comparison is run with zeta and x both non-trivial, on fixtures where
the honest prover is accepted, refused by the norm bound, refused by the
verifier (F under a key that does not close the equations) and refused by the
rejection step, and the simulator is both accepted and refused; one fixture
has two rows by three columns, and one run has no honest accept while the
simulator accepts. Each result is
compared field by field with a second implementation of the experiment
written in this file (its own framing, byte-source seeds, zeta weighting,
histograms, rational distances and sample collection, built from the
sampling, prover, verifier and simulator modules). Small helpers are called
directly against hand-written bytes and closed forms, and every gate is
tripped by its own message.
"""

import inspect
import unittest
from collections import Counter
from decimal import ROUND_DOWN, Context, Decimal, localcontext
from fractions import Fraction
from unittest import mock

from pqct import protocol1_shvzk_compare as C
from pqct.binary_protocol1_ring import (
    RingProtocol1Error,
    RingProtocol1Parameters,
    RingProtocol1Proof,
    build_protocol1_ring_transcript,
    verify_protocol1_ring,
)
from pqct.hmc import bounded_ring_element, centered_coefficients
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import (
    Protocol1DistributionParameters,
    SamplingError,
    XofByteSource,
    build_rejection_plan,
    sample_gaussian_ring_vector,
    sample_protocol1_masks,
)
from pqct.protocol1_rejection_audit import RejectionAuditError
from pqct.protocol1_simulator import SimulationError, simulate_protocol1_ring
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.shvzk_empirical_stats import (
    collision_aware_digest_stats,
    collision_aware_stats,
    marginal_integer_stats,
)

P = ToyParameters(n=8, q=12289, k=1)
P_OTHER = ToyParameters(n=8, q=7681, k=1)


def el(*coeffs, params=P):
    return bounded_ring_element(tuple(coeffs) + (0,) * (params.n - len(coeffs)), params)


ONE = el(1)
ZERO = el(0)
ZETA = el(0, 1)          # X
X = el(1, 0, 1)          # 1 + X^2, weight 2, coefficients in {0, 1}

BASE = generate_hmc_key(b"shvzk-compare|base", P, 1, 2, ring_rows=1)
KEY_E = generate_hmc_key(b"shvzk-compare|e", P, 1, 4, ring_rows=1)
# The public equations close only when F shares E's key and G the base key.
KEY_F = KEY_E
KEY_G = BASE
OTHER_F = generate_hmc_key(b"shvzk-compare|f-other", P, 1, 4, ring_rows=1)
OTHER_G = generate_hmc_key(b"shvzk-compare|g-other", P, 1, 2, ring_rows=1)
FOREIGN_G = generate_hmc_key(b"shvzk-compare|g-foreign", P_OTHER, 1, 2, ring_rows=1)

BITS = ((ZERO, ONE), (ONE, ZERO))
OPENINGS = ((el(1, 0, 0, 1),), (el(2, 1),))
COMMITMENTS = tuple(BASE.commit(b, o) for b, o in zip(BITS, OPENINGS))
SQUARE = ((BASE, KEY_E, KEY_F, KEY_G), COMMITMENTS, BITS, OPENINGS)

# Two rows by three columns, so rows and columns cannot stand in for each other.
BASE3 = generate_hmc_key(b"shvzk-compare|base3", P, 1, 3, ring_rows=1)
KEY_E6 = generate_hmc_key(b"shvzk-compare|e6", P, 1, 6, ring_rows=1)
BITS3 = ((ONE, ZERO, ONE), (ZERO, ONE, ONE))
OPENINGS3 = ((el(1, 1),), (el(0, 2),))
COMMITMENTS3 = tuple(BASE3.commit(b, o) for b, o in zip(BITS3, OPENINGS3))
WIDE3 = ((BASE3, KEY_E6, KEY_E6, BASE3), COMMITMENTS3, BITS3, OPENINGS3)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
WIDE = RingProtocol1Parameters(2, 1, 10 ** 6, 10 ** 6, 10 ** 6)
TIGHT = RingProtocol1Parameters(2, 1, 10, 40, 60)
MID = RingProtocol1Parameters(2, 1, 12, 10 ** 6, 10 ** 6)
# Distances are compared as rationals to this tolerance, well inside the
# default 28-digit Decimal precision, so no import-time context is relied on.
TOL = Fraction(1, 10 ** 20)

TAG = b"PQCT-SHVZK-COMPARE-V1"
REJECT = b"PQCT-SHVZK-COMPARE-REJECT-V1"


# ---------------------------------------------------------------- reference

def frame(*parts):
    out = TAG
    for part in parts:
        out += len(part).to_bytes(8, "big") + part
    return out


def enc_vec(values):
    return frame(*(v.encode() for v in values))


def enc_rows(rows):
    return frame(*(enc_vec(r) for r in rows))


def enc_response(proof):
    return frame(enc_rows(proof.responses_g), enc_vec(proof.response_zg),
                 enc_vec(proof.response_zb))


def enc_transcript(statement, keys, public, zeta, x, proof):
    return frame(statement, *(k.encode() for k in keys), enc_rows(public),
                 zeta.encode(), x.encode(), enc_vec(proof.commitment_e),
                 enc_vec(proof.commitment_f), enc_vec(proof.commitment_g),
                 enc_response(proof))


def src(seed, label, index, attempt=0):
    return XofByteSource(frame(seed, label, index.to_bytes(8, "big"),
                               attempt.to_bytes(8, "big")))


def poly_mul(a, b):
    """Negacyclic product mod x^n + 1, written out on integer lists."""
    n = len(a)
    out = [0] * n
    for i, u in enumerate(a):
        for j, v in enumerate(b):
            if i + j < n:
                out[i + j] += u * v
            else:
                out[i + j - n] -= u * v
    return out


def weighted(rows, zeta):
    """sum_i zeta^i * rows[i], on raw coefficients."""
    n, q = zeta.params.n, zeta.params.q
    total = [[0] * n for _ in rows[0]]
    power = [1] + [0] * (n - 1)
    for row in rows:
        for c, value in enumerate(row):
            term = poly_mul(power, list(value.coeffs))
            total[c] = [a + b for a, b in zip(total[c], term)]
        power = poly_mul(power, list(zeta.coeffs))
    return tuple(RingElement.from_coeffs([v % q for v in col], zeta.params) for col in total)


def frac_tv(left, right, n):
    keys = set(left) | set(right)
    return min(Fraction(1), sum(Fraction(abs(left[k] - right[k]), 2 * n) for k in keys))


def frac_cond_tv(left, right, la, ra):
    if la <= 0 or ra <= 0:
        return Fraction(1)
    keys = (set(left) | set(right)) - {REJECT}
    return min(Fraction(1), sum(abs(Fraction(left[k], la) - Fraction(right[k], ra)) / 2
                                for k in keys))


def items(counter):
    return tuple(k for k, c in counter.items() for _ in range(c))


def reference(seed, statement, keys, public, bits, openings, p, w, dist, params,
              zeta, x, samples, g_position=(0, 0)):
    base, ke, kf, kg = keys
    rows, width, m = len(bits), len(bits[0]), base.randomness_width
    bit_ints = tuple(tuple(centered_coefficients(b)[0] for b in row) for row in bits)
    open_ints = tuple(tuple(c for e in row for c in centered_coefficients(e)) for row in openings)
    opening_profile = dist.profiles(p, w, width, m, P.n)[1]
    if g_position[0] >= rows or g_position[1] >= width:
        raise AssertionError("reference: g_position outside the witness")
    hr, sr, ht, st = Counter(), Counter(), Counter(), Counter()
    hcr, scr, hct, sct = Counter(), Counter(), Counter(), Counter()
    ha = sa = 0
    logs = []
    hg, sg, hzg, szg, hzb, szb = [], [], [], [], [], []
    kinds = {"honest-norm": 0, "honest-rej": 0, "honest-contract": 0, "sim-reject": 0}
    for index in range(samples):
        h_ok, h_proof, h_zb = False, None, None
        try:
            masks = sample_protocol1_masks(src(seed, b"honest-masks", index), P, rows,
                                           width, m, p, w, dist)
            h_proof = build_protocol1_ring_transcript(
                statement, base, ke, kf, kg, public, bits, openings, masks.t,
                masks.r_e, masks.r_f, masks.r_t, params, zeta=zeta, challenge_x=x)
            h_ok = verify_protocol1_ring(statement, base, ke, kf, kg, public, h_proof,
                                         params, zeta=zeta, challenge_x=x,
                                         enforce_fiat_shamir=False)
            if h_ok:
                h_zb = x.mul(openings[0][0]).add(masks.r_t[0][0])
                plan = build_rejection_plan(src(seed, b"honest-rejection", index), masks,
                                            centered_coefficients(x), bit_ints, open_ints, dist)
                h_ok = plan.accepted
                if h_ok:
                    pr = plan.probability
                    logs.append(pr.ln() if pr > 0 else Decimal("-Infinity"))
                else:
                    kinds["honest-rej"] += 1
        except (RingProtocol1Error, SamplingError, TypeError, ValueError) as error:
            h_ok = False
            # Since 2026-12-26 the equation prover refuses keys outside the
            # Protocol 1 key contract before building anything.
            if str(error) in ("F key must equal E key", "G key must equal base key"):
                kinds["honest-contract"] += 1
            else:
                kinds["honest-norm"] += 1
        s_ok, s_proof, comps = False, None, ()
        try:
            s_src = src(seed, b"simulator-responses", index)
            s_masks = sample_protocol1_masks(s_src, P, rows, width, m, p, w, dist)
            zg = sample_gaussian_ring_vector(s_src, P, m, s_masks.opening_profile)
            comps = tuple(sample_gaussian_ring_vector(s_src, P, m, s_masks.opening_profile)
                          for _ in range(rows))
            e_rand = sample_gaussian_ring_vector(src(seed, b"simulator-E-randomness", index),
                                                 P, m, opening_profile)
            s_proof = simulate_protocol1_ring(
                statement, base, ke, kf, kg, public, zeta, x, s_masks.t, zg,
                weighted(comps, zeta), params, commitment_e_randomness=e_rand,
                response_zb_components=comps).proof
            s_ok = verify_protocol1_ring(statement, base, ke, kf, kg, public, s_proof,
                                         params, zeta=zeta, challenge_x=x,
                                         enforce_fiat_shamir=False)
        except (SimulationError, SamplingError, TypeError, ValueError):
            s_ok = False
        if h_ok:
            ha += 1
            r = enc_response(h_proof)
            t = enc_transcript(statement, keys, public, zeta, x, h_proof)
            for counter, key in ((hr, r), (ht, t), (hcr, r), (hct, t)):
                counter[key] += 1
            hg.extend(centered_coefficients(h_proof.responses_g[g_position[0]][g_position[1]]))
            hzg.extend(centered_coefficients(h_proof.response_zg[0]))
            hzb.extend(centered_coefficients(h_zb))
        else:
            hr[REJECT] += 1
            ht[REJECT] += 1
        if s_ok:
            sa += 1
            r = enc_response(s_proof)
            t = enc_transcript(statement, keys, public, zeta, x, s_proof)
            for counter, key in ((sr, r), (st, t), (scr, r), (sct, t)):
                counter[key] += 1
            sg.extend(centered_coefficients(s_proof.responses_g[g_position[0]][g_position[1]]))
            szg.extend(centered_coefficients(s_proof.response_zg[0]))
            szb.extend(centered_coefficients(comps[0][0]))
        else:
            kinds["sim-reject"] += 1
            sr[REJECT] += 1
            st[REJECT] += 1
    hist = lambda c: tuple(sorted(c.items()))
    exact = {
        "samples": samples, "honest_accepts": ha, "simulator_accepts": sa,
        "honest_response_histogram": hist(hr), "simulator_response_histogram": hist(sr),
        "honest_transcript_histogram": hist(ht), "simulator_transcript_histogram": hist(st),
        "honest_conditioned_response_histogram": hist(hcr),
        "simulator_conditioned_response_histogram": hist(scr),
        "honest_conditioned_transcript_histogram": hist(hct),
        "simulator_conditioned_transcript_histogram": hist(sct),
        "response_stats": collision_aware_digest_stats(items(hr), items(sr), digest_bytes=2),
        "transcript_stats": collision_aware_digest_stats(items(ht), items(st), digest_bytes=2),
        "simulator_mean_log_acceptance": None,
        "marginal_g_stats": marginal_integer_stats(hg, sg) if hg and sg else None,
        "marginal_zg_stats": marginal_integer_stats(hzg, szg) if hzg and szg else None,
        "marginal_zb_stats": marginal_integer_stats(hzb, szb) if hzb and szb else None,
        "honest_g_samples": tuple(hg), "honest_zg_samples": tuple(hzg),
        "honest_zb_samples": tuple(hzb),
    }
    rational = {
        "response_tv": frac_tv(hr, sr, samples),
        "transcript_tv": frac_tv(ht, st, samples),
        "conditioned_response_tv": frac_cond_tv(hcr, scr, ha, sa),
        "conditioned_transcript_tv": frac_cond_tv(hct, sct, ha, sa),
        "honest_rejection_rate": Fraction(samples - ha, samples),
        "simulator_rejection_rate": Fraction(samples - sa, samples),
    }
    mean = sum(logs, Decimal(0)) / Decimal(len(logs)) if logs else None
    return exact, rational, mean, kinds


def run(seed, samples, params=TIGHT, fixture=SQUARE, **kw):
    keys, commitments, bits, openings = fixture
    return C.compare_fixed_challenge(seed, b"statement", *keys, commitments, bits,
                                     openings, 1, 2, DIST, params, ZETA, X, samples, **kw)


class ComparisonAgainstSecondImplementation(unittest.TestCase):
    def check(self, seed, samples, params=TIGHT, g_position=None, fixture=SQUARE):
        kw = {} if g_position is None else {"g_position": g_position}
        got = run(seed, samples, params, fixture, **kw)
        keys, commitments, bits, openings = fixture
        exact, rational, mean, kinds = reference(
            seed, b"statement", keys, commitments, bits, openings,
            1, 2, DIST, params, ZETA, X, samples, g_position or (0, 0))
        for name, value in exact.items():
            self.assertEqual(getattr(got, name), value, name)
        for name, value in rational.items():
            self.assertLess(abs(Fraction(getattr(got, name)) - value), TOL, name)
        if mean is None:
            self.assertIsNone(got.honest_mean_log_acceptance)
        else:
            self.assertLess(abs(Fraction(got.honest_mean_log_acceptance) - Fraction(mean)),
                            TOL)
        self.assertEqual(got.honest_acceptance_rate, Decimal(got.honest_accepts) / samples)
        self.assertEqual(got.simulator_acceptance_rate,
                         Decimal(got.simulator_accepts) / samples)
        return got, kinds

    def test_tight_bounds_mix_every_outcome(self):
        got, kinds = self.check(b"mix-seed", 48)
        # The fixture must reach every branch the comparison has.
        self.assertGreater(got.honest_accepts, 1)
        self.assertGreater(kinds["honest-norm"], 0)
        self.assertGreater(kinds["honest-rej"], 0)
        self.assertGreater(got.simulator_accepts, 1)
        self.assertGreater(kinds["sim-reject"], 0)
        self.assertNotEqual(got.honest_accepts, got.simulator_accepts)

    def test_witness_bearing_g_position(self):
        got, _ = self.check(b"pos-seed", 32, g_position=(0, 1))
        self.assertTrue(got.honest_g_samples)

    def test_wide_bounds(self):
        got, _ = self.check(b"wide-seed", 24, WIDE)
        self.assertGreater(got.simulator_accepts, got.honest_accepts)

    def test_default_g_position_is_row_zero_column_zero(self):
        # No g_position is passed; the reference collects g at (0, 0).
        got, _ = self.check(b"pos-seed", 16)
        self.assertTrue(got.honest_g_samples)

    def test_two_rows_by_three_columns(self):
        # Column 2 exists only because the width is 3, not the row count 2.
        got, kinds = self.check(b"ns-a", 24, MID, g_position=(1, 2), fixture=WIDE3)
        self.assertGreater(got.honest_accepts, 0)
        self.assertGreater(kinds["honest-norm"], 0)
        self.assertGreater(kinds["honest-rej"], 0)
        self.assertGreater(got.simulator_accepts, 0)
        self.assertGreater(kinds["sim-reject"], 0)

    def test_no_honest_accept_leaves_the_marginals_empty(self):
        got, _ = self.check(b"ns-a", 24, TIGHT, fixture=WIDE3)
        self.assertEqual(got.honest_accepts, 0)
        self.assertGreater(got.simulator_accepts, 0)
        self.assertEqual((got.marginal_g_stats, got.marginal_zg_stats, got.marginal_zb_stats),
                         (None, None, None))
        self.assertIsNone(got.honest_mean_log_acceptance)
        self.assertEqual(got.conditioned_response_tv, Decimal(1))

    def test_an_out_of_contract_f_key_is_a_rejection(self):
        # PIN CHANGED 2026-12-26 because the contract moved. F under its own key
        # used to build an honest transcript that the verifier then refused; the
        # equation prover now refuses key_f != key_e before building anything.
        # Either way the sample is a rejection and never reaches the rejection
        # step.
        fixture = ((BASE, KEY_E, OTHER_F, KEY_G), COMMITMENTS, BITS, OPENINGS)
        got, kinds = self.check(b"other-f", 16, WIDE, fixture=fixture)
        self.assertEqual(got.honest_accepts, 0)
        self.assertEqual(kinds["honest-contract"], 16)
        self.assertEqual(kinds["honest-norm"] + kinds["honest-rej"], 0)
        self.assertEqual(got.honest_response_histogram, ((REJECT, 16),))

    def test_a_challenge_weight_above_the_ring_degree_is_refused_up_front(self):
        # PIN MOVED 2026-12-30. A challenge weight above the ring degree
        # (9 > n = 8) used to be built by the prover, handed zeta and x, and
        # refused sample by sample by the verifier, so the comparison reported
        # a 0% honest acceptance rate. The parameters are now checked against
        # the ring before the first sample, and the call is refused by name.
        over_weight = RingProtocol1Parameters(9, 1, 10 ** 6, 10 ** 6, 10 ** 6)
        with self.assertRaisesRegex(
                C.SHVZKComparisonError,
                "^proof parameters refused: challenge weight exceeds the ring degree$"):
            run(b"over-weight", 16, over_weight)
        # Control: the same seed with an in-range weight does accept.
        self.assertGreater(run(b"over-weight", 16, WIDE).honest_accepts, 0)

    def test_a_verifier_refusal_is_a_rejection(self):
        # honest_verifier_verdict_ignored. Every input that made the verifier
        # refuse a transcript the prover had built is now refused before
        # sampling, so the refusal is supplied here: with the verifier
        # answering False, no honest sample may be accepted or reach the
        # rejection step, whatever the seed would otherwise accept.
        self.assertGreater(run(b"over-weight", 16, WIDE).honest_accepts, 0)
        with mock.patch.object(C, "verify_protocol1_ring", lambda *a, **k: False):
            got = run(b"over-weight", 16, WIDE)
        self.assertEqual(got.honest_accepts, 0)
        self.assertEqual(got.simulator_accepts, 0)
        self.assertEqual(got.honest_response_histogram, ((REJECT, 16),))
        self.assertIsNone(got.honest_mean_log_acceptance)


class Gates(unittest.TestCase):
    def raises(self, pattern, **over):
        args = dict(seed=b"gate", statement=b"statement", base_key=BASE, key_e=KEY_E,
                    key_f=KEY_F, key_g=KEY_G, bit_commitments=COMMITMENTS, bits=BITS,
                    openings=OPENINGS, p=1, w=2, distribution=DIST, params=TIGHT,
                    zeta=ZETA, challenge_x=X, samples=4)
        args.update(over)
        with self.assertRaisesRegex(C.SHVZKComparisonError, pattern):
            C.compare_fixed_challenge(**args)

    def test_negative_row_and_column(self):
        self.raises("g_position must be a nonnegative", g_position=(-1, 0))
        self.raises("g_position must be a nonnegative", g_position=(0, -1))

    def test_g_position_length(self):
        self.raises("g_position must be a nonnegative", g_position=(0,))

    def test_g_position_bounds(self):
        self.raises("g_position out of bounds", g_position=(2, 0))
        self.raises("g_position out of bounds", g_position=(0, 2))
        # Two rows by three columns: row 2 is out, column 2 is in, column 3 is out.
        wide = dict(base_key=BASE3, key_e=KEY_E6, key_f=KEY_E6, key_g=BASE3,
                    bit_commitments=COMMITMENTS3, bits=BITS3, openings=OPENINGS3,
                    params=WIDE)
        self.raises("g_position out of bounds", g_position=(2, 0), **wide)
        self.raises("g_position out of bounds", g_position=(0, 3), **wide)

    def test_seed_statement_samples(self):
        self.raises("seed, statement, and samples must be positive", samples=0)
        self.raises("seed, statement, and samples must be positive", samples=-1)
        self.raises("seed, statement, and samples must be positive", statement=b"")
        self.raises("seed, statement, and samples must be positive", seed=b"")

    def test_key_parameters(self):
        for name in ("key_e", "key_f", "key_g"):
            self.raises("commitment-key parameter mismatch", **{name: FOREIGN_G})

    def test_challenge_parameters(self):
        self.raises("challenge parameter mismatch", zeta=el(0, 1, params=P_OTHER))
        self.raises("challenge parameter mismatch", challenge_x=el(1, 0, 1, params=P_OTHER))

    def test_dimensions(self):
        self.raises("public/witness dimensions differ", bit_commitments=())
        self.raises("public/witness dimensions differ", bits=BITS[:1])
        self.raises("public/witness dimensions differ", openings=OPENINGS[:1])
        self.raises("public/witness dimensions differ",
                    bit_commitments=(), bits=(), openings=())


class Framing(unittest.TestCase):
    def test_frame_bytes(self):
        self.assertEqual(C._frame(b"ab", b""),
                         TAG + b"\x00" * 7 + b"\x02" + b"ab" + b"\x00" * 8)
        self.assertEqual(C._frame(b"x" * 300), TAG + b"\x00" * 6 + b"\x01\x2c" + b"x" * 300)

    def test_vectors_and_rows(self):
        a, b = el(3, 1), el(0, 0, 7)
        self.assertEqual(C._encode_vector((a, b)), frame(a.encode(), b.encode()))
        self.assertEqual(C._encode_rows(((a,), (b, a))),
                         frame(frame(a.encode()), frame(b.encode(), a.encode())))

    def proof(self):
        a, b, c, d, e, f, g = (el(i, i + 1) for i in range(7))
        return RingProtocol1Proof((a,), (b,), (c,), ((d, e), (e, d)), (f,), (g,))

    def test_response_tuple(self):
        pr = self.proof()
        self.assertEqual(C.encode_response_tuple(pr), enc_response(pr))

    def test_fixed_transcript(self):
        pr = self.proof()
        keys = (BASE, KEY_E, OTHER_F, OTHER_G)
        self.assertEqual(
            C.encode_fixed_transcript(b"st", *keys, COMMITMENTS, ZETA, X, pr),
            enc_transcript(b"st", keys, COMMITMENTS, ZETA, X, pr))
        with self.assertRaisesRegex(C.SHVZKComparisonError, "statement cannot be empty"):
            C.encode_fixed_transcript(b"", *keys, COMMITMENTS, ZETA, X, pr)


class Source(unittest.TestCase):
    def test_seed_is_the_framed_inputs(self):
        for args in ((b"s", b"l", 0), (b"s", b"l", 3, 5), (b"seed", b"lab", 258, 1)):
            self.assertEqual(C._source(*args).read(64), src(*args).read(64))

    def test_refusals(self):
        for args in ((b"", b"l", 0), (b"s", b"", 0), (b"s", b"l", -1), (b"s", b"l", 0, -1)):
            with self.assertRaisesRegex(C.SHVZKComparisonError,
                                        "invalid comparison source inputs"):
                C._source(*args)


class Weighting(unittest.TestCase):
    def test_closed_form(self):
        rows = ((el(1, 2), el(0, 0, 3)), (el(4), el(5, 0, 0, 0, 0, 0, 0, 1)),
                (el(0, 1), el(2)))
        zeta = el(2, 1)
        self.assertEqual(C._weighted(rows, zeta), weighted(rows, zeta))
        # By hand: one row is returned as is.
        self.assertEqual(C._weighted(((el(1, 2),),), zeta), (el(1, 2),))
        # Two rows: r0 + zeta * r1 with zeta = X: X * (4) = 4X.
        self.assertEqual(C._weighted(((el(1),), (el(4),)), ZETA), (el(1, 4),))

    def test_refusals(self):
        for rows in ((), ((),)):
            with self.assertRaisesRegex(C.SHVZKComparisonError, "empty response matrix"):
                C._weighted(rows, ZETA)
        for rows in (((el(1), el(2)), (el(1),)), ((el(1),), (el(1, params=P_OTHER),))):
            with self.assertRaisesRegex(C.SHVZKComparisonError,
                                        "response matrix dimensions or parameters differ"):
                C._weighted(rows, ZETA)


class Distances(unittest.TestCase):
    def test_histogram_key_is_sorted(self):
        counter = Counter()
        counter[b"z"] += 2
        counter[b"a"] += 1
        counter[b"m"] += 3
        self.assertEqual(C._histogram_key(counter), ((b"a", 1), (b"m", 3), (b"z", 2)))

    def test_tv(self):
        left = Counter({b"a": 3, b"b": 1})
        right = Counter({b"b": 2, b"c": 2})
        # (3 + 1 + 2) / (2 * 4) = 3/4
        self.assertEqual(C._tv(left, right, 4), Decimal("0.75"))
        self.assertEqual(C._tv(left, left, 4), Decimal(0))
        # Counts beyond the stated sample size are capped at 1.
        self.assertEqual(C._tv(Counter({b"a": 4}), Counter({b"b": 4}), 2), Decimal(1))
        for n in (0, -2):
            with self.assertRaisesRegex(C.SHVZKComparisonError,
                                        "sample count must be positive"):
                C._tv(left, right, n)

    def test_conditioned_tv(self):
        left = Counter({b"a": 3, b"b": 1, REJECT: 4})
        right = Counter({b"b": 2, b"c": 2})
        # |3/4| + |1/4 - 1/2| + |1/2| = 1.5, halved: 3/4. REJECT is ignored.
        self.assertEqual(C._conditioned_tv(left, right, 4, 4), Decimal("0.75"))
        # Accept counts are the divisors, not the histogram sizes.
        self.assertEqual(C._conditioned_tv(Counter({b"a": 1}), Counter({b"a": 1}), 2, 4),
                         Decimal("0.125"))
        for la, ra in ((0, 4), (4, 0), (0, 0), (-1, 4)):
            self.assertEqual(C._conditioned_tv(left, right, la, ra), Decimal(1))


class Bits(unittest.TestCase):
    def test_constant_bits(self):
        self.assertEqual(C._constant_bits(((ZERO, ONE), (ONE, ONE))), ((0, 1), (1, 1)))
        for bad in (el(2), el(-1), el(0, 1), el(1, 0, 1), el(0, 0, 0, 0, 0, 0, 0, 1)):
            with self.assertRaisesRegex(C.SHVZKComparisonError,
                                        "comparison requires constant 0/1 ring bits"):
                C._constant_bits(((ONE, bad),))

    def test_opening_coefficients(self):
        self.assertEqual(C._opening_coefficients(((el(1, -2),), (el(0, 3), el(-1)))),
                         ((1, -2, 0, 0, 0, 0, 0, 0),
                          (0, 3, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0)))


class RejectionForMasks(unittest.TestCase):
    def test_matches_the_plan(self):
        bit_ints = ((0, 1), (1, 0))
        open_ints = tuple(tuple(c for e in row for c in centered_coefficients(e))
                          for row in OPENINGS)
        seen = set()
        for index in range(24):
            masks = sample_protocol1_masks(src(b"rfm", b"m", index), P, 2, 2, 1, 1, 2, DIST)
            plan = build_rejection_plan(src(b"rfm", b"r", index), masks,
                                        centered_coefficients(X), bit_ints, open_ints, DIST)
            got = C._rejection_for_masks(src(b"rfm", b"r", index), masks, X, bit_ints,
                                         open_ints, DIST)
            pr = plan.probability
            self.assertEqual(got, (plan.accepted,
                                   pr.ln() if pr > 0 else Decimal("-Infinity")))
            seen.add(plan.accepted)
        self.assertEqual(seen, {True, False})


class SimulatorResponses(unittest.TestCase):
    def test_draw_order_and_weighting(self):
        out = C._sample_simulator_responses(src(b"sim", b"x", 0), P, 2, 2, 1, 1, 2, DIST, ZETA)
        g, zg, zb, comps, masks = out
        s = src(b"sim", b"x", 0)
        ref_masks = sample_protocol1_masks(s, P, 2, 2, 1, 1, 2, DIST)
        ref_zg = sample_gaussian_ring_vector(s, P, 1, ref_masks.opening_profile)
        ref_comps = tuple(sample_gaussian_ring_vector(s, P, 1, ref_masks.opening_profile)
                          for _ in range(2))
        self.assertEqual(masks, ref_masks)
        self.assertEqual(g, ref_masks.t)
        self.assertEqual(zg, ref_zg)
        self.assertEqual(comps, ref_comps)
        self.assertEqual(zb, weighted(ref_comps, ZETA))


class Dataclass(unittest.TestCase):
    def make(self, **over):
        hr = ((b"aa1", 2), (b"ab2", 1))
        sr = ((b"aa1", 1), (b"ac3", 2))
        ht = ((b"tx1", 1), (b"ty2", 2))
        st = ((b"tx1", 3),)
        args = dict(samples=4, honest_accepts=3, simulator_accepts=1,
                    response_tv=Decimal(0), transcript_tv=Decimal(0),
                    honest_response_histogram=hr, simulator_response_histogram=sr,
                    honest_transcript_histogram=ht, simulator_transcript_histogram=st)
        args.update(over)
        return C.FixedChallengeComparison(**args)

    def test_defaults(self):
        r = self.make()
        self.assertEqual(
            (r.honest_conditioned_response_histogram, r.simulator_conditioned_response_histogram,
             r.honest_conditioned_transcript_histogram,
             r.simulator_conditioned_transcript_histogram, r.response_stats,
             r.transcript_stats, r.conditioned_response_tv, r.conditioned_transcript_tv,
             r.honest_rejection_rate, r.simulator_rejection_rate,
             r.honest_mean_log_acceptance, r.simulator_mean_log_acceptance,
             r.marginal_g_stats, r.marginal_zg_stats, r.marginal_zb_stats,
             r.honest_g_samples, r.honest_zg_samples, r.honest_zb_samples),
            ((), (), (), (), None, None, None, None, Decimal(0), Decimal(0), None, None,
             None, None, None, (), (), ()))

    def test_rates(self):
        r = self.make()
        self.assertEqual(r.honest_acceptance_rate, Decimal("0.75"))
        self.assertEqual(r.simulator_acceptance_rate, Decimal("0.25"))

    def test_items_expand_counts(self):
        r = self.make()
        self.assertEqual(r._items(r.honest_response_histogram), (b"aa1", b"aa1", b"ab2"))

    def test_binned_stats(self):
        r = self.make()
        hr, sr = (b"aa1", b"aa1", b"ab2"), (b"aa1", b"ac3", b"ac3")
        ht, st = (b"tx1", b"ty2", b"ty2"), (b"tx1", b"tx1", b"tx1")
        for kw, prefix in (({}, 2), ({"prefix_bytes": 1}, 1)):
            self.assertEqual(r.binned_stats(**kw),
                             (collision_aware_stats(hr, sr, prefix_bytes=prefix),
                              collision_aware_stats(ht, st, prefix_bytes=prefix)))
        # The default prefix of 2 separates b"ty2" from b"tx1"; a prefix of 1 does not.
        self.assertNotEqual(r.binned_stats()[1], r.binned_stats(1)[1])
        self.assertNotEqual(r.binned_stats()[0], r.binned_stats(1)[0])

    def test_digest_stats(self):
        r = self.make()
        hr, sr = (b"aa1", b"aa1", b"ab2"), (b"aa1", b"ac3", b"ac3")
        ht, st = (b"tx1", b"ty2", b"ty2"), (b"tx1", b"tx1", b"tx1")
        for kw, size in (({}, 2), ({"digest_bytes": 1}, 1), ({"digest_bytes": 3}, 3)):
            self.assertEqual(r.digest_stats(**kw),
                             (collision_aware_digest_stats(hr, sr, digest_bytes=size),
                              collision_aware_digest_stats(ht, st, digest_bytes=size)))
        # Eighty distinct keys a side: a one-byte digest (256 bins) must
        # collide, a two-byte digest separates them, so the default shows.
        hr = tuple(b"h%03d" % i for i in range(80))
        sr = tuple(b"s%03d" % i for i in range(80))
        ht = tuple(b"t%03d" % i for i in range(80))
        st = tuple(b"u%03d" % i for i in range(80))
        wide = self.make(honest_response_histogram=tuple((k, 1) for k in hr),
                         simulator_response_histogram=tuple((k, 1) for k in sr),
                         honest_transcript_histogram=tuple((k, 1) for k in ht),
                         simulator_transcript_histogram=tuple((k, 1) for k in st))
        expected = (collision_aware_digest_stats(hr, sr, digest_bytes=2),
                    collision_aware_digest_stats(ht, st, digest_bytes=2))
        self.assertEqual(wide.digest_stats(), expected)
        self.assertNotEqual(wide.digest_stats(1)[0], expected[0])
        self.assertNotEqual(wide.digest_stats(1)[1], expected[1])


class FindingsClosed(unittest.TestCase):
    """The ROADMAP code findings for this module, each pinned by behaviour."""

    def test_no_dead_simulator_log_list(self):
        # The simulator has no rejection gate, so its mean log acceptance is
        # always None; a log list that is never appended to is dead code.
        self.assertNotIn("simulator_logs", inspect.getsource(C))
        self.assertIn("always None", C.FixedChallengeComparison.__doc__)
        self.assertIsNone(run(b"mix-seed", 8).simulator_mean_log_acceptance)

    def test_published_collision_statistics_are_not_one_bin(self):
        # Every key starts with the shared domain tag, so a two-byte prefix
        # puts every sample in one bin. The published statistics bin on a
        # digest instead.
        got = run(b"mix-seed", 48)
        self.assertGreater(got.response_stats.bins, 1)
        self.assertGreater(got.transcript_stats.bins, 1)
        hr = got._items(got.honest_response_histogram)
        sr = got._items(got.simulator_response_histogram)
        ht = got._items(got.honest_transcript_histogram)
        st = got._items(got.simulator_transcript_histogram)
        self.assertEqual(got.response_stats,
                         collision_aware_digest_stats(hr, sr, digest_bytes=2))
        self.assertEqual(got.transcript_stats,
                         collision_aware_digest_stats(ht, st, digest_bytes=2))

    def gate_args(self, **over):
        args = dict(seed=b"gate", statement=b"statement", base_key=BASE, key_e=KEY_E,
                    key_f=KEY_F, key_g=KEY_G, bit_commitments=COMMITMENTS, bits=BITS,
                    openings=OPENINGS, p=1, w=2, distribution=DIST, params=WIDE,
                    zeta=ZETA, challenge_x=X, samples=4)
        args.update(over)
        return args

    def test_malformed_witness_is_refused_not_counted_as_rejection(self):
        cases = (
            ("comparison requires constant 0/1 ring bits",
             ((ZERO, el(2)), (ONE, ZERO)), OPENINGS),
            ("witness bit rows must match the key's message width",
             ((ZERO, ONE), (ONE,)), OPENINGS),
            ("witness bit rows must match the key's message width",
             ((ZERO, ONE, ONE), (ONE, ZERO, ONE)), OPENINGS),
            ("witness opening rows must match the key's randomness width",
             BITS, ((el(1), el(2)), (el(2, 1),))),
            ("witness ring parameter mismatch",
             ((ZERO, el(1, params=P_OTHER)), (ONE, ZERO)), OPENINGS),
            ("witness ring parameter mismatch",
             BITS, ((el(1, params=P_OTHER),), (el(2, 1),))),
        )
        for message, bits, openings in cases:
            with self.subTest(message=message, bits=bits, openings=openings):
                with self.assertRaisesRegex(C.SHVZKComparisonError, message):
                    C.compare_fixed_challenge(**self.gate_args(bits=bits, openings=openings))

    def test_rejection_audit_refusal_is_raised_not_counted(self):
        with mock.patch.object(C, "build_rejection_tuple_audit",
                               side_effect=RejectionAuditError("probe refusal")):
            with self.assertRaisesRegex(C.SHVZKComparisonError,
                                        "^rejection-tuple audit refused an honest "
                                        "transcript: probe refusal$"):
                C.compare_fixed_challenge(**self.gate_args())

    def test_exact_distance_of_one_is_published_as_one(self):
        left = Counter({b"a": 1, b"b": 1, b"c": 1})
        right = Counter({b"d": 1, b"e": 1, b"f": 1})
        self.assertEqual(C._conditioned_tv(left, right, 3, 3), Decimal(1))
        self.assertEqual(C._tv(left, right, 3), Decimal(1))
        # A distance that is not a terminating decimal is rounded once, at 80 digits.
        self.assertEqual(C._tv(Counter({b"a": 2}), Counter(), 3),
                         Decimal("0." + "3" * 80))

    def test_results_do_not_inherit_the_callers_decimal_context(self):
        expected = run(b"mix-seed", 48)
        for context in (Context(prec=5), Context(prec=40),
                        Context(prec=12, rounding=ROUND_DOWN)):
            with self.subTest(context=context), localcontext(context):
                got = run(b"mix-seed", 48)
                self.assertEqual(got, expected)
                self.assertEqual((got.honest_acceptance_rate, got.simulator_acceptance_rate),
                                 (expected.honest_acceptance_rate,
                                  expected.simulator_acceptance_rate))
        self.assertEqual(Fraction(expected.honest_rejection_rate),
                         Fraction(Decimal(48 - expected.honest_accepts) / Decimal(48)))


if __name__ == "__main__":
    unittest.main()
