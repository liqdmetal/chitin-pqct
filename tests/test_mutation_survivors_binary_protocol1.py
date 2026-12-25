"""Tests that close the survivors of the `pqct/binary_protocol1.py` campaign.

The existing tests that name the module never build a proof. One file calls
`_check_binary_commitments` on a single constant and a single non-constant
bit, so only the commitment match and the constant-polynomial gate are read
(a constant -1 and a short openings list are never offered). Another calls
`prove_protocol1` once and accepts any `Protocol1Error`; the one it gets is
"vector dimensions differ" from the z_b addition, because its opening is
narrower than its bit vector. No proof field, challenge, norm bound or named
gate is observed. The verifier file hands `verify_protocol1` empty or mismatched
response lists with `None` keys, which reaches only the vector-count and
response-shape gates. Nothing compares a challenge with a hash computed
outside the module, no `Protocol1Parameters` gate is tripped, no call can tell
a default `max_vectors` of 2 from 1, and `_sub` is never called.

Here a second implementation in this file, on plain coefficient tuples with
its own negacyclic product, commitment, framing and SHA-256 challenge,
computes every proof field and the challenge for one and two vectors, with
F and G keys that differ from the keys they could be confused with and mask
rows whose unused second entry differs from the mask. Each prover, parameter,
challenge and bit-check gate is tripped by its own message. The response
bound and the opening bound are each tested at the exact norm and one below
it; two more cases put the dominating response coefficient in z_g or in the
second vector's z_b and check that one below it is refused.
The verifier is checked for answering False (not True, not an exception) on
transcripts its early gates must refuse, built from the second
implementation rather than from `prove_protocol1`. At fcb83c1 that was all
it could be checked for: `verify_protocol1` could not return True for any
input made of `RingElement` values that reached its weighted commitment,
because that commitment was built with the builtin `sum` and `RingElement`
has no `+`; the TypeError was caught and read as a rejection. Behind it the
G equation weighted vector 0 by 0 and opened with the last z_b alone, which
no honest prover output matches. A first fix (c9f3f7d) kept one G equation
with the public weights 1 and 2, which made honest transcripts verify but saw
the bit commitments only through B_0 + 2 * B_1, so commitments to the
non-binary bits (2, 0) verified with a transcript for (0, 1). FIXED 2026-12-25:
the proof carries one G_i = Com_G(t_i; rho_i) and one z_b,i = c * r_i + rho_i
per vector, and the verifier checks c * B_i + G_i == Com_G(f_i; z_b,i) for
each i, with key_g required to equal the base key. The second implementation
here follows that prover. `VerifierAcceptsHonestTranscripts` checks that honest
one- and two-vector transcripts verify and that moving any one coefficient
of any proof element is refused; the forgeries themselves are in
tests/test_binary_protocol1.py.
"""

import dataclasses
import unittest
from hashlib import sha256

from pqct import binary_protocol1 as M
from pqct.binary_protocol1 import (
    Protocol1Error,
    Protocol1Parameters,
    Protocol1Proof,
    derive_protocol1_challenge,
    prove_protocol1,
    verify_protocol1,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=12289, k=1)
Q = P.q
STATEMENT = b"binary-protocol1-survivors"

BASE = generate_hmc_key(b"p1|base", P, 2, 2, ring_rows=2)
KE = generate_hmc_key(b"p1|e", P, 2, 4, ring_rows=2)
KF_B = generate_hmc_key(b"p1|f", P, 2, 4, ring_rows=2)
KG_B = generate_hmc_key(b"p1|g", P, 2, 2, ring_rows=2)
KE1 = generate_hmc_key(b"p1|e1", P, 2, 2, ring_rows=2)
KE_R3 = generate_hmc_key(b"p1|e-r3", P, 3, 4, ring_rows=2)
KF_W2 = generate_hmc_key(b"p1|f-w2", P, 2, 2, ring_rows=2)
KG_W3 = generate_hmc_key(b"p1|g-w3", P, 2, 3, ring_rows=2)


# ---------------------------------------------------------------- second implementation
def mod(v):
    return tuple(c % Q for c in v)


def padd(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b))


def pscale(a, s):
    return tuple((s * x) % Q for x in a)


def pmul(a, b):
    n = len(a)
    out = [0] * n
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < n:
                out[i + j] += x * y
            else:
                out[i + j - n] -= x * y
    return tuple(c % Q for c in out)


def zero():
    return (0, 0, 0, 0)


def scal(v):
    return (v % Q, 0, 0, 0)


def ref_commit(key, message, randomness):
    rows = []
    for gr, gm in zip(key.G_r, key.G_m):
        assert len(gr) == len(randomness) and len(gm) == len(message)
        acc = zero()
        for g, r in zip(gr, randomness):
            acc = padd(acc, pmul(g.coeffs, mod(r)))
        for g, m in zip(gm, message):
            acc = padd(acc, pmul(g.coeffs, mod(m)))
        rows.append(acc)
    return tuple(rows)


def ref_frame(*parts):
    out = b"PQCT-PBIN-V1"
    for part in parts:
        out += len(part).to_bytes(4, "big") + part
    return out


def ref_vec(values):
    return ref_frame(*(RingElement.from_coeffs(v, P).encode() for v in values))


def ref_challenge(statement, base, ke, kf, kg, commitments, e, f, g, bound):
    transcript = ref_frame(
        b"challenge-scalar-reference", statement,
        base.encode(), ke.encode(), kf.encode(), kg.encode(),
        ref_frame(*(ref_vec(row) for row in commitments)),
        ref_vec(e), ref_vec(f), ref_frame(*(ref_vec(row) for row in g)),
    )
    return 1 + int.from_bytes(sha256(transcript).digest(), "big") % bound


def centered(x):
    x %= Q
    return x if x <= Q // 2 else x - Q


def norm(vectors):
    return max(abs(centered(c)) for v in vectors for c in v)


def ref_commitments(bits, r, base=BASE):
    return tuple(ref_commit(base, [scal(b) for b in bits[i]], r[i]) for i in range(len(bits)))


def ref_prove(bits, r, t, re, rf, rg, ke, kf, kg, bound, statement=STATEMENT):
    """t[i][j] is a mask row; only its first entry is the mask. rg[i] is rho_i."""
    count, width = len(bits), len(bits[0])
    commitments = ref_commitments(bits, r)
    e_msg = [pscale(t[i][j][0], 1 - 2 * bits[i][j]) for i in range(count) for j in range(width)]
    f_msg = [pscale(pmul(t[i][j][0], t[i][j][0]), -1) for i in range(count) for j in range(width)]
    e = ref_commit(ke, e_msg, re)
    f = ref_commit(kf, f_msg, rf)
    g = tuple(ref_commit(kg, [t[i][j][0] for j in range(width)], rg[i]) for i in range(count))
    c = ref_challenge(statement, BASE, ke, kf, kg, commitments, e, f, g, bound)
    responses = tuple(tuple(padd(t[i][j][0], scal(c * bits[i][j])) for j in range(width))
                      for i in range(count))
    zg = tuple(padd(pscale(a, c), b) for a, b in zip(re, rf))
    zb = tuple(tuple(padd(pscale(r[i][k], c), rg[i][k]) for k in range(len(r[i]))) for i in range(count))
    return {"commitments": commitments, "e": e, "f": f, "g": g, "c": c,
            "responses": responses, "zg": zg, "zb": zb}


# ---------------------------------------------------------------- objects for the module
def el(v):
    return RingElement.from_coeffs(v, P)


def els(vs):
    return tuple(el(v) for v in vs)


def coeffs(elements):
    return tuple(e.coeffs for e in elements)


def rows_of(nested):
    return tuple(coeffs(row) for row in nested)


BITS = ((0, 1), (1, 1))
R = (((5, -2, 1, 0), (-3, 4, 0, 2)), ((1, 1, -1, 7), (0, -6, 3, 1)))
# Each mask row carries a second entry that the module must ignore.
T = ((((3, -1, 2, 0), (9, 8, 7, 6)), ((-4, 0, 1, 5), (2, 2, -2, 2))),
     (((6, 2, -3, 1), (1, 0, 0, 1)), ((0, -5, 4, -2), (7, -7, 7, -7))))
RE = ((4, 0, -2, 1), (2, 3, 0, -5))
RF = ((-1, 2, 6, 0), (0, 0, 1, -3))
# rho_i, one G mask opening per vector, unrelated to the masks.
RG = (((8, -1, 0, 3), (-2, 5, 1, 0)), ((0, 4, -3, 1), (6, 0, 2, -2)))
BOUND = 97
BIG = 10 ** 6


def call_prove(bits=BITS, r=R, t=T, re=RE, rf=RF, rg=RG, ke=KE, kf=KF_B, kg=KG_B,
               params=None, commitments=None, statement=STATEMENT):
    params = params or Protocol1Parameters(BIG, BIG, BOUND)
    if commitments is None:
        commitments = ref_commitments(bits, r)
    return prove_protocol1(
        statement, BASE, ke, kf, kg,
        tuple(els(row) for row in commitments),
        tuple(tuple(el(scal(b)) for b in vector) for vector in bits),
        tuple(els(row) for row in r),
        tuple(tuple(els(row) for row in vector) for vector in t),
        els(re), els(rf), tuple(els(row) for row in rg), params,
    )


def call_verify(proof, commitments, ke=KE, kf=KE, kg=BASE, params=None, statement=STATEMENT):
    params = params or Protocol1Parameters(BIG, BIG, BOUND)
    return verify_protocol1(statement, BASE, ke, kf, kg,
                            tuple(els(row) for row in commitments), proof, params)


def as_ref(proof):
    return {"e": coeffs(proof.commitment_e), "f": coeffs(proof.commitment_f),
            "g": rows_of(proof.commitment_g), "responses": rows_of(proof.responses_g),
            "zg": coeffs(proof.response_zg), "zb": rows_of(proof.response_zb)}


def ref_fields(ref):
    return {k: ref[k] for k in ("e", "f", "g", "responses", "zg", "zb")}


# ---------------------------------------------------------------- tests
class ProverMatchesSecondImplementation(unittest.TestCase):
    def test_two_vectors_every_field(self):
        ref = ref_prove(BITS, R, T, RE, RF, RG, KE, KF_B, KG_B, BOUND)
        self.assertGreater(ref["c"], 1)
        proof = call_prove()  # default max_vectors, so S = 2 must be accepted
        self.assertEqual(as_ref(proof), ref_fields(ref))

    def test_two_vectors_challenge(self):
        ref = ref_prove(BITS, R, T, RE, RF, RG, KE, KF_B, KG_B, BOUND)
        got = derive_protocol1_challenge(
            STATEMENT, BASE, KE, KF_B, KG_B, tuple(els(row) for row in ref["commitments"]),
            els(ref["e"]), els(ref["f"]), tuple(els(row) for row in ref["g"]), BOUND)
        self.assertEqual(got, ref["c"])

    def test_challenge_binds_every_part_in_order(self):
        e, f = ((1, 2, 3, 4),), ((5, 6, 7, 8),)
        g = (((9, 10, 11, 12),), ((13, 14, 15, 16), (17, 18, 19, 20)))
        commitments = (((1, 0, 0, 0),), ((0, 1, 0, 0), (0, 0, 1, 0)))
        for bound in (2, 1000, 2 ** 200):
            got = derive_protocol1_challenge(STATEMENT, BASE, KE, KF_B, KG_B,
                                             tuple(els(row) for row in commitments),
                                             els(e), els(f), tuple(els(row) for row in g), bound)
            self.assertEqual(got, ref_challenge(STATEMENT, BASE, KE, KF_B, KG_B,
                                                commitments, e, f, g, bound))

    def test_one_vector_every_field(self):
        bits, r, t = BITS[:1], R[:1], T[:1]
        ref = ref_prove(bits, r, t, RE, RF, RG[:1], KE1, KE1, KG_B, BOUND)
        proof = call_prove(bits=bits, r=r, t=t, rg=RG[:1], ke=KE1, kf=KE1,
                           params=Protocol1Parameters(BIG, BIG, BOUND, max_vectors=1))
        self.assertEqual(as_ref(proof), ref_fields(ref))


class ProverGates(unittest.TestCase):
    def test_zero_vectors(self):
        with self.assertRaisesRegex(Protocol1Error, "unsupported vector count"):
            call_prove(bits=(), r=(), t=(), commitments=())

    def test_ragged_bit_widths(self):
        bits = ((0, 1), (1,))
        t = (T[0], (T[1][0],))
        with self.assertRaisesRegex(Protocol1Error, "bit widths differ"):
            call_prove(bits=bits, t=t, commitments=ref_commitments(BITS, R))

    def test_extra_mask_vector(self):
        with self.assertRaisesRegex(Protocol1Error, "mask dimensions differ"):
            call_prove(t=T + T[:1])

    def test_mask_vector_wider_than_bits(self):
        with self.assertRaisesRegex(Protocol1Error, "mask dimensions differ"):
            call_prove(t=(T[0] + T[0][:1], T[1]))

    def test_zero_width_bits(self):
        with self.assertRaisesRegex(Protocol1Error, "bit widths differ"):
            call_prove(bits=((),), r=R[:1], t=((),), commitments=((zero(), zero()),))

    def test_two_vectors_over_a_limit_of_one(self):
        with self.assertRaisesRegex(Protocol1Error, "unsupported vector count"):
            call_prove(params=Protocol1Parameters(BIG, BIG, BOUND, max_vectors=1))

    def test_fewer_commitments_than_bit_vectors(self):
        with self.assertRaisesRegex(Protocol1Error, "binary commitment dimensions differ"):
            call_prove(commitments=ref_commitments(BITS, R)[:1])

    def test_e_width_must_cover_all_vectors(self):
        with self.assertRaisesRegex(Protocol1Error, "E message width must match"):
            call_prove(ke=KE1, kf=KE1)

    def test_f_width(self):
        with self.assertRaisesRegex(Protocol1Error, "F message width must match E"):
            call_prove(kf=KF_W2)

    def test_g_width(self):
        with self.assertRaisesRegex(Protocol1Error, "G message width must match t_i"):
            call_prove(kg=KG_W3)

    def test_one_g_mask_opening_per_vector(self):
        for rg in (RG[:1], RG + RG[:1]):
            with self.assertRaisesRegex(Protocol1Error, "G mask openings must be one per vector"):
                call_prove(rg=rg)

    def test_e_and_f_opening_widths_must_agree(self):
        with self.assertRaisesRegex(Protocol1Error, "vector dimensions differ"):
            call_prove(ke=KE_R3, re=RE + ((1, 0, 0, 0),))

    def test_response_bound_is_inclusive(self):
        ref = ref_prove(BITS, R, T, RE, RF, RG, KE, KF_B, KG_B, BOUND)
        n = norm(ref["responses"][0] + ref["responses"][1] + ref["zg"] + ref["zb"][0] + ref["zb"][1])
        call_prove(params=Protocol1Parameters(n, BIG, BOUND))
        with self.assertRaisesRegex(Protocol1Error, "response norm exceeds bound"):
            call_prove(params=Protocol1Parameters(n - 1, BIG, BOUND))

    def test_response_bound_reads_zg(self):
        re = ((40, -40, 0, 0), (0, 0, 0, 0))
        ref = ref_prove(BITS, R, T, re, RF, RG, KE, KF_B, KG_B, BOUND)
        n = norm(ref["zg"])
        others = norm(ref["responses"][0] + ref["responses"][1] + ref["zb"][0] + ref["zb"][1])
        self.assertLess(others, n)
        with self.assertRaisesRegex(Protocol1Error, "response norm exceeds bound"):
            call_prove(re=re, params=Protocol1Parameters(n - 1, BIG, BOUND))

    def test_response_bound_reads_second_vector(self):
        r = (R[0], ((50, -50, 0, 0), (0, 0, 0, 0)))
        ref = ref_prove(BITS, r, T, RE, RF, RG, KE, KF_B, KG_B, BOUND)
        n = norm(ref["zb"][1])
        others = norm(ref["responses"][0] + ref["responses"][1] + ref["zg"] + ref["zb"][0])
        self.assertLess(others, n)
        with self.assertRaisesRegex(Protocol1Error, "response norm exceeds bound"):
            call_prove(r=r, params=Protocol1Parameters(n - 1, BIG, BOUND))

    def test_opening_bound_reads_g_opening(self):
        rg = (RG[0], ((500, 0, 0, 0), (0, -3, 0, 0)))
        self.assertLess(norm(RE + RF + RG[0]), 500)
        call_prove(rg=rg, params=Protocol1Parameters(BIG, 500, BOUND))
        with self.assertRaisesRegex(Protocol1Error, "opening norm exceeds bound"):
            call_prove(rg=rg, params=Protocol1Parameters(BIG, 499, BOUND))


class ParameterGates(unittest.TestCase):
    def test_each_zero_bound_refused(self):
        for args in ((0, 1, 1), (1, 0, 1), (1, 1, 0)):
            with self.assertRaisesRegex(Protocol1Error, "bounds must be positive"):
                Protocol1Parameters(*args)

    def test_vector_limit(self):
        self.assertEqual(Protocol1Parameters(1, 1, 1).max_vectors, 2)
        self.assertEqual(Protocol1Parameters(1, 1, 1, max_vectors=1).max_vectors, 1)
        for s in (0, 3):
            with self.assertRaisesRegex(Protocol1Error, r"supports S <= 2"):
                Protocol1Parameters(1, 1, 1, max_vectors=s)

    def test_validated_parameters_cannot_be_changed(self):
        params = Protocol1Parameters(1, 1, 1)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            params.response_bound = 0
        self.assertEqual(params.response_bound, 1)


class ChallengeGates(unittest.TestCase):
    def args(self, statement, bound):
        one = (el((1, 0, 0, 0)),)
        return (statement, BASE, KE, KF_B, KG_B, (one,), one, one, (one,), bound)

    def test_empty_statement(self):
        with self.assertRaisesRegex(Protocol1Error, "invalid challenge inputs"):
            derive_protocol1_challenge(*self.args(b"", 5))

    def test_zero_bound(self):
        with self.assertRaisesRegex(Protocol1Error, "invalid challenge inputs"):
            derive_protocol1_challenge(*self.args(b"s", 0))

    def test_bound_one_is_always_one(self):
        self.assertEqual(derive_protocol1_challenge(*self.args(b"s", 1)), 1)


class BinaryCommitmentCheck(unittest.TestCase):
    def commit(self, message, opening):
        return els(ref_commit(BASE, message, opening))

    def bits(self):
        return tuple(tuple(el(scal(b)) for b in v) for v in BITS)

    def test_honest_pair_accepted(self):
        commitments = ref_commitments(BITS, R)
        M._check_binary_commitments(BASE, tuple(els(c) for c in commitments),
                                    self.bits(), tuple(els(r) for r in R))

    def test_short_openings(self):
        commitments = ref_commitments(BITS, R)
        with self.assertRaisesRegex(Protocol1Error, "binary commitment dimensions differ"):
            M._check_binary_commitments(BASE, tuple(els(c) for c in commitments),
                                        self.bits(), (els(R[0]),))

    def test_short_commitments(self):
        commitments = ref_commitments(BITS, R)[:1]
        with self.assertRaisesRegex(Protocol1Error, "binary commitment dimensions differ"):
            M._check_binary_commitments(BASE, tuple(els(c) for c in commitments),
                                        self.bits(), tuple(els(r) for r in R))

    def test_empty_bit_vector(self):
        with self.assertRaisesRegex(Protocol1Error, "empty bit vector"):
            M._check_binary_commitments(BASE, (els((zero(), zero())),), ((),), (els(R[0]),))

    def test_minus_one_is_not_a_bit(self):
        message = ((-1, 0, 0, 0), (0, 0, 0, 0))
        with self.assertRaisesRegex(Protocol1Error, "must be scalar 0/1"):
            M._check_binary_commitments(BASE, (self.commit(message, R[0]),), (els(message),), (els(R[0]),))

    def test_x_coefficient_two_is_not_a_bit(self):
        message = ((0, 2, 0, 0), (1, 0, 0, 0))
        with self.assertRaisesRegex(Protocol1Error, "must be scalar 0/1"):
            M._check_binary_commitments(BASE, (self.commit(message, R[0]),), (els(message),), (els(R[0]),))

    def test_x_coefficient_is_not_constant(self):
        message = ((0, 1, 0, 0), (1, 0, 0, 0))
        with self.assertRaisesRegex(Protocol1Error, "must be constant polynomials"):
            M._check_binary_commitments(BASE, (self.commit(message, R[0]),), (els(message),), (els(R[0]),))

    def test_wrong_commitment(self):
        message = ((1, 0, 0, 0), (0, 0, 0, 0))
        wrong = self.commit(message, R[1])
        with self.assertRaisesRegex(Protocol1Error, "does not match witness"):
            M._check_binary_commitments(BASE, (wrong,), (els(message),), (els(R[0]),))


class VectorHelpers(unittest.TestCase):
    def test_add_values_and_gate(self):
        a, b = els(((1, 2, 3, 4), (5, 6, 7, 8))), els(((9, 0, 0, 1), (0, 3, 0, 0)))
        self.assertEqual(coeffs(M._add(a, b)), (padd(a[0].coeffs, b[0].coeffs), padd(a[1].coeffs, b[1].coeffs)))
        with self.assertRaisesRegex(Protocol1Error, "vector dimensions differ"):
            M._add(a[:1], b)


class VerifierRejections(unittest.TestCase):
    """Each early gate must answer False; none may answer True or raise."""

    def setUp(self):
        # An honest transcript for key_f = key_e and key_g = base, computed by
        # the second implementation.
        self.ref = ref_prove(BITS, R, T, RE, RF, RG, KE, KE, BASE, BOUND)
        r = self.ref
        self.proof = Protocol1Proof(els(r["e"]), els(r["f"]), tuple(els(row) for row in r["g"]),
                                    tuple(els(row) for row in r["responses"]),
                                    els(r["zg"]), tuple(els(row) for row in r["zb"]))
        self.commitments = r["commitments"]

    def replaced(self, **fields):
        p = self.proof
        values = {"commitment_e": p.commitment_e, "commitment_f": p.commitment_f,
                  "commitment_g": p.commitment_g, "responses_g": p.responses_g,
                  "response_zg": p.response_zg, "response_zb": p.response_zb}
        values.update(fields)
        return Protocol1Proof(**values)

    def test_too_many_vectors(self):
        three = self.commitments + self.commitments[:1]
        self.assertIs(call_verify(self.proof, three), False)

    def test_ragged_response_rows(self):
        rows = self.proof.responses_g
        bad = self.replaced(responses_g=(rows[0], rows[1][:1]))
        self.assertIs(call_verify(bad, self.commitments), False)

    def test_response_rows_differ_from_commitments(self):
        bad = self.replaced(responses_g=self.proof.responses_g[:1])
        self.assertIs(call_verify(bad, self.commitments), False)

    def test_short_zb(self):
        bad = self.replaced(response_zb=self.proof.response_zb[:1])
        self.assertIs(call_verify(bad, self.commitments), False)

    def test_short_or_long_g_list(self):
        g = self.proof.commitment_g
        for bad_g in (g[:1], g + g[:1]):
            with self.subTest(rows=len(bad_g)):
                self.assertIs(call_verify(self.replaced(commitment_g=bad_g), self.commitments), False)

    def test_zb_row_of_the_wrong_width(self):
        zb = self.proof.response_zb
        bad = self.replaced(response_zb=(zb[0], zb[1] + zb[1][:1]))
        self.assertIs(call_verify(bad, self.commitments), False)

    def test_over_the_response_bound(self):
        r = self.ref
        n = norm(r["responses"][0] + r["responses"][1] + r["zg"] + r["zb"][0] + r["zb"][1])
        self.assertIs(call_verify(self.proof, self.commitments,
                                  params=Protocol1Parameters(n - 1, BIG, BOUND)), False)

    def test_typeerror_is_a_rejection(self):
        bad = self.replaced(responses_g=(None,))
        self.assertIs(call_verify(bad, self.commitments[:1]), False)

    def test_the_untouched_transcript_is_accepted(self):
        """Non-vacuity: every rejection above is a gate, not a verifier that never accepts."""
        self.assertIs(call_verify(self.proof, self.commitments), True)


def bump(element, coefficient=0):
    """The same ring element with one coefficient moved by one."""
    c = list(element.coeffs)
    c[coefficient] = (c[coefficient] + 1) % Q
    return el(tuple(c))


def bumped_vec(values, index=0, coefficient=0):
    return tuple(bump(v, coefficient) if k == index else v for k, v in enumerate(values))


def bumped_rows(rows, row, index=0, coefficient=0):
    return tuple(bumped_vec(r, index, coefficient) if k == row else r for k, r in enumerate(rows))


class VerifierAcceptsHonestTranscripts(unittest.TestCase):
    """`verify_protocol1` accepts what `prove_protocol1` makes, and refuses tampering.

    Before the 2026-12-25 fix the verifier built its weighted commitment with
    the builtin `sum` (a TypeError read as rejection), weighted vector 0 by 0
    and opened G with the last z_b alone, so every arm here asserting True
    answered False. Refusing every single-coefficient change is not soundness;
    the non-binary forgeries are in tests/test_binary_protocol1.py.
    """

    def honest(self, count=2, rg=RG, t=T):
        if count == 2:
            proof = call_prove(t=t, rg=rg, ke=KE, kf=KE, kg=BASE)
            return proof, ref_commitments(BITS, R), {"ke": KE, "kf": KE}
        params = Protocol1Parameters(BIG, BIG, BOUND, max_vectors=1)
        proof = call_prove(bits=BITS[:1], r=R[:1], t=t[:1], rg=rg[:1], ke=KE1, kf=KE1, kg=BASE,
                           params=params)
        return proof, ref_commitments(BITS[:1], R[:1]), {"ke": KE1, "kf": KE1}

    def test_two_vector_round_trip(self):
        proof, commitments, keys = self.honest(2)
        self.assertIs(call_verify(proof, commitments, **keys), True)

    def test_one_vector_round_trip(self):
        proof, commitments, keys = self.honest(1)
        params = Protocol1Parameters(BIG, BIG, BOUND, max_vectors=1)
        self.assertIs(call_verify(proof, commitments, params=params, **keys), True)

    def test_round_trip_for_other_g_openings_and_masks(self):
        rg_options = (RG, ((zero(), zero()), (zero(), zero())),
                      (((-30, 7, 1, -1), (11, 0, -9, 4)), ((2, 2, 2, 2), (-5, 0, 0, 9))))
        t_other = tuple(tuple((m[0], m[1]) for m in vector) for vector in reversed(T))
        for count in (1, 2):
            for rg in rg_options:
                for t in (T, t_other):
                    with self.subTest(count=count, rg=rg, t=t is T):
                        proof, commitments, keys = self.honest(count, rg=rg, t=t)
                        params = Protocol1Parameters(BIG, BIG, BOUND, max_vectors=count)
                        self.assertIs(call_verify(proof, commitments, params=params, **keys), True)

    def test_the_second_implementation_agrees_with_the_prover(self):
        ref = ref_prove(BITS, R, T, RE, RF, RG, KE, KE, BASE, BOUND)
        proof, _, _ = self.honest(2)
        self.assertEqual(as_ref(proof), ref_fields(ref))

    def test_wrong_statement_is_rejected(self):
        proof, commitments, keys = self.honest(2)
        self.assertIs(call_verify(proof, commitments, statement=STATEMENT + b"x", **keys), False)

    def test_other_bit_commitments_are_rejected(self):
        proof, _, keys = self.honest(2)
        other = ref_commitments(((1, 1), (0, 1)), R)
        self.assertIs(call_verify(proof, other, **keys), False)

    def test_tampering_any_single_field_is_rejected(self):
        for count in (1, 2):
            proof, commitments, keys = self.honest(count)
            params = Protocol1Parameters(BIG, BIG, BOUND, max_vectors=count)
            self.assertIs(call_verify(proof, commitments, params=params, **keys), True)
            cases = []
            for k in range(P.n):
                for name in ("commitment_e", "commitment_f", "response_zg"):
                    for index in range(len(getattr(proof, name))):
                        cases.append((name, (index, k), bumped_vec(getattr(proof, name), index, k)))
                for name in ("commitment_g", "responses_g", "response_zb"):
                    rows = getattr(proof, name)
                    for row in range(len(rows)):
                        for index in range(len(rows[row])):
                            cases.append((name, (row, index, k), bumped_rows(rows, row, index, k)))
            self.assertEqual(len(cases), P.n * (3 * 2 + 3 * count * 2))
            for name, where, value in cases:
                with self.subTest(count=count, field=name, where=where):
                    bad = dataclasses.replace(proof, **{name: value})
                    self.assertIs(call_verify(bad, commitments, params=params, **keys), False)


if __name__ == "__main__":
    unittest.main()
