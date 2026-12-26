"""Tests that close the survivors of the `pqct/binary_hmc.py` campaign.

Only `tests/test_binary_hmc.py` exercises the module; the other files that
name it mention it without calling it. That file checks one honest
two-vector transcript with `verify_binary` itself, so prover and verifier are
checked only against each other: no proof field, and no challenge, is
compared with a value computed outside the module. Because both sides hash
through the same `derive_binary_challenge`, changing what the challenge binds
(its label, its framing, a key, a commitment, its range) leaves the honest
transcript verifying, and the one statement-binding test still sees a
different statement give a different challenge. A one-vector proof is never
built or verified, so the zero aggregate for a single vector, and the E key
width a single vector needs, are never exercised. Every refusal that
file looks at is read through a bare `assertRaises(BinaryTranscriptError)`, so a
gate that is removed but caught by a later gate (the binary-bit check caught
by the commitment check, an opening width caught by `HMCKey.commit`) goes
unseen; most gates (vector count, dimension, mask shape, key equality, key
widths, commitment row count, mask-opening width, both norm bounds, the
parameter bounds, the empty statement) are never tripped at all. The
verifier is never handed a malformed or forged transcript, and its response
bound is never reached.

Here a second implementation in this file, written on plain coefficient
tuples with its own negacyclic product, commitment, framing and SHA-256
challenge, computes every proof field and every challenge; the module is
compared with it at one and two vectors, at a key set where q is small
enough to clip the challenge range, and with E/F and G keys that differ from
the keys they stand in for. Each prover gate is tripped by its own message
and must raise BinaryTranscriptError directly rather than re-wrap another
error. Each norm bound is tested exactly at and one below the norm the second
implementation computes. The verifier is handed transcripts that the second
implementation forges: shapes it must refuse (three vectors, extra responses,
regrouped response widths), and transcripts in which exactly one of the two
equations fails (a wrong E message, a wrong G message, E and F committed
under key F), so that each equation is shown to be checked on its own.

FIXED 2026-12-25: the verifier's single G equation weighted B_i by i, so B_0
was never checked algebraically. The proof now carries one G_i and one z_b,i
per vector and the verifier checks c*B_i + G_i == Com(f_i; z_b,i) for each i;
`EveryBitCommitmentIsChecked` forges commitments to other vectors at each
position and must see every one refused. The verifier also refuses the
key_f != key_e and key_g != base_key transcripts the prover refuses
(`VerifierRefusesKeysTheProverRefuses`). Both classes fail on 1417fc8.
"""

import unittest
from hashlib import sha256
from unittest import mock

from pqct import binary_hmc as M
from pqct.binary_hmc import (
    BinaryProof,
    BinaryProofParameters,
    BinaryTranscriptError,
    derive_binary_challenge,
    prove_binary,
    verify_binary,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=12289, k=1)
P17 = ToyParameters(n=4, q=17, k=1)
Q = P.q
STATEMENT = b"binary-hmc-survivors"

BASE = generate_hmc_key(b"bhmc|base", P, 2, 2, ring_rows=2)
BASE_B = generate_hmc_key(b"bhmc|base-b", P, 2, 2, ring_rows=2)
KE1 = generate_hmc_key(b"bhmc|e1", P, 2, 2, ring_rows=2)
KE2 = generate_hmc_key(b"bhmc|e2", P, 2, 4, ring_rows=2)
KE2_B = generate_hmc_key(b"bhmc|e2-b", P, 2, 4, ring_rows=2)
KE3 = generate_hmc_key(b"bhmc|e3", P, 2, 6, ring_rows=2)


# ---------------------------------------------------------------- second implementation
def mod(v, q=Q):
    return tuple(c % q for c in v)


def padd(a, b, q=Q):
    return tuple((x + y) % q for x, y in zip(a, b))


def pscale(a, s, q=Q):
    return tuple((s * x) % q for x in a)


def pmul(a, b, q=Q):
    n = len(a)
    out = [0] * n
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < n:
                out[i + j] += x * y
            else:
                out[i + j - n] -= x * y
    return tuple(c % q for c in out)


def zero(n=4):
    return (0,) * n


def scal(v, q=Q, n=4):
    return ((v % q),) + (0,) * (n - 1)


def ref_commit(key, message, randomness):
    q = key.params.q
    rows = []
    for gr, gm in zip(key.G_r, key.G_m):
        acc = zero(key.params.n)
        for g, r in zip(gr, randomness):
            acc = padd(acc, pmul(g.coeffs, r, q), q)
        for g, m in zip(gm, message):
            acc = padd(acc, pmul(g.coeffs, m, q), q)
        rows.append(acc)
    return tuple(rows)


def ref_frame(*parts):
    out = b"PQCT-BINARY-HMC-V1"
    for part in parts:
        out += len(part).to_bytes(4, "big") + part
    return out


def ref_vec(values, params):
    return ref_frame(*(RingElement.from_coeffs(v, params).encode() for v in values))


def ref_challenge(statement, base, ke, kf, kg, commitments, e, f, g):
    params = base.params
    transcript = ref_frame(
        b"challenge", statement, base.encode(), ke.encode(), kf.encode(), kg.encode(),
        ref_frame(*(ref_vec(row, params) for row in commitments)),
        ref_vec(e, params), ref_vec(f, params),
        ref_frame(*(ref_vec(row, params) for row in g)),
    )
    return 1 + int.from_bytes(sha256(transcript).digest(), "big") % min(31, params.q - 1)


def ref_prove(statement, base, ke, kg, commitments, bits, rb, t, re, rf, rg,
              kf=None, commit_key=None, e_sign=1, g_msg=None, layout=None):
    """E/F/responses over `bits`; one G_i = Com(t_i; rg_i) and z_b,i = c*r_b,i + rg_i per commitment.

    The keyword arguments forge transcripts: `kf` is the F key hashed into the
    challenge, `commit_key` the key E and F are committed under (default `ke`),
    `e_sign=-1` commits t*(2b-1) in E, `g_msg` replaces the per-vector G
    messages, and `layout` regroups the flattened responses into vectors of
    the given lengths.
    """
    kf = ke if kf is None else kf
    commit_key = ke if commit_key is None else commit_key
    e_msg = [pscale(t[i][j], e_sign * (1 - 2 * bits[i][j])) for i in range(len(bits)) for j in range(len(bits[i]))]
    f_msg = [pscale(pmul(t[i][j], t[i][j]), -1) for i in range(len(bits)) for j in range(len(bits[i]))]
    count = len(commitments)
    if g_msg is None:
        g_msg = [list(t[i]) for i in range(count)]
    e = ref_commit(commit_key, e_msg, re)
    f = ref_commit(commit_key, f_msg, rf)
    g = tuple(ref_commit(kg, g_msg[i], rg[i]) for i in range(count))
    c = ref_challenge(statement, base, ke, kf, kg, commitments, e, f, g)
    responses = tuple(tuple(padd(t[i][j], scal(c * bits[i][j])) for j in range(len(bits[i])))
                      for i in range(len(bits)))
    if layout is not None:
        flat = [r for vector in responses for r in vector]
        regrouped, start = [], 0
        for length in layout:
            regrouped.append(tuple(flat[start:start + length]))
            start += length
        assert start == len(flat)
        responses = tuple(regrouped)
    zg = tuple(padd(pscale(a, c), b) for a, b in zip(re, rf))
    zb = tuple(tuple(padd(pscale(o, c), m) for o, m in zip(rb[i], rg[i])) for i in range(count))
    return {"e": e, "f": f, "g": g, "c": c, "responses": responses, "zg": zg, "zb": zb}


def centered(x, q=Q):
    x %= q
    return x if x <= q // 2 else q - x


def flat_zb(ref):
    return [z for vector in ref["zb"] for z in vector]


def norm(vectors):
    return max(centered(c) for v in vectors for c in v)


# ---------------------------------------------------------------- objects for the module
def el(v, params=P):
    return RingElement.from_coeffs(v, params)


def els(vs, params=P):
    return tuple(el(v, params) for v in vs)


def coeffs(elements):
    return tuple(e.coeffs for e in elements)


def to_proof(ref):
    return BinaryProof(
        els(ref["e"]), els(ref["f"]), tuple(els(g) for g in ref["g"]),
        tuple(els(r) for r in ref["responses"]), els(ref["zg"]), tuple(els(z) for z in ref["zb"]),
    )


BITS = ((0, 1), (1, 0))
RB = (
    (mod((1, -1, 0, 2)), mod((2, 0, -1, 1))),
    (mod((3, 1, -2, 0)), mod((-1, 2, 0, 1))),
)
T = (
    (mod((2, -1, 3, 0)), mod((1, 4, -2, 1))),
    (mod((-3, 2, 1, 1)), mod((0, -2, 5, 3))),
)
RE = (mod((1, 2, -1, 0)), mod((0, -1, 2, 1)))
RF = (mod((2, 0, 1, -3)), mod((-1, 1, 0, 2)))
RG = (                                              # rho_i, one G opening per vector
    (mod((700, -3, 0, 1)), mod((-2, 5, 1, 0))),     # z_b,0 dominates every norm
    (mod((1, 0, -2, 3)), mod((0, 2, -1, 1))),
)
WIDE = BinaryProofParameters(response_bound=10 ** 6, opening_bound=10 ** 6)


def public(bits, rb, key=BASE):
    return tuple(ref_commit(key, [scal(b) for b in vec], opening) for vec, opening in zip(bits, rb))


def module_args(count=2, bits=BITS, rb=RB, t=T, ke=KE2, kf=None, kg=BASE, commitments=None,
                statement=STATEMENT, params=WIDE, masks=None, openings=None, re=RE, rg=RG):
    bits = bits[:count]
    rb = rb[:count]
    pub = public(bits, rb) if commitments is None else commitments
    return dict(
        statement=statement, base_key=BASE, key_e=ke, key_f=ke if kf is None else kf, key_g=kg,
        bit_commitments=tuple(els(row) for row in pub), bits=bits,
        bit_openings=tuple(els(o) for o in rb) if openings is None else openings,
        masks=tuple(tuple((el(x),) for x in row) for row in t[:count]) if masks is None else masks,
        mask_opening_e=els(re), mask_opening_f=els(RF),
        mask_openings_g=tuple(els(o) for o in rg[:count]), params=params,
    )


def reference(count=2, ke=KE2):
    bits, rb = BITS[:count], RB[:count]
    return ref_prove(STATEMENT, BASE, ke, BASE, public(bits, rb), bits, rb, T[:count], RE, RF, RG)


def verify_args(proof, count=2, ke=KE2, params=WIDE, commitments=None, statement=STATEMENT, kf=None, kg=BASE):
    pub = public(BITS[:count], RB[:count]) if commitments is None else commitments
    return (statement, BASE, ke, ke if kf is None else kf, kg, tuple(els(row) for row in pub), proof, params)


class ProofMatchesSecondImplementation(unittest.TestCase):
    def check(self, count, ke):
        proof = prove_binary(**module_args(count=count, ke=ke))
        ref = reference(count, ke)
        self.assertEqual(coeffs(proof.commitment_e), ref["e"])
        self.assertEqual(coeffs(proof.commitment_f), ref["f"])
        self.assertEqual(tuple(coeffs(g) for g in proof.commitment_g), ref["g"])
        self.assertEqual(tuple(coeffs(r) for r in proof.responses_g), ref["responses"])
        self.assertEqual(coeffs(proof.response_zg), ref["zg"])
        self.assertEqual(tuple(coeffs(z) for z in proof.response_zb), ref["zb"])
        return proof, ref

    def test_two_vectors(self):
        proof, ref = self.check(2, KE2)
        c = ref["c"]
        # closed forms: responses t + c*b, G_i = Com(t_i; rho_i), z_b,i = c*r_b,i + rho_i
        self.assertEqual(coeffs(proof.responses_g[0]), (T[0][0], padd(T[0][1], scal(c))))
        for i in range(2):
            self.assertEqual(coeffs(proof.commitment_g[i]), ref_commit(BASE, list(T[i]), RG[i]))
            self.assertEqual(coeffs(proof.response_zb[i]),
                             tuple(padd(pscale(a, c), b) for a, b in zip(RB[i], RG[i])))
        self.assertTrue(verify_binary(*verify_args(proof)))

    def test_one_vector(self):
        proof, ref = self.check(1, KE1)
        c = ref["c"]
        # the single bit commitment has its own G equation: G_0 = Com(t_0; rho_0)
        self.assertEqual(len(proof.commitment_g), 1)
        self.assertEqual(coeffs(proof.commitment_g[0]), ref_commit(BASE, list(T[0]), RG[0]))
        self.assertEqual(coeffs(proof.response_zb[0]),
                         tuple(padd(pscale(a, c), b) for a, b in zip(RB[0], RG[0])))
        self.assertTrue(verify_binary(*verify_args(proof, count=1, ke=KE1)))

    def test_reference_transcripts_verify(self):
        self.assertTrue(verify_binary(*verify_args(to_proof(reference(2)))))
        self.assertTrue(verify_binary(*verify_args(to_proof(reference(1, KE1)), count=1, ke=KE1)))


class ChallengeMatchesSecondImplementation(unittest.TestCase):
    def challenge_pair(self, statement, base, ke, kf, kg, pub, params):
        e = ((statement[0] % params.q,) + (1, 2, 3),) * base.ring_rows
        f = ((5, 4, 3, 2), (1, 0, 9 % params.q, 7))
        g = (((6, 0, 1, 2), (3, 3, 0, 1)), ((1, 2, 3, 4), (0, 0, 1 % params.q, 0)))   # G_0, G_1
        got = derive_binary_challenge(statement, base, ke, kf, kg,
                                      tuple(els(r, params) for r in pub), els(e, params),
                                      els(f, params), tuple(els(row, params) for row in g))
        return got, ref_challenge(statement, base, ke, kf, kg, pub, e, f, g)

    def test_large_q_with_distinct_keys(self):
        pub = public(BITS, RB)
        for i in range(24):
            statement = b"s%02d" % i
            for ke, kf, kg in ((KE2, KE2, BASE), (KE2, KE2_B, BASE_B)):
                got, want = self.challenge_pair(statement, BASE, ke, kf, kg, pub, P)
                self.assertEqual(got, want)
                self.assertTrue(1 <= got <= 31)

    def test_small_q_clips_the_range(self):
        base = generate_hmc_key(b"bhmc|q17", P17, 2, 2, ring_rows=2)
        ke = generate_hmc_key(b"bhmc|q17e", P17, 2, 4, ring_rows=2)
        pub = (((1, 0, 0, 0), (0, 1, 0, 0)), ((2, 0, 3, 0), (0, 0, 0, 4)))
        seen = set()
        for i in range(48):
            got, want = self.challenge_pair(b"q%02d" % i, base, ke, ke, base, pub, P17)
            self.assertEqual(got, want)
            seen.add(got)
        self.assertTrue(seen <= set(range(1, 17)))

    def test_challenge_of_the_honest_transcript(self):
        pub = public(BITS, RB)
        e, f, g = reference(2)["e"], reference(2)["f"], reference(2)["g"]
        got = derive_binary_challenge(STATEMENT, BASE, KE2, KE2, BASE, tuple(els(r) for r in pub),
                                      els(e), els(f), tuple(els(row) for row in g))
        self.assertEqual(got, ref_challenge(STATEMENT, BASE, KE2, KE2, BASE, pub, e, f, g))

    def test_empty_statement_refused(self):
        pub = public(BITS, RB)
        with self.assertRaisesRegex(BinaryTranscriptError, "statement cannot be empty"):
            derive_binary_challenge(b"", BASE, KE2, KE2, BASE, tuple(els(r) for r in pub),
                                    els(pub[0]), els(pub[0]), (els(pub[0]),))


class Gates(unittest.TestCase):
    def refuse(self, pattern, **changes):
        # A gate raises BinaryTranscriptError itself, so __cause__ is None; the
        # same text re-raised from an HMCError (HMCKey.commit also says
        # "opening parameter mismatch") would carry that error as its cause.
        with self.assertRaisesRegex(BinaryTranscriptError, pattern) as caught:
            prove_binary(**module_args(**changes))
        self.assertIsNone(caught.exception.__cause__)

    def test_parameter_bounds(self):
        zero_bounds = BinaryProofParameters(0, 0)
        self.assertEqual((zero_bounds.response_bound, zero_bounds.opening_bound), (0, 0))
        for args in ((-1, 0), (0, -1)):
            with self.assertRaisesRegex(ValueError, "bounds must be nonnegative"):
                BinaryProofParameters(*args)

    def test_add_refuses_unequal_lengths(self):
        with self.assertRaisesRegex(BinaryTranscriptError, "vector dimensions differ"):
            M._add(els(RE), els(RE[:1]))
        self.assertEqual(coeffs(M._add(els(RE), els(RF))), tuple(padd(a, b) for a, b in zip(RE, RF)))

    def test_vector_count(self):
        three = BITS + ((0, 0),)
        self.refuse("one or two bit vectors", bits=three, rb=RB + (RB[0],), t=T + (T[0],), ke=KE3,
                    count=3)

    def test_extra_openings(self):
        self.refuse("binary proof dimensions differ",
                    openings=tuple(els(o) for o in RB + (RB[0],)))

    def test_bit_two(self):
        self.refuse("bits must be binary", bits=((0, 2), (1, 0)))

    def test_mask_shape(self):
        wide_col = tuple(tuple((el(x), el(x)) for x in row) for row in T)
        self.refuse("vector width mismatch", masks=wide_col)
        extra = tuple(tuple((el(x),) for x in row) + ((el(row[0]),),) for row in T)
        self.refuse("mask column count differs", masks=extra)
        foreign = list(tuple((el(x),) for x in row) for row in T)
        foreign[0] = ((el((1, 2, 3, 4), P17),), (el(T[0][1]),))
        self.refuse("ring parameter mismatch", masks=tuple(foreign))

    def test_opening_shape(self):
        short = (els(RB[0][:1]), els(RB[1]))
        self.refuse("opening width mismatch", openings=short)
        foreign = ((el((1, 0, 0, 0), P17), el((0, 1, 0, 0), P17)), els(RB[1]))
        self.refuse("opening parameter mismatch", openings=foreign)

    def test_extra_commitments_and_masks(self):
        self.refuse("binary proof dimensions differ", commitments=public(BITS + ((0, 0),), RB + (RB[0],)))
        three_masks = tuple(tuple((el(x),) for x in row) for row in T + (T[0],))
        self.refuse("binary proof dimensions differ", masks=three_masks)

    def test_commitment_row_count(self):
        padded = tuple(row + (zero(),) for row in public(BITS, RB))
        self.refuse("public commitment row count differs", commitments=padded)

    def test_commitment_must_open_to_the_bits(self):
        self.refuse("public bit commitment does not match witness", commitments=public(((1, 1), (1, 0)), RB))

    def test_mask_opening_width(self):
        self.refuse("mask opening dimensions differ", re=RE[:1])
        self.refuse("G mask openings must be one per bit vector", rg=RG[:1])
        self.refuse("G mask openings must be one per bit vector", rg=(RG[0], RG[1][:1]))

    def test_keys(self):
        self.refuse("compatible E/F commitment keys", kf=KE2_B)
        self.refuse("share a key", kg=BASE_B)

    def test_one_vector_needs_one_vector_wide_e(self):
        self.refuse("message widths do not match", count=1, ke=KE2)

    def test_response_bound(self):
        ref = reference(2)
        want = norm(flat_zb(ref))
        self.assertGreater(want, norm([*(e for r in ref["responses"] for e in r), *ref["zg"]]))
        exact = BinaryProofParameters(response_bound=want, opening_bound=10 ** 6)
        prove_binary(**module_args(params=exact))
        self.refuse("binary response exceeds",
                    params=BinaryProofParameters(response_bound=want - 1, opening_bound=10 ** 6))

    def test_opening_bound(self):
        want = norm([*RE, *RF, *RG[0], *RG[1]])
        self.assertEqual(want, 700)
        prove_binary(**module_args(params=BinaryProofParameters(10 ** 6, want)))
        self.refuse("binary opening exceeds", params=BinaryProofParameters(10 ** 6, want - 1))

    def test_type_error_becomes_transcript_error(self):
        with self.assertRaisesRegex(BinaryTranscriptError, "cannot be interpreted as an integer") as caught:
            prove_binary(**module_args(statement="text"))
        self.assertIsInstance(caught.exception.__cause__, TypeError)


class VerifierRefusals(unittest.TestCase):
    def test_response_bound(self):
        ref = reference(2)
        proof = to_proof(ref)
        want = norm([*(e for r in ref["responses"] for e in r), *ref["zg"], *flat_zb(ref)])
        self.assertGreater(norm(flat_zb(ref)), norm([*(e for r in ref["responses"] for e in r), *ref["zg"]]))
        self.assertTrue(verify_binary(*verify_args(proof, params=BinaryProofParameters(want, 0))))
        self.assertFalse(verify_binary(*verify_args(proof, params=BinaryProofParameters(want - 1, 0))))

    def test_three_vectors_refused(self):
        # Every equation holds at three vectors; only the count gate refuses.
        bits = (BITS[0], (0, 0), (0, 0))
        rb = RB + (RB[0],)
        t = T + (T[1],)
        pub = public(bits, rb)
        ref = ref_prove(STATEMENT, BASE, KE3, BASE, pub, bits, rb, t, RE, RF, RG + (RG[1],))
        self.assertFalse(verify_binary(*verify_args(to_proof(ref), ke=KE3, commitments=pub)))

    def test_more_responses_than_commitments_refused(self):
        # One commitment, one G and z_b, two response vectors: E (four wide)
        # and the single G equation hold, so only the response count refuses.
        pub = public(BITS[:1], RB[:1])
        ref = ref_prove(STATEMENT, BASE, KE2, BASE, pub, BITS, RB[:1], T, RE, RF, RG)
        self.assertFalse(verify_binary(*verify_args(to_proof(ref), commitments=pub)))

    def test_wrong_g_refused(self):
        # G_1 commits t_0 instead of t_1: the E check still holds, the G_1 check fails.
        ref = ref_prove(STATEMENT, BASE, KE2, BASE, public(BITS, RB), BITS, RB, T, RE, RF, RG,
                        g_msg=[list(T[0]), list(T[0])])
        self.assertFalse(verify_binary(*verify_args(to_proof(ref))))

    def test_wrong_e_refused(self):
        # E commits t*(2b-1): the G check still holds, the E check fails.
        ref = ref_prove(STATEMENT, BASE, KE2, BASE, public(BITS, RB), BITS, RB, T, RE, RF, RG, e_sign=-1)
        self.assertFalse(verify_binary(*verify_args(to_proof(ref))))

    def test_e_and_f_opened_under_key_e(self):
        # E and F committed under key F while key E differs: cE + F opens under
        # key F but not under key E, and the G checks hold. The verifier now
        # also refuses key_f != key_e outright.
        ref = ref_prove(STATEMENT, BASE, KE2, BASE, public(BITS, RB), BITS, RB, T, RE, RF, RG,
                        kf=KE2_B, commit_key=KE2_B)
        self.assertFalse(verify_binary(*verify_args(to_proof(ref), kf=KE2_B)))

    def test_response_widths_refused(self):
        # Bits (0,1),(1,1), responses regrouped as widths 1 and 3. The flattened
        # E check holds; the per-vector width check (and each G_i, whose key is
        # two wide) refuses this transcript.
        bits = ((0, 1), (1, 1))
        pub = public(bits, RB)
        ref = ref_prove(STATEMENT, BASE, KE2, BASE, pub, bits, RB, T, RE, RF, RG,
                        layout=(1, 3))
        self.assertFalse(verify_binary(*verify_args(to_proof(ref), commitments=pub)))

    def test_type_error_is_a_rejection(self):
        self.assertFalse(verify_binary(*verify_args(to_proof(reference(2)), statement="text")))


class EveryBitCommitmentIsChecked(unittest.TestCase):
    """Each public B_i must be tied to its own response f_i by the verifier.

    Up to 2026-12-25 the G check weighted B_i by its index i, so B_0 entered
    with weight 0 (only through the challenge hash), and a single bit
    commitment was never checked at all. Here the prover's witness check is
    switched off so that B_0 (or B_1) commits any vector while E, F, G and the
    responses are made honestly for BITS; the verifier must refuse every one.
    """

    def forge(self, count, index, vector):
        forged = list(public(BITS[:count], RB[:count]))
        forged[index] = public((vector,), (RB[index],))[0]
        with mock.patch.object(M, "_check_public_bit_commitments", lambda *args: None):
            proof = prove_binary(**module_args(count=count, ke=KE2 if count == 2 else KE1,
                                               commitments=tuple(forged)))
        return proof, tuple(forged)

    def verdict(self, count, index, vector):
        proof, forged = self.forge(count, index, vector)
        return verify_binary(*verify_args(proof, count=count, ke=KE2 if count == 2 else KE1,
                                          commitments=forged))

    def test_the_witness_vectors_still_verify(self):
        for count in (1, 2):
            for index in range(count):
                self.assertTrue(self.verdict(count, index, BITS[index]))

    def test_b0_of_two_committing_two_two_is_refused(self):
        self.assertFalse(self.verdict(2, 0, (2, 2)))

    def test_a_single_commitment_to_five_seven_is_refused(self):
        self.assertFalse(self.verdict(1, 0, (5, 7)))

    def test_every_other_vector_is_refused_at_every_position(self):
        accepted = []
        for count in (1, 2):
            for index in range(count):
                for vector in ((a, b) for a in range(4) for b in range(4)):
                    if vector != BITS[index] and self.verdict(count, index, vector):
                        accepted.append((count, index, vector))
        self.assertEqual(accepted, [])


class VerifierRefusesKeysTheProverRefuses(unittest.TestCase):
    """The prover refuses key_f != key_e and key_g != base_key; so must the verifier."""

    def test_f_key_other_than_e_key_is_refused(self):
        # E and F are committed under key E; only the challenge hashes key F.
        ref = ref_prove(STATEMENT, BASE, KE2, BASE, public(BITS, RB), BITS, RB, T, RE, RF, RG, kf=KE2_B)
        self.assertFalse(verify_binary(*verify_args(to_proof(ref), kf=KE2_B)))

    def test_g_key_other_than_base_key_is_refused(self):
        # The bit commitments and G are made under BASE_B; base_key is BASE.
        pub = public(BITS, RB, key=BASE_B)
        ref = ref_prove(STATEMENT, BASE, KE2, BASE_B, pub, BITS, RB, T, RE, RF, RG)
        self.assertFalse(verify_binary(*verify_args(to_proof(ref), commitments=pub, kg=BASE_B)))


if __name__ == "__main__":
    unittest.main()
