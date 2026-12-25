"""Tests that close the survivors of the `pqct/protocol1_independent_oracle.py` campaign.

The tests that call the module build one transcript, with zeta = 1, r_e = r_f,
each r_t row equal to its bit opening, the base key reused as the G key and the
E key reused as the F key, two rows of two bits (so count * width equals
count + width). They check that the verifier accepts it, and the
cross-implementation test compares the built commitments and responses with
the ring implementation's. With zeta = 1 every power of zeta is 1, so an
aggregate that ignores the powers is invisible; with r_e = r_f and r_t equal
to the openings, z_g and z_b built from swapped openings are unchanged. No
refusal message of the key, of `commit` or of the builder is read, the
reduction of out-of-range challenges and bits is never fed, and the verifier
is only shown a tampered response, challenge or commitment slot, never a
commitment that is too wide or carries an extra row, an extra public row, or
a challenge of the wrong width, and it is always called with the keys the
transcript was built with.

Here a transcript built with distinct openings is compared whole with a
second implementation written in this file (closed-form negacyclic product
for n = 2, commitments and Protocol 1 equations spelled out), at zeta and x
where every power and every term shows, so swapped openings move the result.
Key and builder gates are tripped one at a time and named by their refusal
message. The verifier is shown transcripts that break only the E equation,
transcripts checked against the wrong E or G key, and tampered shapes that a
truncating or unguarded check would accept.

KEY CONTRACT (fixed 2026-12-25). Both equations are linear only under one key,
so key_f must equal key_e and key_g must equal base_key. Before the fix the
verifier never read key_f and read base_key only for q, and the builder built
transcripts under distinct E, F and G keys that failed its own verifier. The
`KeyContract` tests pin the fixed behaviour; all but
`test_verify_rejects_key_g_differing_from_base_key` fail on the old module
(the old G equation already rejected that one).
"""

import unittest

from pqct.protocol1_independent_oracle import (
    IndependentProtocol1Error,
    IndependentProtocol1Proof,
    IndependentProtocol1Transcript,
    RawHMCKey,
    build_independent_transcript,
    verify_independent_transcript,
)

Q = 17


def rmul(a, b):
    """(a0 + a1 X)(b0 + b1 X) mod X^2 + 1, written out."""
    return ((a[0] * b[0] - a[1] * b[1]) % Q, (a[0] * b[1] + a[1] * b[0]) % Q)


def radd(a, b):
    return ((a[0] + b[0]) % Q, (a[1] + b[1]) % Q)


def rint(c, a):
    return ((c * a[0]) % Q, (c * a[1]) % Q)


def rcommit(gr, gm, randomness, message):
    out = []
    for row_r, row_m in zip(gr, gm):
        total = (0, 0)
        for g, r in zip(row_r, randomness):
            total = radd(total, rmul(g, r))
        for g, m in zip(row_m, message):
            total = radd(total, rmul(g, m))
        out.append(total)
    return tuple(out)


ZERO, ONE = (0, 0), (1, 0)
BASE_GR = (((3, 5), (7, 2)),)
BASE_GM = (((1, 4), (6, 9)),)
G2_GR = (((2, 11), (5, 1)),)
G2_GM = (((8, 3), (10, 13)),)
E_GR = (((4, 1), (9, 6)),)
E_GM = (((1, 2), (3, 0), (5, 7), (11, 4), (2, 2), (13, 8)),)
F_GR = (((10, 3), (1, 1)),)
F_GM = (((7, 7), (0, 5), (12, 1), (3, 14), (6, 0), (9, 2)),)

BITS = ((ZERO, ONE), (ONE, ONE), (ONE, ZERO))
OPENINGS = (((2, 3), (4, 15)), ((1, 16), (5, 5)), ((7, 0), (3, 9)))
MASKS = (((3, 1), (2, 7)), ((5, 4), (16, 2)), ((1, 1), (8, 3)))
RE = ((6, 2), (1, 9))
RF = ((3, 3), (12, 5))
RT = (((1, 2), (9, 4)), ((6, 0), (2, 13)), ((4, 7), (5, 1)))
ZETA = (2, 3)
X = (5, 1)


def key(gr, gm, q=Q):
    return RawHMCKey(G_r=gr, G_m=gm, q=q)


BASE = key(BASE_GR, BASE_GM)
KEY_G2 = key(G2_GR, G2_GM)
KEY_E = key(E_GR, E_GM)
KEY_F = key(F_GR, F_GM)


def reference(base_gr, base_gm, e_gr, e_gm, f_gr, f_gm, g_gr, g_gm,
              bits, openings, masks, re, rf, rt, zeta, x):
    """Protocol 1 written from its equations, independently of the module."""
    count, width = len(bits), len(bits[0])
    b = [[bits[i][j][0] % Q for j in range(width)] for i in range(count)]
    powers = [ONE]
    while len(powers) < count:
        powers.append(rmul(powers[-1], zeta))
    public = tuple(rcommit(base_gr, base_gm, openings[i], bits[i]) for i in range(count))
    e_msg = [rint(1 - 2 * b[i][j], masks[i][j]) for i in range(count) for j in range(width)]
    f_msg = [rint(-1, rmul(masks[i][j], masks[i][j])) for i in range(count) for j in range(width)]

    def agg(rows):
        total = [ZERO] * len(rows[0])
        for p, row in zip(powers, rows):
            for k, v in enumerate(row):
                total[k] = radd(total[k], rmul(p, v))
        return tuple(total)

    g_msg, g_open = agg(masks), agg(rt)
    responses = tuple(
        tuple(radd(rint(b[i][j], x), masks[i][j]) for j in range(width))
        for i in range(count)
    )
    zg = tuple(radd(rmul(x, re[k]), rf[k]) for k in range(len(re)))
    zb = agg(tuple(
        tuple(radd(rmul(x, openings[i][k]), rt[i][k]) for k in range(len(rt[i])))
        for i in range(count)
    ))
    proof = IndependentProtocol1Proof(
        rcommit(e_gr, e_gm, re, e_msg),
        rcommit(f_gr, f_gm, rf, f_msg),
        rcommit(g_gr, g_gm, g_open, g_msg),
        responses, zg, zb,
    )
    return IndependentProtocol1Transcript(public, proof, zeta, x)


def build(base=BASE, e=KEY_E, f=KEY_E, g=BASE, bits=BITS, openings=OPENINGS,
          masks=MASKS, re=RE, rf=RF, rt=RT, zeta=ZETA, x=X):
    return build_independent_transcript(base, e, f, g, bits, openings, masks,
                                        re, rf, rt, zeta, x)


def honest():
    return build(f=KEY_E, g=BASE)


def verify(transcript):
    return verify_independent_transcript(BASE, KEY_E, KEY_E, BASE, transcript)


def with_proof(transcript, **changes):
    p = transcript.proof
    fields = dict(commitment_e=p.commitment_e, commitment_f=p.commitment_f,
                  commitment_g=p.commitment_g, responses_g=p.responses_g,
                  response_zg=p.response_zg, response_zb=p.response_zb)
    fields.update(changes)
    return IndependentProtocol1Transcript(
        transcript.bit_commitments, IndependentProtocol1Proof(**fields),
        transcript.zeta, transcript.x)


class ReferenceSanity(unittest.TestCase):
    def test_closed_form_product(self):
        # (2 + 3X)^2 = 4 - 9 + 12X = -5 + 12X
        self.assertEqual(rmul((2, 3), (2, 3)), (12, 12))
        self.assertEqual(rmul((0, 1), (0, 1)), (16, 0))


class BuiltTranscriptIsExact(unittest.TestCase):
    def test_distinct_openings_match_reference_whole(self):
        expected = reference(BASE_GR, BASE_GM, E_GR, E_GM, E_GR, E_GM, BASE_GR, BASE_GM,
                             BITS, OPENINGS, MASKS, RE, RF, RT, ZETA, X)
        self.assertEqual(build(), expected)

    def test_reference_transcript_verifies(self):
        # The reference is written from the equations; the module's verifier
        # must accept it under the one pair of keys the contract allows.
        expected = reference(BASE_GR, BASE_GM, E_GR, E_GM, E_GR, E_GM, BASE_GR, BASE_GM,
                             BITS, OPENINGS, MASKS, RE, RF, RT, ZETA, X)
        self.assertTrue(verify(expected))

    def test_out_of_range_challenges_and_bits_are_reduced(self):
        expected = reference(BASE_GR, BASE_GM, E_GR, E_GM, E_GR, E_GM, BASE_GR, BASE_GM,
                             BITS, OPENINGS, MASKS, RE, RF, RT, ZETA, X)
        bits = (((2 * Q, 0), (Q + 1, -Q)), (ONE, ONE), (ONE, ZERO))
        got = build(bits=bits, zeta=(ZETA[0] + Q, ZETA[1] - Q), x=(X[0] - Q, X[1] + 2 * Q))
        self.assertEqual(got, expected)
        self.assertEqual(got.zeta, ZETA)
        self.assertEqual(got.x, X)

    def test_bits_below_q_of_other_values_are_refused(self):
        for bad in ((2, 0), (Q - 1, 0), (1, 1), (0, 5)):
            bits = ((ZERO, bad), (ONE, ONE), (ONE, ZERO))
            with self.assertRaisesRegex(IndependentProtocol1Error,
                                        "^bit is not a constant 0/1 polynomial$"):
                build(bits=bits)


class VerifierEquations(unittest.TestCase):
    def test_honest_transcript_accepted(self):
        self.assertTrue(verify(honest()))

    def test_wide_commitment_g_rejected(self):
        t = honest()
        wide = ((t.proof.commitment_g[0] + (0,)),)
        self.assertFalse(verify(with_proof(t, commitment_g=wide)))

    def test_commitment_g_with_extra_row_rejected(self):
        t = honest()
        self.assertFalse(verify(with_proof(t, commitment_g=t.proof.commitment_g + (ZERO,))))

    def test_extra_public_row_rejected(self):
        t = honest()
        extra = IndependentProtocol1Transcript(
            t.bit_commitments + ((ZERO,),), t.proof, t.zeta, t.x)
        self.assertFalse(verify(extra))

    def test_tampered_response_zg_rejected(self):
        # z_g enters only the E equation, so the G equation still holds.
        t = honest()
        zg = (radd(t.proof.response_zg[0], ONE),) + t.proof.response_zg[1:]
        self.assertFalse(verify(with_proof(t, response_zg=zg)))

    def test_tampered_commitment_f_rejected(self):
        t = honest()
        cf = (radd(t.proof.commitment_f[0], ONE),)
        self.assertFalse(verify(with_proof(t, commitment_f=cf)))

    def test_e_equation_is_checked_under_the_named_e_key(self):
        # Consistent keys (key_f == key_e) that the transcript was not made
        # with: the key gate passes and the E equation itself must fail.
        self.assertFalse(verify_independent_transcript(BASE, KEY_F, KEY_F, BASE, honest()))

    def test_g_equation_is_checked_under_the_named_g_key(self):
        # Consistent keys (key_g == base_key) that the transcript was not made
        # with: the key gate passes and the G equation itself must fail.
        self.assertFalse(verify_independent_transcript(KEY_G2, KEY_E, KEY_E, KEY_G2, honest()))

    def test_wrong_width_challenge_returns_false(self):
        t = honest()
        self.assertFalse(verify(IndependentProtocol1Transcript(
            t.bit_commitments, t.proof, t.zeta, X + (0,))))

    def test_ragged_public_rows_rejected(self):
        # An all-zero transcript satisfies both equations whatever the
        # aggregate drops, so only the row-width refusal of the aggregate can
        # reject a public row that has lost its entry.
        zero_rows = ((ZERO, ZERO),) * 3
        zero_open = ((ZERO, ZERO),) * 3
        t = build(bits=zero_rows, openings=zero_open, masks=zero_rows,
                  re=(ZERO, ZERO), rf=(ZERO, ZERO), rt=zero_open)
        self.assertTrue(verify(t))
        ragged = (t.bit_commitments[0], (), t.bit_commitments[2])
        self.assertFalse(verify(IndependentProtocol1Transcript(
            ragged, t.proof, t.zeta, t.x)))


class KeyContract(unittest.TestCase):
    """key_f must equal key_e and key_g must equal base_key (fixed 2026-12-25).

    All but test_verify_rejects_key_g_differing_from_base_key fail on the
    module before the fix (the old G equation already rejected a wrong G
    key): the verifier ignored
    key_f and read base_key only for q, the builder accepted distinct keys,
    and a short t-mask row escaped as IndexError.
    """

    def test_verify_rejects_key_f_swapped_for_a_different_key(self):
        self.assertTrue(verify(honest()))
        self.assertFalse(verify_independent_transcript(BASE, KEY_E, KEY_F, BASE, honest()))

    def test_verify_rejects_base_key_swapped_for_an_unrelated_key(self):
        self.assertTrue(verify(honest()))
        self.assertFalse(verify_independent_transcript(KEY_G2, KEY_E, KEY_E, BASE, honest()))

    def test_verify_rejects_key_g_differing_from_base_key(self):
        self.assertFalse(verify_independent_transcript(BASE, KEY_E, KEY_E, KEY_G2, honest()))

    def test_builder_refuses_f_key_differing_from_e_key(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^F key must equal E key$"):
            build(f=KEY_F)

    def test_builder_refuses_g_key_differing_from_base_key(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^G key must equal base key$"):
            build(g=KEY_G2)

    def test_builder_refuses_distinct_e_f_g_keys(self):
        with self.assertRaises(IndependentProtocol1Error):
            build(f=KEY_F, g=KEY_G2)

    def test_short_t_mask_row_refused_with_module_error(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^t mask row width differs$"):
            build(masks=(MASKS[0][:1],) + MASKS[1:])


class KeyGates(unittest.TestCase):
    def test_properties(self):
        k = key((((1, 0),), ((0, 1),)), (((1, 0), (2, 0), (3, 0)), ((4, 0), (5, 0), (6, 0))))
        self.assertEqual((k.n, k.ring_rows, k.randomness_width, k.message_width), (2, 2, 1, 3))

    def test_q_two_refused_q_three_accepted(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^invalid raw HMC key$"):
            key(BASE_GR, BASE_GM, q=2)
        self.assertEqual(key(BASE_GR, BASE_GM, q=3).q, 3)

    def test_empty_randomness_row_refused(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^invalid raw HMC key$"):
            key(((),), BASE_GM)

    def test_message_polynomial_width_refused(self):
        with self.assertRaisesRegex(IndependentProtocol1Error,
                                    "^raw key polynomial dimensions differ$"):
            key((((1, 0),),), (((1, 0, 0),),))

    def test_row_count_mismatch_refused(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^raw key row dimensions differ$"):
            key((((1, 0),), ((0, 1),)), (((1, 0),),))

    def test_empty_message_matrix_refused(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^invalid raw HMC key$"):
            key(BASE_GR, ())

    def test_ragged_randomness_matrix_refused(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^raw randomness matrix is ragged$"):
            key((((1, 0), (2, 0)), ((3, 0),)), (((1, 0),), ((2, 0),)))

    def test_ragged_message_matrix_refused(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^raw message matrix is ragged$"):
            key((((1, 0),), ((2, 0),)), (((1, 0), (2, 0)), ((3, 0),)))

    def test_commit_refuses_short_randomness_polynomial(self):
        with self.assertRaisesRegex(IndependentProtocol1Error,
                                    "^randomness polynomial width differs$"):
            BASE.commit(((5, 2), (11, 3)), ((4, 9), (1,)))

    def test_commit_matches_reference(self):
        m, r = ((5, 2), (11, 3)), ((4, 9), (1, 7))
        self.assertEqual(BASE.commit(m, r), rcommit(BASE_GR, BASE_GM, r, m))

    def test_commit_refuses_short_message_alone(self):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^raw opening dimensions differ$"):
            BASE.commit(((1, 0),), ((1, 0), (1, 0)))


class BuilderGates(unittest.TestCase):
    def assertRefused(self, message, **kwargs):
        with self.assertRaisesRegex(IndependentProtocol1Error, "^" + message + "$"):
            build(**kwargs)

    def test_g_key_modulus(self):
        self.assertRefused("commitment moduli differ", g=key(G2_GR, G2_GM, q=19))

    def test_extra_mask_row(self):
        self.assertRefused("witness row dimensions differ", masks=MASKS + (MASKS[0],))

    def test_empty_witness(self):
        self.assertRefused("witness row dimensions differ", bits=(), openings=(), masks=(), rt=())

    def test_extra_opening_row(self):
        self.assertRefused("witness row dimensions differ", openings=OPENINGS + (OPENINGS[0],))

    def test_ragged_bit_rows(self):
        self.assertRefused("bit widths differ", bits=((ZERO, ONE), (ONE,), (ONE, ZERO)))

    def test_zero_width_bit_rows(self):
        self.assertRefused("bit widths differ", bits=((), (), ()))

    def test_extra_rt_row(self):
        self.assertRefused("r_t row count differs", rt=RT + (RT[0],))

    def test_wrong_width_zeta(self):
        self.assertRefused("challenge polynomial width differs", zeta=ZETA + (0,))

    def test_rt_width_checked_against_base_key(self):
        # The G key here takes one randomness polynomial, as the narrowed r_t
        # rows do; only the base key's randomness width refuses them.
        self.assertRefused("opening width differs",
                           g=key((((2, 11),),), G2_GM),
                           rt=tuple((row[0],) for row in RT))

    def test_short_rf(self):
        self.assertRefused("E/F opening width differs", rf=RF[:1])

    def test_f_key_message_width(self):
        self.assertRefused("E/F message width differs", f=key(F_GR, (F_GM[0][:5],)))

    def test_g_key_message_width(self):
        self.assertRefused("G message width differs", g=key(G2_GR, (G2_GM[0] + ((1, 1),),)))

    def test_wrong_width_x(self):
        self.assertRefused("challenge polynomial width differs", x=X + (0,))

    def test_short_bit_polynomial(self):
        self.assertRefused("bit polynomial width differs",
                           bits=((ZERO, (1,)), (ONE, ONE), (ONE, ZERO)))

    def test_short_mask_polynomial(self):
        self.assertRefused("t mask polynomial width differs",
                           masks=(((3, 1), (2,)),) + MASKS[1:])

    def test_ragged_mask_rows(self):
        # Since 2026-12-25 every t-mask row is checked against the bit width
        # before any message is formed, so a long row is refused there too.
        self.assertRefused("t mask row width differs",
                           masks=(MASKS[0] + ((1, 1),),) + MASKS[1:])

    def test_g_key_randomness_width(self):
        self.assertRefused("G opening width differs", g=key((((2, 11),),), G2_GM))

    def test_e_key_message_width(self):
        self.assertRefused("E/F message width differs",
                           e=key(E_GR, ((E_GM[0][:5]),)))


if __name__ == "__main__":
    unittest.main()
