import dataclasses
import inspect
import unittest
from unittest import mock

from pqct import binary_protocol1 as M
from pqct.binary_protocol1 import (
    Protocol1Error,
    Protocol1Parameters,
    _check_binary_commitments,
    derive_protocol1_challenge,
    prove_protocol1,
    verify_protocol1,
)
from pqct.hmc import HMCKey, bounded_ring_element, infinity_norm
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters


class Protocol1BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=4, q=12289, k=1)
        r = lambda values: bounded_ring_element(values, self.params)
        self.r = r
        self.key = HMCKey(
            G_r=((r((1, 0, 0, 0)),),),
            G_m=((r((1, 0, 0, 0)),),),
            params=self.params,
        )
        self.opening = (r((2, 0, 0, 0)),)

    def test_constant_binary_polynomial_is_accepted(self):
        message = (self.r((1, 0, 0, 0)),)
        public = (self.key.commit(message, self.opening),)
        _check_binary_commitments(self.key, public, (message,), (self.opening,))

    def test_nonconstant_binary_polynomial_is_rejected(self):
        message = (self.r((1, 1, 0, 0)),)
        public = (self.key.commit(message, self.opening),)
        with self.assertRaises(Protocol1Error):
            _check_binary_commitments(self.key, public, (message,), (self.opening,))


P = ToyParameters(n=4, q=12289, k=1)
Q = P.q
BASE = generate_hmc_key(b"rt|base", P, 2, 2, ring_rows=2)
KEY_E = generate_hmc_key(b"rt|e", P, 2, 4, ring_rows=2)
KEY_OTHER_G = generate_hmc_key(b"rt|other-g", P, 2, 2, ring_rows=2)
STATEMENT = b"round-trip"
BIG = 10 ** 6


def r(values):
    return bounded_ring_element(values, P)


def scalar(value):
    return r((value, 0, 0, 0))


OPENINGS = ((r((2, -1, 0, 1)), r((0, 3, -2, 0))), (r((-1, 0, 4, 2)), r((1, 1, 1, -3))))
MASKS = (
    ((r((3, 1, -2, 0)),), (r((-1, 4, 0, 2)),)),
    ((r((0, -3, 1, 1)),), (r((5, 0, -1, -4)),)),
)
RHO_E = (r((1, 0, -1, 2)), r((0, 2, 0, -1)))
RHO_F = (r((-2, 1, 0, 0)), r((3, 0, 1, 1)))
# One G mask opening per vector, independent of the masks.
RHO_G = ((r((4, -1, 2, 0)), r((0, 0, -3, 1))), (r((-2, 3, 0, 1)), r((1, -1, 1, 5))))


def bit_rows(values):
    """((b_00, b_01), (b_10, b_11)) as constant ring elements."""
    return tuple(tuple(scalar(b) for b in row) for row in values)


def commit_rows(bits, openings=OPENINGS, key=BASE):
    return tuple(key.commit(b, o) for b, o in zip(bits, openings))


def g_openings_arg(rows):
    """The prover's G-opening argument, in whichever shape this tree takes.

    The per-vector `mask_openings_g` exists from the soundness fix on; at c9f3f7d
    the prover took one `mask_opening_g`. Answering both lets the forgery arms
    below fail BY VALUE on c9f3f7d (where the forgery verifies) rather than by a
    signature error.
    """
    if "mask_openings_g" in inspect.signature(prove_protocol1).parameters:
        return rows
    return rows[0]


def prove(bits, commitments, params=None, statement=STATEMENT, rho_g=RHO_G):
    count = len(bits)
    params = params or Protocol1Parameters(BIG, BIG, 251, max_vectors=count)
    key_e = KEY_E if count == 2 else KEY_E_ONE
    return prove_protocol1(
        statement, BASE, key_e, key_e, BASE, commitments, bits, OPENINGS[:count],
        MASKS[:count], RHO_E, RHO_F, g_openings_arg(rho_g[:count]), params,
    )


def verify(proof, commitments, params=None, statement=STATEMENT, key_g=BASE):
    count = len(commitments)
    params = params or Protocol1Parameters(BIG, BIG, 251, max_vectors=count)
    key_e = KEY_E if count == 2 else KEY_E_ONE
    return verify_protocol1(statement, BASE, key_e, key_e, key_g, commitments, proof, params)


KEY_E_ONE = generate_hmc_key(b"rt|e1", P, 2, 2, ring_rows=2)


def every_coefficient_moved(proof):
    """Every (field, position, coefficient) with that one coefficient moved by one."""
    def moved(element, k):
        c = list(element.coeffs)
        c[k] = (c[k] + 1) % Q
        return RingElement.from_coeffs(tuple(c), P)

    for name in ("commitment_e", "commitment_f", "response_zg"):
        values = getattr(proof, name)
        for index in range(len(values)):
            for k in range(P.n):
                bad = values[:index] + (moved(values[index], k),) + values[index + 1:]
                yield name, (index, k), dataclasses.replace(proof, **{name: bad})
    for name in ("commitment_g", "responses_g", "response_zb"):
        rows = getattr(proof, name)
        for row in range(len(rows)):
            for index in range(len(rows[row])):
                for k in range(P.n):
                    v = rows[row]
                    new_row = v[:index] + (moved(v[index], k),) + v[index + 1:]
                    bad = rows[:row] + (new_row,) + rows[row + 1:]
                    yield name, (row, index, k), dataclasses.replace(proof, **{name: bad})


class Protocol1RoundTripTests(unittest.TestCase):
    """An honest `prove_protocol1` transcript verifies; a tampered one does not.

    Up to fcb83c1 `verify_protocol1` returned False on every honest transcript
    (builtin `sum` over ring elements, weight 0 on vector 0, G opened with the
    last z_b alone). Fixed 2026-12-25.
    """

    def setUp(self):
        self.bits = bit_rows(((1, 0), (1, 1)))
        self.commitments = commit_rows(self.bits)

    def test_honest_transcript_verifies(self):
        self.assertIs(verify(prove(self.bits, self.commitments), self.commitments), True)

    def test_honest_one_vector_transcript_verifies(self):
        bits, commitments = self.bits[:1], self.commitments[:1]
        self.assertIs(verify(prove(bits, commitments), commitments), True)

    def test_wrong_statement_is_rejected(self):
        proof = prove(self.bits, self.commitments)
        self.assertIs(verify(proof, self.commitments), True)
        self.assertIs(verify(proof, self.commitments, statement=b"other"), False)

    def test_every_coefficient_of_every_field_is_bound(self):
        """Moving any ONE coefficient of any proof element is refused.

        The honest transcript is checked first, so no refusal below can come
        from a verifier that refuses everything.
        """
        for count in (1, 2):
            bits, commitments = self.bits[:count], self.commitments[:count]
            proof = prove(bits, commitments)
            self.assertIs(verify(proof, commitments), True)
            cases = list(every_coefficient_moved(proof))
            # E, F, z_g: 2 elements each; G_i: 2 rows; f_i: 2 bits; z_b,i: 2.
            self.assertEqual(len(cases), P.n * (3 * 2 + 3 * count * 2))
            for name, where, bad in cases:
                with self.subTest(count=count, field=name, where=where):
                    self.assertIs(verify(bad, commitments), False)


class Protocol1SoundnessTests(unittest.TestCase):
    """Commitments to non-binary bits are refused, one vector at a time.

    THE DEFECT, MEASURED 2026-12-25 on c9f3f7d: its G check was one equation with
    the fixed public weights 1 and 2, so it saw the bit commitments only through
    B_0 + 2 * B_1. A cheater committed the non-binary bits (2, 0) per coordinate,
    disabled its own `_check_binary_commitments`, ran `prove_protocol1` with the
    binary bits (0, 1) and the real openings, and `verify_protocol1` returned
    True. Each G_i is now checked against its own B_i.
    """

    def cheat(self, real, fake, rho_g=RHO_G):
        """The reviewer's forgery: real (non-binary) commitments, fake-bit prover."""
        real_bits, fake_bits = bit_rows(real), bit_rows(fake)
        commitments = commit_rows(real_bits)
        with mock.patch.object(M, "_check_binary_commitments", lambda *args: None):
            proof = prove(fake_bits, commitments, rho_g=rho_g)
        return proof, commitments, commit_rows(fake_bits), real_bits, fake_bits

    def old_aggregate_is_blind(self, real_bits, fake_bits):
        """c9f3f7d's G check saw only sum_i (i + 1) * B_i: equal here by construction."""
        def aggregate(bits):
            rows = commit_rows(bits)
            return tuple(rows[0][k].add(rows[1][k].scalar_mul(2)) for k in range(BASE.ring_rows))
        return aggregate(real_bits) == aggregate(fake_bits)

    def equations(self, proof, commitments):
        """(each G_i equation, their 1-2 weighted sum, the E equation), by hand.

        The weighted sum is c9f3f7d's single G equation evaluated on this
        transcript: c * sum_i w_i B_i + sum_i w_i G_i == Com(sum_i w_i f_i; sum_i w_i z_b,i).
        """
        c = derive_protocol1_challenge(STATEMENT, BASE, KEY_E, KEY_E, BASE, commitments,
                                       proof.commitment_e, proof.commitment_f, proof.commitment_g, 251)
        lhs = [tuple(b.scalar_mul(c).add(g) for b, g in zip(commitments[i], proof.commitment_g[i]))
               for i in range(2)]
        rhs = [BASE.commit(proof.responses_g[i], proof.response_zb[i]) for i in range(2)]
        per_index = [lhs[i] == rhs[i] for i in range(2)]
        weigh = lambda rows: tuple(a.add(b.scalar_mul(2)) for a, b in zip(rows[0], rows[1]))
        aggregate = weigh(lhs) == BASE.commit(weigh(proof.responses_g), weigh(proof.response_zb))
        e_msg = tuple(f.mul(scalar(c).sub(f)) for row in proof.responses_g for f in row)
        e_lhs = tuple(a.scalar_mul(c).add(b) for a, b in zip(proof.commitment_e, proof.commitment_f))
        return per_index, aggregate, e_lhs == KEY_E.commit(e_msg, proof.response_zg)

    def test_the_reviewer_forgery_two_zero_against_zero_one_is_refused(self):
        real, fake = ((2, 2), (0, 0)), ((0, 0), (1, 1))
        proof, commitments, fake_commitments, real_bits, fake_bits = self.cheat(real, fake)
        # First, so that on c9f3f7d (where this verifies) the arm fails by value.
        self.assertIs(verify(proof, commitments), False)
        # Non-vacuity: the old aggregate cannot tell the two apart; on this
        # transcript the E equation and c9f3f7d's weighted G equation both hold,
        # and each per-index G equation fails.
        self.assertTrue(self.old_aggregate_is_blind(real_bits, fake_bits))
        self.assertNotEqual(commitments, fake_commitments)
        self.assertEqual(self.equations(proof, commitments), ([False, False], True, True))

    def test_a_sweep_of_non_binary_bits_with_the_old_aggregate_is_refused(self):
        """Every (real, fake) pair with real_0 + 2 real_1 == fake_0 + 2 fake_1."""
        pairs = []
        for f0 in (0, 1):
            for f1 in (0, 1):
                for a in range(-6, 7):
                    for b in range(-6, 7):
                        if a + 2 * b == f0 + 2 * f1 and (a, b) != (f0, f1):
                            pairs.append(((a, b), (f0, f1)))
        self.assertEqual(len(pairs), 22)
        # Coordinate 0 takes pair k and coordinate 1 pair k + 1, so the two
        # coordinates differ and both vectors are non-binary or wrong.
        for k, (pair, other) in enumerate(zip(pairs, pairs[1:] + pairs[:1])):
            real = ((pair[0][0], other[0][0]), (pair[0][1], other[0][1]))
            fake = ((pair[1][0], other[1][0]), (pair[1][1], other[1][1]))
            with self.subTest(real=real, fake=fake):
                proof, commitments, fake_commitments, real_bits, fake_bits = self.cheat(real, fake)
                self.assertIs(verify(proof, commitments), False)
                self.assertTrue(self.old_aggregate_is_blind(real_bits, fake_bits))
                per_index, aggregate, e_holds = self.equations(proof, commitments)
                self.assertEqual((aggregate, e_holds), (True, True))
                self.assertEqual(per_index, [real[i] == fake[i] for i in range(2)])

    def test_one_wrong_vector_is_enough_to_refuse(self):
        """Vector 0 honest, vector 1 committed to 2 but proved as 1."""
        proof, commitments, _, _, _ = self.cheat(((0, 1), (2, 2)), ((0, 1), (1, 1)))
        self.assertIs(verify(proof, commitments), False)
        per_index, _, e_holds = self.equations(proof, commitments)
        self.assertEqual((per_index, e_holds), ([True, False], True))

    def test_a_g_key_other_than_the_base_key_is_refused(self):
        """A transcript consistent under another G key says nothing about B_i under BASE.

        Built by hand: B_i and G_i are commitments under KEY_OTHER_G (to binary
        bits, so the E equation holds too), and the challenge binds BASE. Every
        equation the verifier would compute under KEY_OTHER_G holds, but what
        these B_i open to under BASE is not shown, so the verifier refuses.
        """
        bits = bit_rows(((0, 1), (1, 1)))
        commitments = commit_rows(bits, key=KEY_OTHER_G)
        proof = algebra_transcript(bits, commitments, KEY_OTHER_G)[0]
        self.assertIs(verify(proof, commitments, key_g=KEY_OTHER_G), False)
        # Control: the same construction under BASE with binary bits verifies.
        binary = bit_rows(((0, 0), (1, 1)))
        honest = commit_rows(binary)
        self.assertIs(verify(algebra_transcript(binary, honest, BASE)[0], honest), True)


def algebra_transcript(bits, commitments, key_g, guess=None, rho_g=RHO_G, bound=251,
                       statement=STATEMENT):
    """Protocol 1 algebra by hand, for any ring-valued bits, outside the prover.

    With `guess`, G_i absorbs guess * (Com(b_i; r_i) - B_i), which makes the G
    equations hold for B_i whenever the hashed challenge equals the guess.
    """
    count, width = len(bits), len(bits[0])
    one = scalar(1)
    t = tuple(tuple(MASKS[i][j][0] for j in range(width)) for i in range(count))
    e_msg = tuple(t[i][j].mul(one.sub(bits[i][j].scalar_mul(2))) for i in range(count) for j in range(width))
    f_msg = tuple(t[i][j].mul(t[i][j]).scalar_mul(-1) for i in range(count) for j in range(width))
    key_e = KEY_E if count == 2 else KEY_E_ONE
    ce, cf = key_e.commit(e_msg, RHO_E), key_e.commit(f_msg, RHO_F)
    cg = []
    for i in range(count):
        g = key_g.commit(t[i], rho_g[i])
        if guess is not None:
            honest_b = key_g.commit(bits[i], OPENINGS[i])
            g = tuple(a.add(h.sub(b).scalar_mul(guess)) for a, h, b in zip(g, honest_b, commitments[i]))
        cg.append(g)
    cg = tuple(cg)
    c = derive_protocol1_challenge(statement, BASE, key_e, key_e, key_g, commitments, ce, cf, cg, bound)
    f = tuple(tuple(t[i][j].add(bits[i][j].scalar_mul(c)) for j in range(width)) for i in range(count))
    zb = tuple(tuple(o.scalar_mul(c).add(p) for o, p in zip(OPENINGS[i], rho_g[i])) for i in range(count))
    zg = tuple(a.scalar_mul(c).add(b) for a, b in zip(RHO_E, RHO_F))
    return M.Protocol1Proof(ce, cf, cg, f, zg, zb), c


def _solve_mod_q(matrix, vector):
    """Solve matrix * x = vector over Z_q by Gauss-Jordan; None if singular."""
    size = len(matrix)
    rows = [list(row) + [value] for row, value in zip(matrix, vector)]
    for col in range(size):
        pivot = next((k for k in range(col, size) if rows[k][col] % Q), None)
        if pivot is None:
            return None
        rows[col], rows[pivot] = rows[pivot], rows[col]
        inv = pow(rows[col][col], -1, Q)
        rows[col] = [(value * inv) % Q for value in rows[col]]
        for k in range(size):
            if k != col and rows[k][col]:
                factor = rows[k][col]
                rows[k] = [(a - factor * b) % Q for a, b in zip(rows[k], rows[col])]
    return [rows[k][size] for k in range(size)]


def _ring_block(element):
    """n x n matrix of multiplication by `element` in Z_q[X]/(X^n + 1)."""
    n = P.n
    block = [[0] * n for _ in range(n)]
    for j in range(n):
        for i, a in enumerate(element.coeffs):
            k = i + j
            if k < n:
                block[k][j] = (block[k][j] + a) % Q
            else:
                block[k - n][j] = (block[k - n][j] - a) % Q
    return block


def open_anything(key, target, message):
    """Randomness z with key.commit(message, z) == target, if G_r is invertible."""
    n = P.n
    rhs = [c for row in zip(target, key.commit(message, (RingElement.zero(P),) * key.randomness_width))
           for c in (row[0].sub(row[1])).coeffs]
    matrix = []
    for gr_row in key.G_r:
        blocks = [_ring_block(g) for g in gr_row]
        for k in range(n):
            matrix.append([b[k][j] for b in blocks for j in range(n)])
    solution = _solve_mod_q(matrix, rhs)
    if solution is None:
        return None
    return tuple(RingElement.from_coeffs(tuple(solution[w * n:(w + 1) * n]), P)
                 for w in range(key.randomness_width))


class Protocol1ResidualSoundnessLimits(unittest.TestCase):
    """What the per-index verifier does NOT give, pinned so it stays disclosed.

    Each arm builds an accepting transcript for commitments to non-binary bits.
    None is a defect in the G equations; each is a limit of the parameters or the
    scalar challenge that the module docstring states.
    """

    def test_a_guessed_challenge_forges_with_probability_one_over_the_bound(self):
        """Fiat-Shamir grinding: guess c, fold it into G_i, hash, retry.

        Per hash query this succeeds when c equals the guess, about
        1 / challenge_bound. At a bound of 5 it is found within a few tries;
        at the tests' 251 it takes about 251 tries; neither is negligible.
        """
        bound = 5
        bits = bit_rows(((0, 0), (1, 1)))           # the bits the prover uses
        commitments = commit_rows(bit_rows(((2, 2), (0, 0))))  # B_i to (2, 0)
        params = Protocol1Parameters(BIG, BIG, bound)
        tries = 0
        for attempt in range(200):
            tries += 1
            rho_g = tuple(tuple(e.add(scalar(attempt)) for e in row) for row in RHO_G)
            proof, c = algebra_transcript(bits, commitments, BASE, guess=1, rho_g=rho_g, bound=bound)
            if c == 1:
                break
        self.assertEqual(c, 1)
        self.assertIs(verify(proof, commitments, params=params), True)
        self.assertLess(tries, 200)
        # Control: the same forgery whose guess missed is refused.
        for attempt in range(200):
            rho_g = tuple(tuple(e.add(scalar(attempt)) for e in row) for row in RHO_G)
            proof, c = algebra_transcript(bits, commitments, BASE, guess=1, rho_g=rho_g, bound=bound)
            if c != 1:
                break
        self.assertNotEqual(c, 1)
        self.assertIs(verify(proof, commitments, params=params), False)

    def test_with_a_response_bound_near_q_every_commitment_opens(self):
        """The toy keys are not binding once the response bound reaches q / 2.

        BASE and KEY_E have a square, invertible G_r, so any message opens any
        commitment. The forger picks arbitrary responses f and solves for z_b and
        z_g. Accepted at a bound of 10**6; refused at the honest transcript's own
        norm, because the solved openings are not short.
        """
        bits = bit_rows(((2, 2), (0, 0)))
        commitments = commit_rows(bits)
        ce, cf = KEY_E.commit((scalar(5),) * 4, RHO_E), KEY_E.commit((scalar(7),) * 4, RHO_F)
        cg = tuple(BASE.commit((scalar(3), scalar(4)), RHO_G[i]) for i in range(2))
        c = derive_protocol1_challenge(STATEMENT, BASE, KEY_E, KEY_E, BASE, commitments, ce, cf, cg, 251)
        f = ((scalar(11), scalar(-6)), (scalar(2), scalar(9)))
        zb = tuple(open_anything(BASE, tuple(cb.scalar_mul(c).add(g) for cb, g in zip(commitments[i], cg[i])), f[i])
                   for i in range(2))
        e_msg = tuple(fi.mul(scalar(c).sub(fi)) for row in f for fi in row)
        zg = open_anything(KEY_E, tuple(a.scalar_mul(c).add(b) for a, b in zip(ce, cf)), e_msg)
        self.assertNotIn(None, zb)
        self.assertIsNotNone(zg)
        forged = M.Protocol1Proof(ce, cf, cg, f, zg, zb)
        self.assertIs(verify(forged, commitments), True)
        honest_bits = bit_rows(((1, 0), (1, 1)))
        honest_commitments = commit_rows(honest_bits)
        honest = prove(honest_bits, honest_commitments)
        tight = infinity_norm((*M._flatten(honest.responses_g), *honest.response_zg, *M._flatten(honest.response_zb)))
        tight_params = Protocol1Parameters(tight, BIG, 251)
        self.assertIs(verify(honest, honest_commitments, params=tight_params), True)
        self.assertIs(verify(forged, commitments, params=tight_params), False)
        # With G_r invertible, z_b,i is the only opening for its f_i: the honest
        # z_b is what the solver returns, so z_b alone is not malleable here.
        hc = derive_protocol1_challenge(STATEMENT, BASE, KEY_E, KEY_E, BASE, honest_commitments,
                                        honest.commitment_e, honest.commitment_f, honest.commitment_g, 251)
        for i in range(2):
            target = tuple(b.scalar_mul(hc).add(g) for b, g in zip(honest_commitments[i], honest.commitment_g[i]))
            self.assertEqual(open_anything(BASE, target, honest.responses_g[i]), honest.response_zb[i])

    def test_a_ring_idempotent_passes_the_algebra_and_only_the_bound_stops_it(self):
        """b o (1 - b) = 0 is a ring identity, and R_q here has idempotents besides 0 and 1.

        X^4 + 1 = (X^2 - i)(X^2 + i) mod 12289 with i^2 = -1, and
        e = (X^2 + i) / (2i) is 1 mod the first factor and 0 mod the second.
        """
        i = next(x for x in range(2, Q) if (x * x) % Q == Q - 1)
        inv2 = pow(2, -1, Q)
        e = RingElement.from_coeffs((inv2, 0, pow(2 * i, -1, Q), 0), P)
        self.assertEqual(e.mul(e), e)
        self.assertNotIn(e, (scalar(0), scalar(1)))
        bits = ((e, scalar(0)), (scalar(1), scalar(1)))
        commitments = commit_rows(bits)
        proof = algebra_transcript(bits, commitments, BASE)[0]
        self.assertIs(verify(proof, commitments), True)
        forged = infinity_norm((*M._flatten(proof.responses_g), *proof.response_zg, *M._flatten(proof.response_zb)))
        honest_bits = bit_rows(((1, 0), (1, 1)))
        honest = prove(honest_bits, commit_rows(honest_bits))
        honest_norm = infinity_norm((*M._flatten(honest.responses_g), *honest.response_zg, *M._flatten(honest.response_zb)))
        # Measured for this transcript: the idempotent's f_i is not short.
        self.assertGreater(forged, honest_norm)
        self.assertIs(verify(proof, commitments, params=Protocol1Parameters(forged, BIG, 251)), True)
        self.assertIs(verify(proof, commitments, params=Protocol1Parameters(forged - 1, BIG, 251)), False)
        self.assertIs(verify(proof, commitments, params=Protocol1Parameters(honest_norm, BIG, 251)), False)


if __name__ == "__main__":
    unittest.main()
