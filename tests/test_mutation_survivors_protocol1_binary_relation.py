"""Tests that close the survivors of the `pqct/protocol1_binary_relation.py` campaign.

The tests that name the module read the equations (38)-(45) oracle only
through booleans, on fixtures whose bit is a constant 0, 1 or 2, whose mask
is the constant 3, whose y_zeta is never zero and whose y is always x0 - x1. The published
`vandermonde_factor`, `quadratic_unknown` and `equation_45_value` are never
compared with any value. The eq.(44) row flags are read only where all of
them hold, and no flag is pinned transcript by transcript except the third
mod-q flag of the non-binary case, so a row that multiplies u by x instead of
x^2, a constant term of the other sign, a reversed row tuple or an `any` in
place of an `all` goes unseen; so does a product that wraps with X^n = +1.
`quadratic_unknown_is_zero` is read only where b_hat is zero as well, and
`fully_consistent` is only seen false where eq.(45) also fails, so dropping
its mod-q part changes nothing they look at. Every rejection is caught as a
bare exception class without its message; of the oracle's gates only the
transcript count (both lists short) and distinctness are tried, and the
extractor is refused only with no proofs at all, which trips its minimum
whichever side is checked. The extractor's count, challenge-parameter and
response-parameter gates are never tripped, it is run on one honest family
whose (0,1) and (1,0) entries coincide, and `equation_38_40_note` is
never read.

Here every field of the result is compared with a second implementation
written in this file (its own negacyclic product and its own mod-q check),
on fixtures with non-constant masks, coefficients that wrap past X^n, a zero
coefficient inside a factor, transcript-by-transcript perturbations, unit
scalings where a single row can be made to vanish, a zero y_zeta, a y that
is not x0 - x1 and deliberately inconsistent inputs; a few fields are also
pinned to numbers worked out by hand. Each gate is tripped on its own
(each list too long or too short while the other has three, and each
argument other than y, which sets the reference parameters, on other
parameters) and recognised by its message. The extractor is fed stand-in
proofs that carry only `responses_g`, so the bit difference is a
hand-written vector, with two proofs and with three.

FIXED 2026-12-25: THE EQ.(44) CONSTANT TERM. Until then the module's
eq.(44) rows carried the constant term with the wrong sign: with
y = y_zeta = 1 the true identity y*h - x*e - s is
x^2*b*(1-b) + x*(t*(1-2b) - e) - t^2 - s, and the module evaluated
... + t^2 + s. The two agree only when y*t^2 + s = 0, which every honest
binary witness satisfies, so honest fixtures could not see it, and this file
first pinned the wrong sign as characterisation. It now pins the true
identity: `reference` subtracts the constant, and `RowsAreTheEq41Residual`
checks every row flag against y*y_zeta^2*(y*h - x*e - s) computed directly
over the integers from g, on the tampered witnesses where the old sign and
eq.(41) disagreed (e + d with s - x0*d: eq.(41) holds at x0 only, and now so
does the row at x0; s + x0*d: eq.(41) fails everywhere, and now so does
every row).
"""

import unittest
from types import SimpleNamespace

from pqct.protocol1_binary_relation import (
    BinaryEquationCheck,
    BinaryEquationError,
    BinaryRelationError,
    BinaryWitnessCheck,
    equation_38_40_note,
    extract_binary_witness_row,
    verify_binary_relation_equations_38_45,
)
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=8, q=12289, k=1)
P17 = ToyParameters(n=8, q=17, k=1)  # same width, other modulus
N = 8


def el(params, *coeffs):
    return RingElement.from_coeffs(coeffs + (0,) * (params.n - len(coeffs)), params)


def cen(values, q=P.q):
    return tuple(v % q if v % q <= q // 2 else v % q - q for v in values)


def nmul(a, b):
    """Negacyclic product: full product first, then fold X^n = -1."""
    full = [0] * (2 * N)
    for i in range(N):
        for j in range(N):
            full[i + j] += a[i] * b[j]
    return tuple(full[k] - full[k + N] for k in range(N))


def nadd(a, b):
    return tuple(x + y for x, y in zip(a, b))


def nneg(a):
    return tuple(-x for x in a)


ZERO = (0,) * N


def reference(xs, gs, y, yz, b, t, e, s, row, column):
    """A second implementation of the oracle, following the paper, including
    the eq.(44) constant term, which the true identity SUBTRACTS."""
    X = [cen(x.coeffs) for x in xs]
    G = [cen(g.coeffs) for g in gs]
    Yv, YZ, B, T, E, S = (cen(v.coeffs) for v in (y, yz, b, t, e, s))
    eq41 = []
    for xk, gk in zip(X, G):
        h = nmul(gk, nadd(xk, nneg(gk)))
        lhs = nmul(Yv, h)
        rhs = nadd(nmul(xk, E), S)
        eq41.append(all((l - r) % P.q == 0 for l, r in zip(lhs, rhs)))
    YY = nmul(Yv, YZ)
    bh = nmul(YY, B)
    th = nmul(YZ, T)
    u = nmul(bh, nadd(YY, nneg(bh)))
    yz2 = nmul(YZ, YZ)
    lin = nadd(nmul(Yv, nmul(th, nadd(YY, nneg(nadd(bh, bh))))),
               nneg(nmul(yz2, nmul(Yv, E))))
    # The true identity subtracts this constant.
    const = nadd(nmul(nmul(Yv, Yv), nmul(th, th)), nmul(yz2, nmul(Yv, S)))
    rows = tuple(nadd(nadd(nmul(nmul(xk, xk), u), nmul(xk, lin)), nneg(const)) == ZERO
                 for xk in X)
    d = lambda i, j: nadd(X[i], nneg(X[j]))
    D = nmul(nmul(d(0, 1), d(0, 2)), d(1, 2))
    v45 = nmul(D, u)
    return BinaryEquationCheck(
        row=row, column=column,
        equation_41_mod_q_ok=tuple(eq41),
        equation_44_rows_ok=rows,
        vandermonde_factor=D,
        quadratic_unknown=u,
        equation_45_value=v45,
        equation_45_holds=v45 == ZERO,
        quadratic_unknown_is_zero=u == ZERO,
        witness_matches_zero=bh == ZERO,
        witness_matches_yy=bh == YY,
    )


X0 = el(P, 5, 1)
X1 = el(P, 2, 1)
X2 = el(P, 7, 0, 1)          # zero coefficient between two nonzero ones
YZ = el(P, 4, 0, 0, 1)       # 4 + X^3: products with X^5 wrap past X^8
T = el(P, 3, 0, -1, 0, 0, 2)  # 3 - X^2 + 2X^5


def honest(bit, t=T, yz=YZ, xs=(X0, X1, X2)):
    """g_k = x_k*b + t, e and s solved from the pair (x0, x1) in R_q."""
    b = el(P, bit)
    gs = tuple(x.mul(b).add(t) for x in xs)
    h = [g.mul(x.sub(g)) for x, g in zip(xs, gs)]
    y = xs[0].sub(xs[1])
    e = h[0].sub(h[1])
    s = y.mul(h[0]).sub(xs[0].mul(e))
    return [xs, gs, y, yz, b, t, e, s]


def run(args, row=0, column=0):
    return verify_binary_relation_equations_38_45(*args, row=row, column=column)


class OracleAgainstReference(unittest.TestCase):
    def check(self, args, row=1, column=2):
        got = run(args, row, column)
        self.assertEqual(got, reference(*args, row, column))
        return got

    def test_honest_bit_one(self):
        got = self.check(honest(1))
        self.assertEqual(got.equation_41_mod_q_ok, (True, True, True))
        self.assertEqual(got.equation_44_rows_ok, (True, True, True))
        self.assertEqual(got.quadratic_unknown, ZERO)
        self.assertEqual(got.equation_45_value, ZERO)
        self.assertTrue(got.equation_45_holds)
        self.assertTrue(got.quadratic_unknown_is_zero)
        self.assertFalse(got.witness_matches_zero)
        self.assertTrue(got.witness_matches_yy)
        self.assertTrue(got.fully_consistent)
        self.assertEqual((got.row, got.column), (1, 2))

    def test_honest_bit_zero(self):
        got = self.check(honest(0), row=3, column=0)
        self.assertEqual(got.equation_44_rows_ok, (True, True, True))
        self.assertTrue(got.witness_matches_zero)
        self.assertFalse(got.witness_matches_yy)
        self.assertTrue(got.fully_consistent)

    def test_vandermonde_factor_by_hand(self):
        # (x0-x1)(x0-x2)(x1-x2) = 3 * (-2+X-X^2) * (-5+X-X^2)
        #                       = 3 * (10 - 7X + 8X^2 - 2X^3 + X^4)
        got = run(honest(1))
        self.assertEqual(got.vandermonde_factor, (30, -21, 24, -6, 3, 0, 0, 0))

    def test_non_binary_bit_two_by_hand(self):
        # Y = y*y_zeta = 3*(4+X^3); b_hat = 2Y; u = 2Y*(Y-2Y) = -2Y^2.
        got = self.check(honest(2))
        self.assertEqual(got.quadratic_unknown, (-288, 0, 0, -144, 0, 0, -18, 0))
        self.assertEqual(got.equation_45_value,
                         nmul((30, -21, 24, -6, 3, 0, 0, 0),
                              (-288, 0, 0, -144, 0, 0, -18, 0)))
        self.assertEqual(got.equation_41_mod_q_ok, (True, True, False))
        self.assertFalse(got.equation_45_holds)
        self.assertFalse(got.quadratic_unknown_is_zero)
        self.assertFalse(got.witness_matches_zero)
        self.assertFalse(got.witness_matches_yy)
        self.assertFalse(got.fully_consistent)

    def test_one_transcript_only_holds_after_perturbing_e_and_s(self):
        # e' = e + d, s' = s - x0*d keeps eq.(41) exact at transcript 0 only,
        # and the integer row at x0 (y*y_zeta^2 times the same residual)
        # holds with it. Before 2026-12-25 the rows read (False, False, False).
        args = honest(0)
        d = el(P, 1, 0, 0, 0, 0, 0, 0, -1)
        args[6] = args[6].add(d)
        args[7] = args[7].sub(X0.mul(d))
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (True, False, False))
        self.assertEqual(got.equation_44_rows_ok, (True, False, False))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_s_plus_x0_d_breaks_every_row_as_it_breaks_eq41(self):
        # With b = 0 a row reads y*y_zeta^2*(x*(y*t - e) - y*t^2 - s), so
        # e' = e + d, s' = s + x0*d leaves the residual -2*x0*d at x0: no row
        # vanishes, matching eq.(41). Before 2026-12-25 (the constant added
        # with the wrong sign) row 0 read True here.
        args = honest(0)
        d = el(P, 1, 0, 0, 0, 0, 0, 0, -1)
        args[6] = args[6].add(d)
        args[7] = args[7].add(X0.mul(d))
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (False, False, False))
        self.assertEqual(got.equation_44_rows_ok, (False, False, False))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_wrong_mask_breaks_only_the_integer_rows(self):
        args = honest(1)
        args[5] = el(P, 2, 1, 0, 0, 0, 0, -3)
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (True, True, True))
        self.assertEqual(got.equation_44_rows_ok, (False, False, False))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_wrong_responses_break_only_the_mod_q_check(self):
        args = honest(1)
        args[1] = (args[1][0].add(el(P, 1)), args[1][1], args[1][2])
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (False, True, True))
        self.assertEqual(got.equation_44_rows_ok, (True, True, True))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_zero_y_zeta_makes_b_hat_zero(self):
        args = honest(1, yz=el(P))
        got = self.check(args)
        self.assertTrue(got.witness_matches_zero)
        self.assertTrue(got.witness_matches_yy)

    def test_caller_y_is_used_not_x0_minus_x1(self):
        # Scale y, e and s by 2: y' = 2(x0 - x1) differs from x0 - x1, and
        # y'*h_k = x_k*(2e) + 2s still holds at every transcript.
        args = honest(1)
        args[2] = args[2].scalar_mul(2)
        args[6] = args[6].scalar_mul(2)
        args[7] = args[7].scalar_mul(2)
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (True, True, True))

    def test_dense_mask_and_other_challenges(self):
        xs = (el(P, -1, 2, 0, 1), el(P, 1, 0, 0, 0, 0, 0, 0, 1), el(P, 0, 0, 3, 0, -1))
        args = honest(1, t=el(P, 1, -1, 2, 0, 0, 1, 0, -2), yz=el(P, -2, 0, 1, 0, 0, 0, 0, 1), xs=xs)
        got = self.check(args, row=0, column=5)
        self.assertTrue(got.fully_consistent)
        self.check(honest(2, t=el(P, 1, -1, 2, 0, 0, 1, 0, -2), xs=xs))


class UnitScalingRows(unittest.TestCase):
    """y = y_zeta = 1 (x1 = x0 - 1), so b_hat = b, t_hat = t and a row is
    x^2*b*(1-b) + x*(t*(1-2b) - e) - t^2 - s, in plain integers."""

    XS = (el(P, 5, 1, 0, 2), el(P, 4, 1, 0, 2), el(P, -3, 0, 1))
    ONE = el(P, 1)

    def args(self, bit, t, e, s):
        b = el(P, bit)
        gs = tuple(x.mul(b).add(t) for x in self.XS)
        return [self.XS, gs, self.ONE, self.ONE, b, t, e, s]

    def test_mask_moved_so_only_row_zero_vanishes(self):
        # b = 0: honest e = t, s = -t^2.  With t' = x0 - t the row is
        # x*(t' - t) - t'^2 + t^2 = (t'-t)*(x - t' - t), which vanishes at
        # x0 only.
        t = el(P, 1, 0, -1)
        e, s = t, t.mul(t).scalar_mul(-1)
        args = self.args(0, t, e, s)
        args[5] = self.XS[0].sub(t)
        got = run(args, 2, 2)
        self.assertEqual(got, reference(*args, 2, 2))
        self.assertEqual(got.equation_41_mod_q_ok, (True, True, True))
        self.assertEqual(got.equation_44_rows_ok, (True, False, False))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_non_binary_row_zero_cancelled_through_s(self):
        # b = 2: u = 2*(1-2) = -2, a row is -2x^2 + x*(-3t - e) - t^2 - s.
        # Choose s so that the row at x0 is exactly zero.
        t = el(P, 1, 0, -1)
        e = el(P, 0, 2, 0, 0, 0, 0, 1)
        x0, tt, ee = cen(self.XS[0].coeffs), cen(t.coeffs), cen(e.coeffs)
        lin = nadd(nmul(tt, (-3,) + (0,) * 7), nneg(ee))
        part = nadd(nadd(nmul(nmul(x0, x0), (-2,) + (0,) * 7), nmul(x0, lin)),
                    nneg(nmul(tt, tt)))
        s = el(P, *part)
        got = run(self.args(2, t, e, s))
        self.assertEqual(got, reference(*self.args(2, t, e, s), 0, 0))
        self.assertEqual(got.quadratic_unknown, (-2, 0, 0, 0, 0, 0, 0, 0))
        self.assertEqual(got.equation_44_rows_ok, (True, False, False))
        self.assertFalse(got.equation_45_holds)


class RowsAreTheEq41Residual(unittest.TestCase):
    """Each eq.(44) row is y*y_zeta^2 * (y*h_k - x_k*e - s) over the
    integers, with h_k = g_k*(x_k - g_k) read from the responses themselves
    (G = y*y_zeta*g = x*b_hat + y*t_hat gives G*(x*Y - G) =
    x^2*b_hat*(Y - b_hat) + x*y*t_hat*(Y - 2*b_hat) - y^2*t_hat^2, and
    G*(x*Y - G) = y*y_zeta^2*(y*h)). So where g_k = x_k*b + t holds exactly
    and nothing wraps mod q, a row vanishes exactly when that residual does,
    and the row flags agree with eq.(41) transcript by transcript. With the
    constant added the other way (the module before 2026-12-25) they did not:
    s - x0*d gave eq.(41) (T,F,F) and rows (F,F,F), s + x0*d gave eq.(41)
    (F,F,F) and rows (T,F,F)."""

    D = el(P, 1, 0, 0, 0, 0, 0, 0, -1)

    def residual_rows(self, args):
        xs, gs, y, yz, _b, _t, e, s = args
        Yv, YZ, E, S = (cen(v.coeffs) for v in (y, yz, e, s))
        scale = nmul(Yv, nmul(YZ, YZ))
        flags = []
        for x, g in zip(xs, gs):
            xk, gk = cen(x.coeffs), cen(g.coeffs)
            h = nmul(gk, nadd(xk, nneg(gk)))
            res = nadd(nadd(nmul(Yv, h), nneg(nmul(xk, E))), nneg(S))
            flags.append(nmul(scale, res) == ZERO)
        return tuple(flags)

    def tampered(self):
        cases = {"honest_0": honest(0), "honest_1": honest(1)}
        for bit in (0, 1):
            minus = honest(bit)
            minus[6] = minus[6].add(self.D)
            minus[7] = minus[7].sub(X0.mul(self.D))
            cases[f"e_plus_d_s_minus_x0d_bit{bit}"] = minus
            plus = honest(bit)
            plus[6] = plus[6].add(self.D)
            plus[7] = plus[7].add(X0.mul(self.D))
            cases[f"e_plus_d_s_plus_x0d_bit{bit}"] = plus
            at_x1 = honest(bit)
            at_x1[6] = at_x1[6].add(self.D)
            at_x1[7] = at_x1[7].sub(X1.mul(self.D))
            cases[f"e_plus_d_s_minus_x1d_bit{bit}"] = at_x1
        return cases

    def test_rows_match_the_residual_and_eq41_on_tampered_witnesses(self):
        for name, args in self.tampered().items():
            with self.subTest(case=name):
                got = run(args)
                self.assertEqual(got.equation_44_rows_ok, self.residual_rows(args))
                self.assertEqual(got.equation_44_rows_ok, got.equation_41_mod_q_ok)

    def test_the_two_tamperings_that_exposed_the_old_sign(self):
        cases = self.tampered()
        minus = run(cases["e_plus_d_s_minus_x0d_bit0"])
        self.assertEqual(minus.equation_41_mod_q_ok, (True, False, False))
        self.assertEqual(minus.equation_44_rows_ok, (True, False, False))
        plus = run(cases["e_plus_d_s_plus_x0d_bit0"])
        self.assertEqual(plus.equation_41_mod_q_ok, (False, False, False))
        self.assertEqual(plus.equation_44_rows_ok, (False, False, False))

    def test_honest_witnesses_still_pass_every_row(self):
        for bit in (0, 1):
            with self.subTest(bit=bit):
                got = run(honest(bit))
                self.assertEqual(got.equation_44_rows_ok, (True, True, True))
                self.assertTrue(got.fully_consistent)


class OracleGates(unittest.TestCase):
    def call(self, args):
        return run(args)

    def test_two_responses_with_three_challenges(self):
        args = honest(1)
        args[1] = args[1][:2]
        with self.assertRaisesRegex(BinaryEquationError, "require exactly 3 transcripts"):
            self.call(args)

    def test_two_challenges_with_three_responses(self):
        args = honest(1)
        args[0] = args[0][:2]
        with self.assertRaisesRegex(BinaryEquationError, "require exactly 3 transcripts"):
            self.call(args)

    def test_four_challenges_with_three_responses(self):
        args = honest(1)
        args[0] = args[0] + (el(P, 9, 9),)
        with self.assertRaisesRegex(BinaryEquationError, "require exactly 3 transcripts"):
            self.call(args)

    def test_four_responses_with_three_challenges(self):
        args = honest(1)
        args[1] = args[1] + (el(P, 9, 9),)
        with self.assertRaisesRegex(BinaryEquationError, "require exactly 3 transcripts"):
            self.call(args)

    def test_each_input_is_parameter_checked(self):
        for index in (0, 1, 3, 4, 5, 6, 7):
            with self.subTest(index=index):
                args = honest(1)
                if index == 0:
                    args[0] = (args[0][0], args[0][1], el(P17, 7, 0, 1))
                elif index == 1:
                    args[1] = (args[1][0], args[1][1], el(P17, 1))
                else:
                    args[index] = el(P17, 1, 1)
                with self.assertRaisesRegex(BinaryEquationError,
                                            "parameter mismatch among equation"):
                    self.call(args)

    def test_two_equal_challenges_are_refused(self):
        args = honest(1)
        args[0] = (X0, X0, X2)
        with self.assertRaisesRegex(BinaryEquationError, "x challenges must be distinct"):
            self.call(args)


class Extractor(unittest.TestCase):
    def proofs(self, *grids):
        return tuple(SimpleNamespace(responses_g=g) for g in grids)

    def grid(self, special):
        filler = el(P, 1)
        return ((filler, filler, filler), (filler, filler, special))

    def test_relaxed_bit_is_the_centered_difference(self):
        g0 = el(P, -3, 5, 0, 0, 0, 0, 0, 2)
        g1 = el(P, 4, -2, 1, 0, 0, 0, 0, 2)
        g2 = el(P, 100, 100)
        proofs = self.proofs(self.grid(g0), self.grid(g1), self.grid(g2))
        chal = (el(P, 1), el(P, 2), el(P, 3))
        got = extract_binary_witness_row(proofs, chal, 1, 2)
        self.assertEqual(got, BinaryWitnessCheck(
            row=1, column=2, relaxed_bit=(-7, 7, -1, 0, 0, 0, 0, 0)))

    def test_exactly_two_proofs(self):
        proofs = self.proofs(self.grid(el(P, 0, 4)), self.grid(el(P, 1, 1, 1)))
        got = extract_binary_witness_row(proofs, (el(P, 1), el(P, 2)), 1, 2)
        self.assertEqual(got.relaxed_bit, (-1, 3, -1, 0, 0, 0, 0, 0))

    def test_too_few_proofs(self):
        proofs = self.proofs(self.grid(el(P, 1)))
        with self.assertRaisesRegex(BinaryRelationError, "at least two transcripts"):
            extract_binary_witness_row(proofs, (el(P, 1), el(P, 2)), 1, 2)

    def test_too_few_challenges(self):
        proofs = self.proofs(self.grid(el(P, 1)), self.grid(el(P, 2)))
        with self.assertRaisesRegex(BinaryRelationError, "at least two transcripts"):
            extract_binary_witness_row(proofs, (el(P, 1),), 1, 2)

    def test_more_proofs_than_challenges(self):
        proofs = self.proofs(*(self.grid(el(P, i)) for i in range(3)))
        with self.assertRaisesRegex(BinaryRelationError, "proof/challenge count mismatch"):
            extract_binary_witness_row(proofs, (el(P, 1), el(P, 2)), 1, 2)

    def test_second_challenge_on_other_parameters(self):
        proofs = self.proofs(self.grid(el(P, 1)), self.grid(el(P, 2)))
        with self.assertRaisesRegex(BinaryRelationError, "challenge parameter mismatch"):
            extract_binary_witness_row(proofs, (el(P, 1), el(P17, 2)), 1, 2)

    def test_each_response_is_parameter_checked(self):
        for bad in (0, 1):
            with self.subTest(bad=bad):
                grids = [self.grid(el(P, 1)), self.grid(el(P, 2))]
                grids[bad] = self.grid(el(P17, 3))
                with self.assertRaisesRegex(BinaryRelationError, "response parameter mismatch"):
                    extract_binary_witness_row(self.proofs(*grids), (el(P, 1), el(P, 2)), 1, 2)


class Note(unittest.TestCase):
    def test_the_note_disclaims_the_unbatching(self):
        self.assertIn("this module does not implement or assume it", equation_38_40_note)
        self.assertIn("does not exist in this codebase", " ".join(equation_38_40_note.split()))


if __name__ == "__main__":
    unittest.main()
