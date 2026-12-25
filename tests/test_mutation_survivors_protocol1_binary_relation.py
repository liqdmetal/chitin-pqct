"""Tests that close the survivors of the `pqct/protocol1_binary_relation.py` campaign.

The tests that name the module read the equations (38)-(45) oracle only
through booleans, on fixtures whose bit is a constant 0, 1 or 2, whose mask
is the constant 3, whose y_zeta is never zero and whose y is always x0 - x1. The published
`vandermonde_factor`, `quadratic_unknown` and `equation_45_value` are never
compared with any value. The eq.(44) row flags are read only where all of
them hold, and no flag is pinned transcript by transcript except the third
mod-q flag of the non-binary case, so a row that multiplies u by x instead of
x^2, a constant term whose sign differs from the module's, a reversed row tuple or an `any` in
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

KNOWN DEFECT, PINNED HERE AS CHARACTERISATION, NOT AS CORRECT BEHAVIOUR.
The module's eq.(44) rows carry the constant term with the wrong sign: with
y = y_zeta = 1 the true identity y*h - x*e - s is
x^2*b*(1-b) + x*(t*(1-2b) - e) - t^2 - s, and the module evaluates
... + t^2 + s. The two agree only when y*t^2 + s = 0, which every honest
binary witness satisfies, so honest fixtures cannot see it. `reference`
below copies the module's sign, and the tests that perturb e, s or the mask
(the row flags of `test_one_transcript_only_holds_after_perturbing_e_and_s`,
`test_one_integer_row_only_holds_after_perturbing_e_and_s`,
`test_wrong_mask_breaks_only_the_integer_rows` and `UnitScalingRows`) pin
the rows the module computes today. Correcting the sign in the module is
expected to turn those assertions red; they must then be rewritten to the
true identity, not the module reverted.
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
    """A second implementation of the oracle. It follows the paper except in
    the eq.(44) constant term, where it copies the module's sign (see the
    module docstring of this file): it characterises the module, it does not
    certify it."""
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
    # The module's sign: the true identity subtracts this constant.
    const = nadd(nmul(nmul(Yv, Yv), nmul(th, th)), nmul(yz2, nmul(Yv, S)))
    rows = tuple(nadd(nadd(nmul(nmul(xk, xk), u), nmul(xk, lin)), const) == ZERO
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
        # e' = e + d, s' = s - x0*d keeps eq.(41) exact at transcript 0 only.
        args = honest(0)
        d = el(P, 1, 0, 0, 0, 0, 0, 0, -1)
        args[6] = args[6].add(d)
        args[7] = args[7].sub(X0.mul(d))
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (True, False, False))
        self.assertEqual(got.equation_44_rows_ok, (False, False, False))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_one_integer_row_only_holds_after_perturbing_e_and_s(self):
        # With b = 0 a row reads y*y_zeta^2*(x*(y*t - e) + y*t^2 + s), so
        # e' = e + d, s' = s + x0*d zeroes row 0 only.
        args = honest(0)
        d = el(P, 1, 0, 0, 0, 0, 0, 0, -1)
        args[6] = args[6].add(d)
        args[7] = args[7].add(X0.mul(d))
        got = self.check(args)
        self.assertEqual(got.equation_41_mod_q_ok, (False, False, False))
        self.assertEqual(got.equation_44_rows_ok, (True, False, False))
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
    x^2*b*(1-b) + x*(t*(1-2b) - e) + t^2 + s, in plain integers."""

    XS = (el(P, 5, 1, 0, 2), el(P, 4, 1, 0, 2), el(P, -3, 0, 1))
    ONE = el(P, 1)

    def args(self, bit, t, e, s):
        b = el(P, bit)
        gs = tuple(x.mul(b).add(t) for x in self.XS)
        return [self.XS, gs, self.ONE, self.ONE, b, t, e, s]

    def test_mask_moved_so_only_row_zero_vanishes(self):
        # b = 0: honest e = t, s = -t^2.  With t' = -x0 - t the row is
        # (t'-t)*(x + t' + t), which vanishes at x0 only.
        t = el(P, 1, 0, -1)
        e, s = t, t.mul(t).scalar_mul(-1)
        args = self.args(0, t, e, s)
        args[5] = self.XS[0].add(t).scalar_mul(-1)
        got = run(args, 2, 2)
        self.assertEqual(got, reference(*args, 2, 2))
        self.assertEqual(got.equation_41_mod_q_ok, (True, True, True))
        self.assertEqual(got.equation_44_rows_ok, (True, False, False))
        self.assertTrue(got.equation_45_holds)
        self.assertFalse(got.fully_consistent)

    def test_non_binary_row_zero_cancelled_through_s(self):
        # b = 2: u = 2*(1-2) = -2, a row is -2x^2 + x*(-3t - e) + t^2 + s.
        # Choose s so that the row at x0 is exactly zero.
        t = el(P, 1, 0, -1)
        e = el(P, 0, 2, 0, 0, 0, 0, 1)
        x0, tt, ee = cen(self.XS[0].coeffs), cen(t.coeffs), cen(e.coeffs)
        lin = nadd(nmul(tt, (-3,) + (0,) * 7), nneg(ee))
        part = nadd(nadd(nmul(nmul(x0, x0), (-2,) + (0,) * 7), nmul(x0, lin)), nmul(tt, tt))
        s = el(P, *nneg(part))
        got = run(self.args(2, t, e, s))
        self.assertEqual(got, reference(*self.args(2, t, e, s), 0, 0))
        self.assertEqual(got.quadratic_unknown, (-2, 0, 0, 0, 0, 0, 0, 0))
        self.assertEqual(got.equation_44_rows_ok, (True, False, False))
        self.assertFalse(got.equation_45_holds)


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
