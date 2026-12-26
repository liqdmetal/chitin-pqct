"""Tests that close the survivors of the `pqct/protocol1_rejection_audit.py` campaign.

The tests that name the module build one fixture whose ring elements all have
small non-negative coefficients, so centred and uncentred coefficients agree
and nothing shows whether a tuple is centred; it has one randomness slot, so
the order of the r_e, z_g and opening components is never seen. They read only the second shift
(against products taken with `RingElement.mul`), both dimensions, and an inequality
between the second response and an aggregated one. The first response, the
first shift, the second response's actual coefficients and all four norms are
never compared to anything, so the norm formula, the bit test that places x
in the first shift, the zero block, row order and the record's field order
can all change unseen. Only one malformed input is tried (a missing per-index
z_b row), with `assertRaises` and no message, and the error it gets can come
from the later second-tuple check as well, so every other shape gate,
each gate's boundary, and the ring-parameter check over each argument are
untested.

Here a small fixture written out by hand pins every field, including the
negacyclic wrap of x times the openings and exact norms 5 and 10; a larger
fixture with negative coefficients, and a third with two randomness slots,
are compared whole against a second implementation (centring and negacyclic
products written in this file). Each reachable shape gate is tripped,
including on the side a one-sided comparison would let through, and must
answer with its own message. An element under foreign ring parameters (another modulus,
another degree, another k) is placed at every position of every
ring-element argument. The two tuple-length gates that no input past the
earlier gates could reach were removed from the module on 2026-12-25.
"""

import unittest
from decimal import Decimal

from pqct.protocol1_rejection_audit import (
    RejectionAuditError,
    RejectionTupleAudit,
    build_rejection_tuple_audit,
)
from pqct.ring_commitment import RingElement, ToyParameters

Q = 17
P = ToyParameters(n=4, q=Q, k=1)
FOREIGN = ToyParameters(n=4, q=41, k=1)
FOREIGN_K = ToyParameters(n=4, q=Q, k=2)
FOREIGN_N = ToyParameters(n=8, q=Q, k=1)


def el(*coeffs, params=P):
    return RingElement.from_coeffs(coeffs, params)


def centre(values):
    out = []
    for v in values:
        v %= Q
        out.append(v - Q if v > Q // 2 else v)
    return tuple(out)


def negacyclic(a, b):
    out = [0] * 4
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < 4:
                out[i + j] += x * y
            else:
                out[i + j - 4] -= x * y
    return centre(out)


def run(**kw):
    return build_rejection_tuple_audit(**kw)


# Larger fixture: two bit rows of width three, one randomness slot.
CH = (3, -1, 0, 2)
BITS = ((1, 0, 1), (0, 1, 1))
G = (((1, -2, 5, -8), (2, -3, 5, -7), (3, -4, 5, -6)),
     ((4, -2, 4, -8), (5, -3, 4, -7), (6, -4, 4, -6)))
T = (((1, 1, 0, 0), (0, 2, 0, 0), (0, 0, 3, 0)),
     ((0, 0, 0, 4), (5, 0, 0, 0), (0, 6, 0, 0)))
R_E = ((2, -3, 1, 0),)
R_F = ((0, 7, -7, 1),)
OPEN = (((-1, 4, 0, -2),), ((5, 0, -6, 1),))
R_T = (((1, 1, 1, 1),), ((-2, 0, 0, 3),))
ZG = ((4, -5, 0, 1),)
ZB = (((-3, 2, 8, -8),), ((1, -1, 6, 0),))


def base_kwargs():
    rows = lambda m: tuple(tuple(el(*c) for c in row) for row in m)
    return dict(
        challenge=el(*CH), bits=BITS, t=rows(T),
        r_e=tuple(el(*c) for c in R_E), r_f=tuple(el(*c) for c in R_F),
        openings=rows(OPEN), r_t=rows(R_T), responses_g=rows(G),
        response_zg=tuple(el(*c) for c in ZG), response_zb_by_index=rows(ZB),
    )


def l2(values):
    return Decimal(sum(v * v for v in values)).sqrt()


def reference(ch, bits, g, r_e, openings, zg, zb):
    first_shift = tuple(c for row in bits for bit in row
                        for c in (centre(ch) if bit else (0, 0, 0, 0)))
    first_response = tuple(c for row in g for e in row for c in centre(e))
    second_response = tuple(c for e in (*zg, *(e for row in zb for e in row))
                            for c in centre(e))
    second_shift = tuple(c for e in (*r_e, *(e for row in openings for e in row))
                         for c in negacyclic(ch, e))
    return RejectionTupleAudit(
        first_response, first_shift, second_response, second_shift,
        l2(first_response), l2(first_shift),
        l2(second_response), l2(second_shift),
        len(first_response), len(second_response),
    )


# Two-slot fixture: two bit rows of width two, randomness width two.
CH2 = (1, 2, 0, -1)
BITS2 = ((0, 1), (1, 1))
G2 = (((1, 0, 0, -1), (0, 2, 0, 0)), ((-3, 0, 1, 0), (0, 0, 0, 4)))
T2 = (((1, 0, 0, 0), (0, 1, 0, 0)), ((0, 0, 1, 0), (0, 0, 0, 1)))
R_E2 = ((1, 0, 0, 0), (0, -2, 0, 3))
R_F2 = ((0, 0, 0, 0), (1, 1, 1, 1))
OPEN2 = (((2, 0, -1, 0), (0, 0, 0, -5)), ((0, 3, 0, 0), (-4, 0, 1, 0)))
R_T2 = T2
ZG2 = ((7, 0, 0, 0), (0, 0, -7, 2))
ZB2 = (((1, 2, 3, 4), (-1, -2, -3, -4)), ((0, 8, 0, -8), (5, 0, 0, 0)))


def two_slot_kwargs():
    rows = lambda m: tuple(tuple(el(*c) for c in row) for row in m)
    flat = lambda v: tuple(el(*c) for c in v)
    return dict(
        challenge=el(*CH2), bits=BITS2, t=rows(T2), r_e=flat(R_E2),
        r_f=flat(R_F2), openings=rows(OPEN2), r_t=rows(R_T2),
        responses_g=rows(G2), response_zg=flat(ZG2),
        response_zb_by_index=rows(ZB2),
    )


class HandWrittenAuditTests(unittest.TestCase):
    """x = X, one bit, one slot: every number below is worked by hand."""

    def test_every_field(self):
        audit = run(
            challenge=el(0, 1, 0, 0), bits=((1,),), t=((el(0, 0, 0, 0),),),
            r_e=(el(0, 0, 0, 4),), r_f=(el(1, 0, 0, 0),),
            openings=((el(0, 0, 0, -3),),), r_t=((el(2, 0, 0, 0),),),
            responses_g=((el(3, -4, 0, 0),),), response_zg=(el(0, 0, -6, 0),),
            response_zb_by_index=((el(8, 0, 0, 0),),),
        )
        # X * 4X^3 = 4X^4 = -4;  X * (-3X^3) = -3X^4 = 3.
        self.assertEqual(audit, RejectionTupleAudit(
            first_response=(3, -4, 0, 0), first_shift=(0, 1, 0, 0),
            second_response=(0, 0, -6, 0, 8, 0, 0, 0),
            second_shift=(-4, 0, 0, 0, 3, 0, 0, 0),
            first_norm=Decimal(5), first_shift_norm=Decimal(1),
            second_norm=Decimal(10), second_shift_norm=Decimal(5),
            first_dimension=4, second_dimension=8,
        ))

    def test_zero_bit_gives_zero_block_and_zero_norm(self):
        audit = run(
            challenge=el(1, 2, 3, 4), bits=((0,),), t=((el(0, 0, 0, 0),),),
            r_e=(el(1, 0, 0, 0),), r_f=(el(1, 0, 0, 0),),
            openings=((el(1, 0, 0, 0),),), r_t=((el(1, 0, 0, 0),),),
            responses_g=((el(0, 0, 0, 0),),), response_zg=(el(1, 0, 0, 0),),
            response_zb_by_index=((el(1, 0, 0, 0),),),
        )
        self.assertEqual(audit.first_shift, (0, 0, 0, 0))
        self.assertEqual(audit.first_shift_norm, Decimal(0))


class ReferenceAuditTests(unittest.TestCase):
    def test_whole_record_against_second_implementation(self):
        expected = reference(CH, BITS, G, R_E, OPEN, ZG, ZB)
        self.assertEqual((expected.first_dimension, expected.second_dimension),
                         (24, 12))
        self.assertEqual(run(**base_kwargs()), expected)

    def test_two_slot_record_against_second_implementation(self):
        expected = reference(CH2, BITS2, G2, R_E2, OPEN2, ZG2, ZB2)
        self.assertEqual((expected.first_dimension, expected.second_dimension),
                         (16, 24))
        self.assertEqual(run(**two_slot_kwargs()), expected)

    def test_two_slot_component_order(self):
        audit = run(**two_slot_kwargs())
        # z_g in order, then the z_b rows in order, each row in slot order.
        self.assertEqual(audit.second_response, (
            7, 0, 0, 0, 0, 0, -7, 2,
            1, 2, 3, 4, -1, -2, -3, -4,
            0, 8, 0, -8, 5, 0, 0, 0,
        ))
        # x = 1 + 2X - X^3 times r_e[0] = 1, then r_e[1] = -2X + 3X^3
        # (constant -8 is 9 mod 17, which centres back to -8), then
        # openings[0][0] = 2 - X^2, then openings[0][1] = -5X^3 (constant 10
        # centres to -7).
        self.assertEqual(audit.second_shift[:16], (
            1, 2, 0, -1, -8, -2, -1, 3,
            2, 3, -1, -4, -7, 0, -5, -5,
        ))

    def test_pinned_coefficients(self):
        audit = run(**base_kwargs())
        # bits row 0 = (1, 0, 1): x, 0, x with x centred = (3, -1, 0, 2).
        self.assertEqual(audit.first_shift[:12],
                         (3, -1, 0, 2, 0, 0, 0, 0, 3, -1, 0, 2))
        self.assertEqual(audit.second_response,
                         (4, -5, 0, 1, -3, 2, 8, -8, 1, -1, 6, 0))
        # (3 - X + 2X^3)(2 - 3X + X^2) mod X^4 + 1, reduced mod 17 and centred.
        self.assertEqual(audit.second_shift[:4], (-5, 4, 6, 3))


class ShapeGateTests(unittest.TestCase):
    def assertGate(self, message, **change):
        kw = base_kwargs()
        kw.update(change)
        with self.assertRaisesRegex(RejectionAuditError, "^" + message + "$"):
            run(**kw)

    def setUp(self):
        self.kw = base_kwargs()
        self.e = el(1, 0, 0, 0)

    def test_empty_bits(self):
        self.assertGate("vector counts differ", bits=(), t=(), openings=(),
                        r_t=(), responses_g=(), response_zb_by_index=())

    def test_extra_t_row(self):
        self.assertGate("vector counts differ", t=self.kw["t"] + (self.kw["t"][0],))

    def test_missing_opening_row(self):
        self.assertGate("vector counts differ", openings=self.kw["openings"][:1])

    def test_extra_r_t_row(self):
        self.assertGate("vector counts differ", r_t=self.kw["r_t"] + (self.kw["r_t"][0],))

    def test_zero_width_bits(self):
        self.assertGate("bit dimensions differ", bits=((), ()), t=((), ()),
                        responses_g=((), ()))

    def test_ragged_later_bit_row(self):
        self.assertGate("bit dimensions differ", bits=((1, 0, 1), (0, 1)))

    def test_short_first_t_row(self):
        t = self.kw["t"]
        self.assertGate("t dimensions differ", t=(t[0][:2], t[1]))

    def test_short_t_row(self):
        t = self.kw["t"]
        self.assertGate("t dimensions differ", t=(t[0], t[1][:2]))

    def test_extra_g_row(self):
        g = self.kw["responses_g"]
        self.assertGate("g response dimensions differ", responses_g=g + (g[0],))

    def test_long_g_row(self):
        g = self.kw["responses_g"]
        self.assertGate("g response dimensions differ",
                        responses_g=(g[0], g[1] + (self.e,)))

    def test_missing_zb_row(self):
        zb = self.kw["response_zb_by_index"]
        self.assertGate("per-index z_b response dimensions differ",
                        response_zb_by_index=zb[:1])

    def test_long_r_e(self):
        self.assertGate("opening dimensions differ", r_e=self.kw["r_e"] + (self.e,))

    def test_empty_randomness(self):
        self.assertGate("opening dimensions differ", r_e=(), r_f=(), response_zg=(),
                        openings=((), ()), r_t=((), ()),
                        response_zb_by_index=((), ()))

    def test_long_r_f(self):
        self.assertGate("opening dimensions differ", r_f=self.kw["r_f"] + (self.e,))

    def test_long_zg(self):
        self.assertGate("opening dimensions differ",
                        response_zg=self.kw["response_zg"] + (self.e,))

    def test_short_opening_row(self):
        o = self.kw["openings"]
        self.assertGate("opening width differs", openings=(o[0], ()))

    def test_long_r_t_row(self):
        r = self.kw["r_t"]
        self.assertGate("r_t width differs", r_t=(r[0], r[1] + (self.e,)))

    def test_short_zb_row(self):
        zb = self.kw["response_zb_by_index"]
        self.assertGate("per-index z_b width differs", response_zb_by_index=(zb[0], ()))


def foreign(element, params):
    padding = (0,) * (params.n - len(element.coeffs))
    return RingElement.from_coeffs(element.coeffs + padding, params)


class ParameterGateTests(unittest.TestCase):
    def test_foreign_element_at_every_position(self):
        for params in (FOREIGN, FOREIGN_K, FOREIGN_N):
            self.assertNotEqual(params, P)
            self.check_every_position(params)

    def check_every_position(self, params):
        base = base_kwargs()
        for name, value in base.items():
            if name == "bits":
                continue
            if name == "challenge":
                positions = [None]
            elif isinstance(value[0], RingElement):
                positions = [(i,) for i in range(len(value))]
            else:
                positions = [(i, j) for i in range(len(value))
                             for j in range(len(value[i]))]
            for pos in positions:
                kw = base_kwargs()
                if pos is None:
                    kw[name] = foreign(kw[name], params)
                elif len(pos) == 1:
                    seq = list(kw[name])
                    seq[pos[0]] = foreign(seq[pos[0]], params)
                    kw[name] = tuple(seq)
                else:
                    rows = [list(r) for r in kw[name]]
                    i, j = pos
                    rows[i][j] = foreign(rows[i][j], params)
                    kw[name] = tuple(tuple(r) for r in rows)
                with self.subTest(params=params, argument=name, position=pos):
                    with self.assertRaisesRegex(RejectionAuditError,
                                                "^ring parameter mismatch$"):
                        run(**kw)


if __name__ == "__main__":
    unittest.main()
