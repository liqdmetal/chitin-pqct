"""Tests that close the survivors of the `pqct/protocol1_simulator.py` campaign.

The repo's test of the module calls the simulator on one square shape: the
E and F keys are the same object, the G key is the base key, the E, F and G
randomness widths are all one, there are two response rows of width two,
and z_g, the E randomness and the first z_b component hold the same value.
On that shape a gate that reads the wrong key's width, a message width
written as rows plus width, a G width compared with the row count, or an
opening that uses E's randomness in place of z_g cannot be told apart from
the correct code. Only the two verifier equations are checked, on keys with
a single ring row; E itself is never compared with a commitment to zero, and
F is derived from E, so committing E to the quadratic leaves both equations
true. The proof's z_g and z_b slots, the
published challenge, the published E randomness and the published z_b
components are never read. Only one refusal is exercised, by any
SimulationError, with no message read, and the abort-stage wrapper and the
two private helpers are never called.

Here the keys are a duck-typed toy key defined in this file, whose commit
is a negacyclic product written out here, so no `HMCKey` is built. The E, F,
G and base keys all differ, and every count the module compares is distinct
from every other one: three response rows of width two (six values; rows
plus width would be five), z_g and E randomness of width four, z_b of width
seven, nine ring rows for the E and F keys and eight for the G and base
keys. So a gate that measures one count against the wrong reference fails.
The whole result is compared with a transcript computed independently below.
Every gate is tripped by its own message on an input where the wrong code
would fail differently or not at all. The abort wrapper is driven through a
stub of the rejection draw.
"""

import random
import unittest
from decimal import Decimal
from unittest import mock

from pqct.binary_protocol1_ring import RingProtocol1Parameters, RingProtocol1Proof
from pqct.protocol1_simulator import (
    SimulatedProtocol1,
    SimulationError,
    _commitment_subtract,
    _weighted,
    simulate_protocol1_ring,
    simulate_protocol1_ring_with_abort,
)
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=17, k=1)
OTHER = ToyParameters(n=8, q=17, k=1)
N, Q = P.n, P.q


# --- independent arithmetic on coefficient tuples ------------------------

def nmul(a, b):
    out = [0] * N
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < N:
                out[i + j] += x * y
            else:
                out[i + j - N] -= x * y
    return tuple(c % Q for c in out)


def nadd(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b))


def nsub(a, b):
    return tuple((x - y) % Q for x, y in zip(a, b))


ZERO = (0,) * N
ONE = (1,) + (0,) * (N - 1)


def matvec(matrix, vector):
    out = []
    for row in matrix:
        acc = ZERO
        for g, v in zip(row, vector):
            acc = nadd(acc, nmul(g, v))
        out.append(acc)
    return out


def coeffs(seed, count):
    """A dense coefficient tuple, fixed by its seed."""
    draw = random.Random(seed)
    return tuple(draw.randrange(Q) for _ in range(count))


def el(c, params=P):
    return RingElement.from_coeffs(c, params)


class ToyKey:
    """Duck-typed commitment key: params, shape properties and commit."""

    def __init__(self, gr, gm, params=P):
        self.gr = gr
        self.gm = gm
        self.params = params

    @property
    def ring_rows(self):
        return len(self.gr)

    @property
    def randomness_width(self):
        return len(self.gr[0])

    @property
    def message_width(self):
        return len(self.gm[0])

    def commit(self, message, randomness):
        if len(message) != self.message_width or len(randomness) != self.randomness_width:
            raise ValueError("toy key width mismatch")
        if any(v.params != self.params for v in (*message, *randomness)):
            raise ValueError("toy key parameter mismatch")
        r = matvec(self.gr, [v.coeffs for v in randomness])
        m = matvec(self.gm, [v.coeffs for v in message])
        return tuple(el(nadd(x, y)) for x, y in zip(r, m))


def matrix(seed, rows, cols):
    return tuple(tuple(coeffs(1000 * seed + 100 * i + j, N) for j in range(cols))
                 for i in range(rows))


L, W = 3, 2                  # response rows, row width
ZG_W, ZB_W = 4, 7            # E/F randomness width, G randomness width
R_EF, R_G = 9, 8             # ring rows of the E/F keys, of the G and base keys

BASE = ToyKey(matrix(1, R_G, 10), matrix(2, R_G, 11))
KEY_E = ToyKey(matrix(3, R_EF, ZG_W), matrix(4, R_EF, L * W))
KEY_F = ToyKey(matrix(5, R_EF, ZG_W), matrix(6, R_EF, L * W))
KEY_G = ToyKey(matrix(7, R_G, ZB_W), matrix(8, R_G, W))

ZETA = (2, 1, 0, 3)
CHAL = (3, 0, 1, 5)
PUBLIC = tuple(tuple(coeffs(20000 + 100 * i + j, N) for j in range(R_G)) for i in range(L))
ROWS = tuple(tuple(coeffs(30000 + 100 * i + j, N) for j in range(W)) for i in range(L))
ZG = tuple(coeffs(40000 + j, N) for j in range(ZG_W))
ERAND = tuple(coeffs(50000 + j, N) for j in range(ZG_W))
COMPONENTS = tuple(tuple(coeffs(60000 + 100 * i + j, N) for j in range(ZB_W))
                   for i in range(L))


def zeta_weighted(matrix_rows):
    out = [ZERO] * len(matrix_rows[0])
    power = ONE
    for row in matrix_rows:
        out = [nadd(o, nmul(power, v)) for o, v in zip(out, row)]
        power = nmul(power, ZETA)
    return out


ZB = tuple(zeta_weighted(COMPONENTS))


def expected_transcript():
    quad = [nmul(v, nsub(CHAL, v)) for row in ROWS for v in row]
    e = matvec(KEY_E.gr, ERAND)
    h = [nadd(x, y) for x, y in zip(matvec(KEY_F.gr, ZG), matvec(KEY_F.gm, quad))]
    f = [nsub(x, nmul(CHAL, y)) for x, y in zip(h, e)]
    wp = zeta_weighted(PUBLIC)
    wr = zeta_weighted(ROWS)
    t = [nadd(x, y) for x, y in zip(matvec(KEY_G.gr, ZB), matvec(KEY_G.gm, wr))]
    g = [nsub(x, nmul(CHAL, y)) for x, y in zip(t, wp)]
    return quad, e, f, g, wr, wp


def elements(rows):
    return tuple(tuple(el(c) for c in row) for row in rows)


def defaults():
    return dict(
        statement=b"stmt", base_key=BASE, key_e=KEY_E, key_f=KEY_F, key_g=KEY_G,
        bit_commitments=elements(PUBLIC), zeta=el(ZETA), challenge=el(CHAL),
        responses_g=elements(ROWS), response_zg=tuple(el(c) for c in ZG),
        response_zb=tuple(el(c) for c in ZB),
        params=RingProtocol1Parameters(L, 1, 1000, 1000, 1000),
        commitment_e_randomness=tuple(el(c) for c in ERAND),
        response_zb_components=elements(COMPONENTS),
    )


def call(**overrides):
    kwargs = defaults()
    kwargs.update(overrides)
    return simulate_protocol1_ring(**kwargs)


def expected_result(components=None):
    _, e, f, g, _, _ = expected_transcript()
    return SimulatedProtocol1(
        proof=RingProtocol1Proof(
            tuple(el(c) for c in e), tuple(el(c) for c in f), tuple(el(c) for c in g),
            elements(ROWS), tuple(el(c) for c in ZG), tuple(el(c) for c in ZB),
        ),
        challenge=el(CHAL),
        commitment_e_randomness=tuple(el(c) for c in ERAND),
        response_zb_components=elements(COMPONENTS) if components is None else components,
    )


def other(c=(1, 2, 3, 4, 5, 6, 7, 8)):
    return RingElement.from_coeffs(c, OTHER)


class TranscriptTests(unittest.TestCase):
    def test_result_matches_independent_transcript(self):
        self.assertEqual(call(), expected_result())

    def test_result_without_components_publishes_empty_tuple(self):
        kwargs = defaults()
        del kwargs["response_zb_components"]
        result = simulate_protocol1_ring(**kwargs)
        self.assertEqual(result, expected_result(components=()))
        self.assertEqual(result.response_zb_components, ())

    def test_e_is_a_commitment_to_zero_and_equations_hold(self):
        result = call()
        quad, e, _, _, wr, wp = expected_transcript()
        self.assertEqual([x.coeffs for x in result.proof.commitment_e],
                         matvec(KEY_E.gr, ERAND))
        lhs_e = [nadd(nmul(CHAL, x.coeffs), y.coeffs)
                 for x, y in zip(result.proof.commitment_e, result.proof.commitment_f)]
        rhs_e = [nadd(x, y) for x, y in zip(matvec(KEY_F.gr, ZG), matvec(KEY_F.gm, quad))]
        self.assertEqual(lhs_e, rhs_e)
        lhs_g = [nadd(nmul(CHAL, x), y.coeffs) for x, y in zip(wp, result.proof.commitment_g)]
        rhs_g = [nadd(x, y) for x, y in zip(matvec(KEY_G.gr, ZB), matvec(KEY_G.gm, wr))]
        self.assertEqual(lhs_g, rhs_g)


class GateTests(unittest.TestCase):
    def raises(self, message, **overrides):
        with self.assertRaisesRegex(SimulationError, "^%s$" % message):
            call(**overrides)

    def test_key_e_other_ring(self):
        self.raises("commitment-key parameter mismatch",
                    key_e=ToyKey(KEY_E.gr, KEY_E.gm, params=OTHER))

    def test_key_f_other_ring(self):
        self.raises("commitment-key parameter mismatch",
                    key_f=ToyKey(KEY_F.gr, KEY_F.gm, params=OTHER))

    def test_key_g_other_ring(self):
        self.raises("commitment-key parameter mismatch",
                    key_g=ToyKey(KEY_G.gr, KEY_G.gm, params=OTHER))

    def test_zeta_other_ring(self):
        self.raises("ring parameter mismatch", zeta=other())

    def test_challenge_other_ring(self):
        self.raises("ring parameter mismatch", challenge=other())

    def test_empty_public(self):
        self.raises("simulated vector dimensions differ",
                    bit_commitments=(), responses_g=())

    def test_fewer_rows_than_public(self):
        self.raises("simulated vector dimensions differ",
                    responses_g=elements(ROWS[:-1]))

    def test_empty_first_row(self):
        self.raises("simulated vector dimensions differ",
                    responses_g=((),) * L)

    def test_short_response_row(self):
        rows = elements(ROWS)
        self.raises("simulated response widths differ",
                    responses_g=rows[:-1] + (rows[-1][:-1],))

    def test_public_rows_sized_by_base_key_not_key_g(self):
        key_g_more = ToyKey(matrix(7, R_G + 1, ZB_W), matrix(8, R_G + 1, W))
        public_more = tuple(row + (el(coeffs(99, N)),) for row in elements(PUBLIC))
        self.raises("public commitment row count differs",
                    key_g=key_g_more, bit_commitments=public_more)

    def test_key_g_with_more_rows_has_its_own_gate(self):
        # Before 2026-12-25 this reached the subtraction helper and was
        # refused there as "commitment dimensions differ".
        key_g_more = ToyKey(matrix(7, R_G + 1, ZB_W), matrix(8, R_G + 1, W))
        self.raises("G ring row count differs", key_g=key_g_more)

    def test_zg_width(self):
        self.raises("simulated z_g opening dimensions differ",
                    response_zg=tuple(el(c) for c in ZG[:-1]))

    def test_zb_width(self):
        self.raises("simulated z_b opening dimensions differ",
                    response_zb=tuple(el(c) for c in ZB[:-1]))

    def test_e_randomness_width(self):
        self.raises("simulated E randomness dimensions differ",
                    commitment_e_randomness=tuple(el(c) for c in ERAND[:-1]))

    def test_zg_other_ring(self):
        self.raises("simulated opening parameter mismatch",
                    response_zg=tuple(el(c) for c in ZG[:-1]) + (other(),))

    def test_zb_other_ring(self):
        self.raises("simulated opening parameter mismatch",
                    response_zb=tuple(el(c) for c in ZB[:-1]) + (other(),),
                    response_zb_components=None)

    def test_e_randomness_other_ring(self):
        self.raises("simulated opening parameter mismatch",
                    commitment_e_randomness=tuple(el(c) for c in ERAND[:-1]) + (other(),))

    def test_e_message_width(self):
        self.raises("E/F message dimensions differ",
                    key_e=ToyKey(KEY_E.gr, matrix(4, R_EF, L * W - 1)))

    def test_f_message_width(self):
        self.raises("E/F message dimensions differ",
                    key_f=ToyKey(KEY_F.gr, matrix(6, R_EF, L * W + 1)))

    def test_g_message_width(self):
        self.raises("G message dimension differs",
                    key_g=ToyKey(KEY_G.gr, matrix(8, R_G, W + 1)))

    def test_component_count(self):
        self.raises("per-index z_b component count differs",
                    response_zb_components=elements(COMPONENTS[:-1]))

    def test_component_width(self):
        self.raises("per-index z_b component width differs",
                    response_zb_components=elements(c[:-1] for c in COMPONENTS))

    def test_component_other_ring(self):
        comps = elements(COMPONENTS)
        self.raises("per-index z_b component parameter mismatch",
                    response_zb_components=comps[:-1] + (comps[-1][:-1] + (other(),),))

    def test_components_must_aggregate(self):
        comps = elements(COMPONENTS)
        bumped = comps[:-1] + (comps[-1][:-1] + (comps[-1][-1].add(el(ONE)),),)
        self.raises("per-index z_b components do not aggregate to z_b",
                    response_zb_components=bumped)

    def test_public_entry_other_ring(self):
        pub = elements(PUBLIC)
        self.raises("response matrix dimensions or parameters differ",
                    bit_commitments=pub[:-1] + (pub[-1][:-1] + (other(),),))


class HelperTests(unittest.TestCase):
    def test_weighted_matches_closed_form(self):
        result = _weighted(elements(PUBLIC), el(ZETA))
        self.assertEqual([x.coeffs for x in result], zeta_weighted(PUBLIC))

    def test_weighted_refuses_empty(self):
        for values in ((), ((),)):
            with self.assertRaisesRegex(SimulationError, "^empty response matrix$"):
                _weighted(values, el(ZETA))

    def test_weighted_refuses_short_row_and_other_ring(self):
        a, b = el(coeffs(1, N)), el(coeffs(2, N))
        for values in (((a, b), (a,)), ((a, b), (a, other()))):
            with self.assertRaisesRegex(
                    SimulationError, "^response matrix dimensions or parameters differ$"):
                _weighted(values, el(ZETA))

    def test_commitment_subtract(self):
        a, b, c = (coeffs(s, N) for s in (3, 4, 5))
        result = _commitment_subtract((el(a), el(b)), (el(b), el(a)), el(c))
        self.assertEqual([x.coeffs for x in result],
                         [nsub(a, nmul(c, b)), nsub(b, nmul(c, a))])
        for left, right in (((el(a),), (el(a), el(b))), ((el(a), el(b)), (el(a),))):
            with self.assertRaisesRegex(SimulationError, "^commitment dimensions differ$"):
                _commitment_subtract(left, right, el(c))


class AbortStageTests(unittest.TestCase):
    def run_with(self, accepted):
        decision = mock.Mock(accepted=accepted)
        source, policy = object(), object()
        with mock.patch("pqct.simulator_rejection.simulate_rejection",
                        return_value=decision) as stub:
            kwargs = defaults()
            out = simulate_protocol1_ring_with_abort(
                kwargs.pop("statement"), kwargs.pop("base_key"), kwargs.pop("key_e"),
                kwargs.pop("key_f"), kwargs.pop("key_g"), kwargs.pop("bit_commitments"),
                kwargs.pop("zeta"), kwargs.pop("challenge"), kwargs.pop("responses_g"),
                kwargs.pop("response_zg"), kwargs.pop("response_zb"), kwargs.pop("params"),
                rejection_source=source, rejection_policy=policy, **kwargs)
        stub.assert_called_once_with(source, policy)
        return out, decision

    def test_accepted_returns_transcript_and_decision(self):
        (result, got), decision = self.run_with(True)
        self.assertIs(got, decision)
        self.assertEqual(result, expected_result())

    def test_rejected_returns_none_and_decision(self):
        (result, got), decision = self.run_with(False)
        self.assertIsNone(result)
        self.assertIs(got, decision)


# --- ROADMAP code findings, fixed 2026-12-25 ------------------------------

class FindingTests(unittest.TestCase):
    """Each arm failed on the module before the fix of 2026-12-25."""

    def test_all_exports_the_abort_wrapper(self):
        import pqct.protocol1_simulator as module
        self.assertIn("simulate_protocol1_ring_with_abort", module.__all__)
        for name in module.__all__:
            self.assertTrue(hasattr(module, name), name)

    def test_aborted_draw_still_refuses_invalid_input(self):
        decision = mock.Mock(accepted=False)
        kwargs = defaults()
        kwargs["response_zg"] = tuple(el(c) for c in ZG[:-1])
        with mock.patch("pqct.simulator_rejection.simulate_rejection",
                        return_value=decision):
            with self.assertRaisesRegex(
                    SimulationError, "^simulated z_g opening dimensions differ$"):
                simulate_protocol1_ring_with_abort(
                    rejection_source=object(), rejection_policy=object(), **kwargs)

    def raises_bound(self, message, params):
        with self.assertRaisesRegex(SimulationError, "^%s$" % message):
            call(params=params)

    def test_g_response_over_bound_is_refused(self):
        # Every response entry here is nonzero, so a bound of one half is
        # exceeded; the verifier would refuse the transcript on that norm.
        self.raises_bound("simulated g response norm exceeds bound",
                          RingProtocol1Parameters(L, 1, Decimal("0.5"), 1000, 1000))

    def test_zg_over_bound_is_refused(self):
        self.raises_bound("simulated z_g response norm exceeds bound",
                          RingProtocol1Parameters(L, 1, 1000, Decimal("0.5"), 1000))

    def test_zb_over_bound_is_refused(self):
        self.raises_bound("simulated z_b response norm exceeds bound",
                          RingProtocol1Parameters(L, 1, 1000, 1000, Decimal("0.5")))

    def test_bound_reads_centred_coefficients(self):
        # Coefficient 16 in Z_17 is -1: each entry (16, 0, 0, 0) has norm 1,
        # so a g bound of 1 admits it and a bound of 0.99 does not.
        rows = tuple(tuple(el((16, 0, 0, 0)) for _ in range(W)) for _ in range(L))
        loose = RingProtocol1Parameters(L, 1, 1, 1000, 1000)
        tight = RingProtocol1Parameters(L, 1, Decimal("0.99"), 1000, 1000)
        self.assertEqual(call(responses_g=rows, params=loose).proof.responses_g, rows)
        with self.assertRaisesRegex(
                SimulationError, "^simulated g response norm exceeds bound$"):
            call(responses_g=rows, params=tight)

    def test_zg_width_checked_against_key_f(self):
        key_f_wide = ToyKey(matrix(5, R_EF, ZG_W + 1), KEY_F.gm)
        with self.assertRaisesRegex(
                SimulationError, "^simulated z_g opening dimensions differ$"):
            call(key_f=key_f_wide)

    def test_ef_ring_rows_have_their_own_gate(self):
        key_f_tall = ToyKey(matrix(5, R_EF + 1, ZG_W), matrix(6, R_EF + 1, L * W))
        with self.assertRaisesRegex(SimulationError, "^E/F ring row counts differ$"):
            call(key_f=key_f_tall)


if __name__ == "__main__":
    unittest.main()
