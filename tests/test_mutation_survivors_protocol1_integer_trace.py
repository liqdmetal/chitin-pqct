"""Tests that close the survivors of the `pqct/protocol1_integer_trace.py` campaign.

The tests that name the module check only that an honest transcript is safe,
that a few labels are present, that a coefficient count clears a floor, that
a tiny modulus produces some q/2 violation, and that two malformed calls raise
some IntegerTraceError. Their fixture uses zeta = 1, r_e = r_f = 1 and
non-negative coefficients of low degree, so no product wraps past X^n, no
aggregate weight differs from 1 and centering changes nothing: a cyclic or
shifted wrap, an unweighted or un-advanced aggregate, swapped z_g openings,
uncentered inputs or a wrong zeta power all stay safe. No raw value, R_q
counterpart, max_abs or violation text is read, and no transcript is ever
tampered, so a lost disagreement violation or an x*z_g compared against the
supplied response goes unseen. Of the gates only the pair row gate and the
missing-inputs refusal are reached, and no message is read; the helper
gates, the transcript shape and parameter gates, the other pair gates, the
modulus gate, the q/2 boundary and the empty-report default are never
exercised. `checked_values` is held only to a floor and the pair `safe` is
read only on a pair whose every part is safe, so a count of observations in
place of coefficients, or a pair verdict that ignores its extraction part,
still passes.

Here every observation of a response trace and of a pair trace (label, raw
value, counterpart, max_abs, range flag, agreement flag) and every violation
string is compared with a second implementation of the negacyclic arithmetic
written in this file, on a fixture with three rows, a non-trivial zeta,
negative coefficients and wrapping products, for honest and tampered
responses and for a modulus small enough that honest coefficients reach q/2.
Every gate is tripped and identified by its own anchored message; the helpers
and report classes are called directly where the public functions cannot
reach them (an even modulus for the q/2 boundary, ragged rows, an empty
report).
"""

import unittest

from pqct import protocol1_integer_trace as T
from pqct.binary_protocol1_ring import RingProtocol1Proof
from pqct.protocol1_integer_trace import (
    IntegerTraceError,
    IntegerTraceObservation,
    IntegerTraceReport,
    PairIntegerTrace,
    trace_protocol1_pair,
    trace_protocol1_response,
)
from pqct.ring_commitment import RingElement, ToyParameters

N = 4
BIG = ToyParameters(n=N, q=12289, k=1)
SMALL = ToyParameters(n=N, q=17, k=1)
OTHER = ToyParameters(n=N, q=97, k=1)

RANGE = "coefficient reaches or crosses q/2"
DISAGREE = "integer expression disagrees after canonical reduction"


# ---- a second implementation of Z[X]/(X^4+1), written out here ----------

def nmul(a, b):
    """Full product, then fold X^4 = -1."""
    full = [0] * (2 * N - 1)
    for i in range(N):
        for j in range(N):
            full[i + j] += a[i] * b[j]
    return tuple(full[k] - (full[k + N] if k + N < len(full) else 0) for k in range(N))


def add(a, b):
    return tuple(u + v for u, v in zip(a, b))


def sub(a, b):
    return tuple(u - v for u, v in zip(a, b))


ONE = (1, 0, 0, 0)
ZERO = (0, 0, 0, 0)


def cent(a, q):
    out = []
    for v in a:
        v %= q
        out.append(v - q if v > q // 2 else v)
    return tuple(out)


def el(a, params):
    return RingElement.from_coeffs(a, params)


def weigh(rows, z):
    total = [ZERO] * len(rows[0])
    p = ONE
    for row in rows:
        for k, v in enumerate(row):
            total[k] = add(total[k], nmul(p, v))
        p = nmul(p, z)
    return total


class Ref:
    """Expected observations: (label, raw, actual, max_abs, within, matches)."""

    def __init__(self, q):
        self.q = q
        self.obs = []
        self.violations = []

    def rec(self, label, raw, actual):
        q = self.q
        actual = tuple(v % q for v in actual)
        within = all(2 * abs(v) < q for v in raw)
        matches = tuple(v % q for v in raw) == actual
        self.obs.append((label, tuple(raw), actual, max(abs(v) for v in raw), within, matches))
        if not within:
            self.violations.append(f"{label}: {RANGE}")
        if not matches:
            self.violations.append(f"{label}: {DISAGREE}")


def ref_response(q, x, z, wit, G, ZG, ZB):
    bits, openings, masks, re, rf, rt = wit
    r = Ref(q)
    xr, zr = cent(x, q), cent(z, q)
    p = ONE
    for i in range(len(bits)):
        r.rec(f"zeta_power[{i}]", p, p)
        p = nmul(p, zr)
    g_rows, zb_rows = [], []
    for i in range(len(bits)):
        g_row = []
        for j in range(len(bits[0])):
            g = add(nmul(xr, bits[i][j]), masks[i][j])
            r.rec(f"g[{i}][{j}]", g, G[i][j])
            gc = cent(G[i][j], q)
            h = nmul(g, sub(xr, g))
            h_act = nmul(gc, sub(xr, gc))
            r.rec(f"h[{i}][{j}]", h, h_act)
            r.rec(f"x_h[{i}][{j}]", nmul(xr, h), nmul(xr, h_act))
            g_row.append(g)
        zb_row = []
        for c, (o, t) in enumerate(zip(openings[i], rt[i])):
            v = add(nmul(xr, o), t)
            r.rec(f"z_b_row[{i}][{c}]", v, v)
            zb_row.append(v)
        g_rows.append(g_row)
        zb_rows.append(zb_row)
    for k, (e, f, resp) in enumerate(zip(re, rf, ZG)):
        v = add(nmul(xr, e), f)
        r.rec(f"z_g[{k}]", v, resp)
        r.rec(f"x_z_g[{k}]", nmul(xr, v), nmul(xr, v))
    gc_rows = [[cent(v, q) for v in row] for row in G]
    for k, (raw, act) in enumerate(zip(weigh(g_rows, zr), weigh(gc_rows, zr))):
        r.rec(f"weighted_g[{k}]", raw, act)
    for k, (raw, act) in enumerate(zip(weigh(zb_rows, zr), ZB)):
        r.rec(f"z_b[{k}]", raw, act)
    return r


def ref_pair(q, x0, x1, z, G0, ZG0, ZB0, G1, ZG1, ZB1):
    r = Ref(q)
    x0, x1, zr = cent(x0, q), cent(x1, q), cent(z, q)
    g0 = [[cent(v, q) for v in row] for row in G0]
    g1 = [[cent(v, q) for v in row] for row in G1]
    r.rec("pair.y", sub(x0, x1), sub(x0, x1))
    m0, m1 = weigh(g0, zr), weigh(g1, zr)
    for k, v in enumerate(m0):
        r.rec(f"pair.M0[{k}]", v, v)
    for k, v in enumerate(m1):
        r.rec(f"pair.M1[{k}]", v, v)
    for k, (a, b) in enumerate(zip(m0, m1)):
        r.rec(f"pair.delta_b[{k}]", sub(a, b), sub(a, b))
        t = sub(nmul(x0, b), nmul(x1, a))
        r.rec(f"pair.t_hat[{k}]", t, t)
    for k, (a, b) in enumerate(zip(ZB0, ZB1)):
        a, b = cent(a, q), cent(b, q)
        t = sub(nmul(x0, b), nmul(x1, a))
        r.rec(f"pair.r_t_hat[{k}]", t, t)
    h0 = [nmul(v, sub(x0, v)) for row in g0 for v in row]
    h1 = [nmul(v, sub(x1, v)) for row in g1 for v in row]
    for k, (a, b) in enumerate(zip(h0, h1)):
        r.rec(f"pair.e_hat[{k}]", sub(a, b), sub(a, b))
        s = sub(nmul(x0, b), nmul(x1, a))
        r.rec(f"pair.s_hat[{k}]", s, s)
    for k, (a, b) in enumerate(zip(ZG0, ZG1)):
        a, b = cent(a, q), cent(b, q)
        r.rec(f"pair.r_e_hat[{k}]", sub(a, b), sub(a, b))
        s = sub(nmul(x0, b), nmul(x1, a))
        r.rec(f"pair.r_f_hat[{k}]", s, s)
    return r


# ---- fixture: three rows, two columns, two opening coordinates ----------

X0 = (2, -1, 0, 1)
X1 = (-1, 1, 1, 0)
ZETA = (1, 1, 0, -1)
BITS = ((ONE, ZERO), (ZERO, (0, 1, 0, 0)), ((1, 0, 0, 1), ONE))
OPENINGS = (((1, -1, 0, 0), (0, 0, 1, 0)),
            ((-1, 0, 0, 1), (1, 1, 0, 0)),
            ((0, 1, -1, 0), (2, 0, 0, -1)))
MASKS = (((1, 1, 0, -1), (-2, 0, 1, 0)),
         ((0, -1, 2, 0), (1, 0, -1, 1)),
         ((-1, 2, 0, 0), (0, 1, 1, -2)))
RE = ((1, 0, -1, 0), (0, 2, 0, -1))
RF = ((-1, 1, 0, 0), (0, 0, 2, 1))
RT = (((0, 1, 0, -1), (1, 0, 0, 0)),
      ((-1, 0, 1, 0), (0, 0, -1, 1)),
      ((2, 0, 0, 0), (0, -1, 0, 1)))
WIT = (BITS, OPENINGS, MASKS, RE, RF, RT)


def honest(x, q):
    G = tuple(tuple(tuple(v % q for v in add(nmul(x, b), t)) for b, t in zip(br, mr))
              for br, mr in zip(BITS, MASKS))
    ZG = tuple(tuple(v % q for v in add(nmul(x, e), f)) for e, f in zip(RE, RF))
    rows = [[add(nmul(x, o), t) for o, t in zip(orow, trow)] for orow, trow in zip(OPENINGS, RT)]
    ZB = tuple(tuple(v % q for v in w) for w in weigh(rows, ZETA))
    return G, ZG, ZB


def tampered(x, q):
    G, ZG, ZB = honest(x, q)
    G = (G[0], (G[1][0], tuple((v + 3) % q for v in G[1][1])), G[2])
    ZG = (ZG[0], tuple((v - 1) % q for v in ZG[1]))
    ZB = (tuple((v + 5) % q for v in ZB[0]), ZB[1])
    return G, ZG, ZB


def proof(G, ZG, ZB, params):
    return RingProtocol1Proof(
        (), (), (),
        tuple(tuple(el(v, params) for v in row) for row in G),
        tuple(el(v, params) for v in ZG),
        tuple(el(v, params) for v in ZB),
    )


def ring_wit(wit, params):
    bits, openings, masks, re, rf, rt = wit
    rows = lambda m: tuple(tuple(el(v, params) for v in row) for row in m)
    return (rows(bits), rows(openings), rows(masks),
            tuple(el(v, params) for v in re), tuple(el(v, params) for v in rf), rows(rt))


def as_tuples(report):
    return [(o.label, o.raw, o.actual, o.max_abs, o.within_centered_modulus, o.matches_actual)
            for o in report.observations]


def run_response(params, x, G, ZG, ZB, wit=WIT, zeta=ZETA):
    return trace_protocol1_response(proof(G, ZG, ZB, params), el(x, params),
                                    el(zeta, params), *ring_wit(wit, params))


class ResponseTrace(unittest.TestCase):
    def check(self, params, x, G, ZG, ZB):
        report = run_response(params, x, G, ZG, ZB)
        ref = ref_response(params.q, x, ZETA, WIT, G, ZG, ZB)
        self.assertEqual(as_tuples(report), ref.obs)
        self.assertEqual(list(report.violations), ref.violations)
        self.assertEqual(report.modulus, params.q)
        self.assertEqual(report.safe, not ref.violations)
        self.assertEqual(report.max_abs, max(o[3] for o in ref.obs))
        self.assertEqual(report.checked_values, N * len(ref.obs))
        return report, ref

    def test_honest_transcript_matches_the_reference_and_is_safe(self):
        report, ref = self.check(BIG, X0, *honest(X0, BIG.q))
        self.assertTrue(report.safe)
        self.assertEqual(report.violations, ())
        # 3 powers + 6*3 per-entry + 6 z_b rows + 2*2 z_g + 2 weighted + 2 z_b
        self.assertEqual(len(ref.obs), 35)
        for o in report.observations:
            self.assertTrue(o.safe)

    def test_tampered_responses_are_reported_by_label(self):
        report, ref = self.check(BIG, X0, *tampered(X0, BIG.q))
        self.assertFalse(report.safe)
        self.assertEqual(report.violations, (
            f"g[1][1]: {DISAGREE}",
            f"h[1][1]: {DISAGREE}",
            f"x_h[1][1]: {DISAGREE}",
            f"z_g[1]: {DISAGREE}",
            f"weighted_g[1]: {DISAGREE}",
            f"z_b[0]: {DISAGREE}",
        ))

    def test_small_modulus_reports_range_violations(self):
        report, ref = self.check(SMALL, X0, *honest(X0, SMALL.q))
        self.assertFalse(report.safe)
        self.assertTrue(report.violations)
        self.assertTrue(all(v.endswith(RANGE) for v in report.violations))

    def test_hand_values_for_one_entry(self):
        G, ZG, ZB = honest(X0, BIG.q)
        report = run_response(BIG, X0, G, ZG, ZB)
        by_label = {o.label: o for o in report.observations}
        # zeta^2 = (1 + X - X^3)^2 = 3 + 2X - 2X^3 after X^4 = -1
        self.assertEqual(by_label["zeta_power[2]"].raw, (3, 2, 0, -2))
        # g[0][0] = x*1 + (1,1,0,-1) = (3, 0, 0, 0)
        self.assertEqual(by_label["g[0][0]"].raw, (3, 0, 0, 0))
        # h = 3 * (x - 3) = 3 * (-1, -1, 0, 1)
        self.assertEqual(by_label["h[0][0]"].raw, (-3, -3, 0, 3))
        self.assertEqual(by_label["h[0][0]"].actual, (12286, 12286, 0, 3))


class PairTrace(unittest.TestCase):
    def run_pair(self, params, first, second, x0=X0, x1=X1):
        return trace_protocol1_pair(
            proof(*first, params), proof(*second, params),
            el(x0, params), el(x1, params), el(ZETA, params),
            first_inputs=ring_wit(WIT, params))

    def check(self, params, first, second):
        q = params.q
        report = self.run_pair(params, first, second)
        r0 = ref_response(q, X0, ZETA, WIT, *first)
        r1 = ref_response(q, X1, ZETA, WIT, *second)
        rp = ref_pair(q, X0, X1, ZETA, *first, *second)
        for got, ref in ((report.first, r0), (report.second, r1), (report.pair, rp)):
            self.assertEqual(as_tuples(got), ref.obs)
            self.assertEqual(list(got.violations), ref.violations)
            self.assertEqual(got.modulus, q)
        self.assertEqual(report.safe, not (r0.violations or r1.violations or rp.violations))
        self.assertEqual(report.checked_values, N * (len(r0.obs) + len(r1.obs) + len(rp.obs)))
        return report, r0, r1, rp

    def test_honest_pair_matches_the_reference(self):
        report, *_ = self.check(BIG, honest(X0, BIG.q), honest(X1, BIG.q))
        self.assertTrue(report.safe)

    def test_tampered_second_transcript(self):
        report, r0, r1, rp = self.check(BIG, honest(X0, BIG.q), tampered(X1, BIG.q))
        self.assertFalse(report.safe)
        self.assertEqual(report.first.violations, ())
        self.assertTrue(report.second.violations)
        # Every pair counterpart is recomputed from the same responses, so
        # tampering shows up in the second transcript and never in the pair.
        self.assertEqual(report.pair.violations, ())

    def test_small_modulus_pair(self):
        report, *_ = self.check(SMALL, honest(X0, SMALL.q), honest(X1, SMALL.q))
        self.assertFalse(report.safe)

    def test_hand_value_of_pair_y(self):
        report = self.run_pair(BIG, honest(X0, BIG.q), honest(X1, BIG.q))
        self.assertEqual(report.pair.observations[0].label, "pair.y")
        self.assertEqual(report.pair.observations[0].raw, (3, -2, -1, 1))

    def test_missing_inputs_are_refused(self):
        with self.assertRaisesRegex(IntegerTraceError, "^complete pair tracing requires first_inputs$"):
            trace_protocol1_pair(proof(*honest(X0, BIG.q), BIG), proof(*honest(X1, BIG.q), BIG),
                                 el(X0, BIG), el(X1, BIG), el(ZETA, BIG))

    def test_zeta_from_another_ring_is_refused_by_the_pair_gate(self):
        with self.assertRaisesRegex(IntegerTraceError, "^pair challenge parameter mismatch$"):
            trace_protocol1_pair(proof(*honest(X0, BIG.q), BIG), proof(*honest(X1, BIG.q), BIG),
                                 el(X0, BIG), el(X1, BIG), el(ZETA, OTHER),
                                 first_inputs=ring_wit(WIT, BIG))


class PairAggregates(unittest.TestCase):
    def test_safe_needs_every_part(self):
        ok = IntegerTraceReport(17, (), ())
        bad = IntegerTraceReport(17, (), ("x: bad",))
        self.assertTrue(PairIntegerTrace(ok, ok, ok).safe)
        self.assertFalse(PairIntegerTrace(bad, ok, ok).safe)
        self.assertFalse(PairIntegerTrace(ok, bad, ok).safe)
        self.assertFalse(PairIntegerTrace(ok, ok, bad).safe)

    def test_checked_values_add_all_three(self):
        o = lambda w: IntegerTraceObservation("a", (0,) * w, None, 0, True, None)
        a = IntegerTraceReport(17, (o(1),), ())
        b = IntegerTraceReport(17, (o(2), o(2)), ())
        c = IntegerTraceReport(17, (o(5),), ())
        self.assertEqual(PairIntegerTrace(a, b, c).checked_values, 1 + 4 + 5)

    def test_empty_report(self):
        report = IntegerTraceReport(17, (), ())
        self.assertEqual(report.max_abs, 0)
        self.assertEqual(report.checked_values, 0)
        self.assertTrue(report.safe)

    def test_observation_without_counterpart(self):
        self.assertTrue(IntegerTraceObservation("a", (1,), None, 1, True, None).safe)
        self.assertFalse(IntegerTraceObservation("a", (1,), None, 1, False, None).safe)
        self.assertFalse(IntegerTraceObservation("a", (1,), (1,), 1, True, False).safe)


class Helpers(unittest.TestCase):
    def test_width_gates(self):
        with self.assertRaisesRegex(IntegerTraceError, "^integer polynomial widths differ$"):
            T._add((1, 2), (1,))
        with self.assertRaisesRegex(IntegerTraceError, "^integer polynomial widths differ$"):
            T._sub((1, 2), (1,))
        with self.assertRaisesRegex(IntegerTraceError, "^integer polynomial widths differ$"):
            T._mul((), ())
        with self.assertRaisesRegex(IntegerTraceError, "^integer polynomial widths differ$"):
            T._mul((1, 2), (1,))

    def test_negacyclic_product_by_hand(self):
        # (1 + 2X + 3X^2 + 4X^3)(5 + 6X + 7X^2 + 8X^3) mod X^4 + 1
        self.assertEqual(T._mul((1, 2, 3, 4), (5, 6, 7, 8)), (-56, -36, 2, 60))
        self.assertEqual(T._mul((0, 0, 0, 1), (0, 0, 0, 1)), (0, 0, -1, 0))

    def test_aggregate_gates(self):
        with self.assertRaisesRegex(IntegerTraceError, "^cannot aggregate empty rows$"):
            T._weighted_raw(((),), ONE)
        with self.assertRaisesRegex(IntegerTraceError, "^cannot aggregate empty rows$"):
            T._weighted_raw((), ONE)
        with self.assertRaisesRegex(IntegerTraceError, "^aggregate row widths differ$"):
            T._weighted_raw(((ONE, ONE), (ONE,)), ONE)
        e = el(ONE, BIG)
        with self.assertRaisesRegex(IntegerTraceError, "^cannot aggregate empty ring rows$"):
            T._weighted_ring(((),), e)
        with self.assertRaisesRegex(IntegerTraceError, "^aggregate ring row widths differ$"):
            T._weighted_ring(((e, e), (e,)), e)

    def test_aggregate_values(self):
        rows = ((ONE,), ((0, 1, 0, 0),), ((2, 0, 0, 0),))
        z = (0, 1, 0, 0)
        # 1 + X*X + 2*X^2 = 1 + 3X^2
        self.assertEqual(T._weighted_raw(rows, z), ((1, 0, 3, 0),))
        ring = T._weighted_ring(tuple(tuple(el(v, BIG) for v in r) for r in rows), el(z, BIG))
        self.assertEqual(ring[0].coeffs, (1, 0, 3, 0))

    def test_builder_modulus_gate(self):
        for q in (2, 1, 0):
            with self.assertRaisesRegex(IntegerTraceError, "^modulus must be greater than two$"):
                T._TraceBuilder(q)
        self.assertEqual(T._TraceBuilder(3).finish().modulus, 3)

    def test_record_half_modulus_boundary(self):
        # An even q is only reachable here; q/2 itself must count as outside.
        state = T._TraceBuilder(4)
        state.record("a", (1, -1))
        state.record("b", (2, 0))
        report = state.finish()
        self.assertEqual([o.within_centered_modulus for o in report.observations], [True, False])
        self.assertEqual(report.violations, (f"b: {RANGE}",))
        self.assertEqual(report.observations[0].max_abs, 1)
        # Without a counterpart there is nothing to agree with.
        self.assertEqual([o.actual for o in report.observations], [None, None])
        self.assertEqual([o.matches_actual for o in report.observations], [None, None])

    def test_record_empty_and_counterpart_width(self):
        state = T._TraceBuilder(17)
        state.record("e", ())
        self.assertEqual(state.finish().observations[0].max_abs, 0)
        with self.assertRaisesRegex(IntegerTraceError, "^w: actual polynomial width differs$"):
            state.record("w", (1, 2), el(ONE, SMALL))


class TranscriptGates(unittest.TestCase):
    def setUp(self):
        self.G, self.ZG, self.ZB = honest(X0, BIG.q)

    def raises(self, message, wit, G=None, ZG=None, ZB=None, zeta=ZETA, zeta_params=BIG):
        G = self.G if G is None else G
        ZG = self.ZG if ZG is None else ZG
        ZB = self.ZB if ZB is None else ZB
        with self.assertRaisesRegex(IntegerTraceError, "^" + message + "$"):
            trace_protocol1_response(proof(G, ZG, ZB, BIG), el(X0, BIG),
                                     el(zeta, zeta_params), *ring_wit(wit, BIG))

    def test_short_masks(self):
        self.raises("transcript row dimensions differ",
                    (BITS, OPENINGS, MASKS[:2], RE, RF, RT))

    def test_empty_bit_rows(self):
        empty = ((), (), ())
        self.raises("transcript bit widths differ",
                    (empty, OPENINGS, empty, RE, RF, RT), G=empty)

    def test_short_r_f(self):
        self.raises("z_g opening dimensions differ", (BITS, OPENINGS, MASKS, RE, RF[:1], RT))

    def test_ragged_openings(self):
        openings = (OPENINGS[0], OPENINGS[1][:1], OPENINGS[2])
        rt = (RT[0], RT[1][:1], RT[2])
        self.raises("opening randomness widths differ", (BITS, openings, MASKS, RE, RF, rt))

    def test_zeta_from_another_ring(self):
        self.raises("challenge parameter mismatch", WIT, zeta_params=OTHER)

    def test_no_rows(self):
        self.raises("transcript row dimensions differ", ((), (), (), RE, RF, ()), G=())

    def test_wide_mask_row(self):
        masks = ((*MASKS[0], ONE), MASKS[1], MASKS[2])
        self.raises("transcript mask widths differ", (BITS, OPENINGS, masks, RE, RF, RT))

    def test_response_rows_of_the_wrong_width(self):
        wide = tuple((*row, ZERO) for row in self.G)
        self.raises("proof response dimensions differ", WIT, G=wide)
        self.raises("proof response dimensions differ", WIT, G=self.G[:2])

    def test_short_r_t_row(self):
        rt = (RT[0], RT[1][:1], RT[2])
        self.raises("opening and r_t row widths differ", (BITS, OPENINGS, MASKS, RE, RF, rt))

    def test_z_b_of_the_wrong_length(self):
        self.raises("z_b opening dimensions differ", WIT, ZB=(*self.ZB, ZERO))
        self.raises("z_b opening dimensions differ", WIT, ZB=self.ZB[:1])

    def test_witness_from_another_ring(self):
        for slot in range(6):
            wit = list(ring_wit(WIT, BIG))
            foreign = ring_wit(WIT, OTHER)[slot]
            wit[slot] = foreign
            with self.subTest(slot=slot), \
                    self.assertRaisesRegex(IntegerTraceError, "^transcript parameter mismatch$"):
                trace_protocol1_response(proof(self.G, self.ZG, self.ZB, BIG), el(X0, BIG),
                                         el(ZETA, BIG), *wit)

    def test_z_g_or_z_b_response_from_another_ring(self):
        good = proof(self.G, self.ZG, self.ZB, BIG)
        foreign = proof(self.G, self.ZG, self.ZB, OTHER)
        for bad in (RingProtocol1Proof((), (), (), good.responses_g, foreign.response_zg, good.response_zb),
                    RingProtocol1Proof((), (), (), good.responses_g, good.response_zg, foreign.response_zb)):
            with self.assertRaisesRegex(IntegerTraceError, "^proof response parameter mismatch$"):
                trace_protocol1_response(bad, el(X0, BIG), el(ZETA, BIG), *ring_wit(WIT, BIG))

    def test_zero_opening_coordinates_are_refused_by_the_shape_gate(self):
        # Review finding: opening rows of width zero used to pass every shape
        # gate and were refused only by the z_b aggregation helper's message.
        empty = ((), (), ())
        self.raises("transcript opening width is zero", (BITS, empty, MASKS, RE, RF, empty), ZB=())

    def test_g_response_from_another_ring_is_refused_by_name(self):
        # Review finding: a responses_g element on other parameters escaped
        # as a bare ValueError from the ring arithmetic.
        good = proof(self.G, self.ZG, self.ZB, BIG)
        foreign = proof(self.G, self.ZG, self.ZB, OTHER)
        for row, column in ((0, 0), (1, 1), (2, 0)):
            rows = [list(r) for r in good.responses_g]
            rows[row][column] = foreign.responses_g[row][column]
            bad = RingProtocol1Proof((), (), (), tuple(tuple(r) for r in rows),
                                     good.response_zg, good.response_zb)
            with self.subTest(row=row, column=column), \
                    self.assertRaisesRegex(IntegerTraceError, "^proof response parameter mismatch$"):
                trace_protocol1_response(bad, el(X0, BIG), el(ZETA, BIG), *ring_wit(WIT, BIG))


class PairGates(unittest.TestCase):
    def pair(self, second, x1=X1, x1_params=BIG):
        return trace_protocol1_pair(proof(*honest(X0, BIG.q), BIG), second,
                                    el(X0, BIG), el(x1, x1_params), el(ZETA, BIG),
                                    first_inputs=ring_wit(WIT, BIG))

    def test_second_challenge_from_another_ring(self):
        with self.assertRaisesRegex(IntegerTraceError, "^pair challenge parameter mismatch$"):
            self.pair(proof(*honest(X1, BIG.q), BIG), x1_params=OTHER)

    def test_response_widths_differ(self):
        G, ZG, ZB = honest(X1, BIG.q)
        with self.assertRaisesRegex(IntegerTraceError, "^pair response widths differ$"):
            self.pair(proof((G[0], G[1][:1], G[2]), ZG, ZB, BIG))

    def test_opening_responses_differ(self):
        G, ZG, ZB = honest(X1, BIG.q)
        for bad in (proof(G, ZG[:1], ZB, BIG), proof(G, ZG, (*ZB, ZERO), BIG)):
            with self.assertRaisesRegex(IntegerTraceError, "^pair opening response dimensions differ$"):
                self.pair(bad)

    def test_responses_from_another_ring(self):
        G, ZG, ZB = honest(X1, BIG.q)
        good, foreign = proof(G, ZG, ZB, BIG), proof(G, ZG, ZB, OTHER)
        for bad in (RingProtocol1Proof((), (), (), foreign.responses_g, good.response_zg, good.response_zb),
                    RingProtocol1Proof((), (), (), good.responses_g, foreign.response_zg, good.response_zb),
                    RingProtocol1Proof((), (), (), good.responses_g, good.response_zg, foreign.response_zb)):
            with self.assertRaisesRegex(IntegerTraceError, "^pair response parameter mismatch$"):
                self.pair(bad)


SELF_CONSISTENT = ("zeta_power[", "z_b_row[", "x_z_g[", "pair.")
SUPPLIED = ("g[", "h[", "x_h[", "z_g[", "weighted_g[", "z_b[")


class AgreementScope(unittest.TestCase):
    """Review finding: for some records the agreement half cannot fail.

    Their R_q counterpart is the same expression evaluated on the same inputs
    as the integer value, so only the q/2 range check can make them unsafe.
    The module docstring used to say every record 'agreed with its supplied
    R_q expression'; it now names these records.
    """

    def garbage(self, seed):
        import random
        rnd = random.Random(seed)
        poly = lambda: tuple(rnd.randrange(BIG.q) for _ in range(N))
        G = tuple(tuple(poly() for _ in row) for row in BITS)
        return G, tuple(poly() for _ in RE), tuple(poly() for _ in OPENINGS[0])

    def test_recomputed_records_agree_even_on_arbitrary_responses(self):
        for seed in range(4):
            first, second = self.garbage(2 * seed), self.garbage(2 * seed + 1)
            report = trace_protocol1_pair(
                proof(*first, BIG), proof(*second, BIG),
                el(X0, BIG), el(X1, BIG), el(ZETA, BIG), first_inputs=ring_wit(WIT, BIG))
            for part in (report.first, report.second, report.pair):
                for o in part.observations:
                    if o.label.startswith(SELF_CONSISTENT):
                        self.assertIs(o.matches_actual, True, o.label)
            for part in (report.first, report.second):
                disagreeing = {o.label.split("[")[0] + "[" for o in part.observations
                               if o.matches_actual is False}
                self.assertEqual(disagreeing, set(SUPPLIED))
            self.assertFalse(any(v.endswith(DISAGREE) for v in report.pair.violations))

    def test_docstring_names_the_records_whose_agreement_cannot_fail(self):
        doc = " ".join(T.__doc__.split())
        self.assertNotIn("agreed with its supplied R_q expression", doc)
        for family in ("zeta_power", "z_b_row", "x_z_g", "pair."):
            self.assertIn(f"``{family}", doc)
        self.assertIn("only the q/2 range check can make them unsafe", doc)
        for family in ("g", "h", "x_h", "z_g", "weighted_g", "z_b"):
            self.assertIn(f"``{family}``", doc)


if __name__ == "__main__":
    unittest.main()
