"""Tests that close the survivors of the `pqct/protocol5_integer_trace.py` campaign.

Of the integer values that `trace_protocol5` computes, the tests that name the
module read only one: the column sum, through its max_abs. Their one
end-to-end trace passes empty openings,
so the randomness aggregation, the lambda signs and every z response are never
reached; it passes the commitment vector as a stand-in for the mask, and of
the report it checks only that three names appear and that the column sum,
which is zero for any weighting of an honest transcript, is zero. The
cycle-mask weights, the response formula f_j = x*c_j + d_j, the f_0
reconstruction, its sign and its powers of two, the centering of the
challenge, the empty-column fallback and the break conditions of the response
loop can all change unseen. The negacyclic product is only reached with a
constant column, so no product term ever wraps: its wrap sign, its wrap
boundary and its zero skipping are never exercised, and integer addition is
never seen to add. No refusal is read by its message; the empty-tail refusal
and the width refusals are never triggered. The report flags `all_agree` and
`any_overflow` are only read on reports whose observations all share the
flag, where all and any coincide. An empty integer value is never measured, a negative value is never
compared with its canonical residue, and of the published summaries only
`safe`, `any_overflow` and `recorded` are read, so `q_half` and `overflowed`
are not pinned there. Every value they compare differs, or overflows, in its
constant coefficient, so agreement and the window could read that coefficient
alone. A z response list shorter than the mask randomness is never passed. That
observations are frozen and that the refusal is a ValueError is never checked.

Here every expected integer is written out in this file, computed by hand
(the dense negacyclic products are worked term by term in comments) for a
small ring, n = 4 and q = 17, where every coefficient is visible and several
values sit on or past the window boundary. Reports are compared observation
by observation and summaries are compared whole.
"""

import dataclasses
import unittest

from pqct import protocol5_integer_trace as T
from pqct.protocol5_integer_trace import (
    Observation,
    Protocol5TraceError,
    Protocol5TraceReport,
    trace_cycle_mask,
    trace_protocol5,
)
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=17, k=1)
Q = 17
ZERO = (0, 0, 0, 0)


def el(*coeffs):
    return RingElement.from_coeffs(coeffs, P)


# Transcript pieces; every coefficient lies in the centered range [-8, 8].
X = el(1, -1, 0, 2)
COLUMNS = (3, -2, 1)
MASK = (el(1, 0, -2, 0), el(0, 2, 0, -1), el(-1, 0, 0, 3), el(2, -1, 1, 0))
TAIL = (el(-2, 4, 0, -5), el(-5, 0, 2, 0), el(1, 1, -1, -1))
OPENINGS = (
    (el(1, 0, 2, -1), el(0, -2, 0, 1)),
    (el(-1, 3, 0, 0), el(2, 0, 0, -3)),
)
LAMBDAS = (1, -1)
MASK_RANDOMNESS = (el(0, 1, 0, -1), el(3, 0, -2, 0))
RESPONSE_Z = (el(5, -2, 1, 0), el(-8, 0, -8, 0))

# sum_j 2^j d_j = d0 + 2 d1 + 4 d2 + 8 d3
#   = (1,0,-2,0) + (0,4,0,-2) + (-4,0,0,12) + (16,-8,8,0) = (13,-4,6,10)
CYCLE_SUM = (13, -4, 6, 10)
# -(2 f1 + 4 f2 + 8 f3) = (4,-8,0,10) + (20,0,-8,0) + (-8,-8,8,8)
F0_RECONSTRUCTED = (16, -16, 0, 18)

# r_c per position, lambdas (1, -1): (2,-3,2,-1) and (-2,-2,0,4).
# x * (2,-3,2,-1) over Z[X]/(X^4+1), x = 1 - X + 2X^3:
#   1 * r            = ( 2, -3,  2, -1)
#   -X * r           = (-1, -2,  3, -2)
#   2X^3 * r         = ( 6, -4,  2,  4)
#   sum              = ( 7, -9,  7,  1); plus r_d (0,1,0,-1) -> (7,-8,7,0)
# x * (-2,-2,0,4):
#   1 * r            = (-2, -2,  0,  4)
#   -X * r           = ( 4,  2,  2,  0)
#   2X^3 * r         = ( 4,  0, -8, -4)
#   sum              = ( 6,  0, -6,  0); plus r_d (3,0,-2,0) -> (9,0,-8,0)
Z0 = (7, -8, 7, 0)
Z1 = (9, 0, -8, 0)

FULL = [
    Observation("cycle_mask_weighted_sum", CYCLE_SUM, ZERO, Q),
    # 3*1 + (-2)*2 + 1*4 = 3
    Observation("column_weighted_sum", (3, 0, 0, 0), ZERO, Q),
    # f1 = x*(-2) + d1 = (-2,2,0,-4) + (0,2,0,-1)
    Observation("response_f1", (-2, 4, 0, -5), (-2, 4, 0, -5), Q),
    # f2 = x*1 + d2 = (1,-1,0,2) + (-1,0,0,3)
    Observation("response_f2", (0, -1, 0, 5), (-5, 0, 2, 0), Q),
    # x*3 + d0 = (3,-3,0,6) + (1,0,-2,0)
    Observation("f0_reconstruction", F0_RECONSTRUCTED, (4, -3, -2, 6), Q),
    # x*c_0 + d_0 again, with its own window; it is in range and agrees.
    Observation("f0_expected", (4, -3, -2, 6), (4, -3, -2, 6), Q),
    Observation("response_z0", Z0, (5, -2, 1, 0), Q),
    Observation("response_z1", Z1, (-8, 0, -8, 0), Q),
]


def obs_summary(name, agrees, in_window, max_abs):
    return {
        "name": name,
        "agrees_mod_q": agrees,
        "in_window": in_window,
        "overflowed": not in_window,
        "max_abs": max_abs,
        "q_half": 8,
    }


FULL_SUMMARY = {
    "q": 17,
    "recorded": 8,
    "all_agree_mod_q": False,
    "any_overflow": True,
    "safe": False,
    "overflowed": ["cycle_mask_weighted_sum", "f0_reconstruction", "response_z1"],
    "disagreeing": [
        "cycle_mask_weighted_sum",
        "column_weighted_sum",
        "response_f2",
        "f0_reconstruction",
        "response_z0",
    ],
    "observations": [
        obs_summary("cycle_mask_weighted_sum", False, False, 13),
        obs_summary("column_weighted_sum", False, True, 3),
        obs_summary("response_f1", True, True, 5),
        obs_summary("response_f2", False, True, 5),
        obs_summary("f0_reconstruction", False, False, 18),
        obs_summary("f0_expected", True, True, 6),
        obs_summary("response_z0", False, True, 8),
        obs_summary("response_z1", True, False, 9),
    ],
}


def run(**overrides):
    kwargs = dict(
        q=Q,
        challenge=X,
        columns=COLUMNS,
        mask=MASK,
        response_tail=TAIL,
        openings=OPENINGS,
        lambdas=LAMBDAS,
        mask_randomness=MASK_RANDOMNESS,
        response_z=RESPONSE_Z,
    )
    kwargs.update(overrides)
    return trace_protocol5(**kwargs)


class HelperTests(unittest.TestCase):
    def test_dense_negacyclic_product(self):
        # (1 + 2X + 3X^3)(X - X^3), X^4 = -1:
        #   1:    X - X^3
        #   2X:   2X^2 - 2X^4 = 2X^2 + 2
        #   3X^3: 3X^4 - 3X^6 = -3 + 3X^2
        self.assertEqual(T._mul((1, 2, 0, 3), (0, 1, 0, -1)), (-1, 1, 5, -1))

    def test_width_refusals_by_message(self):
        for helper in (T._add, T._sub, T._mul):
            with self.subTest(helper=helper.__name__):
                with self.assertRaisesRegex(
                    Protocol5TraceError, "integer polynomial widths differ"
                ):
                    helper((1, 2), (3,))

    def test_add_sub_scale(self):
        self.assertEqual(T._add((1, -2), (3, 5)), (4, 3))
        self.assertEqual(T._sub((1, -2), (3, 5)), (-2, -7))
        self.assertEqual(T._scale((1, -2, 0), 3), (3, -6, 0))


class ObservationTests(unittest.TestCase):
    def test_window_includes_both_ends(self):
        self.assertTrue(Observation("u", (8,), (8,), Q).in_window)
        self.assertTrue(Observation("l", (-8,), (-8,), Q).in_window)
        self.assertFalse(Observation("o", (-9,), (-9,), Q).in_window)

    def test_negative_value_agrees_with_its_canonical_residue(self):
        self.assertTrue(Observation("n", (-1,), (16,), Q).agrees_mod_q)
        self.assertTrue(Observation("n", (9,), (-8,), Q).agrees_mod_q)
        self.assertFalse(Observation("d", (5,), (6,), Q).agrees_mod_q)

    def test_only_the_top_coefficient_differs(self):
        self.assertFalse(Observation("t", (1, 2, 3, 4), (1, 2, 3, 5), Q).agrees_mod_q)
        self.assertFalse(Observation("t", (0, 0, 0, 9), (0, 0, 0, 9), Q).in_window)
        self.assertTrue(Observation("t", (0, 0, 0, 9), (0, 0, 0, 9), Q).overflowed)

    def test_observation_is_frozen(self):
        observation = Observation("f", (1,), (1,), Q)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            observation.integer_value = (2,)

    def test_empty_integer_value(self):
        observation = Observation("e", (), (), Q)
        self.assertEqual(observation.max_abs, 0)
        self.assertEqual(observation.summary(), obs_summary("e", True, True, 0))


class ReportVerdictTests(unittest.TestCase):
    def test_empty_report_is_not_safe(self):
        self.assertFalse(Protocol5TraceReport(q=Q).safe)

    def test_agreeing_but_overflowed_is_not_safe(self):
        report = Protocol5TraceReport(q=Q)
        report.record("a", (1,), (1,))
        report.record("b", (17,), (0,))
        self.assertTrue(report.all_agree)
        self.assertTrue(report.any_overflow)
        self.assertFalse(report.safe)
        self.assertEqual(report.overflowed_names, ("b",))
        self.assertEqual(report.disagreeing_names, ())

    def test_safe_report(self):
        report = Protocol5TraceReport(q=Q)
        report.record("a", (8, -8), (8, 9))
        self.assertTrue(report.safe)


class CycleMaskTests(unittest.TestCase):
    def test_weighted_sum_over_Z(self):
        self.assertEqual(
            trace_cycle_mask(MASK, Q),
            Observation("cycle_mask_weighted_sum", CYCLE_SUM, ZERO, Q),
        )

    def test_multiple_of_q_agrees_but_is_not_zero(self):
        # d0 + 2 d1 = (17, 0, 0, 0): zero mod q, overflowed over Z.
        observation = trace_cycle_mask((el(1, 0, 0, 0), el(8, 0, 0, 0)), Q)
        self.assertEqual(observation.ring_value, ZERO)
        self.assertEqual(observation.integer_value, (17, 0, 0, 0))
        self.assertTrue(observation.agrees_mod_q)
        self.assertTrue(observation.overflowed)

    def test_empty_mask_refused_by_message(self):
        with self.assertRaisesRegex(Protocol5TraceError, "mask must not be empty"):
            trace_cycle_mask((), Q)


class TraceProtocol5Tests(unittest.TestCase):
    def test_full_trace_observations(self):
        self.assertEqual(run().observations, FULL)

    def test_full_trace_summary(self):
        self.assertEqual(run().summary(), FULL_SUMMARY)

    def test_refusal_is_a_value_error(self):
        self.assertTrue(issubclass(Protocol5TraceError, ValueError))

    def test_empty_mask_or_tail_refused_by_message(self):
        message = "mask and response tail must not be empty"
        with self.assertRaisesRegex(Protocol5TraceError, message):
            run(mask=())
        with self.assertRaisesRegex(Protocol5TraceError, message):
            run(response_tail=())

    def test_mask_shorter_than_tail_stops_the_responses(self):
        report = run(columns=(1, 0, -1, 2), mask=MASK[:3], openings=(), lambdas=())
        self.assertEqual(
            report.observations,
            [
                # d0 + 2 d1 + 4 d2
                Observation("cycle_mask_weighted_sum", (-3, 4, -2, 10), ZERO, Q),
                # 1 + 0 - 4 + 16
                Observation("column_weighted_sum", (13, 0, 0, 0), ZERO, Q),
                # x*0 + d1
                Observation("response_f1", (0, 2, 0, -1), (-2, 4, 0, -5), Q),
                # x*(-1) + d2 = (-1,1,0,-2) + (-1,0,0,3)
                Observation("response_f2", (-2, 1, 0, 1), (-5, 0, 2, 0), Q),
                # x*1 + d0 = (1,-1,0,2) + (1,0,-2,0)
                Observation("f0_reconstruction", F0_RECONSTRUCTED, (2, -1, -2, 2), Q),
                Observation("f0_expected", (2, -1, -2, 2), (2, -1, -2, 2), Q),
            ],
        )

    def test_no_columns(self):
        report = run(columns=(), openings=(), lambdas=())
        self.assertEqual(
            report.observations,
            [
                Observation("cycle_mask_weighted_sum", CYCLE_SUM, ZERO, Q),
                Observation("column_weighted_sum", ZERO, ZERO, Q),
                Observation("f0_reconstruction", F0_RECONSTRUCTED, (1, 0, -2, 0), Q),
                Observation("f0_expected", (1, 0, -2, 0), (1, 0, -2, 0), Q),
            ],
        )

    def test_z_needs_both_mask_randomness_and_response(self):
        report = run(mask_randomness=MASK_RANDOMNESS[:1])
        self.assertEqual(report.observations, FULL[:7])
        report = run(response_z=RESPONSE_Z[:1])
        self.assertEqual(report.observations, FULL[:7])


if __name__ == "__main__":
    unittest.main()
