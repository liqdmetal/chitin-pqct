"""Tests for the Protocol 5 unreduced integer trace.

The load-bearing test is test_modular_cheat_shows_as_agrees_but_overflowed:
a prover whose weighted sum is a nonzero MULTIPLE of q satisfies every R_q
equation while the integer statement is false. That is the exact cheat
Protocol 5 exists to prevent, and the trace must expose it as
"agrees mod q" AND "overflowed" rather than reporting everything fine.
"""

import unittest
from decimal import Decimal

from pqct.balance_composition import SignedAmount, build_balance_columns
from pqct.hmc import bounded_ring_element
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol5 import (
    derive_ring_cycle_mask,
    protocol5_params_for_lambdas,
    prove_linear_equation,
)
from pqct.protocol5_integer_trace import (
    Observation,
    Protocol5TraceError,
    Protocol5TraceReport,
    trace_cycle_mask,
    trace_protocol5,
)
from pqct.ring_commitment import RingElement, ToyParameters


class ObservationTests(unittest.TestCase):
    def test_in_window_and_overflow_are_complementary(self):
        q = 17
        inside = Observation("a", (8, -8), (8, -8), q)
        self.assertTrue(inside.in_window)
        self.assertFalse(inside.overflowed)
        outside = Observation("b", (9, 0), (9, 0), q)
        self.assertFalse(outside.in_window)
        self.assertTrue(outside.overflowed)

    def test_agreement_is_modular(self):
        q = 17
        # 18 == 1 mod 17, so these agree mod q but the integer differs.
        observation = Observation("c", (18,), (1,), q)
        self.assertTrue(observation.agrees_mod_q)
        self.assertTrue(observation.overflowed)

    def test_max_abs_reported(self):
        self.assertEqual(Observation("d", (3, -9, 4), (0, 0, 0), 17).max_abs, 9)


class CycleMaskTraceTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.r = lambda v: bounded_ring_element(v, self.params)

    def test_honest_mask_telescopes_to_exactly_zero_over_Z(self):
        tail = (
            self.r((3, 1, -2, 0, 0, 0, 0, 0)),
            self.r((-1, 2, 0, 0, 0, 0, 0, 0)),
        )
        mask = derive_ring_cycle_mask(tail, self.params)
        observation = trace_cycle_mask(mask, self.params.q)
        self.assertTrue(observation.agrees_mod_q)
        self.assertTrue(observation.in_window)
        self.assertEqual(observation.max_abs, 0, "must be EXACTLY zero over Z")

    def test_tampered_mask_breaks_the_identity(self):
        tail = (self.r((3, 0, 0, 0, 0, 0, 0, 0)), self.r((1, 0, 0, 0, 0, 0, 0, 0)))
        mask = list(derive_ring_cycle_mask(tail, self.params))
        mask[0] = mask[0].add(self.r((1, 0, 0, 0, 0, 0, 0, 0)))
        observation = trace_cycle_mask(tuple(mask), self.params.q)
        self.assertNotEqual(observation.max_abs, 0)

    def test_empty_mask_refused(self):
        with self.assertRaises(Protocol5TraceError):
            trace_cycle_mask((), self.params.q)


class HonestTranscriptTraceTests(unittest.TestCase):
    """Trace a REAL Protocol 5 transcript end to end."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=5)
        self.m, self.k = 2, 5
        self.key = generate_hmc_key(b"p5trace|key", self.params, self.m, self.k)
        self.amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
        self.signs = tuple(a.sign for a in self.amounts)
        self.p5 = protocol5_params_for_lambdas(
            self.signs, p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        self.result = prove_linear_equation(
            seed=b"p5trace", statement=b"p5trace-statement", key=self.key,
            amounts=self.amounts, bit_width=self.k, p5=self.p5,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )

    def test_honest_columns_sum_to_zero_over_the_integers(self):
        columns = build_balance_columns(self.amounts, self.k)
        self.assertTrue(columns.conserved)
        self.assertEqual(columns.weighted_sum, 0)

    def test_reconstruction_and_columns_are_traced(self):
        columns = build_balance_columns(self.amounts, self.k)
        report = trace_protocol5(
            q=self.params.q,
            challenge=self.result.challenge_x,
            columns=columns.columns,
            mask=self.result.proof.commitment_d,  # shape stand-in
            response_tail=self.result.proof.response_tail,
            openings=(),
            lambdas=(),  # one lambda per opening, and there are none
            mask_randomness=(),
            response_z=self.result.proof.response_z,
        )
        names = [o.name for o in report.observations]
        self.assertIn("cycle_mask_weighted_sum", names)
        self.assertIn("column_weighted_sum", names)
        self.assertIn("f0_reconstruction", names)
        # The honest column sum is exactly zero over Z.
        column_obs = next(
            o for o in report.observations if o.name == "column_weighted_sum"
        )
        self.assertEqual(column_obs.max_abs, 0)
        self.assertTrue(column_obs.in_window)


class ModularCheatTests(unittest.TestCase):
    """The cheat Protocol 5 exists to stop, and how the trace exposes it."""

    def test_modular_cheat_shows_as_agrees_but_overflowed(self):
        """weighted_sum == q: zero mod q, NOT zero over the integers.

        Every R_q check passes. Only the integer view reveals the fraud, and
        the trace must label it precisely: agrees_mod_q True, overflowed True.
        """
        q = 17
        report = Protocol5TraceReport(q=q)
        # An integer value of exactly q: reduces to 0, but is not 0.
        observation = report.record("column_weighted_sum", (q,), (0,))
        self.assertTrue(observation.agrees_mod_q, "R_q check passes")
        self.assertTrue(observation.overflowed, "integer statement is FALSE")
        self.assertFalse(report.safe, "safe must require in-range, not just agreement")
        self.assertIn("column_weighted_sum", report.overflowed_names)

    def test_multiple_of_q_is_also_caught(self):
        q = 17
        report = Protocol5TraceReport(q=q)
        report.record("column_weighted_sum", (3 * q,), (0,))
        self.assertFalse(report.safe)

    def test_honest_in_range_value_is_safe(self):
        q = 12289
        report = Protocol5TraceReport(q=q)
        report.record("a", (5, -3), (5, -3))
        report.record("b", (0, 0), (0, 0))
        self.assertTrue(report.safe)
        self.assertEqual(report.overflowed_names, ())
        self.assertEqual(report.disagreeing_names, ())

    def test_disagreement_is_reported_separately_from_overflow(self):
        """A wrong value that stays in range is a different failure mode."""
        q = 12289
        report = Protocol5TraceReport(q=q)
        report.record("a", (5,), (6,))
        self.assertFalse(report.all_agree)
        self.assertFalse(report.any_overflow)
        self.assertFalse(report.safe)
        self.assertIn("a", report.disagreeing_names)

    def test_empty_report_is_not_safe(self):
        """No observations must not read as 'safe' -- vacuous truth is a lie."""
        self.assertFalse(Protocol5TraceReport(q=17).safe)

    def test_summary_exposes_the_verdict(self):
        report = Protocol5TraceReport(q=17)
        report.record("x", (17,), (0,))
        summary = report.summary()
        self.assertFalse(summary["safe"])
        self.assertTrue(summary["any_overflow"])
        self.assertEqual(summary["recorded"], 1)


# ---------------------------------------------------------------------------
# The ROADMAP code findings for this module, fixed 2026-12-25. Each test
# below failed on the code before the fix, except the pins of corrected
# docstring claims, which pin what the docstring now says.
# ---------------------------------------------------------------------------

P17 = ToyParameters(n=4, q=17, k=1)
P97 = ToyParameters(n=4, q=97, k=1)


def _el(params, *coeffs):
    return RingElement.from_coeffs(coeffs, params)


def _trace(params=P17, q=17, **overrides):
    kwargs = dict(
        q=q,
        challenge=_el(params, 8, 0, 0, 0),
        columns=(5, 0),
        mask=(_el(params, 0, 0, 0, 0), _el(params, 0, 0, 0, 0)),
        response_tail=(_el(params, -1, 0, 0, 0),),
        openings=(),
        lambdas=(),
        mask_randomness=(),
        response_z=(),
    )
    kwargs.update(overrides)
    return trace_protocol5(**kwargs)


class F0ExpectedValueIsWindowedTests(unittest.TestCase):
    """Finding: the f_0 record's ring value x*c_0 + d_0 is an integer value,
    but the window read only the reconstruction."""

    def test_challenge_8_column_5_tail_minus_1(self):
        report = _trace()
        by_name = {o.name: o for o in report.observations}
        f0 = by_name["f0_reconstruction"]
        self.assertEqual(f0.integer_value, (2, 0, 0, 0))
        self.assertEqual(f0.ring_value, (40, 0, 0, 0))
        # x*c_0 + d_0 = 40 is past the window for q = 17 and is now flagged.
        self.assertIn("f0_expected", by_name)
        expected = by_name["f0_expected"]
        self.assertEqual(expected.integer_value, (40, 0, 0, 0))
        self.assertEqual(expected.ring_value, (6, 0, 0, 0))
        self.assertTrue(expected.agrees_mod_q)
        self.assertTrue(expected.overflowed)
        self.assertIn("f0_expected", report.overflowed_names)

    def test_in_window_expected_value_is_not_flagged(self):
        report = _trace(
            challenge=_el(P17, 1, 0, 0, 0),
            columns=(2, -1),
            response_tail=(_el(P17, -1, 0, 0, 0),),
        )
        expected = next(o for o in report.observations if o.name == "f0_expected")
        self.assertEqual(expected.integer_value, (2, 0, 0, 0))
        self.assertTrue(expected.in_window)
        self.assertTrue(report.safe)


class EvenModulusWindowTests(unittest.TestCase):
    """Finding: a centred window at even q admitted both q/2 and -q/2."""

    def test_window_is_exactly_q_residues(self):
        for q in (16, 17, 18, 97):
            with self.subTest(q=q):
                inside = [
                    v for v in range(-2 * q, 2 * q)
                    if Observation("w", (v,), (v,), q).in_window
                ]
                self.assertEqual(len(inside), q)
                self.assertEqual(len({v % q for v in inside}), q)

    def test_even_q_matches_the_ring_centering(self):
        q = 16
        self.assertTrue(Observation("u", (8,), (8,), q).in_window)
        self.assertFalse(Observation("l", (-8,), (-8,), q).in_window)

    def test_minus_half_q_beside_half_q_is_not_safe(self):
        # -8 and 8 agree mod 16 but are different integers.
        report = Protocol5TraceReport(q=16)
        report.record("e", (-8,), (8,))
        self.assertTrue(report.all_agree)
        self.assertFalse(report.safe)


class ModulusMismatchTests(unittest.TestCase):
    """Finding: the report's q was never compared with the ring elements'."""

    def test_q_17_over_elements_on_q_97_is_refused(self):
        with self.assertRaisesRegex(Protocol5TraceError, "modulus 97"):
            _trace(params=P97, q=17)

    def test_cycle_mask_refuses_a_foreign_modulus(self):
        with self.assertRaisesRegex(Protocol5TraceError, "modulus 97"):
            trace_cycle_mask((_el(P97, 1, 0, 0, 0),), 17)

    def test_one_foreign_opening_is_refused(self):
        with self.assertRaisesRegex(Protocol5TraceError, "modulus 97"):
            _trace(
                openings=((_el(P97, 1, 0, 0, 0),),),
                lambdas=(1,),
                mask_randomness=(_el(P17, 0, 0, 0, 0),),
                response_z=(_el(P17, 0, 0, 0, 0),),
            )


class OpeningShapeTests(unittest.TestCase):
    """Findings: short lambdas silently dropped openings; ragged openings
    raised a bare IndexError."""

    def _opening(self, *values):
        return tuple(_el(P17, v, 0, 0, 0) for v in values)

    def test_lambdas_shorter_than_openings_refused(self):
        with self.assertRaisesRegex(Protocol5TraceError, "one lambda per opening"):
            _trace(
                openings=(self._opening(1), self._opening(2)),
                lambdas=(1,),
                mask_randomness=self._opening(0),
                response_z=self._opening(0),
            )

    def test_lambdas_longer_than_openings_refused(self):
        with self.assertRaisesRegex(Protocol5TraceError, "one lambda per opening"):
            _trace(
                openings=(self._opening(1),),
                lambdas=(1, 1),
                mask_randomness=self._opening(0),
                response_z=self._opening(0),
            )

    def test_ragged_openings_refused_by_name(self):
        with self.assertRaisesRegex(Protocol5TraceError, "same width"):
            _trace(
                openings=(self._opening(1, 2), self._opening(3)),
                lambdas=(1, 1),
                mask_randomness=self._opening(0, 0),
                response_z=self._opening(0, 0),
            )


class CorrectedDocstringClaimTests(unittest.TestCase):
    """Findings by reading: r_c has no observation of its own, and the two
    weighted sums record the target zero as their ring value. The module
    docstring now says so; these pin what it says."""

    def test_r_c_enters_only_through_z(self):
        # lambda 17 on an opening of 1: r_c = 17 over Z (zero mod q), and z
        # records x*17 + r_d unreduced, so r_c's size shows only there.
        opening = (_el(P17, 1, 0, 0, 0),)
        report = _trace(
            openings=(opening,),
            lambdas=(17,),
            mask_randomness=(_el(P17, 0, 0, 0, 0),),
            response_z=(_el(P17, 0, 0, 0, 0),),
        )
        names = [obs.name for obs in report.observations]
        self.assertEqual(
            names,
            [
                "cycle_mask_weighted_sum",
                "column_weighted_sum",
                "response_f1",
                "f0_reconstruction",
                "f0_expected",
                "response_z0",
            ],
        )
        z0 = report.observations[-1]
        self.assertEqual(z0.integer_value, (136, 0, 0, 0))
        self.assertTrue(z0.agrees_mod_q)
        self.assertTrue(z0.overflowed)

    def test_weighted_sums_are_safe_exactly_at_zero(self):
        for q in (16, 17):
            for value in range(-3 * q, 3 * q + 1):
                with self.subTest(q=q, value=value):
                    report = Protocol5TraceReport(q=q)
                    report.record("column_weighted_sum", (value,), (0,))
                    self.assertEqual(report.safe, value == 0)

    def test_module_docstring_states_both(self):
        import pqct.protocol5_integer_trace as module

        doc = " ".join(module.__doc__.split())
        self.assertIn("r_c has no observation of its own", doc)
        self.assertIn("record the claimed target zero", doc)


if __name__ == "__main__":
    unittest.main()
