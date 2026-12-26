"""Tests that close the survivors of the `pqct/parameterization.py` campaign.

The tests that name the module build one invalid candidate (a modulus that is
not 1 mod 2n, at n=32) and accept any ValueError for it, so no other gate,
no gate boundary and no refusal message is ever exercised. They read only
the number of shipped candidates, their security label and their NTT
residue, and of the rendered report only the status, the candidate count
and one warning phrase. The derived figures (modulus bits, message columns,
commitment elements, public matrix coefficients, response budget) are never
compared with a value, and of the review record only the warnings of the
first candidate are read, so every parameter line and every derived line of
the record can carry any value. Of the shipped parameters only the name, n
and q are read (the residue check and a benchmark fixture that rebuilds the
first candidate's ring), so the others can move freely. The report's layout
and its handling of an explicit candidate tuple are never looked at, nor is
whether a candidate can be changed after construction. No candidate with a
field of one is ever built, and no modulus large enough for a float
logarithm to lose a bit. The shipped candidates also hide some defects by
construction: both have n equal to d and precision_bits equal to
amount_bits, so a formula that takes one for the other gives the same figure.

Here each gate is tripped at its own boundary and identified by its message,
the smallest admissible values are accepted, the derived figures are checked
on a candidate whose fields are all distinct and on a modulus above 2**53,
assignment to a built candidate must fail, and the review records are
compared whole against dictionaries written out in this file. The default
report is compared with json.dumps of those dictionaries, and the report of
an explicit candidate is parsed whole and read line by line at its head and
tail.
"""

import dataclasses
import json
import unittest

from pqct.parameterization import ParameterCandidate, candidate_set, render_report

WARNINGS = [
    "Not a security estimate.",
    "No Module-SIS/LWE estimator has been run.",
    "No exact D1/D2/D3 sampler or ring-valued Fiat-Shamir challenge is implemented.",
    "Do not use for money, keys, or consensus.",
]

# Every field distinct, so no derived figure can borrow a neighbour's value.
# q = 17 = 1 mod 8 = 2n, prime; q // 4 = 4; budget 36 <= response_bound 37.
BASE = dict(
    name="probe", n=4, q=17, m=3, d=5, w=7, precision_bits=6, amount_bits=11,
    max_inputs=2, max_outputs=3, sigma_mask=1.5, sigma_opening=2.5,
    challenge_bound=3, response_bound=37, opening_bound=19,
)

BASE_RECORD = dict(
    BASE,
    security_label="UNASSESSED_RESEARCH_CANDIDATE",
    modulus_bits=5,                    # 17 = 0b10001
    message_columns=11,                # amount_bits
    ring_commitment_elements=15,       # d * m = 5 * 3
    public_matrix_coefficients=50,     # d * (m + w) = 5 * 10
    rough_response_budget=36.0,        # 3 + 2 * 1.5 * 11
    warnings=WARNINGS,
)

TOY32 = {
    "name": "toy-ntt-32", "n": 32, "q": 12289, "m": 8, "d": 32, "w": 16,
    "precision_bits": 8, "amount_bits": 8, "max_inputs": 2, "max_outputs": 2,
    "sigma_mask": 3.2, "sigma_opening": 2.4, "challenge_bound": 15,
    "response_bound": 256, "opening_bound": 256,
    "security_label": "UNASSESSED_RESEARCH_CANDIDATE",
    "modulus_bits": 14, "message_columns": 8,
    "ring_commitment_elements": 256, "public_matrix_coefficients": 768,
    "rough_response_budget": 66.2,  # 15 + 2 * 3.2 * 8
    "warnings": WARNINGS,
}

TOY64 = {
    "name": "toy-ntt-64", "n": 64, "q": 786433, "m": 16, "d": 64, "w": 32,
    "precision_bits": 16, "amount_bits": 16, "max_inputs": 4, "max_outputs": 4,
    "sigma_mask": 4.0, "sigma_opening": 3.0, "challenge_bound": 31,
    "response_bound": 1024, "opening_bound": 1024,
    "security_label": "UNASSESSED_RESEARCH_CANDIDATE",
    "modulus_bits": 20, "message_columns": 16,
    "ring_commitment_elements": 1024, "public_matrix_coefficients": 3072,
    "rough_response_budget": 159.0, "warnings": WARNINGS,
}


def make(**changes):
    kwargs = dict(BASE)
    kwargs.update(changes)
    return ParameterCandidate(**kwargs)


DIMS = "ring and matrix dimensions must be positive"
NTT = "q must be 1 mod 2n"
BITS = "bit widths and transaction limits must be positive"
LIMITS = "transaction limits exceed declared weight budget"
SIGMA = "sampling widths must be positive"
BOUNDS = "challenge and response bounds must be positive"
CHALLENGE = "toy challenge must stay far below q"


class GateTests(unittest.TestCase):
    def refused(self, message, **changes):
        with self.assertRaisesRegex(ValueError, message):
            make(**changes)

    def test_base_candidate_is_accepted(self):
        self.assertEqual(make().name, "probe")

    def test_dimension_gate_refuses_each_zero_by_message(self):
        self.refused(DIMS, n=0)
        self.refused(DIMS, m=0)
        self.refused(DIMS, d=0)
        self.refused(DIMS, w=0)

    def test_dimension_gate_refuses_q_of_two_and_one(self):
        self.refused(DIMS, n=1, q=2)
        self.refused(DIMS, n=1, q=1)

    def test_ntt_gate_wants_one_mod_2n(self):
        self.refused(NTT, q=13)          # 13 = 1 mod 4 but 5 mod 8
        self.refused(NTT, q=16)          # 16 = 0 mod 8
        self.assertEqual(make(q=41).q, 41)   # 41 = 1 mod 8

    def test_width_and_limit_gate_reads_every_field(self):
        self.refused(BITS, precision_bits=0)
        self.refused(BITS, amount_bits=0)
        self.refused(BITS, max_inputs=0)
        self.refused(BITS, max_outputs=0)

    def test_limits_may_equal_the_weight_budget(self):
        c = make(max_inputs=7, max_outputs=7)
        self.assertEqual((c.max_inputs, c.max_outputs, c.w), (7, 7, 7))

    def test_limits_above_the_budget_are_refused_each(self):
        self.refused(LIMITS, max_inputs=8)
        self.refused(LIMITS, max_outputs=8)

    def test_sampling_widths_must_be_positive(self):
        self.refused(SIGMA, sigma_mask=0.0)
        self.refused(SIGMA, sigma_opening=0.0)

    def test_bounds_gate_reads_every_bound(self):
        self.refused(BOUNDS, challenge_bound=0)
        self.refused(BOUNDS, response_bound=0)
        self.refused(BOUNDS, opening_bound=0)

    def test_smallest_admissible_values_are_accepted(self):
        # Every gated field at its smallest accepted value; q = 11 is the
        # smallest odd prime with q // 4 = 2 > challenge_bound = 1, and the
        # response bound must cover the budget 2.0.
        c = make(n=1, q=11, m=1, d=1, w=1, precision_bits=1, amount_bits=1,
                 max_inputs=1, max_outputs=1, sigma_mask=0.5, sigma_opening=0.5,
                 challenge_bound=1, response_bound=2, opening_bound=1)
        self.assertEqual(
            (c.modulus_bits, c.message_columns, c.ring_commitment_elements,
             c.public_matrix_coefficients, c.rough_response_budget),
            (4, 1, 1, 2, 2.0))   # 11 = 0b1011; 1 * (1 + 1); 1 + 2 * 0.5 * 1

    def test_built_candidate_cannot_be_changed(self):
        c = make()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            c.q = 13
        self.assertEqual(c.q, 17)

    def test_challenge_must_stay_below_a_quarter_of_q(self):
        self.refused(CHALLENGE, challenge_bound=4)    # 17 // 4
        self.refused(CHALLENGE, challenge_bound=7)
        q = 12289                                      # q // 4 = 3072
        self.refused(CHALLENGE, n=32, q=q, challenge_bound=3072)
        self.assertEqual(
            make(n=32, q=q, challenge_bound=3071, response_bound=4096).challenge_bound, 3071)


class DerivedFigureTests(unittest.TestCase):
    def test_derived_figures_on_distinct_fields(self):
        c = make()
        self.assertEqual(c.modulus_bits, 5)
        self.assertEqual(c.message_columns, 11)
        self.assertEqual(c.ring_commitment_elements, 15)
        self.assertEqual(c.public_matrix_coefficients, 50)
        self.assertEqual(c.rough_response_budget, 36.0)

    def test_modulus_bits_beyond_float_precision(self):
        # 2**60 + 33 is prime and 1 mod 2 (n = 1); a float log2 rounds it
        # to exactly 60.
        self.assertEqual(make(n=1, q=1152921504606847009).modulus_bits, 61)

    def test_review_record_whole(self):
        self.assertEqual(make().review_record(), BASE_RECORD)

    def test_default_label(self):
        self.assertEqual(make().security_label, "UNASSESSED_RESEARCH_CANDIDATE")


class CandidateSetTests(unittest.TestCase):
    def test_shipped_records_whole(self):
        records = [c.review_record() for c in candidate_set()]
        self.assertEqual(records, [TOY32, TOY64])


class ReportTests(unittest.TestCase):
    def test_default_report_text(self):
        expected = json.dumps(
            {"status": "research-only", "candidates": [TOY32, TOY64]},
            indent=2, sort_keys=True)
        self.assertEqual(render_report(), expected)

    def test_report_of_an_explicit_candidate(self):
        text = render_report((make(),))
        self.assertEqual(json.loads(text),
                         {"status": "research-only", "candidates": [BASE_RECORD]})
        lines = text.splitlines()
        self.assertEqual(lines[0], "{")
        self.assertEqual(lines[1], '  "candidates": [')
        self.assertEqual(lines[2], "    {")
        self.assertEqual(lines[3], '      "amount_bits": 11,')
        self.assertEqual(lines[-2], '  "status": "research-only"')


if __name__ == "__main__":
    unittest.main()
