import json
import typing
import unittest

from pqct.parameterization import ParameterCandidate, candidate_set, render_report


class ParameterizationTests(unittest.TestCase):
    def test_candidates_are_explicitly_unassessed(self):
        candidates = candidate_set()
        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(c.security_label == "UNASSESSED_RESEARCH_CANDIDATE" for c in candidates))
        self.assertTrue(all(c.q % (2 * c.n) == 1 for c in candidates))

    def test_invalid_ntt_modulus_rejected(self):
        with self.assertRaises(ValueError):
            ParameterCandidate("bad", 32, 12291, 8, 32, 16, 8, 8, 2, 2, 3.2, 2.4, 15, 256, 256)

    def test_report_is_machine_readable_and_warns(self):
        report = json.loads(render_report())
        self.assertEqual(report["status"], "research-only")
        self.assertEqual(len(report["candidates"]), 2)
        self.assertTrue(any("Module-SIS" in warning for warning in report["candidates"][0]["warnings"]))


# A candidate whose every field differs, admissible under every gate.
# q = 17 is prime and 1 mod 8 = 2n; budget 3 + 2 * 1.5 * 11 = 36 <= 37.
FIELDS = dict(
    name="probe", n=4, q=17, m=3, d=5, w=7, precision_bits=6, amount_bits=11,
    max_inputs=2, max_outputs=3, sigma_mask=1.5, sigma_opening=2.5,
    challenge_bound=3, response_bound=37, opening_bound=19,
)


def candidate(**changes):
    kwargs = dict(FIELDS)
    kwargs.update(changes)
    return ParameterCandidate(**kwargs)


class ReviewFindingTests(unittest.TestCase):
    """The adversarial review's findings on this module, each pinned."""

    def test_a_candidate_cannot_be_labelled_secure(self):
        # The module docstring says the module refuses to label candidates
        # secure; the label used to be a free argument.
        with self.assertRaisesRegex(ValueError, "security_label"):
            candidate(security_label="SECURE")
        self.assertEqual(candidate().security_label, "UNASSESSED_RESEARCH_CANDIDATE")

    def test_a_composite_modulus_is_refused(self):
        # 9 = 1 mod 8 at n = 4, but 9 = 3 * 3 has no NTT field.
        with self.assertRaisesRegex(ValueError, "q must be prime"):
            candidate(q=9, challenge_bound=1)
        with self.assertRaisesRegex(ValueError, "q must be prime"):
            candidate(q=25, challenge_bound=1)
        self.assertEqual(candidate(q=41).q, 41)

    def test_a_large_prime_modulus_is_accepted(self):
        # 2**60 + 33 is prime and 1 mod 2 (n = 1).
        self.assertEqual(candidate(n=1, q=2**60 + 33).modulus_bits, 61)
        with self.assertRaisesRegex(ValueError, "q must be prime"):
            candidate(n=1, q=2**60 + 1)   # divisible by 2**20 + 1

    def test_an_empty_candidate_tuple_reports_no_candidates(self):
        report = json.loads(render_report(()))
        self.assertEqual(report, {"status": "research-only", "candidates": []})
        self.assertEqual(len(json.loads(render_report(None))["candidates"]), 2)

    def test_message_columns_says_why_it_equals_amount_bits(self):
        doc = ParameterCandidate.message_columns.__doc__ or ""
        self.assertIn("one message column per amount bit", doc)
        self.assertEqual(candidate().message_columns, 11)

    def test_rough_response_budget_is_annotated_float(self):
        hints = typing.get_type_hints(ParameterCandidate.rough_response_budget.fget)
        self.assertIs(hints["return"], float)
        self.assertEqual(candidate().rough_response_budget, 36.0)

    def test_budget_above_the_response_bound_is_refused(self):
        with self.assertRaisesRegex(ValueError, "rough response budget exceeds"):
            candidate(response_bound=35)
        self.assertEqual(candidate(response_bound=36).response_bound, 36)
        for c in candidate_set():
            self.assertLessEqual(c.rough_response_budget, c.response_bound)

    def test_non_finite_sampling_widths_are_refused(self):
        for field in ("sigma_mask", "sigma_opening"):
            for value in (float("nan"), float("inf")):
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(ValueError, "sampling widths must be finite"):
                        candidate(**{field: value})


if __name__ == "__main__":
    unittest.main()
