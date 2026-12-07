"""The third range-policy bound was named in the roadmap as REPORTED, and was not.

The claim
---------
``docs/ROADMAP.md`` P1 closes "Define overflow and balance-range policy" by
naming three bounds. Of the third -- modulus coverage ``2^k <= q`` -- it says:

    "which is REPORTED and deliberately NOT a rejection -- the paper profile
     itself declares 64-bit amounts against a 49-bit q, so a coverage guard
     would outlaw the source profile."

``docs/AMOUNT_CEILING.md`` rule 4 repeats the rule and adds why it may never
become a gate: "coverage can never be the gate".

MEASURED 2026-12-03 at ``8954e16``
----------------------------------
    production sites asking coverage (pqct/ + tools/)        0
    GaoPaperProfile.validate()          coverage FALSE        returns clean
    validate_protocol1_parameters       coverage FALSE        note
                                                               'precondition OK'
    validate_protocol1_parameters       coverage TRUE         identical fields

and the paper profile is ITSELF the False case: ``amount_bits = 64`` against a
49-bit q, with the collision witness ``(1, 562949953159682)`` -- two integers
distinct as integers and equal mod q, both inside the declared range. So the one
legal profile this repo ships could not be told which case it was in, and
neither could a conforming one a second implementation built.

The predicate was exact (a 12,672-profile sweep finds it total and
self-consistent) and its only callers were tests. That is this lane's defect
class #6, a correct predicate with zero production callers -- made worse than an
unused helper because the ROADMAP cited it as evidence the reporting happens.
A specification step is only done when two independent implementations would
agree, and "there is a function called `modulus_covers_amounts`" is not a report
either of them receives.

What is asserted
----------------
- the validator carries coverage for the profile it was handed, in fields, so a
  caller reads it rather than parsing prose;
- the report is TRUE, both ways: it agrees with ``range_policy`` for the paper
  profile (False) and for a covering profile (True). A field hard-wired to one
  answer would pass a one-armed test;
- the note NAMES THE NUMBERS -- ``2^k``, the modulus bit length and the colliding
  pair -- because "coverage failed" is an adjective, and the whole reason bound 3
  exists is that two implementations must agree on what was decided;
- coverage stays a REPORT: the paper profile still validates, and
  ``q_precondition_holds`` is still the only gate. A fix that started rejecting
  would outlaw the source profile, which both documents forbid in the same
  words.

Controls
--------
``test_ctrl_the_predicate_was_always_exact`` must pass on BOTH trees: it asserts
what was true before the fix, that ``range_policy`` answers coverage correctly
for both profiles and warns nothing away. Without it, every arm going red on the
pre-fix tree proves only that something changed.
"""

import unittest
from decimal import Decimal

from pqct import range_policy
from pqct.parameter_validation import (
    ParameterValidationError,
    validate_protocol1_parameters,
)
from pqct.parameters import GaoPaperProfile

PAPER_Q = 2**49 - 2**18 + 2**9 + 1


def _validate_paper(**overrides):
    prof = GaoPaperProfile()
    kwargs = {"q": prof.q, "n": prof.n, "d": prof.d, "w": prof.w, "p": prof.p,
              "k": prof.amount_bits, "phi1": Decimal(4), "phi2": Decimal(11),
              "B": 1, "m": prof.m}
    kwargs.update(overrides)
    return validate_protocol1_parameters(**kwargs)


def _validate_cover(q=12289, k=2):
    """A profile whose amounts ARE distinct residues: 2^k <= q."""
    return validate_protocol1_parameters(
        q=q, n=32, d=32, w=4, p=2, k=k,
        phi1=Decimal(1), phi2=Decimal(2), B=1, m=1)


# ------------------------------------------------------------------ guards ---

class TheProfileCheckReportsCoverage(unittest.TestCase):

    def test_the_paper_profile_says_its_amounts_share_residue_classes(self):
        """MEASURED pre-fix: note 'precondition OK', no field, nothing said."""
        v = _validate_paper()
        self.assertFalse(
            v.modulus_covers_amounts,
            "the paper profile is 64-bit amounts against a 49-bit q, so coverage "
            "is FALSE; a validator that says otherwise is not reporting the "
            "profile it was handed")
        self.assertFalse(v.amount_is_single_ring_element,
                         "the two coverage fields must agree -- a record "
                         "claiming coverage held while the derived field said "
                         "it failed is the two-axes defect one field over")

    def test_a_covering_profile_says_its_amounts_are_distinct(self):
        """The other arm: a field hard-wired to False would pass only one."""
        v = _validate_cover()
        self.assertTrue(v.modulus_covers_amounts)
        self.assertTrue(v.amount_is_single_ring_element)
        self.assertIsNone(v.collision_witness,
                          "when the modulus covers the width no collision "
                          "exists, so no witness may be offered")

    def test_the_reported_verdict_agrees_with_the_policy_module(self):
        """The floor: the report is the predicate's answer, not a second one."""
        for q, k in ((PAPER_Q, 64), (PAPER_Q, 49), (PAPER_Q, 48),
                     (12289, 2), (12289, 13), (12289, 14), (12289, 15)):
            expected = range_policy.modulus_covers_amounts(k, q)
            v = validate_protocol1_parameters(
                q=q, n=32, d=32, w=4, p=2, k=k,
                phi1=Decimal(1), phi2=Decimal(2), B=1, m=1)
            self.assertEqual(
                v.modulus_covers_amounts, expected,
                f"for k={k}, q={q} the validator reported "
                f"{v.modulus_covers_amounts} and range_policy says {expected}")

    def test_the_collision_witness_is_carried_and_really_collides(self):
        """A bound is only meaningful if the thing it excludes is exhibitable."""
        v = _validate_paper()
        self.assertIsNotNone(v.collision_witness,
                             "coverage failed and no witness was carried, so a "
                             "second implementation cannot check the claim")
        small, large = v.collision_witness
        self.assertNotEqual(small, large)
        self.assertEqual(small % PAPER_Q, large % PAPER_Q,
                         "the carried pair must be equal mod q")
        self.assertTrue(range_policy.amount_fits(small, 64))
        self.assertTrue(range_policy.amount_fits(large, 64))


class TheNoteNamesTheNumbers(unittest.TestCase):
    """'coverage failed' is an adjective; a specification needs the figures."""

    def test_a_failing_note_states_the_width_the_modulus_and_the_pair(self):
        v = _validate_paper()
        note = v.note
        self.assertIn("modulus coverage FAILS", note)
        self.assertIn("2^64", note,
                      f"the note must state the amount width it judged: {note}")
        self.assertIn(str(PAPER_Q.bit_length()), note,
                      f"the note must state the modulus size it judged: {note}")
        _small, large = v.collision_witness
        self.assertIn(str(large), note,
                      f"the note must exhibit the pair that collides: {note}")

    def test_a_covering_note_states_the_bound_it_satisfied(self):
        v = _validate_cover()
        self.assertIn("modulus coverage:", v.note)
        self.assertIn("2^2", v.note)
        self.assertNotIn("FAILS", v.note.split("modulus coverage")[1])

    def test_the_precondition_verdict_survives_beside_it(self):
        """Appended, never replaced: two questions, both must stay readable."""
        v = _validate_paper()
        self.assertIn("precondition OK", v.note)
        self.assertIn("modulus coverage", v.note)
        failing = _validate_cover()          # its precondition does fail
        self.assertIn("precondition FAILS", failing.note)
        self.assertIn("modulus coverage", failing.note)


class CoverageStaysAReportAndNeverAGate(unittest.TestCase):

    def test_the_paper_profile_still_validates(self):
        """Both documents forbid a coverage gate in the same words."""
        v = _validate_paper()                # must not raise
        self.assertTrue(v.q_precondition_holds,
                        "the paper profile's Theorem 1 precondition holds; if "
                        "this fails the fixture drifted, not the fix")
        self.assertFalse(v.modulus_covers_amounts,
                         "and it is still the not-covering case, so this arm "
                         "proves a reported failure did not become a rejection")

    def test_the_precondition_is_still_the_only_gate(self):
        """A profile with a good precondition and failing coverage is legal."""
        v = _validate_paper()
        self.assertTrue(v.q_precondition_holds)
        self.assertFalse(v.modulus_covers_amounts)
        self.assertIsNotNone(v.note)

    def test_a_bit_width_outside_the_policy_range_is_refused_not_a_traceback(self):
        with self.assertRaises(ParameterValidationError):
            _validate_paper(k=65)
        with self.assertRaises(ParameterValidationError):
            _validate_paper(k=0)


# ---------------------------------------------------------------- controls ---

class Controls(unittest.TestCase):
    """The arms that must pass on the pre-fix tree, or the suite proves nothing."""

    def test_ctrl_the_predicate_was_always_exact(self):
        """Holds before and after: range_policy answers coverage correctly.

        This is the harness check. If it ever goes red, the measurement is
        broken rather than the fix.
        """
        self.assertFalse(range_policy.modulus_covers_amounts(64, PAPER_Q))
        self.assertTrue(range_policy.modulus_covers_amounts(48, PAPER_Q))
        # 49 does NOT cover: q = 2^49 - 2^18 + 2^9 + 1 is BELOW 2^49, so the
        # largest covering width for this modulus is 48. My first draft of this
        # control asserted 49 and went red -- the control caught my own fixture
        # error, which is the job it is here to do.
        self.assertFalse(range_policy.modulus_covers_amounts(49, PAPER_Q))
        self.assertTrue(range_policy.modulus_covers_amounts(2, 12289))
        self.assertFalse(range_policy.modulus_covers_amounts(14, 12289))
        witness = range_policy.collision_witness(64, PAPER_Q)
        self.assertEqual(witness[0] % PAPER_Q, witness[1] % PAPER_Q)

    def test_ctrl_validation_still_estimates_hardness(self):
        """The fix must not disturb the estimate the function already returned.

        The paper profile at phi1=4 sits inside the feasible region, so the
        chain yields a REAL estimate; at phi1=11 gamma_bin exceeds q and the
        estimator refuses. Both arms are asserted because "a number came back"
        is only meaningful beside the case where it correctly does not.
        """
        v = _validate_paper()
        self.assertGreater(v.gamma_bin_required, 0)
        self.assertIsNotNone(
            v.hardness,
            "phi1=4 is inside the feasible region (the existing suite pins this "
            "too); a refusal here means the fix disturbed the estimate")
        self.assertGreater(v.hardness.classical_bits, 0)
        refused = _validate_paper(phi1=Decimal(11))
        self.assertIsNone(refused.hardness,
                          "phi1=11 pushes gamma_bin above q, so the estimator "
                          "must refuse rather than invent bits")
        self.assertIn("trivially easy", refused.note)


if __name__ == "__main__":
    unittest.main()
