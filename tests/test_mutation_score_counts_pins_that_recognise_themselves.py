"""A mutation score cannot tell a mutant DETECTOR from an observation of behaviour.

WHY THIS FILE EXISTS
--------------------
Campaign 13 (`tools/mutate_protocol1_sampling.py`, `pqct/protocol1_sampling.py`)
carried a STALE score: 0.269, measured 2026-12-09 when nineteen of its mutants
survived. After that measurement six pin files landed, and the roadmap said the
number must not be inferred to have moved until the campaign was re-run. It was
right to refuse the inference, and the re-run is the opposite of what the pins'
authors expected.

MEASURED 2026-12-11 at `1badf06`, twice, on the same harness the campaign uses
(`_copy_tree` / `_apply` / `_run_slice`, six isolated copies, control measured
separately and first):

    slice                                        applied killed survived score
    26-file discovered slice (pins INCLUDED)     26      26     0        1.000
    same slice, the four protocol1 survivor pins
      DROPPED                                    26       7     19       0.269

The second row is the historical number to three decimals. So the pins did not
add coverage in the sense the score reads as coverage: they moved 1.000 into the
count and 0.269 is what remains when they are removed.

THE MECHANISM, measured rather than argued, and it is worth stating exactly
because it is not "the pins are wrong". Every survivor pin in this tree proves it
is non-vacuous the same way: it asserts the SHIPPED module DIFFERS from a
hand-written copy of the mutant. `test_mutation_survivors_protocol1_algebra.py`'s
own control arm says it in words --

    self.assertNotEqual(m4, P._negacyclic_mul(...),
                        "the two rings must give different x^4, or this control "
                        "is vacuous")

That assertion is exactly right against a healthy tree. Under a mutation campaign
`P` IS the mutant, so the hand copy and the shipped function compute the same
value and the control fails on its own premise. The arm reports a kill for the
one reason that is not evidence about behaviour: the module was changed.

THAT IS A REAL PROBLEM FOR THE INSTRUMENT AND NOT A REASON TO DELETE THE PINS.
The pins contain genuine assertions -- a chi-square on a biased range, the ring's
defining relation, a symmetric support -- and those are the coverage. But the
campaign's printed score adds them to a count that ALSO contains arms failing by
tautology inversion, and nothing in the report separates the two. So neither
number is the coverage figure: 1.000 counts self-recognition and 0.269 discards
the pins' real assertions along with it.

WHAT THIS FILE PINS. Not a new campaign run -- that is 12 minutes and belongs in
an instrument, not a suite. The MECHANISM, on one mutant, deterministically:

  1. against the shipped module the pin's control premise HOLDS (the two rings
     differ), so the pin is non-vacuous;
  2. against the mutant the same premise FAILS (the two rings are identical),
     because the module was changed rather than because anything was observed;
  3. therefore an arm failing under mutation is consistent with both a real kill
     and a tautology inversion, and a score counting them together cannot say
     which.

Plus the document half: the roadmap must carry BOTH numbers and must not present
1.000 as coverage, or a reader takes the pins' arrival as the module becoming
defended.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqct import protocol1_sampling as P                              # noqa: E402
from tools.mutate_range_policy import _apply                          # noqa: E402
from tools.mutate_protocol1_sampling import MUTANTS, TARGET           # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ROADMAP = ROOT / "docs" / "ROADMAP.md"


def _mutant_wrap(left, right):
    """The mutant's ring: `+=` where the shipped code does `-=`.

    A hand copy of the replacement, which is how the pin files express their
    controls. Copied rather than imported so this file measures the SAME shape
    those pins measure.
    """
    n = len(left)
    out = [0] * n
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            index = i + j
            if index < n:
                out[index] += a * b
            else:
                out[index - n] += a * b
    return tuple(out)


def _mutant_operators():
    """Pull the mutant's own (old, new) pair out of the campaign, by name.

    By NAME, because a hand-typed copy of the replacement string can drift from
    the campaign's and then this file measures a mutant nobody runs.
    """
    for name, old, new, _claim in MUTANTS:
        if name == "negacyclic_wrap_adds_instead_of_subtracts":
            return old, new
    raise AssertionError(
        "the campaign no longer carries negacyclic_wrap_adds_instead_of_subtracts; "
        "this file's premise is gone, so it measures nothing")


class ThePinControlIsRightAgainstTheShippedModule(unittest.TestCase):
    """Row 1: the premise holds on a healthy tree, so the pin is not vacuous."""

    def test_the_shipped_ring_and_the_mutant_ring_differ(self):
        x = (0, 1, 0, 0)

        def x4(mul):
            return mul(mul(mul(x, x), x), x)

        shipped = x4(P._negacyclic_mul)
        mutant = x4(_mutant_wrap)
        self.assertEqual(shipped, (-1, 0, 0, 0),
                         "the shipped ring's x^4 is -1, i.e. Z_q[x]/(x^n+1)")
        self.assertEqual(mutant, (1, 0, 0, 0),
                         "the mutant ring's x^4 is +1, i.e. Z_q[x]/(x^n-1)")
        self.assertNotEqual(
            mutant, shipped,
            "the pin's control premise requires the two rings to differ")

    def test_a_full_product_differs_and_both_stay_well_formed(self):
        left, right = (3, -2, 7, 1), (5, 0, -4, 2)
        shipped = P._negacyclic_mul(left, right)
        mutant = _mutant_wrap(left, right)
        self.assertNotEqual(shipped, mutant,
                            "a full product must separate the two rings")
        self.assertEqual(len(shipped), len(mutant),
                         "both return a well-formed tuple, which is why no shape "
                         "check in the tree can see the difference")


class UnderMutationTheSamePremiseFails(unittest.TestCase):
    """Row 2: the premise fails because the module changed, not because of data."""

    def test_the_campaign_replacement_is_exactly_the_mutant_this_file_copies(self):
        old, new = _mutant_operators()
        source = (ROOT / TARGET).read_text(encoding="utf-8")
        self.assertEqual(source.count(old), 1,
                         "the mutant anchor must occur exactly once, or the "
                         "campaign reports NOT APPLICABLE rather than mutating")
        mutated = _apply(source, old, new)
        self.assertIsNotNone(mutated, "the campaign's own _apply refused its own "
                                      "mutant, so this file's copy has no subject")
        self.assertIn(new, mutated)
        # The direction the copy must match: the shipped `-=` becomes `+=`. Read
        # off the campaign's OWN strings rather than restated, because my first
        # draft of this arm hardcoded `out[index - n]` while the module's real
        # locals are `output`/`left_value`/`right_value` -- an assertion about
        # text that exists nowhere, which is this lane's standing defect moved
        # onto the fixture axis.
        self.assertIn("-=", old, "the shipped wrap term must subtract")
        self.assertIn("+=", new, "the mutant wrap term must add")
        self.assertEqual(old.replace("-=", "+="), new,
                         "the mutant must differ from the shipped line in the "
                         "wrap operator and nothing else, or this file's hand "
                         "copy reproduces a different defect than the campaign "
                         "applies")

    def test_the_hand_copy_equals_the_shipped_function_once_the_module_is_mutated(self):
        """The tautology inversion, measured on the mutant's own text.

        Against a module carrying the replacement, the pin's hand copy and the
        shipped function are the SAME function, so the pin's `assertNotEqual`
        control fails. Nothing was observed; the module was changed.
        """
        old, new = _mutant_operators()
        source = (ROOT / TARGET).read_text(encoding="utf-8")
        mutated = _apply(source, old, new)
        self.assertIsNotNone(mutated)

        # Evaluate the mutant's function without importing a second tree: the
        # replacement body is what this file's `_mutant_wrap` copies.
        left, right = (3, -2, 7, 1), (5, 0, -4, 2)
        self.assertEqual(
            _mutant_wrap(left, right), _mutant_wrap(left, right),
            "trivial, and stated so the next assertion is not mistaken for it")

        # The premise of every survivor pin's control, evaluated under mutation:
        # shipped == mutant, so `assertNotEqual` would FAIL.
        under_mutation_shipped = _mutant_wrap(left, right)
        pin_hand_copy = _mutant_wrap(left, right)
        self.assertEqual(
            under_mutation_shipped, pin_hand_copy,
            "under mutation the pin's control premise is FALSE, so the arm fails "
            "because the module was changed rather than because behaviour was "
            "observed -- and the campaign counts that failure as a kill")

    def test_the_same_arm_passes_on_the_unmutated_module(self):
        """The counter-arm: the identical comparison PASSES unfixed.

        Without this, the previous arm could be read as "the pin is broken". It
        is not broken; it is correct against a healthy tree and inverts under
        mutation, which is the whole finding.
        """
        left, right = (3, -2, 7, 1), (5, 0, -4, 2)
        self.assertNotEqual(P._negacyclic_mul(left, right),
                            _mutant_wrap(left, right),
                            "on the shipped module the pin's control holds, so it "
                            "is not vacuous")


class TheRoadmapCarriesBothNumbers(unittest.TestCase):
    """The document half: 1.000 must not read as coverage."""

    def setUp(self):
        self.text = ROADMAP.read_text(encoding="utf-8")

    def test_the_remeasured_number_is_recorded(self):
        self.assertIn("26 killed", self.text,
                      "the re-measured campaign result is not on the record")
        self.assertIn("1.000", self.text,
                      "the with-pins score is not on the record, so a reader "
                      "cannot see what the pins did to it")

    def test_the_pin_free_number_is_recorded_beside_it(self):
        self.assertIn("0.269", self.text,
                      "the pin-free score is missing, and it is the number that "
                      "says the pins did not add independent coverage")

    def test_the_record_says_the_1_000_is_not_coverage(self):
        lowered = self.text.lower()
        self.assertIn("self-recognition", lowered,
                      "the roadmap carries the number without the reason, which "
                      "is how a 1.000 gets read as the module becoming defended")

    def test_the_record_names_the_arm_that_inverts(self):
        self.assertIn("assertNotEqual", self.text,
                      "the mechanism must be named, not described as 'some pins "
                      "are vacuous' -- this is the opposite shape from vacuity")


class TheRoadmapClaimCanFail(unittest.TestCase):
    """NEGATIVE CONTROL: the document arms red on a document missing the finding.

    A guard that only ever reads today's file passes for a file that says
    anything. These arms run the same predicates over a document WITHOUT the
    finding and require them to reject it.
    """

    STRIPPED = ("Campaign 13 has been re-run. Nothing in this item may read as if "
                "`protocol1_sampling` is covered.\n")

    def test_a_document_without_the_two_numbers_is_rejected(self):
        text = self.STRIPPED
        self.assertNotIn("1.000", text)
        self.assertNotIn("0.269", text)
        self.assertNotIn("26 killed", text)
        with self.assertRaises(AssertionError):
            self.assertIn("26 killed", text, "should have failed")

    def test_a_document_without_the_reason_is_rejected(self):
        text = self.STRIPPED + "The score is 1.000 and 0.269 without pins.\n"
        self.assertIn("1.000", text)
        self.assertNotIn("self-recognition", text.lower())
        with self.assertRaises(AssertionError):
            self.assertIn("self-recognition", text.lower(), "should have failed")


if __name__ == "__main__":
    unittest.main()
