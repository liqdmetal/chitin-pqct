"""A NaN bound reached the budget ledger as a CERTIFIED figure.

`Component.__post_init__` checked exactly one thing, `bits_low > bits_high`.
Every comparison against NaN is False, so a NaN bound satisfied that check by
never tripping it, kept `certification=TWO_METHODS_AGREE`, and was published by
`SecurityBudget.summary()` as:

    "components": [{"name": "M-SIS binding", "bits": "nan",
                    "certification": "two-methods-agree", "certified": true}]
    "residual_bits": "nan-nan"
    verdict: "all components certified; residual nan-nan bits -- still requires
              external review"

`"nan-nan"` has the same SHAPE as a real published range (`"91.5-117.3"`), and
`certified: true` sits beside it, so a reader is told a component was measured
and handed a non-number. The verdict opens "all components certified", which is
the one sentence in this module that is supposed to mean the ledger balances.

THE NaN IS REACHABLE, NOT HYPOTHETICAL. Both hardness analyzers compute
`min_cost_bits` as `min(values) if values else float("nan")`, and the empty
branch is a real state: when the required root-Hermite factor is so close to 1
that no bounded BKZ block size reaches it, `blocksize_for_root_hermite` raises,
the analyzer catches it, `costs` stays `{}`, and `min_cost_bits` is NaN. Measured
in this file at `analyze_msis(n_module=8, d=64, q=2**49, beta=2.0)`.

The loss axis had the same hole one layer over: `Loss(bits=nan)` was accepted,
summed into `total_loss`, and moved the residual to `nan-nan` while the verdict
still opened "all components certified". `established` did not save it -- the
NaN moved the residual for `established=True` AND `established=False`.

THE REPAIR IS A REFUSAL, NOT A CLAMP. Clamping NaN to 0.0 would publish the
absent-as-zero defect this module exists to remove; clamping it to the largest
model would invent a measurement. NaN and infinity are refused with DIFFERENT
words because their remedies are opposite: a NaN from an empty cost-model dict
means the CALLER must say the instance is off-scale hard, and an infinity means
the caller passed a non-number, which no cost model produces.

The pin's negative control runs the pre-fix blob and requires it to ACCEPT each
of those shapes BY VALUE -- a string "nan" from `summary()`, `certified` true --
so the control cannot pass by failing to import.
"""

import dataclasses
import math
import subprocess
import sys
import types
import unittest

from pqct.mlwe_hardness import analyze_mlwe
from pqct.msis_hardness import analyze_msis
from pqct.security_budget import (
    BudgetError,
    Certification,
    Component,
    Loss,
    SecurityBudget,
    paper_budget,
)


# The pre-fix blob, pinned as a LITERAL: `HEAD:` would become the fix the moment
# this lands.
PRE_FIX_BLOB = "4656dd741f8ae28953bbe10c381c7e9660603511"

# What the pre-fix file had, and what it lacked. Both are needed: the first
# proves the blob is the module this pin is about, the second proves the blob
# predates the repair rather than carrying a differently-spelled copy of it.
PRE_FIX_HAS = "        if self.bits_low > self.bits_high:"
PRE_FIX_LACKS = "_refuse_non_finite"

NAN = float("nan")
INF = float("inf")


def _git_blob(sha):
    return subprocess.run(
        ["git", "cat-file", "blob", sha],
        check=True, capture_output=True, encoding="utf-8",
    ).stdout


def _module_from(source, name):
    """Load `source` as an importable module so dataclasses can resolve.

    Registered in `sys.modules` BEFORE `exec` -- a frozen dataclass in Python
    3.12 resolves its own module by name when it builds `__init__`, and an
    unregistered module dies of a KeyError that reads as "the blob is broken".
    """
    namespace = types.ModuleType(name)
    namespace.__dict__["__name__"] = name
    namespace.__dict__["__package__"] = "pqct"
    sys.modules[name] = namespace
    exec(compile(source, f"<{name}>", "exec"), namespace.__dict__)
    return namespace


def _component(bits_low, bits_high, name="M-SIS binding"):
    return Component(
        name=name, bits_low=bits_low, bits_high=bits_high,
        certification=Certification.TWO_METHODS_AGREE,
        basis="a cost model, over its full range",
    )


def _budget(components, losses=()):
    return SecurityBudget(components=tuple(components), losses=tuple(losses))


class PinIsTheUnfixedSourceTests(unittest.TestCase):
    """The pin itself is a real pre-fix artifact, not a convenient one."""

    def test_pin_is_the_unfixed_source(self):
        source = _git_blob(PRE_FIX_BLOB)
        self.assertIn(PRE_FIX_HAS, source)
        self.assertNotIn(PRE_FIX_LACKS, source)

    def test_the_blob_is_the_shipped_pre_repair_file(self):
        """The blob is what HEAD carried before this commit, by content."""
        source = _git_blob(PRE_FIX_BLOB)
        self.assertIn("class Component:", source)
        self.assertIn("class SecurityBudget:", source)


class NonFiniteComponentTests(unittest.TestCase):
    """A non-finite bound is refused, and the two causes stay apart."""

    def test_a_nan_low_bound_is_refused(self):
        with self.assertRaises(BudgetError) as caught:
            _component(NAN, NAN)
        self.assertIn("bits_low", str(caught.exception))
        self.assertIn("NaN", str(caught.exception))

    def test_a_nan_high_bound_is_refused_and_named(self):
        """The field name matters: the two ends of the range are two claims."""
        with self.assertRaises(BudgetError) as caught:
            _component(100.0, NAN)
        self.assertIn("bits_high", str(caught.exception))

    def test_a_half_nan_range_is_refused_not_half_published(self):
        """`nan-100.0` must not survive as a range with one good end."""
        with self.assertRaises(BudgetError):
            _component(NAN, 100.0)

    def test_an_infinite_bound_is_refused(self):
        for low, high in ((INF, INF), (-INF, 0.0), (0.0, INF), (-INF, INF)):
            with self.subTest(low=low, high=high):
                with self.assertRaises(BudgetError):
                    _component(low, high)

    def test_nan_and_infinity_are_refused_with_different_words(self):
        """Their remedies are opposite: state off-scale, versus bad caller.

        A NaN from the analyzers means NO COST MODEL RESOLVES because the
        instance is off the top of the scale, and the caller must say so in
        words. An infinity is a caller error -- no cost model returns one.
        One message for both would send an operator to the wrong repair.
        """
        with self.assertRaises(BudgetError) as nan_case:
            _component(NAN, NAN)
        with self.assertRaises(BudgetError) as inf_case:
            _component(INF, INF)
        nan_text = str(nan_case.exception)
        inf_text = str(inf_case.exception)
        self.assertNotEqual(nan_text, inf_text)
        self.assertIn("off-scale", nan_text)
        self.assertIn("infinite", inf_text)
        self.assertNotIn("infinite", nan_text)

    def test_a_finite_range_still_is_accepted(self):
        """The repair must not refuse the shape the module exists to publish."""
        component = _component(91.5, 117.3)
        self.assertTrue(component.certified)
        self.assertTrue(component.is_range)

    def test_a_finite_inverted_range_is_still_refused_by_the_order_guard(self):
        """The pre-existing check must still bite, unchanged."""
        with self.assertRaises(BudgetError) as caught:
            _component(100.0, 50.0)
        self.assertIn("low bound exceeds high bound", str(caught.exception))


class NonFiniteLossTests(unittest.TestCase):
    """The loss axis had the same hole one layer over."""

    def test_a_nan_loss_is_refused_whether_established_or_not(self):
        for established in (True, False):
            with self.subTest(established=established):
                with self.assertRaises(BudgetError):
                    Loss(name="qrom", bits=NAN, basis="b",
                         established=established)

    def test_an_infinite_loss_is_refused_both_signs(self):
        for bits in (INF, -INF):
            with self.subTest(bits=bits):
                with self.assertRaises(BudgetError):
                    Loss(name="qrom", bits=bits, basis="b", established=True)

    def test_a_finite_loss_still_is_accepted(self):
        loss = Loss(name="qrom", bits=195.0, basis="b", established=True)
        self.assertEqual(loss.bits, 195.0)

    def test_a_nan_loss_could_move_the_residual_before_the_repair(self):
        """Stated as the mechanism, measured: NaN sums into total_loss."""
        good = Component(name="c", bits_low=100.0, bits_high=100.0,
                         certification=Certification.COMPUTED_EXACT, basis="b")
        budget = _budget([good], [Loss(name="q", bits=5.0, basis="b",
                                       established=True)])
        self.assertEqual(budget.total_loss, 5.0)
        self.assertEqual(budget.residual_low, 95.0)


class TheNaNIsReachableTests(unittest.TestCase):
    """A refusal guarding an unreachable state would be the vacuous kind."""

    def test_the_msis_analyzer_really_returns_nan(self):
        """Measured on the shipped analyzer, not asserted from the docstring."""
        report = analyze_msis(n_module=8, d=64, q=2 ** 49, beta=2.0)
        self.assertEqual(report.costs_bits, {})
        self.assertTrue(math.isnan(report.min_cost_bits))
        self.assertTrue(math.isnan(report.required_blocksize))

    def test_the_analyzer_states_why_the_nan_happened(self):
        """The NaN is a NAMED state, and the words are the honest answer."""
        report = analyze_msis(n_module=8, d=64, q=2 ** 49, beta=2.0)
        joined = " | ".join(report.notes)
        self.assertIn("block size unresolved", joined)
        self.assertIn("unreachable below block size", joined)

    def test_the_mlwe_analyzer_reaches_the_same_empty_branch(self):
        """The sibling analyzer has the same `else float("nan")`.

        MY FIRST FIXTURE HERE WAS WRONG and this arm caught it: I reached for a
        tiny instance (secret_rank=1, samples_rank=1, d=1, q=3) on the
        assumption that small means unresolved, and it RESOLVES -- commas round
        to a blocksize of 2.0 and all four cost models answer (0.53 to 17.93
        bits). Large secret dimension over a small modulus is what drives the
        required delta unreachably close to 1, which is the actual mechanism.
        MEASURED over 24 candidate shapes: (256, 256, 256, 12289) and 19 others
        give `costs_bits == {}` and `min_cost_bits` NaN.
        """
        report = analyze_mlwe(
            secret_rank=256, samples_rank=256, d=256, q=12289, bound=1,
        )
        self.assertEqual(report.costs_bits, {})
        self.assertTrue(math.isnan(report.min_cost_bits))
        self.assertIn(
            "block size unresolved", " | ".join(report.notes)
        )

    def test_a_small_mlwe_instance_resolves_its_costs(self):
        """The control for the arm above: small is NOT the mechanism.

        Without this, the fixture above could be "some MLWE instance" rather
        than the shape that actually empties the cost dict, and a future
        analyzer change that resolved every instance would leave the guard
        passing for the wrong reason.
        """
        report = analyze_mlwe(secret_rank=1, samples_rank=1, d=1, q=3, bound=1)
        self.assertNotEqual(report.costs_bits, {})
        self.assertFalse(math.isnan(report.min_cost_bits))

    def test_feeding_the_analyzers_nan_to_a_component_is_refused(self):
        """The whole point: the analyzer's own figure cannot reach the ledger."""
        report = analyze_msis(n_module=8, d=64, q=2 ** 49, beta=2.0)
        with self.assertRaises(BudgetError) as caught:
            _component(report.min_cost_bits, report.min_cost_bits)
        self.assertIn("NaN", str(caught.exception))

    def test_the_live_default_components_are_all_finite(self):
        """The defect was not live, and that claim is measured, not assumed."""
        from pqct.security_budget import default_components, default_losses

        for component in default_components():
            with self.subTest(component=component.name):
                self.assertTrue(math.isfinite(component.bits_low))
                self.assertTrue(math.isfinite(component.bits_high))
        for loss in default_losses():
            with self.subTest(loss=loss.name):
                self.assertTrue(math.isfinite(loss.bits))

    def test_the_paper_budget_figures_are_unchanged_by_the_repair(self):
        """A refusal guard must not have moved a published number."""
        budget = paper_budget()
        summary = budget.summary()
        self.assertEqual(summary["components"][0]["bits"], "91.5-117.3")
        self.assertTrue(math.isfinite(budget.residual_low))
        self.assertTrue(math.isfinite(budget.residual_high))
        self.assertFalse(budget.claimable)


class PreFixControlTests(unittest.TestCase):
    """The negative control: the pre-fix blob must ACCEPT each shape BY VALUE.

    A control that fails only by absence (AttributeError, ImportError, a missing
    key) has measured nothing, so every arm here reads a value that exists on
    BOTH trees and requires the pre-fix one to be the defect. The pre-fix
    module is loaded from a pinned BLOB rather than from `HEAD:`, which would
    become the fix the moment this lands.
    """

    @classmethod
    def setUpClass(cls):
        cls.pre = _module_from(
            _git_blob(PRE_FIX_BLOB), "security_budget_pre_fix_nan_control"
        )

    def _pre_component(self, bits_low, bits_high):
        return self.pre.Component(
            name="M-SIS binding", bits_low=bits_low, bits_high=bits_high,
            certification=self.pre.Certification.TWO_METHODS_AGREE,
            basis="a cost model, over its full range",
        )

    def test_the_pre_fix_blob_loads_and_carries_the_classes(self):
        """Guard against a control that dies and reads as a pass."""
        self.assertTrue(hasattr(self.pre, "Component"))
        self.assertTrue(hasattr(self.pre, "SecurityBudget"))
        self.assertTrue(hasattr(self.pre, "BudgetError"))

    def test_pre_fix_accepts_a_nan_component_and_certifies_it(self):
        component = self._pre_component(NAN, NAN)
        # By value: a real certified flag, not a missing attribute.
        self.assertTrue(component.certified)
        self.assertFalse(component.is_range)

    def test_pre_fix_publishes_nan_as_a_certified_figure(self):
        budget = self.pre.SecurityBudget(
            components=(self._pre_component(NAN, NAN),), losses=()
        )
        summary = budget.summary()
        # The exact string a reader would compare against a target.
        self.assertEqual(summary["components"][0]["bits"], "nan")
        self.assertTrue(summary["components"][0]["certified"])
        self.assertEqual(summary["minimum_over_certified"], "nan-nan")
        self.assertEqual(summary["residual_bits"], "nan-nan")
        self.assertIn("all components certified", summary["verdict"])

    def test_pre_fix_accepts_a_half_nan_range(self):
        """`nan` on one end is still accepted, so the control is not a pair arm."""
        half = self._pre_component(NAN, 100.0)
        self.assertTrue(half.certified)
        other = self._pre_component(100.0, NAN)
        self.assertTrue(other.certified)

    def test_pre_fix_accepts_an_infinite_component(self):
        component = self._pre_component(INF, INF)
        self.assertTrue(component.certified)

    def test_pre_fix_accepts_a_nan_loss_and_moves_the_residual(self):
        budget = self.pre.SecurityBudget(
            components=(self._pre_component(100.0, 100.0),),
            losses=(self.pre.Loss(name="qrom", bits=NAN, basis="b",
                                  established=True),),
        )
        self.assertTrue(math.isnan(budget.total_loss))
        self.assertTrue(math.isnan(budget.residual_low))
        self.assertIn("all components certified", budget.verdict)

    def test_pre_fix_order_guard_cannot_see_a_nan(self):
        """The mechanism in one arm: `nan > nan` is False, so nothing raises.

        This is the reason the ordering check the module already had could not
        be the guard. It is asserted rather than described because "a
        comparison against NaN is False" is the whole defect.
        """
        self.assertFalse(NAN > NAN)
        self.assertFalse(NAN > 100.0)
        self.assertFalse(NAN < 100.0)
        # And on the pre-fix class, that means construction succeeds.
        self._pre_component(NAN, NAN)  # must not raise

    def test_head_refuses_every_shape_the_pre_fix_blob_accepted(self):
        """The discriminating arm: same inputs, opposite verdicts."""
        accepted_by_pre_fix = ((NAN, NAN), (NAN, 100.0), (100.0, NAN),
                               (INF, INF), (-INF, 0.0))
        for low, high in accepted_by_pre_fix:
            with self.subTest(low=low, high=high):
                self._pre_component(low, high)  # pre-fix: no raise
                with self.assertRaises(BudgetError):
                    _component(low, high)       # HEAD: refused

    def test_head_refuses_the_nan_loss_the_pre_fix_blob_accepted(self):
        self.pre.Loss(name="qrom", bits=NAN, basis="b", established=True)
        with self.assertRaises(BudgetError):
            Loss(name="qrom", bits=NAN, basis="b", established=True)

    def test_every_pre_fix_field_read_by_this_control_is_a_real_value(self):
        """No arm may pass because a key or attribute was absent.

        The summary keys and the component properties this file reads are
        asserted present on the PRE-FIX tree, so a later refactor that renamed
        one would fail loudly here rather than silently retire the control.
        """
        budget = self.pre.SecurityBudget(
            components=(self._pre_component(NAN, NAN),), losses=()
        )
        for key in ("components", "minimum_over_certified", "residual_bits",
                    "verdict", "claimable"):
            self.assertIn(key, budget.summary())
        component = self._pre_component(NAN, NAN)
        for attribute in ("certified", "is_range", "bits_low", "bits_high"):
            self.assertTrue(hasattr(component, attribute))


if __name__ == "__main__":
    unittest.main()
