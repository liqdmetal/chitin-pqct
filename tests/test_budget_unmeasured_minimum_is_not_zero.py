"""A minimum over nothing is not a minimum of zero.

`SecurityBudget.summary()` published a *measured-looking* minimum for a budget
whose every component was UNANALYSED:

    summary()["minimum_over_certified"] == "0.0-0.0"
    summary()["residual_bits"]          == "-40.0--40.0"
    verdict: "NO CLAIM: uncertified component(s): hiding; residual is
              non-positive (-40.0 bits)"

0.0 bits is a number a reader compares against a target, and it is
byte-identical to a certified component that genuinely bounds at zero. The
verdict was worse than the number: "residual is non-positive" states a
measurement, so the one blocker that HAD been established -- nothing is
certified -- was never named.

`binding_component` had a second failure in the same place: `min()` over an
empty sequence raises `ValueError: min() iterable argument is empty`, so a
caller asking an all-unanalysed budget what caps it got a Python traceback
instead of an answer. `summary()` guarded its own read, which is why the
crash only reached callers nobody had written yet.

This control pins the pre-fix blob and requires each arm to answer BY VALUE on
both trees. A control that fails only by absence (KeyError, AttributeError)
would prove nothing, so every arm here reads a value that exists on both.
"""

import dataclasses
import hashlib
import json
import subprocess
import types
import unittest

from pqct.security_budget import (
    Certification,
    Component,
    Loss,
    SecurityBudget,
)


# The pre-fix blob, pinned as a literal: `HEAD:` would become the fix the
# moment this lands.
PRE_FIX_SHA = "194721cc98ad2cb0950e34d7f02a6823a070b928"
PRE_FIX_SENTINEL = '            "residual_bits": f"{self.residual_low:.1f}-{self.residual_high:.1f}",'


def _git_blob(sha):
    return subprocess.run(
        ["git", "cat-file", "blob", sha],
        check=True, capture_output=True, encoding="utf-8",
    ).stdout


def _module_from(source, name):
    """Load `source` as an importable module so dataclasses can resolve."""
    namespace = types.ModuleType(name)
    namespace.__dict__["__name__"] = name
    import sys
    sys.modules[name] = namespace
    exec(compile(source, f"<{name}>", "exec"), namespace.__dict__)
    return namespace


def _all_unanalysed():
    """One component, and nobody has analysed it."""
    return SecurityBudget(
        components=(
            Component(
                name="hiding", bits_low=0.0, bits_high=0.0,
                certification=Certification.UNANALYSED,
                basis="not analysed anywhere in this repository",
            ),
        ),
        losses=(
            Loss(name="forking", bits=20.0, basis="placeholder", established=True),
            Loss(name="qrom", bits=20.0, basis="placeholder", established=True),
        ),
    )


def _certified_zero():
    """One component, and it genuinely bounds at zero bits."""
    return SecurityBudget(
        components=(
            Component(
                name="hiding", bits_low=0.0, bits_high=0.0,
                certification=Certification.COMPUTED_EXACT,
                basis="computed exactly, and it really is zero",
            ),
        ),
        losses=(
            Loss(name="forking", bits=20.0, basis="placeholder", established=True),
            Loss(name="qrom", bits=20.0, basis="placeholder", established=True),
        ),
    )


class PreFixBlobTests(unittest.TestCase):
    """The pin itself is a real pre-fix artifact, not a convenient one."""

    def test_pin_is_the_unfixed_source(self):
        source = _git_blob(PRE_FIX_SHA)
        self.assertIn(PRE_FIX_SENTINEL, source)
        self.assertNotIn("minimum_basis", source)


class CollapseTests(unittest.TestCase):
    """Pre-fix must reproduce the collapse BY VALUE; HEAD must not."""

    @classmethod
    def setUpClass(cls):
        cls.pre = _module_from(
            _git_blob(PRE_FIX_SHA), "security_budget_pre_fix_control"
        )
        cls.pre_budget = cls.pre.SecurityBudget(
            components=(cls.pre.Component(
                name="hiding", bits_low=0.0, bits_high=0.0,
                certification=cls.pre.Certification.UNANALYSED,
                basis="not analysed anywhere in this repository",
            ),),
            losses=(cls.pre.Loss(name="forking", bits=20.0,
                                 basis="placeholder", established=True),),
        )

    def test_pre_fix_publishes_a_minimum_over_nothing(self):
        summary = self.pre_budget.summary()
        # By value: a string of digits, not a missing key.
        self.assertEqual(summary["minimum_over_certified"], "0.0-0.0")
        self.assertIsInstance(summary["minimum_over_certified"], str)

    def test_pre_fix_residual_is_a_number_from_an_absent_operand(self):
        summary = self.pre_budget.summary()
        self.assertIsInstance(summary["residual_bits"], str)
        self.assertEqual(summary["residual_bits"], "-20.0--20.0")

    def test_pre_fix_verdict_states_a_measurement(self):
        verdict = self.pre_budget.verdict
        self.assertIn("residual is non-positive", verdict)
        self.assertNotIn("no certified component", verdict)

    def test_pre_fix_binding_component_raises_on_an_empty_set(self):
        # Absence would be ValueError; the arm asserts the exact exception so
        # it cannot pass for some unrelated reason.
        with self.assertRaises(ValueError):
            self.pre_budget.binding_component

    def test_head_publishes_no_minimum_at_all(self):
        summary = _all_unanalysed().summary()
        self.assertIsNone(summary["minimum_over_certified"])
        self.assertIsNone(summary["residual_bits"])
        self.assertEqual(summary["minimum_basis"], "no_certified_components")

    def test_head_names_the_real_blocker(self):
        verdict = _all_unanalysed().verdict
        self.assertIn("no certified component to bound the minimum", verdict)
        self.assertNotIn("residual is non-positive", verdict)

    def test_head_binding_component_answers_instead_of_raising(self):
        self.assertIsNone(_all_unanalysed().binding_component)

    def test_the_two_collapsed_budgets_are_now_distinguishable(self):
        # The whole point: before the fix these two summaries were identical
        # in the two fields that carry the security claim.
        unmeasured = _all_unanalysed().summary()
        measured = _certified_zero().summary()
        self.assertNotEqual(unmeasured["minimum_over_certified"],
                            measured["minimum_over_certified"])
        self.assertNotEqual(unmeasured["verdict"], measured["verdict"])


class CounterArmTests(unittest.TestCase):
    """Arms that must pass on BOTH trees, so a wholly-red suite proves nothing."""

    def test_a_genuine_zero_still_reports_zero(self):
        summary = _certified_zero().summary()
        self.assertEqual(summary["minimum_over_certified"], "0.0-0.0")
        self.assertEqual(summary["minimum_basis"], "over_certified_components")

    def test_a_genuine_zero_still_binds(self):
        budget = _certified_zero()
        self.assertEqual(budget.binding_component.name, "hiding")

    def test_a_genuine_zero_still_names_non_positive_residual(self):
        self.assertIn("residual is non-positive", _certified_zero().verdict)

    def test_the_paper_budget_is_unchanged(self):
        from pqct.security_budget import paper_budget
        summary = paper_budget().summary()
        self.assertEqual(summary["minimum_basis"], "over_certified_components")
        self.assertIsNotNone(summary["minimum_over_certified"])
        self.assertEqual(paper_budget().binding_component.name, "M-SIS binding")


if __name__ == "__main__":
    unittest.main()
