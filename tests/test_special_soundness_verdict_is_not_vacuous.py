"""Pins that the special-soundness report can say UNMEASURED, not just "sound".

WHY THIS EXISTS
---------------
`pqct/special_soundness.special_soundness_report()` published a boolean:

    "all_hold": all(o.special_soundness_holds for o in outcomes)

and `AdversaryOutcome.special_soundness_holds` is True in three different
situations -- an accepting triple yielded a witness, an accepting triple
yielded a collision, OR the verifier refused the triple, OR the extractor
refused it. The last two are only meaningful if something was ACCEPTED. When
the instrument breaks, nothing is, and every arm scores green by the same
rule that makes a correct rejection green.

MEASURED 2026-12-06 on the tree this file's PREFIX_SHA pins, by driving that
report with the instrument stubbed over three reachable breakages:

    breakage                                    all_hold  counterexamples
    verifier_accepts returns False always        True     []
    extractor raises ThreeTranscriptError always True     []
    adversary_suite() returns ()                 True     []

In the first case every one of the five adversaries reported
`verifier_accepted_all=False` -- including the HONEST arm, the suite's own
control -- and the report still said all_hold=True with no counterexample. The
stake was not local: `pqct/quantum_rewinding.check_h6_interactive_knowledge_
soundness` reads exactly `report["all_hold"]`, so H6 came back True and the
QROM budget consumed a soundness verdict from an instrument that had accepted
nothing. The second and third cases are the same hole reached through
`refused=True` and through `all()` of an empty sequence.

WHAT IS PINNED HERE
-------------------
1. The verdict is three states -- sound / counterexample / unmeasured -- and
   the control (the honest arm) must have been ACCEPTED **and EXTRACTED to a
   witness** before any pass may be published. An extractor that refuses
   everything is not evidence of soundness.
2. The required adversaries are named, not counted. `len(outcomes) == 5`
   survives any five outcomes whatsoever; a missing Step-2 or Step-3 arm is
   what actually uncloses the argument.
3. The healthy tree still reports a pass, so none of the above is a guard that
   can only ever say no.

NOT pinned: the adversary implementations, or that the suite is correct. This
guard bounds the VERDICT's honesty, which is a different claim.
"""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import unittest

import pqct
from pqct import special_soundness as fixed

#: The module as it stood BEFORE the verdict was split into three states.
#: Pinned by sha, never read as ``HEAD``: committing this change moves HEAD onto
#: the fixed tree, which would leave the control nothing to fail on.
#: This is a BLOB id, so it must be read with ``cat-file`` -- ``git show
#: <blob>:<path>`` is a TREE lookup and dies "bad object".
PREFIX_SHA = "3ea7d9f3a4461b7ea70364e42dfd4aefe5c8fac0"

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULE_PATH = ROOT / "pqct" / "special_soundness.py"


def _prefix_module():
    """Execute the PRE-FIX module inside the real ``pqct`` package.

    The source uses relative imports (``from .binary_protocol1_ring import ...``)
    so it cannot be loaded from a temp directory the way a self-contained test
    module is. It is exec'd under a ``pqct.`` name with ``__package__`` set
    first, which is what the relative imports resolve against -- and the pin is
    verified to BE pre-fix before use, so a bad sha fails loudly here instead of
    making every arm below assert the hole is present on a fixed tree.
    """
    src = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "blob", PREFIX_SHA],
        capture_output=True, text=True, encoding="utf-8", check=True,
    ).stdout
    assert "def special_soundness_report" in src, (
        "PREFIX_SHA %s is not the pre-fix special_soundness module" % PREFIX_SHA[:12])
    assert "REQUIRED_ADVERSARIES" not in src, (
        "PREFIX_SHA %s already names the required adversary set, so it is not "
        "the pre-fix tree and the control bounds nothing" % PREFIX_SHA[:12])
    assert '"verdict"' not in src, (
        "PREFIX_SHA %s already publishes a three-state verdict, so it is not "
        "the pre-fix tree" % PREFIX_SHA[:12])

    name = "pqct._prefix_special_soundness"
    spec = importlib.util.spec_from_loader(name, loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "pqct"
    module.__file__ = str(MODULE_PATH)
    sys.modules[name] = module
    exec(compile(src, str(MODULE_PATH), "exec"), module.__dict__)
    assert module.__package__ == "pqct"
    assert pqct.__name__ in sys.modules
    return module


class PrefixVerdictControlTests(unittest.TestCase):
    """Every arm here FAILS on the pinned pre-fix tree BY VALUE."""

    @classmethod
    def setUpClass(cls):
        cls.pre = _prefix_module()

    def test_the_prefix_tree_called_a_dead_verifier_sound(self):
        """THE GUARD. Stub the verifier to accept nothing, then read the verdict.

        Pre-fix: every adversary reports ``verifier_accepted_all=False`` --
        the honest arm included, which is the control -- and the report still
        publishes ``all_hold=True`` with an empty counterexample list. The
        assertions below are on VALUES present in both trees (``all_hold`` and
        ``counterexamples``), never on a key only the fixed tree has.
        """
        pre = self.pre
        real = pre.verifier_accepts
        pre.verifier_accepts = lambda *args, **kwargs: False
        try:
            report = pre.special_soundness_report()
        finally:
            pre.verifier_accepts = real

        accepted = [a["name"] for a in report["adversaries"]
                    if a["verifier_accepted_all"]]
        self.assertEqual(
            [], accepted,
            "the stub did not take: at least one adversary still reports an "
            "accepting triple, so this control is not measuring a dead verifier")
        self.assertIs(
            report["all_hold"], True,
            "the pre-fix tree did not read a dead verifier as sound, so this "
            "control bounds nothing")
        self.assertEqual(
            [], report["counterexamples"],
            "the pre-fix tree reported a counterexample, so it was not blind")

    def test_the_fixed_tree_calls_the_same_dead_verifier_unmeasured(self):
        """The far arm: the same stub must NOT publish a pass on this tree."""
        real = fixed.verifier_accepts
        fixed.verifier_accepts = lambda *args, **kwargs: False
        try:
            report = fixed.special_soundness_report()
        finally:
            fixed.verifier_accepts = real

        self.assertEqual("unmeasured", report["verdict"])
        self.assertIs(report["all_hold"], False)
        self.assertIs(False, report["control"]["accepted"])
        self.assertTrue(
            report["control"]["why"],
            "an unmeasured verdict must say why the control is load-bearing")

    def test_the_prefix_tree_called_a_dead_extractor_sound(self):
        """The second route to a false pass: ``refused=True`` reads as a pass.

        A refusal is the right answer for an adversary that is SUPPOSED to be
        refused, so no per-arm rule distinguishes "the instrument correctly
        refused this cheat" from "the instrument refuses everything".
        """
        pre = self.pre

        def refuse(*args, **kwargs):
            raise pre.ThreeTranscriptError("instrument broken")

        real = pre.extract_from_three_transcripts
        pre.extract_from_three_transcripts = refuse
        try:
            report = pre.special_soundness_report()
        finally:
            pre.extract_from_three_transcripts = real

        refused = [a["name"] for a in report["adversaries"] if a["refused"]]
        self.assertEqual(
            len(report["adversaries"]), len(refused),
            "the stub did not take: some adversary still ran the extractor")
        self.assertIs(report["all_hold"], True)

    def test_the_fixed_tree_calls_the_same_dead_extractor_unmeasured(self):
        def refuse(*args, **kwargs):
            raise fixed.ThreeTranscriptError("instrument broken")

        real = fixed.extract_from_three_transcripts
        fixed.extract_from_three_transcripts = refuse
        try:
            report = fixed.special_soundness_report()
        finally:
            fixed.extract_from_three_transcripts = real

        self.assertEqual("unmeasured", report["verdict"])
        self.assertIs(report["control"]["extracted"], False)

    def test_the_prefix_tree_called_an_empty_suite_sound(self):
        """``all()`` of nothing is True, and the status line still said 5."""
        pre = self.pre
        real = pre.adversary_suite
        pre.adversary_suite = lambda: ()
        try:
            report = pre.special_soundness_report()
        finally:
            pre.adversary_suite = real

        self.assertEqual([], report["adversaries"])
        self.assertIs(report["all_hold"], True)
        self.assertIn("against 5 adversaries", report["status"])


class VerdictTests(unittest.TestCase):
    """The fixed tree's own reading, so nothing here can only ever say no."""

    def test_the_healthy_suite_still_reports_a_pass(self):
        report = fixed.special_soundness_report()
        self.assertEqual("sound", report["verdict"])
        self.assertIs(report["all_hold"], True)
        self.assertEqual([], report["counterexamples"])
        self.assertEqual([], report["missing_adversaries"])
        self.assertIs(True, report["control"]["accepted"])
        self.assertIs(True, report["control"]["extracted"])

    def test_the_required_adversaries_are_named_not_counted(self):
        """A name set, not a length. Dropping the Step-3 arm must be visible."""
        report = fixed.special_soundness_report()
        present = [a["name"] for a in report["adversaries"]]
        self.assertEqual(
            sorted(fixed.REQUIRED_ADVERSARIES), sorted(present),
            "the suite no longer contains exactly the named adversaries")

        real = fixed.adversary_suite
        fixed.adversary_suite = lambda: tuple(
            o for o in real() if not o.name.startswith("non-bit"))
        try:
            report = fixed.special_soundness_report()
        finally:
            fixed.adversary_suite = real
        self.assertEqual(
            ["non-bit witness b=2 (affine, hand-built)"],
            report["missing_adversaries"],
            "a suite four-fifths of which is present still passed: the guard "
            "is counting outcomes rather than comparing names")
        self.assertEqual("unmeasured", report["verdict"])

    def test_an_empty_suite_is_unmeasured(self):
        real = fixed.adversary_suite
        fixed.adversary_suite = lambda: ()
        try:
            report = fixed.special_soundness_report()
        finally:
            fixed.adversary_suite = real
        self.assertEqual("unmeasured", report["verdict"])
        self.assertIs(report["all_hold"], False)
        self.assertEqual(
            sorted(fixed.REQUIRED_ADVERSARIES),
            sorted(report["missing_adversaries"]))

    def test_a_real_counterexample_is_not_reported_as_unmeasured(self):
        """The three states must stay distinct: a finding is not a void.

        Stubbing the honest arm to a rejected triple makes the report
        ``unmeasured`` (its control failed) -- so this arm instead keeps the
        control healthy and flips one adversary's verdict, which must surface as
        ``counterexample`` and not be swallowed by the control check.
        """
        real = fixed.adversary_suite

        def one_counterexample():
            out = list(real())
            victim = out[1]
            # Force one arm to be a counterexample: accepted, no witness, no
            # collision. The control arm (index 0) is left honest, so this can
            # only reach the counterexample state.
            out[1] = fixed.AdversaryOutcome(
                victim.name, True, True, False, False, False, "stubbed")
            return tuple(out)

        fixed.adversary_suite = one_counterexample
        try:
            report = fixed.special_soundness_report()
        finally:
            fixed.adversary_suite = real
        self.assertEqual("counterexample", report["verdict"])
        self.assertEqual(1, len(report["counterexamples"]))
        self.assertIs(report["all_hold"], False)

    def test_the_status_says_the_verdict_is_not_a_boolean(self):
        status = fixed.special_soundness_report()["status"]
        self.assertIn("not a boolean", status)
        self.assertIn("unmeasured", status)


if __name__ == "__main__":
    unittest.main()
