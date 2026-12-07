"""Three campaign-13 survivors: two vacuous pins and one real hole.

MEASURED 2026-12-11 at `81bb3d5`, by re-running `tools/mutate_protocol1_sampling.py`
6-wide through the harness's own `_run_slice`:

    control GREEN (246 passed, 105 subtests in 51.83 s)
    26 mutants applied, 23 killed, 3 survived, 1 ERROR, score 0.885

The roadmap quotes 0.269 and says that number is stale, which it now is. But the
re-run also contradicted a sentence in that same paragraph: it claimed "all
nineteen of the original survivors now have a pin". Three survived anyway, with
all three pin files inside the 22-file slice. So the pins were in the run and did
not bite, and that needed measuring rather than explaining.

WHAT THE MEASUREMENT FOUND — applying each mutant to a scratch copy and running
the pin file that claims it:

    rejection_bound_compares_the_wrong_side
        pin file: tests/test_mutation_survivors_protocol1_algebra.py
        over the mutant: 11 passed, rc 0        <- VACUOUS
    ringwise_accepts_a_partial_block
        pin file: tests/test_mutation_survivors_protocol1_algebra.py
        over the mutant: 11 passed, rc 0        <- VACUOUS, then REDUNDANT
    tail_accepts_a_zero_multiplier
        pin file: NONE claims it                <- UNPINNED

(1) `rejection_bound_compares_the_wrong_side` — THE PIN NEVER REACHED THE
    COMPARISON. The mutant flips `response_norm > policy.response_bound` to `>=`.
    The pin built its policy as `RejectionPolicy(phi=Decimal(2), T=Decimal(100))`
    and measured the tie against `T`; `response_bound` defaults to `None`, so the
    mutated line is short-circuited by `is not None` on every call the pin makes.
    Measured with a policy that DOES set it:

        RejectionPolicy(phi=2, T=100, response_bound=100)
        response=[100] shift=[99]   shipped  -0.4999875   mutant  -Infinity
        response=[101] shift=[99]   both     -Infinity
        response=[ 99] shift=[99]   both     -0.4975125

    One row separates the trees, and only when the bound is set.

(2) `ringwise_accepts_a_partial_block` — THE PIN MEASURED A STAND-IN, and the
    mutant turns out to be REDUNDANT. The old arm asserted the shipped refusal
    (true) and then compared the mutant against a HAND-WRITTEN
    `_mutant_ringwise_partial_block` plus a hand-written
    `_mutant_negacyclic_wrap`. So it proved its own helper drops the modulo test,
    which was never in doubt, and never asked the shipped dependency what happens.
    Measured with the real mutant applied to the real module:

        P._ringwise_mul((1,2,3,4), (1,2,3), 4)
        -> SamplingError: negacyclic operands must have equal nonzero length

    `_negacyclic_mul` refuses the short final block on its own, so removing the
    `% n` test changes nothing observable. This is the `protocol5`
    `nonce_upper_bound_inclusive` class: a guard redundant with a dependency,
    which must NOT be "fixed" by writing a test that cannot reach it.

(3) `tail_accepts_a_zero_multiplier` — A REAL HOLE, AND THE ONLY ONE. Nothing
    pinned it. The mutant drops `multiplier <= 0` from

        if multiplier <= 0 or minimum < 0:  ->  if minimum < 0:

    so a zero multiplier is accepted and `scaled` becomes zero for every sigma,
    making the floor decide the tail alone. Measured:

        tail_for_sigma(Decimal(1),     multiplier=0, minimum=8)  shipped RAISES
                                                                 mutant  8
        tail_for_sigma(Decimal("0.1"), multiplier=0, minimum=8)  shipped RAISES
                                                                 mutant  8

    Eight is the floor, not a computed tail, so the "support scaled to the
    distribution's OWN sigma" the function's docstring promises is silently
    replaced by a constant. Reachability stated rather than implied: no caller in
    this tree passes `multiplier=` (zero hits outside the definition), so this is
    an argument-boundary guard, which is a reason to test it AT the boundary and
    not a licence to call the shipped path broken.

WHY THE VACUOUS ARMS MATTER MORE THAN THE MISSING ONE
-----------------------------------------------------
A missing pin is visible: the campaign reports the mutant as SURVIVED. A vacuous
pin is invisible in both directions — the roadmap records the survivor as closed,
and the pin passes whether or not the guard it names still exists. Two of three
here were in that state, and each failed for a DIFFERENT reason (an unreached
branch, and a stand-in that was measured instead of the dependency), which is why
they are pinned separately rather than with one pattern.
"""
from __future__ import annotations

import sys
import types
import unittest
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pqct import protocol1_sampling as P                              # noqa: E402

SOURCE = (Path(__file__).resolve().parents[1]
          / "pqct" / "protocol1_sampling.py").read_text(encoding="utf-8")

#: The campaign's own replacement pairs, copied from
#: tools/mutate_protocol1_sampling.py so a drifted campaign fails here loudly.
BOUND_OLD = ("if policy.response_bound is not None "
             "and response_norm > policy.response_bound:")
BOUND_NEW = ("if policy.response_bound is not None "
             "and response_norm >= policy.response_bound:")
RINGWISE_OLD = "if len(challenge) != n or len(flat_values) % n:"
RINGWISE_NEW = "if len(challenge) != n:"
TAIL_OLD = "if multiplier <= 0 or minimum < 0:"
TAIL_NEW = "if minimum < 0:"


def _mutant(name, old, new):
    """Apply the campaign's replacement to the REAL source, in memory.

    Executed inside the `pqct` package so the mutant's relative imports resolve
    to the same objects the shipped module uses -- the distinction between a pin
    that measures a mutant and one that measures an ImportError.
    """
    assert SOURCE.count(old) == 1, (
        "%s: the replacement target occurs %d times, not once -- the campaign's "
        "premise has moved and this arm measures nothing"
        % (name, SOURCE.count(old)))
    module = types.ModuleType("pqct.mutant_" + name)
    module.__file__ = "<mutant %s>" % name
    module.__package__ = "pqct"
    sys.modules[module.__name__] = module
    exec(compile(SOURCE.replace(old, new), module.__file__, "exec"),
         module.__dict__)
    return module


def _outcome(call):
    """(value, None) or (None, exception) -- never a bare pass."""
    try:
        return call(), None
    except BaseException as exc:                       # noqa: BLE001
        return None, exc


def _bounded_policy():
    """A policy that ACTUALLY SETS response_bound, and one that does not."""
    return (P.RejectionPolicy(phi=Decimal(2), T=Decimal(100),
                              response_bound=Decimal(100)),
            P.RejectionPolicy(phi=Decimal(2), T=Decimal(100)))


# --------------------------------------------------------------------------- #
# 1. the bound tie, pinned where the mutated line is actually evaluated
# --------------------------------------------------------------------------- #

class TheResponseBoundTieIsPinnedAtTheBound(unittest.TestCase):
    """`rejection_bound_compares_the_wrong_side`, reached this time."""

    def test_the_control_proves_the_old_arm_never_reached_the_mutation(self):
        """THE CONTROL: without `response_bound` set, both trees agree.

        This is why the old pin passed over its mutant. It is asserted rather
        than described, so the reason stays checkable if `RejectionPolicy`
        gains a default.
        """
        mutant = _mutant("bound_vacuity_control", BOUND_OLD, BOUND_NEW)
        _, unbounded = _bounded_policy()
        self.assertIsNone(unbounded.response_bound,
                          "the vacuity control needs response_bound UNSET; the "
                          "default has changed and this control measures nothing")
        for response, shift in (([100], [99]), ([101], [99]), ([99], [99])):
            shipped, shipped_exc = _outcome(
                lambda: P.rejection_log_probability(
                    list(response), list(shift), unbounded))
            mutated, mutated_exc = _outcome(
                lambda: mutant.rejection_log_probability(
                    list(response), list(shift), unbounded))
            self.assertEqual(
                (shipped, type(shipped_exc).__name__ if shipped_exc else None),
                (mutated, type(mutated_exc).__name__ if mutated_exc else None),
                "with response_bound unset a response of %r must be "
                "INDISTINGUISHABLE between the trees -- if this row separates "
                "them the old pin was not vacuous and this file's premise is "
                "wrong" % (response,))

    def test_the_bound_is_exclusive_and_the_mutant_rejects_the_boundary(self):
        """The guard's whole job: a response AT the bound is inside the support."""
        mutant = _mutant("bound_tie", BOUND_OLD, BOUND_NEW)
        bounded, _ = _bounded_policy()

        shipped = P.rejection_log_probability([100], [99], bounded)
        self.assertFalse(shipped.is_infinite(),
                         "norm == response_bound must be INSIDE: the bound is "
                         "exclusive, got %r" % (shipped,))
        mutated = mutant.rejection_log_probability([100], [99], bounded)
        self.assertTrue(mutated.is_infinite(),
                        "the mutant compares >= and must reject the boundary "
                        "value, got %r" % (mutated,))

    def test_just_inside_the_bound_still_agrees(self):
        """The mutant must differ at ONE shell, not everywhere."""
        mutant = _mutant("bound_inside", BOUND_OLD, BOUND_NEW)
        bounded, _ = _bounded_policy()
        shipped = P.rejection_log_probability([99], [99], bounded)
        mutated = mutant.rejection_log_probability([99], [99], bounded)
        self.assertFalse(shipped.is_infinite())
        self.assertEqual(shipped, mutated,
                         "a response strictly inside the bound must not "
                         "separate the trees")

    def test_beyond_the_bound_both_reject(self):
        """Above the bound the two agree, so the arm above is not measuring noise."""
        mutant = _mutant("bound_beyond", BOUND_OLD, BOUND_NEW)
        bounded, _ = _bounded_policy()
        self.assertTrue(
            P.rejection_log_probability([101], [99], bounded).is_infinite())
        self.assertTrue(
            mutant.rejection_log_probability([101], [99], bounded).is_infinite())


# --------------------------------------------------------------------------- #
# 2. the partial block: redundant with the dependency, measured not assumed
# --------------------------------------------------------------------------- #

class APartialBlockIsCaughtByTheDependency(unittest.TestCase):
    """`ringwise_accepts_a_partial_block` is redundant, and here is the proof.

    The old arm compared the mutant against a hand-written stand-in, so it could
    never observe what the SHIPPED dependency does with the same input. This pins
    the property that makes the mutant unreachable instead.
    """

    def test_the_shipped_function_refuses_a_partial_block(self):
        value, exc = _outcome(lambda: P._ringwise_mul((1, 2, 3, 4), (1, 2, 3), 4))
        self.assertIsNone(value, "the shipped code RETURNED %r" % (value,))
        self.assertIsInstance(exc, P.SamplingError)
        self.assertIn("dimensions differ", str(exc))

    def test_the_dependency_alone_still_refuses_it_under_the_mutant(self):
        """THE LOAD-BEARING ARM: the mutant cannot change the outcome.

        With `% n` deleted the call still raises -- from `_negacyclic_mul`, one
        frame down -- so this mutant is a guard redundant with a dependency
        rather than a hole, exactly like `protocol5`'s `nonce_upper_bound_inclusive`.
        """
        mutant = _mutant("ringwise_partial", RINGWISE_OLD, RINGWISE_NEW)
        value, exc = _outcome(
            lambda: mutant._ringwise_mul((1, 2, 3, 4), (1, 2, 3), 4))
        self.assertIsNone(value, "the mutant RETURNED %r, so deleting the modulo "
                                 "test IS observable and this mutant is a hole "
                                 "rather than redundant" % (value,))
        self.assertIsInstance(exc, mutant.SamplingError)
        self.assertIn(
            "negacyclic operands", str(exc),
            "the mutant must fail in the DEPENDENCY, not by re-raising the "
            "modulo message it no longer carries")

    def test_the_dependency_is_what_names_the_refusal(self):
        """Pin the specific guard doing the work, so a dependency change is loud."""
        value, exc = _outcome(lambda: P._negacyclic_mul((1, 2, 3, 4), (1, 2, 3)))
        self.assertIsNone(value)
        self.assertIn("equal nonzero length", str(exc))

    def test_a_whole_number_of_blocks_is_still_accepted(self):
        """The refusal must be about the partial block, not about the function."""
        result = P._ringwise_mul((1, 2, 3, 4), (1, 2, 3, 4, 5, 6, 7, 8), 4)
        self.assertEqual(len(result), 8,
                         "two whole blocks must produce two rings")


# --------------------------------------------------------------------------- #
# 3. the zero multiplier: the one real hole, pinned at the boundary
# --------------------------------------------------------------------------- #

class AZeroMultiplierIsRefused(unittest.TestCase):
    """`tail_accepts_a_zero_multiplier` -- nothing pinned this before."""

    def test_the_shipped_code_refuses_a_zero_multiplier(self):
        for sigma in (Decimal(1), Decimal("0.1"), Decimal(10)):
            value, exc = _outcome(
                lambda s=sigma: P.tail_for_sigma(s, multiplier=0, minimum=8))
            self.assertIsNone(value, "sigma=%s RETURNED %r" % (sigma, value))
            self.assertIsInstance(exc, P.SamplingError)
            self.assertIn("multiplier must be positive", str(exc))

    def test_a_negative_multiplier_is_refused_the_same_way(self):
        """The same guard covers both; a zero-only arm would leave the rest open."""
        value, exc = _outcome(
            lambda: P.tail_for_sigma(Decimal(1), multiplier=-3, minimum=8))
        self.assertIsNone(value)
        self.assertIn("multiplier must be positive", str(exc))

    def test_the_mutant_silently_returns_the_floor(self):
        """THE ARM THE CAMPAIGN NEEDED: the mutant's answer is the floor, not a tail.

        Measured: 8 for both a sigma of 1 and a sigma of 0.1. A tail that does
        not move with sigma is the fixed-tail footgun the function exists to
        remove, arriving through an argument instead of through the constant.
        """
        mutant = _mutant("tail_zero_multiplier", TAIL_OLD, TAIL_NEW)
        one = mutant.tail_for_sigma(Decimal(1), multiplier=0, minimum=8)
        small = mutant.tail_for_sigma(Decimal("0.1"), multiplier=0, minimum=8)
        self.assertEqual(one, 8, "the mutant returns the floor for sigma=1")
        self.assertEqual(small, 8, "the mutant returns the floor for sigma=0.1")
        self.assertEqual(
            one, small,
            "the mutant's tail does not move with sigma at all -- that is the "
            "defect, and it is why returning the floor is not a harmless clamp")

    def test_a_positive_multiplier_still_scales_with_sigma(self):
        """The guard must not have flattened the function it protects."""
        self.assertEqual(P.tail_for_sigma(Decimal(1), multiplier=13, minimum=8), 13)
        self.assertEqual(
            P.tail_for_sigma(Decimal(10), multiplier=13, minimum=8), 130,
            "a larger sigma must get a larger tail, so the multiplier is doing "
            "its job in the shipped code")

    def test_the_floor_still_applies_below_it(self):
        """The floor survives: a tiny sigma still gets a usable support."""
        self.assertEqual(
            P.tail_for_sigma(Decimal("0.1"), multiplier=13, minimum=8), 8,
            "the floor must still decide a tail below it; only the ZERO "
            "multiplier is refused")


if __name__ == "__main__":
    unittest.main()
