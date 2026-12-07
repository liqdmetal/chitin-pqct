"""THE TWO PARAMETERS MUTANTS THAT SURVIVED, pinned by value.

WHERE THIS CAME FROM
--------------------
`docs/ROADMAP.md` P4 records campaign ten (`tools/mutate_parameters.py`,
`pqct/parameters.py`) as MEASURED: 12 mutants applied, 5 killed, 7 survived,
score 0.417, control green (351 passed, 30 subtests in 99.27 s). This file
closes the two survivors whose absence is a hole in the TEST surface rather than
a redundant guard. The other five are shape guards whose callers reject the input
earlier and stay recorded as UNTESTED -- testing them means testing the boundary,
not calling them holes.

SURVIVOR 1 -- `challenge_count_drops_the_modulus_factor`
--------------------------------------------------------
    mutant:  return comb(self.d, self.w)          # (2p)^w removed
    real:    return comb(self.d, self.w) * (2 * self.p) ** self.w

MEASURED 2026-12-09 on `GaoPaperProfile()` (d=64, w=56, p=8):

    real    challenge_count_lower_bound = 257 bits
    mutant  comb(64, 56)                =  33 bits
    bits lost silently                  = 224

The ONLY assertion on this figure in the whole tree is
`tests/test_parameters.py:12`:

    self.assertGreater(profile.challenge_count_lower_bound, 0)

and 4,426,165,368 > 0. So the published security figure can lose 224 bits with
the build green. This is the module whose docstring says it "records the source
values and refuses to pretend that a scalar/toy harness inherits that security",
and its single most load-bearing number was asserted only against zero.

SURVIVOR 2 -- `toy_challenge_bound_may_reach_the_modulus`
----------------------------------------------------------
    mutant:  if not 1 <= self.challenge_bound <= self.q:
    real:    if not 1 <= self.challenge_bound <  self.q:

MEASURED 2026-12-09: `ToyProfile(challenge_bound=ToyProfile().q)` is REFUSED at
HEAD ("toy challenge bound must fit the modulus") and ACCEPTED under the mutant,
because a challenge equal to q is congruent to zero, so every
challenge-dependent term vanishes and verification still passes. Correct in the
code; asserted by NOTHING. `grep -rn challenge_bound tests/` returns no arm that
constructs a ToyProfile with a bound at or near q, so the guard is defended only
by nobody having weakened it.

WHY ASSERT THE FORMULA AND NOT THE BIT LENGTH
---------------------------------------------
A bit-length assertion (`== 257`) would pin this one profile and go stale if the
paper profile is ever retuned; it also cannot say WHICH term went missing. The
arm below asserts the exact expression the docstring names --
d-choose-w TIMES (2p)^w -- so a dropped factor fails by name, and it asserts the
dropped value is NOT equal to the real one, which is the difference that matters
rather than a magic number.

WHAT THIS FILE ASSERTS, AND THE CONTROL FOR EACH
------------------------------------------------
1. The bound equals `comb(d, w) * (2p)**w` exactly, for the paper profile AND
   for two other parameter shapes, so it is a formula rather than a constant.
   Control: the mutant is applied to the real source in memory and this arm must
   FAIL on it.
2. The mutant's value is measurably smaller and still positive -- the exact
   reason `assertGreater(..., 0)` let it through. Stated as a difference, so a
   future reader sees why the old arm was vacuous.
3. `ToyProfile` refuses `challenge_bound == q`, `== q+1`, and accepts `q-1`
   (the boundary is exact, not merely strict). Control: the `<=` mutant applied
   in memory must be ACCEPTED for `q`, so the arm fails on it.

    python -m pytest tests/test_mutation_survivors_parameters.py -q
"""
from __future__ import annotations

import pathlib
import sys
from math import comb

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pqct import parameters  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "pqct" / "parameters.py").read_text(encoding="utf-8")

# The two mutant anchors, exactly as `tools/mutate_parameters.py` states them.
BOUND_ANCHOR = "return comb(self.d, self.w) * (2 * self.p) ** self.w"
BOUND_MUTANT = "return comb(self.d, self.w)"
BOUND_TOY_ANCHOR = "if not 1 <= self.challenge_bound < self.q:"
BOUND_TOY_MUTANT = "if not 1 <= self.challenge_bound <= self.q:"


def mutate(old: str, new: str) -> str:
    """Apply one campaign mutant to the real source, in memory.

    The anchors are asserted unique: an anchor that matched twice would mutate an
    unintended site, and a mutant that did not apply at all would make every
    control below silently vacuous.
    """
    assert SOURCE.count(old) == 1, "mutant anchor is absent or ambiguous: %r" % old
    return SOURCE.replace(old, new, 1)


def load(source: str, name: str):
    """Import a mutated copy of `parameters` without touching the working tree."""
    import types

    module = types.ModuleType(name)
    module.__file__ = str(ROOT / "pqct" / "parameters.py")
    module.__package__ = "pqct"
    sys.modules[name] = module
    try:
        exec(compile(source, str(ROOT / "pqct" / "parameters.py"), "exec"),
             module.__dict__)
    finally:
        sys.modules.pop(name, None)
    return module


# ------------------------------------------- 1. the published lower bound


@pytest.mark.parametrize("d,w,p", [(64, 56, 8), (32, 28, 4), (8, 2, 2)])
def test_the_lower_bound_is_the_full_expression_the_docstring_names(d, w, p):
    """d-choose-w TIMES (2p)^w, on three shapes so it is a formula."""
    profile = parameters.GaoPaperProfile(d=d, w=w, p=p)
    expected = comb(d, w) * (2 * p) ** w
    assert profile.challenge_count_lower_bound == expected, (
        "the lower bound is not d-choose-w * (2p)^w; the docstring names that "
        "expression and the paper profile rests on it")
    # The dropped-factor value, so the difference is visible and not a magic bit
    # count: this is exactly what the surviving mutant returns.
    assert profile.challenge_count_lower_bound != comb(d, w)


def test_control_the_bound_arm_fails_on_the_surviving_mutant():
    """The mutant nobody killed. This arm must kill it.

    A figure whose only defence is `assertGreater(..., 0)` has not been checked:
    4,426,165,368 > 0 is true, and it is 224 bits short of the real bound.
    """
    mutated = load(mutate(BOUND_ANCHOR, BOUND_MUTANT), "pqct.parameters_mut_bound")
    profile = mutated.GaoPaperProfile()
    with pytest.raises(AssertionError):
        assert profile.challenge_count_lower_bound == (
            comb(profile.d, profile.w) * (2 * profile.p) ** profile.w)
    # And the reason the old arm was vacuous, stated as a measurement.
    assert profile.challenge_count_lower_bound == comb(profile.d, profile.w)
    assert profile.challenge_count_lower_bound > 0, (
        "the old assertion `assertGreater(bound, 0)` PASSES on the mutant -- "
        "that is why this survivor went unnoticed")


def test_the_two_values_differ_by_the_modulus_factor_only():
    """The difference is (2p)^w, named -- not merely 'a smaller number'."""
    real = parameters.GaoPaperProfile()
    mutated = load(mutate(BOUND_ANCHOR, BOUND_MUTANT), "pqct.parameters_mut_factor")
    mutant_profile = mutated.GaoPaperProfile()
    assert real.challenge_count_lower_bound == (
        mutant_profile.challenge_count_lower_bound * (2 * real.p) ** real.w)
    # 224 bits, MEASURED 2026-12-09: 257 vs 33. Asserted as the gap it is.
    assert (real.challenge_count_lower_bound.bit_length()
            - mutant_profile.challenge_count_lower_bound.bit_length()) == 224


# ------------------------------- 2. a challenge equal to q is congruent to zero


def test_a_toy_challenge_bound_at_or_above_the_modulus_is_refused():
    """q and q+1 are congruent to 0 and 1, so the bound must stay strictly under q."""
    q = parameters.ToyProfile().q
    for bound in (q, q + 1, q * 2):
        with pytest.raises(parameters.ParameterError) as err:
            parameters.ToyProfile(challenge_bound=bound).validate()
        assert "must fit the modulus" in str(err.value), (
            "the refusal must name the bound it enforces, not merely refuse "
            "%r" % str(err.value))


def test_the_boundary_is_exact_under_the_modulus():
    """q-1 is ACCEPTED and q is REFUSED: a boundary arm, not a truth value."""
    q = parameters.ToyProfile().q
    parameters.ToyProfile(challenge_bound=q - 1).validate()   # accepted
    with pytest.raises(parameters.ParameterError):
        parameters.ToyProfile(challenge_bound=q).validate()  # refused


def test_control_the_toy_bound_arm_fails_on_the_surviving_mutant():
    """With `<` widened to `<=` a challenge equal to the modulus is accepted.

    A challenge equal to q is congruent to zero, so every challenge-dependent
    term vanishes and verification still passes -- the mutant is invisible to
    every equality assertion in this tree, because no arm ever constructed a
    profile at that boundary.
    """
    mutated = load(mutate(BOUND_TOY_ANCHOR, BOUND_TOY_MUTANT),
                   "pqct.parameters_mut_toy")
    q = mutated.ToyProfile().q
    # Under the mutant the boundary arm's `pytest.raises` does NOT fire — which is
    # exactly how a control fails by value rather than by absence. Asserted
    # directly rather than by nesting `pytest.raises`, because a nested
    # `pytest.raises` that does not fire raises `Failed`, which derives from
    # `BaseException` and is not an `AssertionError`: the first draft of this arm
    # wrapped one raises inside another and reported its own fixture shape as a
    # failure.
    mutated.ToyProfile(challenge_bound=q).validate()       # the mutant ACCEPTS q
    # And ONLY q: `<=` admits exactly one extra value, which is the whole hole.
    # My first draft asserted the mutant also accepted q+1 and this arm failed --
    # the fixture was wrong, not the code. Worth keeping because it pins the
    # mutant's exact reach: a congruence-only argument would predict q+1 is just
    # as harmless, and the guard as written still refuses it.
    assert q + 1 > q
    with pytest.raises(mutated.ParameterError):
        mutated.ToyProfile(challenge_bound=q + 1).validate()
    # The real module refuses both, so the two revisions differ by value on the
    # same profile rather than the arm merely agreeing with itself.
    with pytest.raises(parameters.ParameterError):
        parameters.ToyProfile(challenge_bound=q).validate()
    with pytest.raises(parameters.ParameterError):
        parameters.ToyProfile(challenge_bound=q + 1).validate()
