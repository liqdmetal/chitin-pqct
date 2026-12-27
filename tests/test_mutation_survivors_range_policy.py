"""THE MUTANTS NOBODY KILLED: two real holes, one provable invariant.

WHERE THIS CAME FROM
--------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as an open item
and this tree had no harness at all. `tools/mutate_range_policy.py` is that
harness, and this file is what running it produced.

MEASURED 2026-12-08 on `pqct/range_policy.py`, 10 mutants, two different slices:

    narrow slice (4 files,  37 tests, 2 s):   5 killed, 5 survived, score 0.500
    wider slice  (10 files, 131 tests, 8 s):  7 killed, 3 survived, score 0.700

The gap between those two numbers is itself the first finding: **two mutants are
killed only by tests outside the module's own test file.** `coverage_strict` and
`witness_always_nonzero` survive `tests/test_range_policy.py` and its three
siblings, and are caught by `test_bound3_coverage_is_reported.py`. So the file
named after a module is not the file that defends it, and a campaign scoped to
"the obvious" tests would have reported a coverage hole that does not exist.

THE THREE SURVIVORS ON THE WIDER SLICE, each classified rather than assumed:

  A. `modulus_two_allowed`   q<=2 -> q<=0    REAL HOLE, closed below.
     `modulus_covers_amounts` refuses a modulus of 2 or less, and NOTHING in
     this tree ever passes a modulus that small -- verified by extracting every
     `modulus_covers_amounts(...)` call site from `tests/`: the smallest q any
     test uses is 12,289. The guard was unreachable by the suite, so weakening
     it from `q <= 2` to `q <= 0` changed no test outcome.

  B. `collision_flag_constant`  `not covers` -> `False`   REAL HOLE, closed below.
     `describe()` records `collision_exists` specifically so that a record cannot
     claim coverage failed while offering no witness -- the comment above the
     field says so. But `grep -rn collision_exists tests/` returned NOTHING: the
     field was written and never read. A field that exists to prevent a
     contradiction, asserted by no test, is the contradiction waiting.

  C. `witness_equal_guard`   `if small == large:` -> `if False:`   NOT A HOLE.
     Provably unreachable: `small in {0, 1}` and `large = small + q` with
     `q > 2` (enforced by `modulus_covers_amounts`), so `small == large` requires
     `q == 0`. Swept `k` in 1..16 and `q` in 3..3999 -- 63,952 profiles -- and
     the predicate held 0 times. The guard is a defensive invariant, already
     marked `# pragma: no cover`, and the correct treatment is to RECORD it as
     unreachable rather than to write a test that cannot reach it. A survivor
     that a sweep proves unreachable is evidence the campaign understands the
     difference between "untested" and "untestable".

WHAT THIS FILE ASSERTS, AND THE CONTROL FOR EACH
------------------------------------------------
1. `modulus_covers_amounts` refuses q in {0, 1, 2} for every width, naming the
   bound. The control applies mutant A to the real source and requires the arm
   to FAIL on it -- a guard nobody can break is a guard nobody has checked.
2. `describe()['collision_exists']` agrees with `collision_witness is not None`
   in BOTH directions, so the record cannot contradict itself. The control
   applies mutant B and requires the arm to fail.
3. Surviving mutant C is recorded as unreachable WITH the sweep that proves it,
   so a future reader does not "fix" an invariant by writing an unreachable test.

    python -m pytest tests/test_mutation_survivors_range_policy.py -q
"""
from __future__ import annotations

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pqct import range_policy  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "pqct" / "range_policy.py").read_text(encoding="utf-8")


def mutate(old: str, new: str) -> str:
    """Apply one of the campaign's mutants to the real source, in memory."""
    assert SOURCE.count(old) == 1, "mutant anchor is absent or ambiguous: %r" % old
    return SOURCE.replace(old, new, 1)


def load(source: str, name: str):
    """Import a mutated copy of range_policy without touching the working tree."""
    import types

    module = types.ModuleType(name)
    module.__file__ = str(ROOT / "pqct" / "range_policy.py")
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(source, str(ROOT / "pqct" / "range_policy.py"), "exec"),
         module.__dict__)
    return module


# ------------------------------------------------------- A. the small-modulus guard


def test_a_modulus_of_two_or_less_is_refused():
    """q in {0,1,2} has no distinct amounts, so it must be refused by name."""
    for q in (0, 1, 2):
        for width in (1, 8, 64):
            with pytest.raises(range_policy.RangePolicyError) as err:
                range_policy.modulus_covers_amounts(width, q)
            assert "greater than two" in str(err.value), (
                "the refusal must name the bound it enforces, not merely refuse: "
                "%r" % str(err.value))


def test_the_smallest_permitted_modulus_is_three():
    """The boundary is exact: 3 is ANSWERED, 2 is refused.

    Corrected fixture: 2^1 == 2 <= 3, so coverage genuinely HOLDS at width 1.
    My first draft asserted False here and the arm failed -- the fixture was
    wrong, not the code, and the point of the arm is the BOUNDARY (3 answered,
    2 refused), not a particular truth value at width 1.
    """
    assert range_policy.modulus_covers_amounts(1, 3) is True    # 2 <= 3
    assert range_policy.modulus_covers_amounts(2, 3) is False   # 4 > 3
    with pytest.raises(range_policy.RangePolicyError):
        range_policy.modulus_covers_amounts(1, 2)


def test_control_the_small_modulus_arm_fails_on_the_surviving_mutant():
    """Mutant A weakened the guard and NO test noticed. This arm must notice.

    A guard whose only defence is that nobody weakened it has not been checked.
    """
    weakened = load(
        mutate("q <= 2", "q <= 0"),
        "pqct.range_policy_mutA",
    )
    failures = []
    for q in (1, 2):
        try:
            weakened.modulus_covers_amounts(8, q)
        except weakened.RangePolicyError:
            continue                      # would mean the arm does not catch it
        failures.append(q)
    assert failures, (
        "the mutated copy refused every small modulus, so this control does not "
        "reproduce the surviving mutant and the arm above proves nothing")
    # ...and the real module must refuse what the mutant accepted.
    for q in failures:
        with pytest.raises(range_policy.RangePolicyError):
            range_policy.modulus_covers_amounts(8, q)


# ------------------------------------------------- B. the self-contradiction field


def test_collision_exists_agrees_with_the_witness_both_ways():
    """`collision_exists` exists to stop a record contradicting itself.

    So the two facts are checked to AGREE in both directions rather than each
    being asserted alone: a record claiming a collision with no witness, and one
    denying a collision while offering a witness, are the two ways a reader gets
    misled.
    """
    profiles = ((13, 12289), (14, 12289), (64, 12289), (49, 2 ** 49 - 1),
                (8, 257), (11, 2047))
    for width, q in profiles:
        described = range_policy.describe(width, q)
        has_witness = described["collision_witness"] is not None
        claims = described["collision_exists"]
        covers = described["modulus_covers_amounts"]
        assert claims == has_witness, (
            "describe(%d, %d) claims collision_exists=%r while the witness is %r"
            % (width, q, claims, described["collision_witness"]))
        assert claims is (not covers), (
            "describe(%d, %d) contradicts modulus_covers_amounts=%r with "
            "collision_exists=%r" % (width, q, covers, claims))


def test_control_the_collision_flag_arm_fails_on_the_surviving_mutant():
    """Mutant B hard-coded `collision_exists': False` and NO test read the field."""
    mutated = load(
        mutate("'collision_exists': not covers", "'collision_exists': False"),
        "pqct.range_policy_mutB",
    )
    # A profile where coverage FAILS, so the true value is True and the mutant
    # says False.
    described = mutated.describe(14, 12289)
    assert described["collision_witness"] is not None, (
        "the fixture no longer collides, so this control cannot show the mutant")
    assert described["collision_exists"] is False, (
        "the mutated copy did not hard-code the flag, so the arm above is not "
        "being controlled")
    # And the real module must say True here.
    assert range_policy.describe(14, 12289)["collision_exists"] is True


# ------------------------------------------- C. the survivor that is NOT a hole


def test_the_witness_distinctness_guard_is_provably_unreachable():
    """Swept, not assumed: `small == large` requires q == 0, and q > 2.

    Recorded so a future reader does not "fix" an unreachable mutation survivor
    by writing a test that cannot reach it. This is the difference between an
    untested branch and an untestable one, and a campaign that cannot tell them
    apart reports a hole where there is an invariant.
    """
    reached = []
    for width in range(1, 17):
        for q in range(3, 4000):
            try:
                witness = range_policy.collision_witness(width, q)
            except range_policy.RangePolicyError:
                continue
            if witness is not None and witness[0] == witness[1]:
                reached.append((width, q))
    assert not reached, (
        "the witness distinctness guard IS reachable after all, at %r -- the "
        "campaign's survivor C should then be promoted to a real hole and this "
        "record corrected rather than kept" % (reached[:5],))


def test_control_the_sweep_still_exercises_the_function_it_clears():
    """Counter-control: the sweep must reach real witnesses, not skip everything.

    Without this, a sweep that raised on every profile would prove nothing and
    would "clear" a guard by never running it.
    """
    witnesses = 0
    for width in range(1, 17):
        for q in (100, 257, 2047, 12289):
            witness = range_policy.collision_witness(width, q)
            if witness is not None:
                witnesses += 1
                small, large = witness
                assert small != large
                # The witness must be a REAL collision: distinct as integers,
                # equal mod q, both in range.
                assert (large - small) % q == 0
    assert witnesses > 20, (
        "the sweep only reached %d witnesses, so it is not exercising the "
        "function it claims to clear" % witnesses)


# ------------------------- C, revisited 2026-12-26: reachable through an int subclass


class _AdditionAbsorbingModulus(int):
    """An `int` whose reflected addition hands back the other operand.

    `modulus_covers_amounts` admits any `int` that is not a `bool` (line 82 of
    `pqct/range_policy.py`), so a subclass passes the type check. Because it is a
    subclass of `int` and overrides `__radd__`, Python calls the reflected method
    FIRST for `1 + q` and `small + q`, so both come back as `small` itself. The
    integer value (5) still drives the coverage comparison normally.
    """

    def __radd__(self, other):
        return int(other)


def test_witness_distinctness_guard_refuses_an_addition_absorbing_modulus():
    """Pins `witness_equal_guard` behaviourally.

    The plain-int sweep above stays true: for a built-in `int`, `small == large`
    needs q == 0. But the type check accepts int subclasses, and for one whose
    reflected addition returns the left operand, `large == small == 1`, both
    pass `amount_fits`, and only the distinctness guard stops a non-collision
    (1, 1) being offered as a collision witness. With the guard removed
    (`if small == large:` -> `if False:`) the call returns (1, 1) instead of
    raising, which this arm detects. Shown to fail with the mutant served at
    import on 2026-12-26.
    """
    q = _AdditionAbsorbingModulus(5)
    assert range_policy.modulus_covers_amounts(8, q) is False   # 256 > 5
    with pytest.raises(range_policy.RangePolicyError) as err:
        range_policy.collision_witness(8, q)
    assert str(err.value) == "modulus 5 cannot produce a distinct witness"
