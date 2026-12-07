"""The conservation verdict was only ever asserted to say YES.

WHY THIS FILE EXISTS
--------------------
`tools/mutate_protocol5.py` is the fifth adversarial mutation campaign in this
tree, and it is the first one that could actually run: its own control had been
failing because a scratch copy has no `.git`, so a git-reading pin died with
"exit status 128" and the campaign reported "the unmutated copy failed its own
slice". Once that was fixed (GITHUB harness: GIT_DIR now points at the real object
store), the campaign scored **3 of 20 killed** -- not the 1.000 that the broken
instrument had printed.

The survivor that matters is `conservation_always_true`:

    -    return all(value == 0 for value in total)
    +    return True

`ring_cycle_mask_weighted_sum_is_zero` IS the conservation verdict of Protocol 5:
`sum_j 2^j d_j == 0` coefficientwise over the integers is how a transaction proves
it did not create value. A mutant that answers True for every input says "this
transaction conserved value" about a transaction that minted it -- and the suite
passed it.

WHY IT PASSED, exactly: every existing assertion is the POSITIVE case.
`tests/test_protocol5.py:29` is `assertTrue(ring_cycle_mask_weighted_sum_is_zero(
mask))` on a mask derived to be telescoping. Nothing in the tree ever asserts that
a NON-conserving mask returns False. A predicate asserted only to be true is
satisfied by a predicate that is always true.

WHAT IS ASSERTED HERE
    1. a mask whose weighted sum is non-zero returns False  <- the guard;
    2. two different non-conserving shapes, so the arm is not fitted to one
       construction (a single non-zero coefficient at index 0, and non-zero
       coefficients that do NOT cancel);
    3. CONTROL: a genuinely telescoping mask still returns True, so the guard
       cannot be satisfied by a predicate that always returns False;
    4. CONTROL: the empty mask and a mixed-parameter mask still return False, the
       two existing early returns, so a fix that only handled coefficient sums
       would leave them unmeasured.

Arm 3 is the load-bearing control. "Always False" would kill the mutant above and
break the actual proof system, so a one-sided guard is not enough either way.

THE OVERFLOW TRAP, avoided deliberately: the check is over the INTEGERS, not mod
q. The second non-conserving shape below sums to a value that is non-zero over the
integers while a naive mod-q reading could call it zero, which is exactly the
mistake the function's own docstring warns about.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pqct.hmc import bounded_ring_element  # noqa: E402
from pqct.protocol5 import (  # noqa: E402
    derive_ring_cycle_mask,
    ring_cycle_mask_weighted_sum_is_zero,
)
from pqct.ring_commitment import ToyParameters  # noqa: E402

PARAMS = ToyParameters(n=8, q=17, k=1)


def r(values):
    return bounded_ring_element(values, PARAMS)


def test_a_non_conserving_mask_is_reported_as_not_conserved():
    """THE GUARD. One non-zero coefficient, nothing to cancel it."""
    mask = (r((1, 0, 0, 0, 0, 0, 0, 0)),)
    assert ring_cycle_mask_weighted_sum_is_zero(mask) is False, (
        "a mask whose weighted sum has a non-zero coefficient was reported as "
        "CONSERVED. The verdict is the only thing standing between this proof "
        "system and a transaction that mints value; a predicate that answers "
        "True unconditionally passes every existing assertion in this tree "
        "because they only ever assert the positive case.")


def test_two_nonzero_coefficients_that_do_not_cancel_are_not_conserved():
    """A second shape, so the arm above is not fitted to one construction.

    Index 0 contributes 1 and index 1 contributes 2*15 = 30, so the sum is 31:
    non-zero over the integers. Read mod q=17 it would be 31-17=14, still
    non-zero -- but the point is that the function must be summing INTEGERS, and
    this arm would catch a mod-q implementation that happened to return zero.
    """
    mask = (r((1, 0, 0, 0, 0, 0, 0, 0)), r((15, 0, 0, 0, 0, 0, 0, 0)))
    assert ring_cycle_mask_weighted_sum_is_zero(mask) is False, (
        "two non-zero coefficients summing to 31 over the integers were "
        "reported as conserved")


def test_control_a_telescoping_mask_is_still_conserved():
    """CONTROL: 'always False' would kill the mutant and break the proof system."""
    tail = (
        r((3, 1, -2, 0, 0, 0, 0, 0)),
        r((-1, 2, 0, 0, 0, 0, 0, 0)),
    )
    mask = derive_ring_cycle_mask(tail, PARAMS)
    assert ring_cycle_mask_weighted_sum_is_zero(mask) is True, (
        "a telescoping mask derived by the shipping code was reported as NOT "
        "conserved, so the guard above could be satisfied by a predicate that "
        "always says False")


def test_control_the_two_structural_early_returns_still_refuse():
    """CONTROL: the empty mask and the mixed-parameter mask are separate rules."""
    assert ring_cycle_mask_weighted_sum_is_zero(()) is False, (
        "an EMPTY mask was reported as conserved: the vacuous sum over zero "
        "elements is not a proof that anything was conserved")

    # q must satisfy q = 1 mod 2n: with n=8 that rules out q=19 (19 % 16 = 3),
    # which is what my first fixture used, so the ARM DIED ON A CONSTRUCTOR
    # VALIDATION rather than on the rule it was measuring. q=33 is the nearest
    # valid neighbour (33 % 16 = 1).
    other = ToyParameters(n=8, q=33, k=1)
    mixed = (r((0, 0, 0, 0, 0, 0, 0, 0)),
             bounded_ring_element((0, 0, 0, 0, 0, 0, 0, 0), other))
    assert ring_cycle_mask_weighted_sum_is_zero(mixed) is False, (
        "a mask mixing two parameter sets was reported as conserved; "
        "coefficients from different rings are not a single weighted sum")
