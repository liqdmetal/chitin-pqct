"""Two guards in protocol5 have never been asserted, and two mutants prove it.

WHY THIS FILE EXISTS
--------------------
`tools/mutate_protocol5.py` is this tree's fifth adversarial mutation campaign. Two
of its survivors delete a real input guard, and nothing in the suite objects:

    empty_lambdas_admitted
        -    if not lambdas:
        +    if False:
    zero_lambda_admitted
        -    if any(value == 0 for value in lambdas):
        +    if False:

MEASURED 2026-12-08 at bbbca32: neither of the two guard messages
("lambda vector cannot be empty", "lambda entries must be nonzero") appears in ANY
file under tests/. The guards are correct in the shipping code and pinned by
nothing, so a future edit that deleted either one would ship and the suite would
stay green -- the exact failure mode a mutation campaign exists to surface.

WHY THE ZERO GUARD IS THE SOUNDNESS-RELEVANT ONE
------------------------------------------------
`protocol5_params_for_lambdas` derives the PUBLIC relation data from the lambda
vector: `omega_l1 = sum |lambda_i|` and `account_count = len(lambdas)`. Those two
numbers are what the verifier recomputes the T2'/z bound from.

A zero lambda keeps its SLOT but contributes no WEIGHT: it increments
`account_count` while adding nothing to `omega_l1`. So the shape parameters then
describe S accounts sharing a weight budget sized for fewer than S non-trivial
amounts -- an amount that "carries any value while staying conserved", in the
mutant's own words. That is why this is not a cosmetic input check.

WHAT IS ASSERTED
    1. a zero lambda is refused;                      <- the guard, by message
    2. an all-zero vector is refused;                 <- the same guard, not one case
    3. an empty vector is refused;                    <- the OTHER guard
    4. the two refusals name DIFFERENT causes;        <- this repo's own defect class:
                                                         one status for several causes
                                                         needing opposite remedies
    5. CONTROL: a valid (+1, -1) vector still builds, and its omega_l1/account_count
       are the documented 2 and 2, so arms 1-3 cannot be satisfied by a function
       that refuses every input;
    6. NEGATIVE CONTROL, by value: the two mutant sources are materialised and must
       ADMIT what the shipping code refuses, AND the admitted parameters must show
       the consequence (account_count 2 with omega_l1 1) -- proving the guard is
       load-bearing rather than decorative;
    7. COUNTER-CONTROL: the shipping module still refuses after arm 6 ran, so the
       materialisation did not leak into the module under test.

Arm 6 is the load-bearing one. Without it, arms 1-3 would pass on a tree where the
guards were present but unreachable, and a reader could not tell that from a tree
where they matter.
"""
from __future__ import annotations

import sys
import types
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pqct.protocol5 import (  # noqa: E402
    Protocol5Error,
    protocol5_params_for_lambdas,
)

#: The bounds the rest of the suite uses, so this file measures the same function
#: on the same shape rather than on a toy of its own.
BOUNDS = dict(p=4093, w=1, k=8, B=1, m=1, d=1,
              phi2=Decimal("0.1"), phi3=Decimal("0.1"))

#: The two mutants, verbatim from tools/mutate_protocol5.py. Applied to the
#: SHIPPING source at run time, so this control cannot drift from the campaign.
MUTANTS = (
    ("    if not lambdas:", "    if False:"),
    ("    if any(value == 0 for value in lambdas):", "    if False:"),
)


def _mutant_module():
    """protocol5 with both lambda guards deleted, as its own module.

    A bare `exec` is not enough: protocol5 opens with relative imports and reads
    `__file__`-relative state, so the module gets a REAL file path and the package
    name it belongs to. Setting only `__file__` leaves the imports resolving
    against no parent package, which fails as "attempted relative import" -- a
    harness defect that would read as "the guard is fine".
    """
    source = (ROOT / "pqct" / "protocol5.py").read_text(encoding="utf-8")
    for old, new in MUTANTS:
        assert source.count(old) == 1, (
            "mutant anchor %r occurs %d times in the shipping source; the campaign "
            "and this control have diverged" % (old, source.count(old)))
        source = source.replace(old, new, 1)

    module = types.ModuleType("pqct._protocol5_mutants")
    module.__file__ = str(ROOT / "pqct" / "protocol5.py")
    module.__package__ = "pqct"
    sys.modules["pqct._protocol5_mutants"] = module
    exec(compile(source, module.__file__ + "#guards-deleted", "exec"),
         module.__dict__)
    return module


# ------------------------------------------------------------------- the guards


def test_a_zero_lambda_is_refused():
    """THE GUARD. A zero entry keeps its slot and contributes no weight."""
    with pytest.raises(Protocol5Error) as ei:
        protocol5_params_for_lambdas((1, 0), **BOUNDS)
    assert "nonzero" in str(ei.value), (
        "a zero lambda raised %r, which does not say the entries must be nonzero"
        % str(ei.value))


def test_an_all_zero_vector_is_refused():
    """The same guard on its worst case, so arm 1 is not one happy fixture."""
    with pytest.raises(Protocol5Error) as ei:
        protocol5_params_for_lambdas((0, 0), **BOUNDS)
    assert "nonzero" in str(ei.value)


def test_an_empty_vector_is_refused():
    """The OTHER guard, which the campaign's other survivor deletes."""
    with pytest.raises(Protocol5Error) as ei:
        protocol5_params_for_lambdas((), **BOUNDS)
    assert "empty" in str(ei.value), (
        "an empty lambda vector raised %r, which does not say it was empty"
        % str(ei.value))


def test_the_two_refusals_name_their_own_cause():
    """One status for two causes is this repo's named defect class.

    An empty vector means "you passed nothing"; a zero entry means "you passed an
    entry that carries no weight". Opposite corrections: add entries, versus
    replace one. A shared message would send a reader to the wrong edit.
    """
    with pytest.raises(Protocol5Error) as empty:
        protocol5_params_for_lambdas((), **BOUNDS)
    with pytest.raises(Protocol5Error) as zero:
        protocol5_params_for_lambdas((1, 0), **BOUNDS)

    assert str(empty.value) != str(zero.value), (
        "an empty vector and a zero entry report the identical message %r; they "
        "need opposite corrections" % str(empty.value))
    assert "empty" in str(empty.value) and "empty" not in str(zero.value)
    assert "nonzero" in str(zero.value) and "nonzero" not in str(empty.value)


# ------------------------------------------------------------------ the control


def test_control_a_valid_sign_vector_still_builds():
    """CONTROL: arms 1-3 must not be satisfiable by refusing everything."""
    p5 = protocol5_params_for_lambdas((1, -1), **BOUNDS)
    assert p5.omega_l1 == 2, 'a (+1,-1) vector should weigh 2, got %r' % (p5.omega_l1,)
    assert p5.account_count == 2, 'a (+1,-1) vector is 2 accounts, got %r' % (
        p5.account_count,)


# ---------------------------------------------------------- the negative control


def test_the_mutants_admit_what_the_shipping_code_refuses():
    """NEGATIVE CONTROL: deleting the guards must admit the inputs, by value."""
    mutant = _mutant_module()

    admitted = mutant.protocol5_params_for_lambdas((1, 0), **BOUNDS)
    # THE CONSEQUENCE, not merely that it returned: the zero keeps its SLOT (so
    # account_count is 2) while adding no WEIGHT (so omega_l1 is 1). The
    # verifier derives its T2'/z bound from exactly these two numbers, so the
    # public relation data now describes 2 accounts sharing a budget sized for 1.
    assert admitted.account_count == 2, (
        "with the guard deleted, a (1,0) vector reported %r accounts; the whole "
        "point of the defect is that the zero still OCCUPIES a slot"
        % (admitted.account_count,))
    assert admitted.omega_l1 == 1, (
        "with the guard deleted, a (1,0) vector reported weight %r; the zero must "
        "contribute nothing to omega_l1 while still counting as an account -- if "
        "this is 2 the guard's absence changes nothing and the guard is "
        "decorative" % (admitted.omega_l1,))

    # THE EMPTY GUARD IS DEFENCE-IN-DEPTH, AND THAT IS MEASURED RATHER THAN
    # ASSUMED. Deleting it does NOT admit an empty vector: the derived parameters
    # are refused downstream by from_research_bounds' `omega_l1 and account_count
    # must be positive`. So this arm asserts the OBSERVED consequence -- still
    # refused, but by a DIFFERENT layer and with a DIFFERENT message -- instead
    # of the "it would be admitted" story a reader might expect.
    #
    # My first version asserted account_count == 0 (i.e. admission) and failed
    # here, which is the whole reason this arm exists: the guard's absence is
    # real, its consequence is defence-in-depth, and both facts belong in the
    # record.
    with pytest.raises(mutant.Protocol5Error) as downstream:
        mutant.protocol5_params_for_lambdas((), **BOUNDS)
    assert "must be positive" in str(downstream.value), (
        "with the empty guard deleted, an empty vector raised %r; if this is the "
        "guard's own message the mutation did not apply, and if nothing raised, "
        "the empty input is admitted somewhere this arm does not see"
        % str(downstream.value))
    assert "empty" not in str(downstream.value).lower(), (
        "the mutant still names EMPTINESS as the cause, so the guard was not "
        "actually removed")

    # The shipping module must still refuse both, and by ITS OWN class and
    # message -- the materialised module defines a separate Protocol5Error, so
    # catching the mutant's class would prove nothing about the shipping tree.
    with pytest.raises(Protocol5Error) as zero_now:
        protocol5_params_for_lambdas((1, 0), **BOUNDS)
    assert "nonzero" in str(zero_now.value)
    with pytest.raises(Protocol5Error) as empty_now:
        protocol5_params_for_lambdas((), **BOUNDS)
    assert "empty" in str(empty_now.value).lower()


def test_counter_control_the_mutated_module_is_a_different_object():
    """A control that is secretly the shipping module proves nothing."""
    mutant = _mutant_module()
    assert mutant.protocol5_params_for_lambdas is not protocol5_params_for_lambdas
    assert mutant.__name__ == "pqct._protocol5_mutants"
    # The materialised module defines its own Protocol5Error, so a test that
    # caught ONLY the mutant's class would pass while the shipping module had
    # stopped raising. Assert the shipping class here, on the shipping call.
    assert mutant.Protocol5Error is not Protocol5Error, (
        "the materialised module shares the shipping exception class, so arm 6's "
        "expectations could be satisfied by the shipping code itself")
    with pytest.raises(Protocol5Error):
        protocol5_params_for_lambdas((1, 0), **BOUNDS)
