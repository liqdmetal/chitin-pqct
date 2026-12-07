"""THE SECOND CAMPAIGN'S ONE SURVIVOR: `packed_bit_relation` shifted by a bit.

WHERE THIS CAME FROM
--------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as ONE open item
whose own text says it "is not one thing", and it named exactly one module:
`pqct/range_policy.py`. `pqct/relations.py` had no campaign, which is the worse
gap of the two, because the specification points a reader at it:

    docs/ROADMAP.md states the per-amount bound as `0 <= v < 2^k`, k in 1..64,
    "enforced by `relations.decompose_unsigned`"

A guard a specification names by hand is read as evidence the guard exists.
`tools/mutate_relations.py` is the campaign; this file is what running it produced.

MEASURED 2026-12-08 on `pqct/relations.py`, 9 mutants, discovered slice of 10
test files:

    control (unmutated copy passes):  True
    mutants 9  applied 9  killed 8  survived 1  n/a 0
    score 0.889 (killed / applied)

The eight kills are the campaign earning its keep: the width ceiling that the
ROADMAP names, the positive-width guard, the unsigned bound, the bool guard, the
range check inside `weighted_relation`, the fee sign in conservation, the weighting
in `bit_columns`, and the conservation equality itself all die when weakened. Each
is a sentence in this repository that the suite actually enforces.

THE SURVIVOR, AND WHY IT IS A REAL HOLE
---------------------------------------
`packed_shift_off_by_one`:

    -    return sum((1 << index) * column for index, column in
    -                    enumerate(bit_columns(values, weights, width)))
    +    return sum((1 << (index + 1)) * column for index, column in
    +                    enumerate(bit_columns(values, weights, width)))

Every index is shifted one bit, so packing the bit columns no longer reproduces the
exact relation. It survived because the ONE assertion on this function used a
CONSERVING transaction, whose relation is ZERO -- and every column of a zero
relation is zero, so multiplying by 2 still yields 0:

    conserving  (100, 7, 90, 12, 5):   weighted 0   packed 0
                                       mutant   0   packed 0   <-- invisible
    non-conserving (100, 7, 90, 12, 4): weighted 1  packed 1
                                       mutant   1   packed 2   <-- exposed

So the test proved only that 2 x 0 == 0. That is the shape of a vacuous arm: it
runs the function, asserts a value, and would pass against an implementation with
every coefficient wrong, because the only value it ever checked was the additive
identity's fixed point. The packed identity exists to be an INDEPENDENT
recomputation of the weighted relation; at zero it is not independent of anything.

WHAT THIS FILE ASSERTS, AND THE CONTROL FOR EACH
------------------------------------------------
1. `packed_bit_relation` equals `weighted_relation` for NON-conserving inputs, where
   the relation is nonzero and the identity has to be earned. The control applies
   the mutant to the real source IN MEMORY and requires this arm to FAIL on it -- a
   guard nobody can break is a guard nobody has checked.
2. A sweep over several signed and mixed-sign weightings, so the arm is not tuned
   to one fixture.
3. The conserving case is still asserted, because it is the case the product cares
   about; it is simply no longer the ONLY one.

    python -m pytest tests/test_mutation_survivors_relations.py -q
"""
from __future__ import annotations

import pathlib
import sys
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pqct.relations import (  # noqa: E402
    bit_columns,
    packed_bit_relation,
    weighted_relation,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "pqct" / "relations.py").read_text(encoding="utf-8")

#: The survivor, verbatim from tools/mutate_relations.py.
SURVIVOR_OLD = (
    "    return sum((1 << index) * column for index, column in "
    "enumerate(bit_columns(values, weights, width)))"
)
SURVIVOR_NEW = (
    "    return sum((1 << (index + 1)) * column for index, column in "
    "enumerate(bit_columns(values, weights, width)))"
)


def mutate(old: str, new: str) -> str:
    """Apply the campaign's mutant to the real source, in memory."""
    assert SOURCE.count(old) == 1, "mutant anchor is absent or ambiguous: %r" % old
    return SOURCE.replace(old, new, 1)


def load(source: str, name: str):
    """Import a mutated copy without touching the working tree.

    `__package__` is set because this module opens with
    `from .range_policy import MAX_BIT_WIDTH` -- a RELATIVE import. Executed bare it
    raises ImportError and the control would then pass for an instrument reason
    rather than because the mutant was caught, which is the trap this repository has
    recorded before.
    """
    module = types.ModuleType(name)
    module.__file__ = str(ROOT / "pqct" / "relations.py")
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(source, str(ROOT / "pqct" / "relations.py"), "exec"),
         module.__dict__)
    return module


#: Non-conserving fixtures: each has a NONZERO relation, so the packed identity is
#: a real recomputation rather than 2 x 0.
NONZERO_CASES = (
    ((100, 7, 90, 12, 4), (1, 1, -1, -1, -1), 8),   # fee short by 1
    ((100, 7, 90, 12, 6), (1, 1, -1, -1, -1), 8),   # fee over by 1
    ((5, 0, 0, 0, 0), (1, 1, -1, -1, -1), 8),       # one-sided
    ((3, 4, 1, 1, 1), (2, 3, -5, -1, -1), 8),       # mixed magnitudes
    ((255, 0, 0, 0, 0), (1, 1, -1, -1, -1), 8),     # top of the width
)


def test_the_packed_relation_reproduces_a_nonzero_relation():
    """The identity must hold where it is not the additive fixed point."""
    for values, weights, width in NONZERO_CASES:
        exact = weighted_relation(values, weights, width)
        packed = packed_bit_relation(values, weights, width)
        assert exact != 0, (
            "fixture %r is conserving, so it cannot show the shift: the whole "
            "point of this arm is a NONZERO relation" % (values,))
        assert packed == exact, (
            "packed_bit_relation(%r) = %d but the exact relation is %d -- packing "
            "the bit columns must reproduce the weighted sum it is checked against"
            % (values, packed, exact))


def test_the_conserving_case_is_still_asserted():
    """The case the product cares about, kept and labelled as the WEAK one.

    A conserving relation is zero, and zero survives any scaling -- so this arm
    alone cannot distinguish a correct packing from a shifted one. It is kept
    because it is the product's own question, and it is named weak here so a
    future reader does not treat it as coverage.

    MY FIRST VERSION OF THIS ARM ASSERTED SOMETHING FALSE, and the run caught it.
    I wrote that a conserving relation has ALL-ZERO columns, so a scaling error
    could not show. MEASURED, the columns of the conserving fixture are

        bit_columns((100, 7, 90, 12, 5), (1, 1, -1, -1, -1), 8)
            = (0, 0, 0, -2, -1, 1, 0, 0)

    which are NOT all zero -- individual columns cancel ACROSS columns, not within
    them. The real reason the shift is invisible here is that the packed sum of that
    vector is 0, and 2 x 0 = 0. Stating the wrong reason would have been a guard
    that reads as evidence while describing a different mechanism, which is the same
    class of defect this campaign exists to find.
    """
    values, weights, width = (100, 7, 90, 12, 5), (1, 1, -1, -1, -1), 8
    columns = bit_columns(values, weights, width)
    assert weighted_relation(values, weights, width) == 0
    assert packed_bit_relation(values, weights, width) == 0

    # The mechanism, MEASURED rather than assumed: the columns are individually
    # nonzero and cancel only when summed, which is exactly why scaling every
    # column by a power of two leaves the total at zero.
    assert any(column != 0 for column in columns), (
        "the fixture's columns are all zero, so this arm no longer demonstrates "
        "cancellation across columns and the comment above it is wrong")
    assert sum(column * (1 << index) for index, column in enumerate(columns)) == 0


def test_control_the_shift_mutant_survives_the_conserving_case_only():
    """THE CONTROL: the mutant passes the weak arm and fails the strong one.

    Both halves are required. Without the first, this control is not measuring the
    survivor; without the second, it is not measuring the HOLE.
    """
    mutant = load(mutate(SURVIVOR_OLD, SURVIVOR_NEW), "pqct.relations_shift_mutant")

    # 1. invisible on the conserving case -- reproducing the survivor exactly.
    conserving = ((100, 7, 90, 12, 5), (1, 1, -1, -1, -1), 8)
    real0 = packed_bit_relation(*conserving)
    mutant0 = mutant.packed_bit_relation(*conserving)
    assert real0 == mutant0 == 0, (
        "the mutant is visible on the conserving case (%d vs %d), so this control "
        "is not reproducing the survivor it was written for" % (mutant0, real0))

    # 2. visible on a nonzero relation -- the hole the arm above closes.
    failed = 0
    for values, weights, width in NONZERO_CASES:
        exact = mutant.weighted_relation(values, weights, width)
        packed = mutant.packed_bit_relation(values, weights, width)
        if packed != exact:
            failed += 1
    assert failed == len(NONZERO_CASES), (
        "the mutant was caught on %d of %d non-conserving fixtures; if it now "
        "passes one of them the arm above has stopped discriminating" %
        (failed, len(NONZERO_CASES)))


def test_control_the_real_module_still_agrees_with_itself():
    """Counter-control: the shipping module must pass BOTH arms.

    Without this, a fix that raised on every non-conserving input would satisfy the
    control above by making everything fail.
    """
    for values, weights, width in NONZERO_CASES:
        assert packed_bit_relation(values, weights, width) == \
            weighted_relation(values, weights, width)
