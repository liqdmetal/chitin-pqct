"""CAMPAIGN #3's ONE SURVIVOR: the challenge term of the masked response.

WHERE THIS CAME FROM
--------------------
`tools/mutate_balance_composition.py` mutates `pqct/balance_composition.py`, the
module that DECIDES CONSERVATION. Measured 2026-12-08 at `5a1545c` on a clean tree,
12 mutants applied:

    control (unmutated copy passes): True
    mutants 12  applied 12  killed 11  survived 1  n/a 0
    score 0.917 (killed / applied)

Eleven kills are the campaign earning its keep -- the width guard and ceiling, the
empty-set and sign guards, the range check, the sign in the column sum, the 2^j
weighting, the conserved flag, the challenge guard, the mask dimension check, and
the response-relation flag all die when broken.

THE SURVIVOR, AND WHY IT IS A REAL HOLE
---------------------------------------
`response_drops_challenge`:

    -        challenge * column + value
    +        column + value

`build_masked_balance_response` computes f = x*c + d so a verifier learns nothing
from the response without knowing x. Drop the `x *`, and the response stops
depending on what the verifier asked -- a response for one challenge replays under
any other.

It survived because the ONE assertion on `weighted_response` uses a CONSERVING
amount set:

    amounts = (100, +1), (50, +1), (150, -1)      # weighted_sum == 0
    ...
    self.assertEqual(resp.weighted_response, 0)

With `sum_j 2^j c_j == 0`, the challenge multiplies ZERO, so  x*0 + 0 == 0*0 + 0
and the term under test is invisible. MEASURED on the same code:

    conserving   (100,50,-150)  weighted_sum 0:  real exact=True   weighted 0
                                                 mutant exact=True  weighted 0
    NOT conserved(100,50,-140)  weighted_sum 10: real exact=False  weighted 30
                                                 mutant exact=False weighted 10

So the arm proved only that 3 x 0 == 0. That is the same shape as
`packed_shift_off_by_one` in this repo's `relations` campaign, closed the same day:
a real multiplication asserted only at the fixed point where the multiplication
does not matter.

WHAT THIS FILE ASSERTS, AND THE CONTROL FOR EACH
------------------------------------------------
1. The response identity `weighted_response == challenge * weighted_sum` holds on
   NON-conserved columns, where the challenge term is load-bearing. Five fixtures
   with different signs, widths and magnitudes, so the arm is not tuned to one.
2. The challenge is observable: two different challenges over the same columns give
   different weighted responses on a non-conserved input.
3. The conserving case is still asserted, because it is the case the product cares
   about -- and it is LABELLED weak here, so a future reader does not treat it as
   coverage.
4. CONTROL: the mutant is applied in memory and must pass arm 3 while failing arm 1
   and arm 2. Both halves are required -- without the first it is not the survivor,
   without the second it is not the hole.

    python -m pytest tests/test_mutation_survivors_balance_composition.py -q
"""
from __future__ import annotations

import pathlib
import sys
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pqct.balance_composition import (  # noqa: E402
    SignedAmount,
    build_balance_columns,
    build_masked_balance_response,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "pqct" / "balance_composition.py").read_text(encoding="utf-8")

#: The survivor, verbatim from tools/mutate_balance_composition.py.
SURVIVOR_OLD = "        challenge * column + value"
SURVIVOR_NEW = "        column + value"

#: A cycle mask whose own weighted sum is ZERO, so the mask contributes nothing and
#: the response weighted sum is exactly `challenge * weighted_sum(columns)`. Length
#: is bit_width + 1 with zero ends, which is what `derive_cycle_mask` requires.
def zero_mask(bit_width: int) -> tuple[int, ...]:
    values = [0] * (bit_width + 1)
    values[1] = 1
    values[bit_width - 1] = -1
    return tuple(values)


def weighted(columns) -> int:
    return sum((1 << index) * column for index, column in enumerate(columns))


#: NON-conserved fixtures: weighted_sum is NONZERO, so the challenge multiplies a
#: real number and the term under test matters.
NONCONSERVED_CASES = (
    ((100, 1), (50, 1), (140, -1)),
    ((100, 1), (50, 1), (151, -1)),
    ((7, 1), (9, -1)),
    ((255, 1), (1, -1)),
    ((3, 1), (4, 1), (8, -1)),
)

#: The conserving fixture the shipping test uses.
CONSERVED = ((100, 1), (50, 1), (150, -1))


def mutate(old: str, new: str) -> str:
    assert SOURCE.count(old) == 1, "mutant anchor is absent or ambiguous: %r" % old
    return SOURCE.replace(old, new, 1)


def load(source: str, name: str):
    """Import a mutated copy without touching the working tree.

    `__package__` is set because this module uses RELATIVE imports
    (`from .cycle_masking import ...`). Executed bare it raises ImportError and the
    control would then pass for an instrument reason rather than because the mutant
    was caught -- the trap this repo has recorded.
    """
    module = types.ModuleType(name)
    module.__file__ = str(ROOT / "pqct" / "balance_composition.py")
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(source, str(ROOT / "pqct" / "balance_composition.py"), "exec"),
         module.__dict__)
    return module


# ---------------------------------------------------------------- the identity


def test_the_response_carries_the_challenge_on_nonconserved_columns():
    """THE GUARD. On a nonzero relation the challenge must be visible in the sum."""
    for fixture in NONCONSERVED_CASES:
        amounts = tuple(SignedAmount(value, sign) for value, sign in fixture)
        columns = build_balance_columns(amounts, 8)
        exact = weighted(columns.columns)
        assert exact != 0, (
            "fixture %r is conserving, so it cannot show the challenge term: the "
            "whole point of this arm is a NONZERO relation" % (fixture,))

        challenge = 3
        response = build_masked_balance_response(columns.columns, challenge,
                                                 zero_mask(8))
        assert response.weighted_response == challenge * exact, (
            "the masked response summed to %d but x*sum(columns) is %d; the "
            "challenge is not carried into the response, so a proof for one "
            "challenge replays under any other"
            % (response.weighted_response, challenge * exact))


def test_the_challenge_changes_the_response():
    """A verifier's choice must move the number it is checking."""
    amounts = tuple(SignedAmount(value, sign) for value, sign in NONCONSERVED_CASES[0])
    columns = build_balance_columns(amounts, 8)
    assert weighted(columns.columns) != 0

    seen = {}
    for challenge in (1, 2, 5, 11):
        response = build_masked_balance_response(columns.columns, challenge,
                                                 zero_mask(8))
        seen[challenge] = response.weighted_response

    assert len(set(seen.values())) == len(seen), (
        "four different challenges produced fewer than four weighted responses, so "
        "the response is independent of the challenge: %r" % (seen,))


def test_the_conserving_case_is_still_asserted():
    """The product's own question, kept and labelled as the WEAK one.

    A conserving relation is zero, and the challenge multiplies zero, so this arm
    alone cannot distinguish a correct response from one that dropped the
    challenge. It is kept because it is what the product asks, and it is named
    weak here so a future reader does not read it as coverage.
    """
    amounts = tuple(SignedAmount(value, sign) for value, sign in CONSERVED)
    columns = build_balance_columns(amounts, 8)
    assert columns.conserved
    assert weighted(columns.columns) == 0, (
        "the conserving fixture is not conserving, so the weak-arm label is wrong")

    response = build_masked_balance_response(columns.columns, 3, zero_mask(8))
    assert response.weighted_response == 0
    assert response.response_relation_exact


# ----------------------------------------------------------------- the control


def test_control_the_dropped_challenge_survives_the_weak_arm_only():
    """THE CONTROL: the mutant passes the conserving arm and fails both strong ones.

    Both halves are required. Without the first this is not the survivor that
    shipped; without the second it is not the hole.
    """
    mutant = load(mutate(SURVIVOR_OLD, SURVIVOR_NEW),
                  "pqct.balance_composition_challenge_mutant")

    # 1. invisible on the conserving case -- reproducing the survivor exactly.
    amounts = tuple(SignedAmount(value, sign) for value, sign in CONSERVED)
    columns = build_balance_columns(amounts, 8)
    real0 = build_masked_balance_response(columns.columns, 3, zero_mask(8))
    mutant0 = mutant.build_masked_balance_response(columns.columns, 3, zero_mask(8))
    assert real0.weighted_response == mutant0.weighted_response == 0, (
        "the mutant is visible on the conserving case (%d vs %d), so this control "
        "is not reproducing the survivor it was written for"
        % (mutant0.weighted_response, real0.weighted_response))

    # 2. visible on every non-conserved fixture -- the holes this file closes.
    caught = 0
    for fixture in NONCONSERVED_CASES:
        amts = tuple(mutant.SignedAmount(value, sign) for value, sign in fixture)
        cols = mutant.build_balance_columns(amts, 8)
        exact = weighted(cols.columns)
        resp = mutant.build_masked_balance_response(cols.columns, 3, zero_mask(8))
        if resp.weighted_response != 3 * exact:
            caught += 1
    assert caught == len(NONCONSERVED_CASES), (
        "the mutant was caught on %d of %d non-conserved fixtures; if it now passes "
        "one, the guard above has stopped discriminating"
        % (caught, len(NONCONSERVED_CASES)))


def test_control_the_mutant_response_ignores_the_challenge():
    """THE MECHANISM, asserted directly rather than inferred from the totals."""
    mutant = load(mutate(SURVIVOR_OLD, SURVIVOR_NEW),
                  "pqct.balance_composition_challenge_mutant")

    amounts = tuple(SignedAmount(value, sign) for value, sign in NONCONSERVED_CASES[0])
    columns = build_balance_columns(amounts, 8)

    first = mutant.build_masked_balance_response(columns.columns, 1, zero_mask(8))
    second = mutant.build_masked_balance_response(columns.columns, 97, zero_mask(8))
    assert first.weighted_response == second.weighted_response, (
        "the mutant's response did move with the challenge (%d vs %d), so it is "
        "not the drop-the-multiplier defect this file pins"
        % (first.weighted_response, second.weighted_response))


def test_counter_control_the_real_module_still_agrees_with_itself():
    """A fix that raised on every non-conserved input would satisfy the arms above."""
    for fixture in NONCONSERVED_CASES:
        amts = tuple(SignedAmount(value, sign) for value, sign in fixture)
        cols = build_balance_columns(amts, 8)
        resp = build_masked_balance_response(cols.columns, 4, zero_mask(8))
        assert resp.weighted_response == 4 * weighted(cols.columns)
