"""THE EXACTNESS PROBE ASKED HALF ITS QUESTION, SO A CHECK THAT REFUSED
EVERYTHING CERTIFIED ITSELF AS EXACT.

WHY THIS FILE EXISTS
--------------------
`range_policy.py` states bound 2 as EXACT-INTEGER CONSERVATION, and the whole
counterfeiting argument for the scheme rests on it: the conservation relation
must be evaluated over Z, never mod q. `conservation_probe()` was written to
derive that property from the shipped code instead of declaring it -- the
correction at 103d8c6a in `test_conservation_exactness_is_derived_not_declared.py`
records why a frozen `return True` was the defect it replaced.

MEASURED 2026-12-20 at f750eae ON THIS BOX, the replacement measured only HALF
the property. `exact` was:

    exact_sum != 0 and packed_sum != 0

which asks "does the relation REFUSE the counterfeiting pair". It never asked
"does the relation ACCEPT a conserved pair". Replacing both relations with a
function that returns a nonzero constant for every input:

    relations.weighted_relation    = lambda v, w, bw: 999
    relations.packed_bit_relation  = lambda v, w, bw: 999

published

    conservation_probe()['exact']  ->  True
    conservation_is_exact()        ->  True

over a relation for which `weighted_relation((5, 5), (1, -1), 8)` returns 999
instead of 0 -- i.e. an implementation that reports EVERY amount set as
creating value. A figure meant to certify "this check is exact over Z"
certified a check that refuses everything.

Those are two different facts. A relation can be wrong in two opposite
directions and this probe could only see one of them:

    refuses the collision pair  |  accepts a conserved pair  |  verdict
    ----------------------------+---------------------------+----------------
    yes                         |  yes                      |  exact
    NO (mod q)                  |  yes                      |  not exact
    yes                         |  NO (constant)            |  not exact
    NO                          |  NO                       |  not exact

Only the first row may be called exact, and the pre-fix probe returned True for
rows 1 AND 3.

WHAT THE FIX DOES
-----------------
The probe now measures a conserved pair as well -- `(1, 1)` at weights
`(1, -1)`, whose exact sum is 0 -- on BOTH relations, and `exact` is the
conjunction of refusing the collision pair and accepting the conserved one.
The two halves are also published separately as `refuses_collision_pair` and
`accepts_conserved_pair`, so a False says WHICH half failed. Collapsing them
back into one boolean is the defect this closes, and reporting only the
conjunction would close it again one level up.

`(1, 1)` is chosen because 1 sits inside `[0, 2^k)` for every `k` in 1..64, so
the accept arm is reachable at every profile the range policy allows rather than
only at widths large enough to hold the collision witness.

Route: CPU-only. No card job, no lock, no GPU.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct import range_policy, relations  # noqa: E402

#: Literal blob id of `pqct/range_policy.py` as it stood before this fix. A sha,
#: NEVER a moving expression: `HEAD~1` re-resolves to the FIX once this lands and
#: every by-value arm would compare the fix to itself.
PRE_FIX_BLOB = "277e4768da77f9ad21accfcd0858c51fac395b87"

Q = 12289
CONSERVED = ((1, 1), (1, -1))


def _load_pre_fix():
    """Execute the pre-fix `range_policy.py` whole, by value, from its blob.

    `sys.modules` registration is required before `exec_module` because
    `conservation_probe` imports `relations` with a relative import, and a
    module whose `__package__` is unset raises ImportError on that line -- which
    would look like "the fix is not load-bearing" while measuring nothing.
    """
    import subprocess

    blob = subprocess.run(
        ["git", "cat-file", "blob", PRE_FIX_BLOB],
        cwd=REPO, capture_output=True, text=True, encoding="utf-8",
    )
    assert blob.returncode == 0, blob.stderr
    source = blob.stdout
    # If the pin ever acquires the fix, the by-value arms measure nothing, so
    # assert the pre-fix subject is actually pre-fix before using it.
    assert "accepts_conserved_pair" not in source, (
        "the pinned blob already carries the fix; the by-value arms would "
        "measure nothing")
    assert "exact_sum != 0 and packed_sum != 0" in source, (
        "the pinned blob is not the pre-fix probe this file measures")

    spec = importlib.util.spec_from_loader("pqct._prefix_range_policy", loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "pqct"
    sys.modules["pqct._prefix_range_policy"] = module
    exec(compile(source, "<blob %s>" % PRE_FIX_BLOB, "exec"), module.__dict__)
    return module


def _with_constant_relations():
    """Both relations replaced in memory by a nonzero constant for every input.

    This is the mutant the pre-fix probe certified as exact. `unittest.mock` is
    not used on purpose: `relations` is shared process-wide, so patching the
    module ATTRIBUTE and restoring it in a `finally` is the only form that
    cannot leak into a sibling test.
    """
    saved = (relations.weighted_relation, relations.packed_bit_relation)

    def _constant(values, weights, bit_width):
        return 999

    relations.weighted_relation = _constant
    relations.packed_bit_relation = _constant
    return saved


def _restore(saved):
    relations.weighted_relation, relations.packed_bit_relation = saved


# ------------------------------------------------------------ THE PRE-FIX SUBJECT

def test_the_pre_fix_probe_reported_exact_over_a_constant_relation():
    """The defect, by value: the pinned blob says True to a check that never
    accepts anything."""
    pre = _load_pre_fix()
    saved = _with_constant_relations()
    try:
        probe = pre.conservation_probe()
    finally:
        _restore(saved)
    assert probe["exact"] is True, probe
    # And the pre-fix shape cannot name the half that failed, because it has no
    # field for it.
    assert "accepts_conserved_pair" not in probe, probe


def test_the_pre_fix_probe_never_measured_the_conserved_direction():
    """The subject of the missing half is absent from the pinned blob, so the
    arm above is measuring the probe and not a fixture that happens to differ."""
    import subprocess

    blob = subprocess.run(
        ["git", "cat-file", "blob", PRE_FIX_BLOB],
        cwd=REPO, capture_output=True, text=True, encoding="utf-8",
    )
    assert blob.returncode == 0, blob.stderr
    body = blob.stdout
    assert "conserved_values" not in body
    assert "accepts_conserved_pair" not in body
    assert body.count("weighted_relation(") == 1, (
        "the pre-fix probe called weighted_relation more than once; the "
        "missing-half reading would then be wrong")


# ------------------------------------------------------------ THE FIX, BOTH WAYS

def test_the_shipped_relation_is_exact_in_both_directions():
    """The shipped code refuses the collision pair AND accepts a conserved one."""
    probe = range_policy.conservation_probe()
    assert probe["refuses_collision_pair"] is True, probe
    assert probe["accepts_conserved_pair"] is True, probe
    assert probe["exact"] is True, probe
    assert probe["conserved_weighted_relation"] == 0, probe
    assert probe["conserved_packed_relation"] == 0, probe
    assert range_policy.conservation_is_exact() is True


def test_a_constant_relation_is_no_longer_certified_as_exact():
    """THE GUARD. The mutant that used to certify itself now fails, and the
    probe names WHICH half disowned it."""
    saved = _with_constant_relations()
    try:
        probe = range_policy.conservation_probe()
        figure = range_policy.conservation_is_exact()
    finally:
        _restore(saved)
    assert probe["exact"] is False, probe
    assert figure is False
    # The refusal half still passes -- that is exactly why the old probe was
    # fooled -- and the accept half is the one that fails.
    assert probe["refuses_collision_pair"] is True, probe
    assert probe["accepts_conserved_pair"] is False, probe
    assert probe["conserved_weighted_relation"] == 999, probe


def test_a_mod_q_relation_is_still_caught():
    """The ORIGINAL defect, still caught: neither half may be dropped to fix
    the other. A mod-q relation refuses both pairs identically."""
    saved = (relations.weighted_relation, relations.packed_bit_relation)

    def _mod_q(values, weights, bit_width):
        return saved[0](values, weights, bit_width) % Q

    relations.weighted_relation = _mod_q
    relations.packed_bit_relation = _mod_q
    try:
        probe = range_policy.conservation_probe()
    finally:
        _restore(saved)
    assert probe["refuses_collision_pair"] is False, probe
    assert probe["exact"] is False, probe


def test_describe_carries_the_two_halves():
    """A reader of `describe()` must see which direction failed, not just a
    boolean that could mean either."""
    described = range_policy.describe(15, Q)
    carried = described["conservation_probe"]
    assert carried["refuses_collision_pair"] is True, carried
    assert carried["accepts_conserved_pair"] is True, carried
    assert described["conservation_is_exact"] is True


# ------------------------------------------------------------ THE REACH OF THE ACCEPT ARM

@pytest.mark.parametrize("bit_width", [1, 2, 3, 8, 15, 32, 63, 64])
def test_the_conserved_pair_fits_every_legal_width(bit_width):
    """`(1, 1)` is inside [0, 2^k) for every k in 1..64, so the accept arm is
    reachable at every profile the policy allows -- it is not a fixture that
    only works at the probe's own width."""
    assert range_policy.amount_fits(1, bit_width) is True
    # And the collision pair may not fit there, which is why the accept pair is
    # the one used for this half rather than reusing the witness.
    assert range_policy.amount_upper_bound(bit_width) == 1 << bit_width


def test_the_probe_still_refuses_a_profile_where_exactness_is_unanswerable():
    """A covered profile has no congruent pair, so neither implementation can be
    told from the other and a figure would answer a question the profile cannot
    ask. Unchanged by this fix and re-pinned so it cannot be lost."""
    with pytest.raises(range_policy.RangePolicyError) as caught:
        range_policy.conservation_is_exact(3, Q)
    assert "covers width" in str(caught.value)
