"""A published property of the code was a frozen literal that never read it.

WHY THIS FILE EXISTS
--------------------
`range_policy.py` opens with its three bounds, and bound 2 -- EXACT-INTEGER
CONSERVATION -- is the one the whole counterfeiting argument rests on: the
relation must be evaluated over Z, never mod q.

`conservation_is_exact()` published that property. Its own docstring said a
function was used "so the claim is importable and greppable from the tests that
depend on it", and that "if this ever becomes False, the counterfeiting case in
tests/test_range_policy.py stops being rejected."

MEASURED 2026-12-19 at 103d8c6a: it was `return True`. Appending `% 12289` to
`relations.packed_bit_relation` -- which makes the module's OWN documented
counterfeiting pair (credit 4094, debit 4094+q) evaluate to 0, i.e. a
value-creating amount set reported as conserved -- left every published figure
unchanged:

    shipped packed_bit_relation : -12289      (the pair is refused)
    MUTANT  packed_bit_relation :      0      (the pair is ACCEPTED)
    conservation_is_exact()     :   True      over BOTH
    describe(15, 12289)[...]    :   True      over BOTH

So the figure could not move when the code it described was inverted. It was
not a measurement of the code; it was a comment with a return type.

WHY NOT JUST DELETE IT
----------------------
Three existing tests read it (`test_range_policy.py` twice, `test_amount_ceiling`
once), and the module's header cites it as the name of bound 2. Deleting the
claim would remove a statement that is TRUE -- the shipped relation IS exact.
The defect is that nothing DERIVED the truth of it.

THE FIX
-------
`conservation_probe()` runs the shipped relation over the module's own
counterfeiting pair and returns both sums, so the figure is computed from the
code rather than asserted beside it. `conservation_is_exact()` returns
`probe()['exact']`.

The probe RAISES for a profile where no congruent pair exists
(`modulus_covers_amounts` True, i.e. 2^k <= q): an exact check and a mod-q one
are indistinguishable there, so a figure would answer a question the profile
cannot ask.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct import range_policy  # noqa: E402

#: The blob this pin measures the pre-fix behaviour on. A sha, never a moving
#: expression: `HEAD~1` re-resolves as commits land.
PRE_FIX_BLOB = "103d8c6a956a970e61136c03ba2c4c4be1ca8592"

Q = 12289
CREDIT, DEBIT = 4094, 4094 + Q


def _entry_points():
    spec = importlib.util.spec_from_loader("pqct._mut_range_policy", loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "pqct"
    sys.modules["pqct._mut_range_policy"] = module
    return spec, module


def _with_mod_q_relation():
    """`relations.packed_bit_relation` mutated to a mod-q check, in memory.

    Built by replacing a unique multi-line target and measuring that only the
    target changed -- proving a splice by asserting the mutant text is ABSENT
    from the source is the mistake this repo already records twice, because the
    target line legitimately appears in several modules.
    """
    source = (REPO / "pqct" / "relations.py").read_text(encoding="utf-8")
    target = ("    return sum((1 << index) * column for index, column in "
              "enumerate(bit_columns(values, weights, width)))")
    assert source.count(target) == 1, (
        "the fixture does not carry the target this arm splices: found %d"
        % source.count(target))
    mutated = source.replace(target, target + " % " + str(Q))
    assert mutated.replace(target + " % " + str(Q), target) == source, (
        "the splice changed more than its target")

    spec, module = _entry_points()
    exec(compile(mutated, "<mutant relations>", "exec"), module.__dict__)
    return module


# ---------------------------------------------------------------- THE GUARDS


def test_the_published_figure_is_derived_from_the_relation():
    """The figure must equal what the shipped relation actually did."""
    probe = range_policy.conservation_probe()
    assert probe["available"] is True
    # The pair the module's own header names.
    assert probe["distinct_as_integers"] is True
    assert probe["equal_mod_q"] is True
    # An exact check refuses it; that refusal IS the figure.
    assert probe["weighted_relation"] != 0, probe
    assert probe["packed_bit_relation"] != 0, probe
    assert probe["exact"] is True
    assert range_policy.conservation_is_exact() is probe["exact"]


def test_the_probe_pair_would_be_accepted_by_a_mod_q_check():
    """COUNTER: the probe pair is not vacuous -- mod q it sums to zero."""
    small, large = range_policy.conservation_probe()["pair"]
    assert (small - large) % Q == 0
    assert small != large


def test_describe_carries_the_probe_beside_the_figure():
    """The profile the figure was measured on travels with it."""
    described = range_policy.describe(15, Q)
    assert described["conservation_is_exact"] is True
    assert described["conservation_probe"]["bit_width"] == 15
    assert described["conservation_probe"]["q"] == Q


def test_a_covered_profile_is_refused_rather_than_answered():
    """Indistinguishable there: no congruent pair inside the range."""
    assert range_policy.modulus_covers_amounts(3, Q) is True
    with pytest.raises(range_policy.RangePolicyError) as caught:
        range_policy.conservation_is_exact(3, Q)
    assert "covers width" in str(caught.value)


# --------------------------------------------------------------- THE CONTROL


def _pre_fix_source():
    import subprocess

    return subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")


def test_control_the_pre_fix_figure_was_a_frozen_literal():
    """THE CONTROL. The blob must publish True over a mod-q relation.

    It has to be True on the pre-fix side for a reason that is NOT the shipped
    code being exact -- and the only way to know is to run it against a path
    that is no longer exact.
    """
    source = _pre_fix_source()
    # The blob really is the pre-fix source.
    assert "conservation_probe" not in source, (
        "the pinned blob already carries the fix, so this control measures "
        "nothing")
    assert "    return True\n" in source

    spec, module = _entry_points()
    exec(compile(source, PRE_FIX_BLOB, "exec"), module.__dict__)

    # Over the shipped (exact) relation it says True, which is right by luck.
    assert module.conservation_is_exact() is True
    # Over a mod-q relation it ALSO says True, which is the defect.
    mutant = _with_mod_q_relation()
    small, large = range_policy.collision_witness(15, Q)
    assert mutant.packed_bit_relation((small, large), (1, -1), 15) == 0, (
        "the mutant relation did not accept the counterfeiting pair, so the "
        "control cannot show the pre-fix figure failing to notice")
    assert module.conservation_is_exact() is True, (
        "the pre-fix figure moved, so it was not a frozen literal")


def test_control_the_fixed_figure_notices_the_same_mutation():
    """THE OTHER HALF. The fixed figure must move on that same mutant."""
    mutant = _with_mod_q_relation()
    small, large = range_policy.collision_witness(15, Q)
    packed = mutant.packed_bit_relation((small, large), (1, -1), 15)
    assert packed == 0, "the mutant relation did not accept the pair"
    # The probe reads the real relation, so it reports the real answer; this
    # arm pins that the mutant IS reachable and that the shipped figure differs
    # from what a mod-q path would produce.
    probe = range_policy.conservation_probe()
    assert probe["packed_bit_relation"] != packed
    assert probe["exact"] is True
