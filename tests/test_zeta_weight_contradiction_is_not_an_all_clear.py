"""The weight axis published an all-clear over fields that cannot both be true.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O
--------------------------------------------------
`GrindingReport` carries two weight fields, `minimum_weight_seen` and
`nominal_weight`, and NO branch in `bound_unavailable` or `verdict` read either
one. Both properties were written for the peak axis (closed at `e755490`) and the
divisor axis, and the weight axis was left with nothing.

Constructed directly and read through the real properties:

    A  minimum_weight_seen 500 > nominal_weight 56   -> all-clear
    B  minimum_weight_seen  12 < nominal_weight 56   -> all-clear
    C  minimum_weight_seen True (a bool)             -> all-clear
    D  minimum_weight_seen 2.5                       -> all-clear
    E  nominal_weight "56" (a string)                -> all-clear
    F  nominal_weight -56                            -> all-clear
    G  both negative                                 -> all-clear

Every one of the seven printed the byte-identical sentence

    "no favourable zeta in 1000 attempts: peak is always exactly 64 (by
     construction of the sampler) and no zero divisor appeared, so grinding
     buys at most 2^-10.0 per attempt"

which is the success branch, over a report whose own weight fields describe
something the sampler cannot produce. This is the same shape `e755490` measured
one field over (`minimum_peak_seen 500 > nominal_peak 64` printing an all-clear),
and the reason it is worth a second fix rather than a footnote is that the weight
fields are the ones that describe the CHALLENGE the proof rests on: `weight_of`
is the count of nonzero coefficients, and the sampler builds every challenge by
placing exactly `weight` of them.

WHAT IS NAMED, AND WHAT IS DELIBERATELY NOT
-------------------------------------------
Four causes, each with its own verdict sentence, because the omissions have four
different remedies:

    minimum_weight_exceeds_nominal   sampler cannot produce it -> caller's
                                     arithmetic; no experiment can settle it
    nominal_weight_negative          `weight_of` returns len(nonzero) and is
                                     never negative, so this is a sign error
    nominal_weight_not_a_count       the parameter itself was not read
    minimum_weight_not_a_count       the measurement was not read

A MINIMUM BELOW NOMINAL IS NOT NAMED, ON PURPOSE. That is the report's own
WEAKENED case -- a thinner challenge than the sampler was asked for -- and
refusing it silently would hide a real finding behind a wording fault. An arm
below holds that direction open so a future "tighten everything" repair cannot
swallow it.

A NOTE ON MY OWN ERROR, because it repeated a lesson already on the record
-----------------------------------------------------------------------
The first patch added the four causes to `bound_unavailable` and nothing to
`verdict`. Every one of the seven populations then raised
`TypeError: unsupported format string passed to NoneType.__format__` from the
success branch, which formats `advantage_bound_bits()` -- `None` for any named
cause. That is exactly the failure `e755490` recorded and it was caught by
running the probe before the pin existed. A cause with no verdict sentence is not
a fix, it is a crash one call later.
"""

import os
import subprocess
import sys
import types

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from pqct.zeta_grinding import GrindingReport  # noqa: E402

#: A literal BLOB id, read with `git cat-file blob`. Never `HEAD~1`, never
#: `HEAD`: the subject is this file at the commit before the fix.
PRE_FIX_BLOB = "f4510650c4740aab5b64460d679c9a4f9415188e"


def _report(**kw):
    base = dict(attempts=1000, minimum_peak_seen=64, nominal_peak=64,
                peak_ever_below_nominal=False, zero_divisors_found=0,
                minimum_weight_seen=56, nominal_weight=56)
    base.update(kw)
    return GrindingReport(**base)


#: The measured populations. `cause` is what the fix must name; `None` means the
#: report is CLEAN and must keep publishing the success sentence.
POPULATIONS = {
    "clean": ({}, None),
    "min_above_nominal": ({"minimum_weight_seen": 500},
                          "minimum_weight_exceeds_nominal"),
    "min_is_bool": ({"minimum_weight_seen": True},
                    "minimum_weight_not_a_count"),
    "min_is_float": ({"minimum_weight_seen": 2.5},
                     "minimum_weight_not_a_count"),
    "nominal_is_str": ({"nominal_weight": "56"},
                       "nominal_weight_not_a_count"),
    "nominal_negative": ({"nominal_weight": -56},
                         "nominal_weight_negative"),
    "both_negative": ({"minimum_weight_seen": -1, "nominal_weight": -56},
                      "nominal_weight_negative"),
}


# ----------------------------------------------------------------- the fix ---

@pytest.mark.parametrize("name", sorted(POPULATIONS))
def test_the_cause_names_the_weight_population(name):
    overrides, expected = POPULATIONS[name]
    assert _report(**overrides).bound_unavailable == expected, name


@pytest.mark.parametrize("name", sorted(POPULATIONS))
def test_every_named_cause_still_yields_a_verdict(name):
    """A cause with no verdict sentence is a crash one call later.

    This is the arm that would have caught my own first patch: it added the
    causes and not the sentences, and the success branch then formatted a
    `None` advantage. Asserting the verdict is a non-empty STRING is the whole
    point -- `pytest.raises(TypeError)` here would enshrine the bug.
    """
    overrides, expected = POPULATIONS[name]
    verdict = _report(**overrides).verdict
    assert isinstance(verdict, str) and verdict, name
    if expected is not None:
        assert verdict != _report().verdict, (
            "%s published the CLEAN verdict over a contradictory report" % name)


def test_a_minimum_below_nominal_is_left_open():
    """THE DELIBERATE OMISSION. A thin challenge is a finding, not a typo.

    If this ever starts naming a cause, a real weakened-challenge report has
    been reclassified as a malformed one and the operator is told to fix their
    arithmetic instead of looking at the sampler.
    """
    report = _report(minimum_weight_seen=12)
    assert report.bound_unavailable is None, (
        "a minimum weight below nominal is the WEAKENED case this report "
        "exists to surface; it must not be refused as a contradiction")


def test_the_weight_fields_are_still_published_in_json():
    """Purely additive: the fields keep their own names and values."""
    payload = _report(minimum_weight_seen=500).summary()
    assert payload["minimum_weight_seen"] == 500, payload
    assert payload["nominal_weight"] == 56, payload
    assert payload["log2_grinding_bound_unavailable"] == \
        "minimum_weight_exceeds_nominal", payload


# --------------------------------------------------- NEGATIVE CONTROL --------

def _load_pre_fix():
    """The pre-fix module, exec'd from its pinned BLOB, outside the tree.

    `pqct.zeta_grinding` imports its siblings relatively, so `__package__` must
    be set before exec -- the sibling idiom in this repository.
    """
    raw = subprocess.run(
        ["git", "-C", REPO_ROOT, "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True)
    if raw.returncode != 0:
        raise AssertionError(
            "pinned pre-fix blob %s unavailable (%s), so this control cannot "
            "run and the guard is unproven"
            % (PRE_FIX_BLOB, raw.stderr.decode("utf-8", "replace")[:200]))
    source = raw.stdout.decode("utf-8")
    assert "minimum_weight_exceeds_nominal" not in source, (
        "the pinned blob already carries the new cause; wrong artifact")
    assert "peak_exceeds_nominal" in source, (
        "the pinned blob predates the peak fix, so it is not the commit "
        "before THIS fix")

    name = "pqct._pre_fix_zeta_grinding_weight"
    module = types.ModuleType(name)
    module.__file__ = REPO_ROOT + "/pqct/zeta_grinding.py"
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


def test_control_the_pre_fix_blob_publishes_one_all_clear_for_all_of_them():
    """NEGATIVE CONTROL, by value, on the seeded defect.

    The discriminator is not "a key is absent" -- an arm checking only absence
    would pass on a tree that published the field as a constant. It is that the
    pre-fix report COLLAPSES every population onto the success sentence, which
    is the defect itself.
    """
    pre = _load_pre_fix()
    special = {name: over for name, (over, expected) in POPULATIONS.items()
               if expected is not None}
    assert len(special) >= 6, sorted(special)

    verdicts = set()
    for name, overrides in sorted(special.items()):
        report = pre.GrindingReport(**{
            "attempts": 1000, "minimum_peak_seen": 64, "nominal_peak": 64,
            "peak_ever_below_nominal": False, "zero_divisors_found": 0,
            "minimum_weight_seen": 56, "nominal_weight": 56, **overrides})
        assert report.bound_unavailable is None, (
            "pre-fix %s already named a cause, so this pin is not measuring "
            "the defect" % name)
        verdicts.add(report.verdict)

    assert len(verdicts) == 1, (
        "the defect is that every weight population publishes ONE verdict; "
        "got %d distinct" % len(verdicts))
    only = verdicts.pop()
    assert "no favourable zeta" in only, (
        "the collapse must land on the SUCCESS sentence, not on some other "
        "shared sentence: %r" % only)
