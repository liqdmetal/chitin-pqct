"""`describe()` published an exactness figure with no word about whose profile it was.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O against the live module.

`range_policy.describe(bit_width, q)` is the record an operator reads to learn
what the policy says about THEIR profile. One of its keys is
`conservation_is_exact`, and that key was produced by `conservation_is_exact()`
called with NO arguments — so it measured the fixed probe profile
(`PROBE_BIT_WIDTH` 15, `PROBE_MODULUS` 12289) whatever profile the caller asked
about.

Measuring the fixed probe is CORRECT in itself: exactness is a property of the
CODE, and the probe profile is the one place an exact-integer check and a mod-q
check are distinguishable at all. What was missing is the attribution.

WHY IT MATTERS, and it is this tree's own sibling that proves it. `conservation_probe`
REFUSES to answer for a profile where the modulus covers the bit width, and its
message gives the reason: with 2^k <= q, no two in-range amounts are congruent,
so "an exact check cannot be told from a mod-q one" and "reporting a figure
would answer a question the profile cannot ask". Measured three profiles through
`describe`:

    profile          covers   top-level exact   conservation_probe(profile)
    (15, 12289)      False    True              ANSWERS
    (8, 1000003)     True     True              REFUSES
    (1, 3)           True     True              REFUSES

For the two covering profiles the module's own function declines to answer --
and the record it returned still carried `conservation_is_exact: True` at the
top level, with nothing except the nested sub-record to distinguish it from a
figure measured on the caller's profile. The one consumer that reads that key
for a caller-supplied profile (`tests/test_amount_ceiling.py`, the paper profile
at 64-bit amounts against a 49-bit q) is in exactly that covering case.

So a reader comparing the record to their own profile could conclude the
exactness property had been established FOR THEIR PROFILE, when the module's own
probe says that question cannot be asked there.

THE FIX states the attribution instead of moving the number. `True` is a true
statement about the code in every case, and three existing pins read it; flipping
it to None for covering profiles would trade one silence for another and would
be the wrong repair -- the code has not stopped being exact, the reader was never
told which question the answer belongs to. The record now carries:

    conservation_is_exact_about_this_profile     bool
    conservation_is_exact_measured_on            {"bit_width": .., "q": ..}
    conservation_is_exact_not_measurable_here    None | a sentence naming why

and the probe is called ONCE so the record cannot publish two different figures
for one measurement.

WHAT IS ASSERTED
    GUARD (each fails on the module pinned from the pre-fix blob):
        * a covering profile's record says the figure is NOT about this profile
        * a covering profile's record names WHY it cannot be measured there
        * a probe-matching profile's record says the figure IS about it
        * the reported measurement profile is the probe's, and is stated
        * the exactness value still equals the probe's own `exact` field
    KEPT (pass on both trees, so the fix cannot regress them):
        * a covering profile is still a legal profile (coverage is a report)
        * a collision witness is still total on the widening family
    CONTROL (by value, on the pre-fix blob):
        * the pre-fix record carries NONE of the three attribution keys, so the
          control measures the missing attribution rather than a mere difference
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct import range_policy  # noqa: E402

#: pqct/range_policy.py at HEAD fa16f9a, i.e. the tree whose `describe` published
#: the probe's exactness beside the caller's profile with no attribution. Pinned
#: by BLOB, never HEAD.
PRE_FIX_BLOB = "c492b5197371eb904631cda470c12dbbeaaad877"

ATTRIBUTION_KEYS = (
    "conservation_is_exact_about_this_profile",
    "conservation_is_exact_measured_on",
    "conservation_is_exact_not_measurable_here",
)

#: A profile where 2^k <= q, so the probe cannot be told from a mod-q check.
COVERING = (8, 1000003)
#: The probe's own profile.
PROBE = (range_policy.PROBE_BIT_WIDTH, range_policy.PROBE_MODULUS)


def _load_pre_fix(blob: str):
    proc = subprocess.run(["git", "-C", str(REPO), "cat-file", "blob", blob],
                          capture_output=True)
    if proc.returncode != 0:
        pytest.fail("cannot read pinned pre-fix blob %s: %s"
                    % (blob, proc.stderr.decode("utf-8", "replace")[:200]))
    raw = proc.stdout
    assert raw, "git returned no bytes for the recorded pre-fix blob"
    text = raw.decode("utf-8")
    assert "conservation_is_exact_about_this_profile" not in text, (
        "the pinned blob already states the attribution; it is not pre-fix")
    assert "'conservation_is_exact': conservation_is_exact()," in text, (
        "the pinned blob does not carry the unattributed call, so it is not the "
        "tree this pin is about")

    # Materialised in a TEMP dir, never inside the repo tree.
    tmp = Path(tempfile.mkdtemp(prefix="chitin-range-prefix-"))
    try:
        dest = tmp / "_range_policy_prefix.py"
        dest.write_bytes(raw)
        spec = importlib.util.spec_from_file_location(
            "pqct._range_policy_prefix", dest)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["pqct._range_policy_prefix"] = mod
        spec.loader.exec_module(mod)
    finally:
        # Nothing cleans the temp dir for us: a run that left it behind left
        # one per load. The file only has to outlive exec_module.
        shutil.rmtree(tmp, ignore_errors=True)
    return mod


# ---------------------------------------------------------------------- premise

def test_premise_a_covering_profile_really_cannot_be_probed():
    """Without this the whole pin could be measuring my own bad profile choice."""
    covers = range_policy.modulus_covers_amounts(*COVERING)
    assert covers is True, COVERING
    with pytest.raises(range_policy.RangePolicyError) as excinfo:
        range_policy.conservation_probe(*COVERING)
    message = str(excinfo.value)
    assert "cannot be told" in message, message
    assert "covers width" in message, message


def test_premise_the_probe_profile_itself_can_be_probed():
    """The other half: the matching case must be a case that ANSWERS."""
    assert range_policy.modulus_covers_amounts(*PROBE) is False, PROBE
    probe = range_policy.conservation_probe(*PROBE)
    assert probe["available"] is True, probe


# ------------------------------------------------------------------------ guard

def test_a_covering_profile_says_the_figure_is_not_about_it():
    record = range_policy.describe(*COVERING)
    assert record["conservation_is_exact_about_this_profile"] is False, (
        "a covering profile reported the exactness figure as its own, while the "
        "module's own probe refuses to answer for it: %r" % (record,))
    assert record["conservation_is_exact_measured_on"] == {
        "bit_width": range_policy.PROBE_BIT_WIDTH,
        "q": range_policy.PROBE_MODULUS,
    }, record["conservation_is_exact_measured_on"]


def test_a_covering_profile_names_why_it_cannot_be_measured_there():
    record = range_policy.describe(*COVERING)
    reason = record["conservation_is_exact_not_measurable_here"]
    assert reason, (
        "a covering profile said the figure was measured elsewhere but not why "
        "it could not be measured here: %r" % (record,))
    # The fact, not the phrasing: the modulus covers the width, so the two
    # checks are indistinguishable. Both halves are what the probe's own refusal
    # message names.
    assert "covers width" in reason, reason
    assert "cannot be told" in reason, reason


def test_a_matching_profile_says_the_figure_is_about_it():
    """The arm that proves the others are not vacuous.

    A fix that stamped `not_measurable_here` on EVERY record would satisfy both
    guards above while telling every caller their profile had not been measured.
    """
    record = range_policy.describe(*PROBE)
    assert record["conservation_is_exact_about_this_profile"] is True, record
    assert record["conservation_is_exact_not_measurable_here"] is None, (
        "the probe's own profile was told its figure could not be measured "
        "there: %r" % (record,))
    assert record["conservation_is_exact_measured_on"] == {
        "bit_width": PROBE[0], "q": PROBE[1]}


def test_the_published_figure_equals_the_probe_it_names():
    """The value must still be DERIVED, which is what an earlier fix established.

    `conservation_is_exact` was once `return True`, a frozen literal publishing a
    property of code it never read. Attribution must not reintroduce that: the
    figure has to equal the `exact` field of the probe whose profile it names.
    """
    for profile in (COVERING, PROBE, (64, 12289)):
        record = range_policy.describe(*profile)
        assert record["conservation_is_exact"] is (
            record["conservation_probe"]["exact"]), profile


# ------------------------------------------------------------------------- kept

def test_a_covering_profile_is_still_a_legal_profile():
    """Coverage has never been a rejection and must not become one."""
    record = range_policy.describe(*COVERING)
    assert record["modulus_covers_amounts"] is True
    assert record["collision_witness"] is None
    assert record["collision_exists"] is False


def test_the_witness_is_still_total_on_the_widening_family():
    """The family the witness once returned None for: q = 2^k - 1, k in 2..11."""
    for k in range(2, 12):
        q = (1 << k) - 1
        witness = range_policy.collision_witness(k, q)
        assert witness is not None, (k, q)
        small, large = witness
        assert small != large, (k, q, witness)
        assert (small - large) % q == 0, (k, q, witness)


# ---------------------------------------------------------------------- control

def test_the_pre_fix_record_stated_no_attribution_at_all():
    """By value: the pinned blob must be MISSING the keys, not merely different."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    record = pre.describe(*COVERING)
    for key in ATTRIBUTION_KEYS:
        assert key not in record, (
            "the pre-fix blob already published %r, so this control cannot "
            "measure the missing attribution: %r" % (key, record))
    # It still published the figure, unattributed -- so the control measures a
    # silent record rather than a record that said nothing at all.
    assert record["conservation_is_exact"] is True, record
    assert pre.modulus_covers_amounts(*COVERING) is True
