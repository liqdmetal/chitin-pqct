"""A probe that was never asked printed the same verdict as one that answered NO.

THE DEFECT, MEASURED 2026-12-04 on this box by driving the real
`grinding_resistance` over fixtures differing only in the derivation mode and the
number of DISTINCT commitment variants:

    case                           distinct  variants  statement_fixed  verdict
    A adaptive=False, 20 variants  1         20        True   NOT GRINDABLE...
    B adaptive=True,  20 variants  20        20        True   GRINDABLE...
    C adaptive=True,  1 variant    1         1         True   NOT GRINDABLE...
    D adaptive=True,  20 IDENTICAL 1         1         True   NOT GRINDABLE...

Two independent faults.

1. `statement_fixed` was a HARDCODED literal `True` at the construction site --
   the only occurrence of the name anywhere in `pqct/` -- so it was not a
   measurement of anything. It was wrong in B as well: under `adaptive=True`
   zeta comes from statement PLUS commitments, so zeta is not "determined by the
   statement alone", and the report said the statement fixed it anyway.

2. A and C printed BYTE-IDENTICAL verdicts. A asked the question and got NO (the
   derivation ignores commitments by construction). C and D never asked it: an
   adaptive probe over one variant, or over twenty copies of one variant, has no
   variation to steer with, so `distinct_zetas == 1` is arithmetic about the
   FIXTURE. The verdict then asserted a property of the DERIVATION -- "zeta is
   determined by the statement alone, so it is a public parameter rather than an
   adaptive challenge" -- on the strength of a property of the fixture.

   This is the same absent-as-zero shape the rest of this repo keeps finding,
   moved onto the verdict axis: the answer was reported for every input,
   including the inputs on which the question was never put.

   The module's own test recorded the hazard and closed only half of it:
   `test_single_variant_is_trivially_unsteerable` says "Guard against a false
   pass: one variant always gives one zeta, so the test above needs MANY
   variants to mean anything", and it asserts `steerable` only. The `verdict`
   and `statement_fixed` published beside it were never corrected, so the
   sentence an operator reads was still the one the guard existed to prevent.

THE FIX derives two facts instead of stating one literal: `statement_fixed` is
`not adaptive` (the derivation's actual shape, so it cannot drift from the code),
and `probe_answered` requires an adaptive derivation AND at least two DISTINCT
variants. Three verdicts, because the remedies differ: GRINDABLE (act),
NOT GRINDABLE (the round can go), PROBE DEGENERATE (no answer -- supply two or
more distinct variants).

MY OWN PATCH ERROR, caught by running: my first replacement ended at the old
block's `),` while the summary dict's closing `}` sat outside it, which left an
unmatched brace and a SyntaxError. `ast.parse` before any commit is what caught
it; the bytes were then repaired by replacing the three-line tail.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

#: The PINNED PRE-FIX blob of pqct/nonadaptive_zeta.py. A literal BLOB id, read
#: with `git cat-file blob`: `git show <blob>:<path>` is a TREE lookup and dies
#: "bad object", which would make the control fail to load rather than fail by
#: value.
PRE_FIX_BLOB = "ead61db95d5fe14acd1760228bbef71022ece226"


def _load_pinned(blob_sha, module_name):
    """Materialise a pinned blob INSIDE the real package so relative imports work."""
    got = subprocess.run(["git", "-C", str(ROOT), "cat-file", "blob", blob_sha],
                         capture_output=True)
    if got.returncode != 0:
        pytest.fail("cannot read pinned blob %s: %s"
                    % (blob_sha, got.stderr.decode("utf-8", "replace")))
    target = ROOT / "pqct" / ("_pinned_%s.py" % module_name)
    target.write_bytes(got.stdout)
    try:
        spec = importlib.util.spec_from_file_location(
            "pqct." + module_name, target)
        module = importlib.util.module_from_spec(spec)
        sys.modules["pqct." + module_name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        target.unlink()


@pytest.fixture(scope="module")
def fixture_params():
    from pqct.hmc import bounded_ring_element
    from pqct.ring_challenge import RingChallengeParameters
    from pqct.ring_commitment import ToyParameters

    params = ToyParameters(n=8, q=12289, k=1)
    r = lambda v: bounded_ring_element(v, params)
    cp = RingChallengeParameters(4, 2)
    distinct = [((r((i, 0, 0, 0, 0, 0, 0, 0)),
                  r((i + 1, 0, 0, 0, 0, 0, 0, 0))),) for i in range(20)]
    return params, cp, distinct


# --------------------------------------------------------------------------
# statement_fixed is derived, not stored
# --------------------------------------------------------------------------

def test_statement_fixed_is_false_under_an_adaptive_derivation(fixture_params):
    """The arm that fails on a stored literal.

    Under `adaptive=True` zeta is hashed from statement AND commitments, so the
    statement does not fix it. MEASURED pre-fix: statement_fixed=True here.
    """
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    report = grinding_resistance(b"stmt", params, cp, distinct, adaptive=True)
    assert report.statement_fixed is False, (
        "zeta is derived from statement PLUS commitments here, yet the report "
        "says the statement fixed it")


def test_statement_fixed_is_true_under_a_statement_bound_derivation(fixture_params):
    """CONTROL: the honest case keeps its meaning."""
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    report = grinding_resistance(b"stmt", params, cp, distinct, adaptive=False)
    assert report.statement_fixed is True


# --------------------------------------------------------------------------
# a degenerate probe is not a finding
# --------------------------------------------------------------------------

def test_one_variant_answers_nothing(fixture_params):
    """C pre-fix printed A's sentence byte for byte."""
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    report = grinding_resistance(b"stmt", params, cp, distinct[:1], adaptive=True)
    assert report.distinct_variants == 1
    assert report.probe_answered is False
    assert "PROBE DEGENERATE" in report.summary()["verdict"], (
        "one variant was reported as a finding about the derivation")


def test_twenty_identical_variants_answer_nothing(fixture_params):
    """D: `attempts` is not variation.

    Twenty copies of one commitment is ONE fixture, so the adaptive derivation
    was never steered and nothing was measured about grinding.
    """
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    report = grinding_resistance(b"stmt", params, cp, [distinct[0]] * 20,
                                 adaptive=True)
    assert report.attempts == 20
    assert report.distinct_variants == 1
    assert report.probe_answered is False
    assert "PROBE DEGENERATE" in report.summary()["verdict"]


def test_the_two_opposite_cases_no_longer_share_a_verdict(fixture_params):
    """The measurement that named the defect: A and C were byte-identical.

    If the two verdicts collapse again this arm fails by name rather than by
    inference from four separate assertions.
    """
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    answered_no = grinding_resistance(b"stmt", params, cp, distinct,
                                      adaptive=False).summary()["verdict"]
    never_asked = grinding_resistance(b"stmt", params, cp, distinct[:1],
                                      adaptive=True).summary()["verdict"]
    assert answered_no != never_asked, (
        "a derivation measured to ignore commitments and a fixture that never "
        "moved one still print the same sentence")


def test_a_genuine_grindable_run_still_says_grindable(fixture_params):
    """CONTROL: the adaptive answer keeps its exact sentence."""
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    summary = grinding_resistance(b"stmt", params, cp, distinct,
                                  adaptive=True).summary()
    assert summary["distinct_zetas"] == 20
    assert summary["steerable"] is True
    assert summary["verdict"].startswith("GRINDABLE:")


def test_the_answered_no_verdict_no_longer_claims_a_fixed_statement(fixture_params):
    """The old sentence said "under a fixed statement" for BOTH derivations.

    It was true only of the statement-bound one; under `adaptive=True` the
    statement does not fix zeta, so the clause was a false premise even when the
    conclusion happened to hold.
    """
    from pqct.nonadaptive_zeta import grinding_resistance

    params, cp, distinct = fixture_params
    verdict = grinding_resistance(b"stmt", params, cp, distinct,
                                  adaptive=False).summary()["verdict"]
    assert verdict.startswith("NOT GRINDABLE:")
    assert "under a fixed statement" not in verdict


# --------------------------------------------------------------------------
# the negative control, BY VALUE, on the pinned pre-fix source
# --------------------------------------------------------------------------

def test_control_the_pre_fix_report_stores_the_literal_and_shares_one_verdict(
        fixture_params):
    """The pinned blob must demonstrate BOTH halves of the defect.

    Required to (a) lack the new fields entirely, and (b) print one verdict for a
    degenerate probe and a measured refusal. If (a) passes, the blob is not the
    pre-fix source and this control measures nothing.
    """
    pre = _load_pinned(PRE_FIX_BLOB, "pinned_nonadaptive_zeta")
    params, cp, distinct = fixture_params

    answered_no = pre.grinding_resistance(b"stmt", params, cp, distinct,
                                          adaptive=False)
    never_asked = pre.grinding_resistance(b"stmt", params, cp, distinct[:1],
                                          adaptive=True)

    # (a) the new facts did not exist
    assert not hasattr(answered_no, "probe_answered"), (
        "the pinned pre-fix report already has probe_answered, so it is not the "
        "pre-fix source")
    assert not hasattr(answered_no, "distinct_variants")

    # (b) the defect stated positively, both halves
    assert answered_no.statement_fixed is True
    adaptive_report = pre.grinding_resistance(b"stmt", params, cp, distinct,
                                              adaptive=True)
    assert adaptive_report.statement_fixed is True, (
        "the pre-fix blob did not store the literal, so this control is not "
        "biting on the statement_fixed half")
    assert (answered_no.summary()["verdict"]
            == never_asked.summary()["verdict"]), (
        "the pre-fix blob did not print one verdict for both cases, so this "
        "control is not biting on the verdict half")
