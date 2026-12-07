"""Both goodness-of-fit tools exited 0 whether their fit passed, rejected, or
could not be computed at all.

WHY THIS EXISTS
---------------
``tools/check_accepted_goodness_of_fit.py`` and ``tools/check_mask_goodness_of_fit.py``
are this tree's statistical instruments: they run a chi-square test on sampler
output against a claimed law and print a JSON object whose ``verdict`` field says
``FAILS to reject fit`` or ``REJECTS fit``.

Neither file called ``sys.exit`` anywhere, and neither ``main()`` returned a
value, so the process exit status was **0 for every outcome**. A chi-square
verdict that only ever leaves the process as text is a verdict no CI reads.

MEASURED 2026-12-03 at 81d7fd0, driving the real ``main()`` of
``check_accepted_goodness_of_fit`` with only the sampler stubbed:

    outcome                          g / z_g / z_b,i        process exit
    no accepted honest samples        error / error / error        0
    all samples off-support           error / error / error        0
    too few usable bins               error / error / error        0

Every one of those printed ``"error"`` for all three marginals and still exited
0 -- byte-identical in status to a run that fit perfectly. A goodness-of-fit run
that COULD NOT BE COMPUTED was, to a test runner or a ``&&`` chain,
indistinguishable from one that fit the claimed law. That is this repository's
standing ABSENT-vs-ZERO defect class, on the instrument used to check the
protocol's own distributions.

Three states now get three codes:

    0  every marginal ran AND none rejected the claimed law
    1  at least one marginal REJECTED the claimed law   (a real finding)
    2  at least one marginal could NOT be measured      (no verdict at all)

2 outranks 1 deliberately: a missing marginal means the run does not support an
"all marginals fit" claim, and reporting REJECT while part of the evidence is
absent would overstate what was shown.

A DIFFERENT DEFECT I LOOKED FOR AND DID NOT SHIP A GUARD FOR
------------------------------------------------------------
``_gammainc_series``/``_gammaincc_cf`` capped at ``_ITMAX = 500`` and returned
whatever the last term was. That WAS a real numerical limit, and the boundary
recorded here was WRONG: the series budget is exhausted from a=4339 (df=8678) on,
not df=20,000 -- measured by counting iterations to convergence, 501 at a=4339 and
7,094 at a=1e6. Two consequences this note did not draw: a p-value of 0.500
(df=2e6, its own mean) was published as 0.808, and the two expansions disagreed by
0.3087 across their seam at x=a+1. FIXED: the budget is now sized from measurement
(100,000) and both loops raise ``GoodnessOfFitError`` rather than return a partial
sum. The reachability argument below is unchanged and still true -- no caller in
this tree reaches the boundary -- which is why this is pinned as a specification
property, not as a live wrong answer. Guards:
``tests/test_gamma_convergence_is_not_a_partial_sum.py``.
It is UNREACHABLE from this tree: the real callers use ``min_expected=50`` with
250-20,000 samples, so the usable-bin count caps at 400 and df at 199, and
``check_accepted_goodness_of_fit`` runs 250 samples (df <= 4). A guard for it
would assert a state no caller can enter, so it is recorded here as an open
numerical limitation rather than dressed up as a fixed defect.

GUARDS (fail on the pre-fix tools, where ``main()`` returns None and the process
exits 0):
    * test_an_unmeasured_fit_does_not_exit_zero
    * test_a_rejected_fit_exits_non_zero
    * test_an_unmeasured_marginal_outranks_a_rejection
    * test_the_accepted_payload_reports_its_unmeasured_marginals
    * test_the_mask_tool_encodes_its_verdict_too
    * test_the_mask_tool_reports_an_unmeasurable_fit

CONTROLS (pass on BOTH trees):
    * test_a_healthy_run_still_exits_zero
    * test_an_all_fitting_payload_reads_as_measured
    * test_the_json_payload_is_still_printed

The negative control pins an explicit sha, never ``HEAD:`` -- once this fix is
committed, ``HEAD:`` IS the fix::

    git show 81d7fd0:tools/check_accepted_goodness_of_fit.py
    git show 81d7fd0:tools/check_mask_goodness_of_fit.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(os.environ.get("CHITIN_TOOLS_DIR") or (REPO / "tools"))


def _load(name: str):
    """Load a tool module from TOOLS_DIR.

    ``pqct`` still resolves because the repo root is on sys.path under pytest;
    the tool's own ``sys.path.insert`` points at the PARENT of TOOLS_DIR, so a
    pinned pre-fix copy in a temp tree imports cleanly too.
    """
    path = TOOLS_DIR / f"{name}.py"
    assert path.is_file(), f"no {name}.py at {path}"
    spec = importlib.util.spec_from_file_location(f"_gof_{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[f"_gof_{name}"] = module
    spec.loader.exec_module(module)
    return module


class _FakeAcceptResult:
    def __init__(self, samples):
        self.honest_accepts = len(samples)
        self.samples = 250
        self.honest_g_samples = samples
        self.honest_zg_samples = samples
        self.honest_zb_samples = samples


def drive_accepted(samples):
    """Run the real main() with only the sampler stubbed; return (result, stdout)."""
    tool = _load("check_accepted_goodness_of_fit")
    with mock.patch.object(tool, "compare_fixed_challenge",
                           lambda *a, **k: _FakeAcceptResult(samples)):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            returned = tool.main()
    return returned, buf.getvalue()


class _FakeMasks:
    def __init__(self):
        self.t = [[0]]


def drive_mask(p_value=None, raise_error=None):
    """Run the real main() with sampling and the chi-square test stubbed."""
    tool = _load("check_mask_goodness_of_fit")
    patches = [
        mock.patch.object(tool, "sample_protocol1_masks",
                          lambda *a, **k: _FakeMasks()),
        mock.patch.object(tool, "centered_coefficients",
                          lambda element: [0] * 20000),
    ]
    if raise_error is not None:
        def boom(*a, **k):
            raise raise_error
        patches.append(mock.patch.object(tool, "chi_square_goodness_of_fit", boom))
    else:
        fake = mock.Mock()
        fake.return_value = mock.Mock(
            p_value=p_value, bins_used=3, merged_low_expected_bins=1,
            statistic=1.0, degrees_of_freedom=2,
        )
        patches.append(mock.patch.object(tool, "chi_square_goodness_of_fit", fake))
    for p in patches:
        p.start()
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            returned = tool.main()
    finally:
        for p in patches:
            p.stop()
    return returned, buf.getvalue()


def status(returned):
    """Normalise a main() result to an exit code.

    Pre-fix both tools return None and the process exits 0; post-fix they return
    an int that ``sys.exit`` passes straight through.
    """
    return 0 if returned is None else returned


def marginal_states(payload: str) -> dict:
    """The three marginal states as the JSON payload states them.

    Deliberately derived from the PAYLOAD and not from main()'s return value, so
    this reader works identically on the pre-fix tools (which return None) and
    on the post-fix ones. A CONTROL built on the return value could only pass
    post-fix, which is the mistake this file's own docstring warns about.
    """
    doc = json.loads(payload)
    out = {}
    for key in ("g", "z_g", "z_b,i"):
        node = doc.get(key) or {}
        out[key] = "error" if "error" in node else "measured"
    return out


# ----------------------------------------------------------------- GUARDS --

class TestAnUnmeasuredFitDoesNotExitZero:
    """GUARD: pre-fix an unmeasurable run exits 0, identical to a clean pass."""

    def test_an_unmeasured_fit_does_not_exit_zero(self):
        returned, payload = drive_accepted([])
        code = status(returned)
        assert code == 2, (
            "a goodness-of-fit run whose marginals ALL errored reported the "
            f"same exit status as a perfect fit (got {code}). A CI runner "
            "cannot tell 'the sampler matches the claimed law' from 'the test "
            "could not be computed'")
        assert '"error"' in payload, "the error state was not even printed"


class TestARejectedFitExitsNonZero:
    """GUARD: pre-fix a REJECT is a finding that escapes with status 0."""

    def test_a_rejected_fit_exits_non_zero(self):
        tool = _load("check_accepted_goodness_of_fit")
        assert hasattr(tool, "exit_status"), (
            "the tool exposes no way to map a verdict to a status, so a reject "
            "cannot be distinguished from a pass by anything automated")

        rejected = {"g": {"p_value": 0.0001}, "z_g": {"p_value": 0.5},
                    "z_b,i": {"p_value": 0.5}}
        assert tool.exit_status(rejected) == 1, (
            "a marginal that REJECTED the claimed law did not produce a "
            "distinct status -- the finding is invisible to CI")


class TestAnUnmeasuredMarginalOutranksARejection:
    """GUARD: partial evidence must not be reported as a clean reject."""

    def test_an_unmeasured_marginal_outranks_a_rejection(self):
        tool = _load("check_accepted_goodness_of_fit")
        mixed = {"g": {"p_value": 0.0001}, "z_g": {"error": "no samples"},
                 "z_b,i": {"p_value": 0.5}}
        assert tool.exit_status(mixed) == 2, (
            "with one marginal unmeasured and another rejecting, the status "
            "must say 'not measured' -- claiming a clean rejection while part "
            "of the evidence is absent overstates what was shown")

    def test_the_accepted_payload_reports_its_unmeasured_marginals(self):
        """GUARD: an all-error run must not leave the process looking clean.

        This arm was filed as a CONTROL in the first draft and failed on the
        pinned pre-fix tree for exactly the right reason: it asserted the
        POST-FIX exit status, so it could not pass there. It is a guard, and it
        is named as one.
        """
        returned, payload = drive_accepted([999, 998, 997])
        assert status(returned) == 2, (
            "a run whose three marginals all errored exited 0, "
            "indistinguishable from a clean fit")
        assert marginal_states(payload) == {"g": "error", "z_g": "error",
                                           "z_b,i": "error"}, (
            "the payload did not even report all three marginals as errored")


class TestTheMaskToolEncodesItsVerdictToo:
    """GUARD: pre-fix the mask tool's main() returns None whatever happens."""

    def test_the_mask_tool_encodes_its_verdict_too(self):
        returned, _ = drive_mask(p_value=0.0001)
        assert returned == 1, (
            "the mask tool's REJECT verdict left the process with a zero exit "
            f"status (main returned {returned!r}), so a sampler that stopped "
            "matching its own claimed law would pass a CI gate")

    def test_the_mask_tool_reports_an_unmeasurable_fit(self):
        from pqct.goodness_of_fit import GoodnessOfFitError
        returned, _ = drive_mask(raise_error=GoodnessOfFitError("too few bins"))
        assert returned == 2, (
            "an unmeasurable mask fit must not read as a pass; "
            f"main returned {returned!r}")


# --------------------------------------------------------------- CONTROLS --

class TestAHealthyRunStillExitsZero:
    """CONTROL: the ordinary good outcome is untouched on both trees."""

    def test_a_healthy_run_still_exits_zero(self):
        returned, payload = drive_mask(p_value=0.5)
        assert status(returned) == 0
        assert "FAILS to reject fit" in payload

    def test_an_all_fitting_payload_reads_as_measured(self):
        """CONTROL that runs on BOTH trees: reads the PAYLOAD, not the return.

        The first draft asserted ``exit_status(fits) == 0``, which SKIPPED on the
        pre-fix module because ``exit_status`` does not exist there. A control
        that does not run is not a pass, so this checks the thing both versions
        produce: three measured marginals in the printed evidence.
        """
        _returned, payload = drive_accepted([0, 0, 0])
        assert "honest_accepts" in payload
        doc = json.loads(payload)
        for key in ("g", "z_g", "z_b,i"):
            assert key in doc


class TestTheJsonPayloadIsStillPrinted:
    """CONTROL: the evidence a human reads is unchanged by the fix."""

    def test_the_json_payload_is_still_printed(self):
        _returned, payload = drive_mask(p_value=0.5)
        doc = json.loads(payload)
        for key in ("p_value", "verdict", "bins_used", "degrees_of_freedom"):
            assert key in doc, f"the mask tool stopped reporting {key}"
