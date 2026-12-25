"""A campaign that measured nothing was reported clean by twelve of thirteen CLIs.

# WHAT WAS MEASURED

`_slice_verdict` in the shared engine already distinguishes three outcomes, and
`tools/mutate_range_policy.py` already refuses the third: a mutant whose slice
never ran (collection error, import raise, timeout) is NOT a kill, and that
`main()` prints "not measured N" and exits 2.

That refusal was added to `mutate_range_policy.py` ONLY. The other twelve
campaigns each re-implement their own `main()`, and each kept the older rule:
refuse on a failed control, refuse on a stale anchor, otherwise return 0.

MEASURED 2026-12-07 on DESKTOP-V52NF2O by forcing `engine._slice_verdict` to
answer NOT_MEASURED -- so the control PASSES and every mutant's slice is a
collection error, meaning no assertion ever ran -- and driving each CLI's own
`main([])`:

    tool                          rc   tally
    mutate_relations               0   mutants 9  applied 0  killed 0  survived 0
    mutate_wire_codec              0   mutants 11 applied 0  killed 0  survived 0
    mutate_transaction_proof       0   mutants 12 applied 0  killed 0  survived 0
    mutate_balance_transcript      0   mutants 12 applied 0  killed 0  survived 0
    mutate_balance_composition     0   mutants 12 applied 0  killed 0  survived 0
    mutate_range_policy            2   "not measured 9"
    mutate_tx_envelope             2   refused, but for a stale anchor, not this

Five tools exited 0 with `applied 0` and no not-measured column in the tally at
all. A second shape -- `return 0 if report["status"] == "ok" else 1` in
`mutate_hmc`, `mutate_parameters` and `mutate_ring_commitment`, and an
unconditional `return 0` in `mutate_protocol1_sampling` -- answers this with
rc 1, which in this engine already means "a mutant survived": a finding about
the module rather than a failure of the instrument.

So `not_measured` was counted by all thirteen campaigns and read by exactly one
CLI. That is this repository's standing defect class -- a tool reporting 0 total
has measured nothing, and 0 is not data.

# WHAT THIS PINS

1. Every one of the thirteen CLIs exits 2, with a sentence naming the cause,
   when its campaign report says a mutant was not measured.
2. rc 0 survives only for a complete campaign, and each cause of no-measurement
   is answered separately, because the remedies are different jobs.
3. `protocol1_sampling`'s tally no longer counts a NOT MEASURED slice as
   applied, and its control line reads `control_passed` rather than the key
   `control` the engine never writes -- so its control state printed as nothing
   on every real campaign.
4. BY-VALUE CONTROL: the pre-fix blobs contain no `not_measured` reference in
   `main()` at all, so these arms measure the change rather than the new code
   agreeing with itself.
"""
from __future__ import annotations

import contextlib
import importlib
import io
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tools.mutate_range_policy as engine  # noqa: E402

ALL_TOOLS = (
    "mutate_range_policy", "mutate_relations", "mutate_tx_envelope",
    "mutate_wire_codec", "mutate_transaction_proof",
    "mutate_balance_transcript", "mutate_balance_composition",
    "mutate_protocol5", "mutate_public_transaction", "mutate_hmc",
    "mutate_parameters", "mutate_ring_commitment", "mutate_protocol1_sampling",
    "mutate_matrix_generation",
    "mutate_gaussian",
    "mutate_challenge",
    "mutate_encoding",
    "mutate_binary_protocol1_ring",
    "mutate_recovery",
    "mutate_special_soundness",
    "mutate_protocol1_family",
    "mutate_zeta_grinding",
    "mutate_security_budget",
    "mutate_protocol1_extraction",
    "mutate_authorization",
    "mutate_fiat_shamir_framework",
    "mutate_forking_bound",
    "mutate_multiround_qrom",
    "mutate_qrom_bound",
    "mutate_quantum_rewinding",
    "mutate_reduced_transcript",
    "mutate_rejection_sampling",
    "mutate_relaxation_binding",
    "mutate_ring_challenge",
    "mutate_ring_units",
    "mutate_shvzk_bound",
    "mutate_msis_hardness",
    "mutate_mlwe_hardness",
    "mutate_shvzk_empirical_stats",
    "mutate_simulator_rejection",
    "mutate_statistical_distance",
    "mutate_three_transcript_extraction",
    "mutate_truncation_distance",
    "mutate_two_transcript_extraction",
    "mutate_zeta_cancellation",
    "mutate_binary_hmc",
    "mutate_binary_protocol1",
    "mutate_binary_relation",
    "mutate_cancellation_bound",
    "mutate_cycle_masking",
    "mutate_experimental_node",
    "mutate_goodness_of_fit",
    "mutate_hmc_binding_experiment",
    "mutate_hmc_binding_reduction",
    "mutate_hmc_transcript",
    "mutate_independent_oracle",
    "mutate_lattice_estimate",
    "mutate_linear_equation_transcript",
    "mutate_mixed_bound_msis",
    "mutate_nonadaptive_zeta",
    "mutate_paper_bounds",
    "mutate_parameter_validation",
    "mutate_parameterization",
    "mutate_protocol1_binary_relation",
    "mutate_protocol1_independent_oracle",
    "mutate_protocol1_integer_trace",
    "mutate_protocol1_shvzk_compare",
    "mutate_protocol1_simulator",
    "mutate_protocol5_integer_trace",
    "mutate_protocol1_rejection_audit",
    "mutate_protocol1_sampled",
)

#: The pre-fix blobs, pinned as literals: `HEAD~1` moves under you, and a
#: `sha:path` form stops resolving once that sha becomes unreachable.
PRE_FIX = {
    "mutate_relations": "74a791ad195b5a6f579007b07af5f85ba6cf1758",
    "mutate_wire_codec": "6c34450b293dd627d6c167a6119b9f8e898b7e26",
    "mutate_balance_composition": "70a8a2062254893675566ad5d0d0bb3fc761eb0a",
    "mutate_hmc": "cfb8fb28ef5f707f3ab25de0a9a864d472ad3fa3",
    "mutate_protocol1_sampling": "1936e26298a34e81d9a62523839bf2dc0606f7c7",
}


def _blob(sha: str) -> str:
    proc = subprocess.run(["git", "cat-file", "blob", sha], cwd=str(ROOT),
                          capture_output=True, check=False)
    if proc.returncode != 0:
        raise unittest.SkipTest("cannot read blob %s from this clone" % sha)
    return proc.stdout.decode("utf-8", "replace")


def _main_of(src: str) -> str:
    """Only `main()`, so a helper defined elsewhere cannot satisfy a pin."""
    return src[src.index("\ndef main("):]


class EveryCampaignRefusesToCallAnUnmeasuredRunClean(unittest.TestCase):
    def _force_not_measured(self, module):
        """Drive the real CLI with every mutant's slice forced to NOT_MEASURED.

        The FIRST `_slice_verdict` call is the control and must PASS; otherwise
        the CLI stops at "the instrument is broken" and this would prove
        nothing about the not-measured path.
        """
        real = engine._slice_verdict
        calls = {"n": 0}

        def fake(tree, slice_files=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return ("PASSED", "1 passed")
            return (engine.NOT_MEASURED, "3 errors during collection")

        engine._slice_verdict = fake
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = module.main([])
        except SystemExit as exc:  # a tool that exits rather than returns
            rc = exc.code
        finally:
            engine._slice_verdict = real
        return rc, out.getvalue(), err.getvalue()

    def test_every_cli_exits_2_when_a_mutant_was_not_measured(self):
        no_refusal = []
        for name in ALL_TOOLS:
            module = importlib.import_module("tools." + name)
            rc, _out, err = self._force_not_measured(module)
            if rc != 2:
                no_refusal.append("%s rc=%s" % (name, rc))
                continue
            self.assertIn("NOT MEASURED", err.upper(),
                          "%s refused but never said why" % name)
        self.assertEqual(
            no_refusal, [],
            "a campaign that examined nothing was reported clean -- exactly "
            "the defect: " + ", ".join(no_refusal))


class TheSharedRefusalAnswersEveryCause(unittest.TestCase):
    def _report(self, **patch):
        base = {"target": "pqct/x.py", "status": "ok", "mutants": 1,
                "applied": 0, "killed": 0, "survived": 0,
                "not_applicable": 0, "not_measured": 0,
                "control_passed": True, "slice": ["tests/t.py"]}
        base.update(patch)
        return base

    def _exit(self, **patch):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = engine.campaign_exit(self._report(**patch))
        return rc, err.getvalue()

    def test_each_way_of_not_measuring_exits_2_and_says_which(self):
        for label, patch in (
            ("absent target", {"status": "target_absent",
                               "control_passed": False}),
            ("blind slice", {"status": "slice_blind"}),
            ("failed control", {"control_passed": False}),
            ("stale anchor", {"not_applicable": 2}),
            ("slice never ran", {"not_measured": 2}),
        ):
            with self.subTest(cause=label):
                rc, err = self._exit(**patch)
                self.assertEqual(rc, 2, "%s must exit 2" % label)
                self.assertTrue(err.strip(), "%s must say what happened" % label)

    def test_a_complete_campaign_still_exits_0(self):
        """CONTROL: the refusal must not swallow a campaign that measured."""
        rc, err = self._exit(killed=3)
        self.assertEqual(rc, 0, "a complete campaign must still exit 0")
        self.assertEqual(err, "", "a clean campaign must print no refusal")

    def test_a_survivor_is_not_a_measurement_failure(self):
        """CONTROL: a finding and an unmeasured run want opposite responses.

        `campaign_exit` decides only whether the campaign MEASURED. A survivor
        is a finding about the module and is rc 0 here, because `main()` is
        what turns it into rc 1 -- so this arm keeps the two apart.
        """
        rc, _err = self._exit(survived=2)
        self.assertEqual(rc, 0,
                         "campaign_exit must not report a measured survivor as "
                         "a failure to measure")


class ThePreFixClisHadNoSuchRefusal(unittest.TestCase):
    """BY-VALUE CONTROL: the defect was real at the pinned blobs."""

    def test_pre_fix_mains_never_looked_at_not_measured(self):
        for name, sha in PRE_FIX.items():
            with self.subTest(tool=name):
                main_src = _main_of(_blob(sha))
                self.assertNotIn(
                    "not_measured", main_src,
                    "%s's pre-fix main() already read not_measured, so this "
                    "pin measures nothing" % name)
                self.assertIn(
                    "return 0", main_src,
                    "%s's pre-fix main() did not fall through to a bare 0, so "
                    "the shape this pin describes is not the shape on disk"
                    % name)

    def test_pre_fix_protocol1_sampling_counted_unmeasured_as_applied(self):
        src = _blob(PRE_FIX["mutate_protocol1_sampling"])
        self.assertIn("mutants applied {len(results)}", src,
                      "the pinned blob is not the file this arm describes")
        self.assertIn('report.get("control")', src,
                      "the pinned blob read a control key the engine writes")


if __name__ == "__main__":
    unittest.main()
