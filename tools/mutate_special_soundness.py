"""Mutation campaign for `pqct/special_soundness.py` (the soundness harness).

This module is an instrument, not a protocol: it runs five named adversaries
against the shipped verifier and publishes a three-state verdict that
`pqct.quantum_rewinding` reads as hypothesis H6. A harness that quietly stops
attacking still reports "sound", so this campaign asks what the slice defends
about the verdict rules, the control arm and each adversary actually doing
what its name says.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_special_soundness.py          # human report, exit 0 = measurable
    python tools/mutate_special_soundness.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    campaign as _campaign,
    campaign_exit,
    discover_slice as _discover_slice,
)

TARGET = "pqct/special_soundness.py"

FALLBACK_SLICE_SPECIAL_SOUNDNESS = (
    "tests/test_special_soundness.py",
    "tests/test_special_soundness_verdict_is_not_vacuous.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_SPECIAL_SOUNDNESS


MUTANTS = (
    ("verdict_ignores_control_acceptance",
     "    if not outcomes or missing or not control_accepted or not control_extracted:",
     "    if not outcomes or missing or not control_extracted:",
     "a control the verifier refused still lets the suite say sound"),
    ("verdict_ignores_control_extraction",
     "    if not outcomes or missing or not control_accepted or not control_extracted:",
     "    if not outcomes or missing or not control_accepted:",
     "a control the extractor refused still lets the suite say sound"),
    ("verdict_ignores_missing_adversaries",
     "    if not outcomes or missing or not control_accepted or not control_extracted:",
     "    if not outcomes or not control_accepted or not control_extracted:",
     "a suite missing a required adversary still says sound"),
    ("verdict_hides_counterexamples",
     "    elif counterexamples:",
     "    elif False:",
     "a found break is published as sound"),
    ("all_hold_ignores_the_verdict",
     '"all_hold": verdict == "sound",',
     '"all_hold": not counterexamples,',
     "H6 reads True from an unmeasured suite"),
    ("refusal_scored_as_counterexample",
     "        if self.refused:\n"
     "            return True",
     "        if self.refused:\n"
     "            return False",
     "a correctly refused triple counts as a break"),
    ("rejection_scored_as_counterexample",
     "        if not self.all_accepted:\n"
     "            return True",
     "        if not self.all_accepted:\n"
     "            return False",
     "a triple the verifier rejected counts as a break"),
    ("collision_not_an_extractor_output",
     "return self.witness_valid or self.collision_surfaced",
     "return self.witness_valid",
     "an accepted triple that exposes a collision counts as a break"),
    ("every_accepted_triple_holds",
     "return self.witness_valid or self.collision_surfaced",
     "return True",
     "an accepted triple that yields nothing still holds"),
    ("collision_ignores_acceptance",
     "collision = accepted and not ext.cross_consistent",
     "collision = not ext.cross_consistent",
     "a rejected inconsistent triple is reported as a collision"),
    ("one_accepting_transcript_is_enough",
     "accepted = all(verifier_accepts(",
     "accepted = any(verifier_accepts(",
     "a triple counts as accepted when one transcript is"),
    ("extractor_refusal_not_recorded",
     "return AdversaryOutcome(name, accepted, False, False, False, True, str(err))",
     "return AdversaryOutcome(name, accepted, False, False, False, False, str(err))",
     "a refused triple is recorded as an accepted one that yielded nothing"),
    ("verifier_ignores_forged_commitments",
     "commits if commits is not None else fx.commitments(), proof,",
     "fx.commitments(), proof,",
     "the non-bit adversary is checked against the honest commitments"),
    ("nonbit_adversary_commits_a_bit",
     "_forge_nonbit_transcript(fx, x, 2)",
     "_forge_nonbit_transcript(fx, x, 1)",
     "the non-bit adversary commits a bit, so it attacks nothing"),
    ("non_affine_change_is_a_no_op",
     "rows[0][0] = rows[0][0].add(fx.r((1, 0, 0, 0, 0, 0, 0, 0)))",
     "rows[0][0] = rows[0][0].add(fx.r((0, 0, 0, 0, 0, 0, 0, 0)))",
     "the non-affine adversary leaves its transcript honest"),
    ("splice_from_the_same_witness",
     "spliced = honest[0], honest[1], honest_transcripts(fx_other, xs)[2]",
     "spliced = honest[0], honest[1], honest_transcripts(fx, xs)[2]",
     "the spliced adversary splices an honest transcript"),
    ("repeated_challenge_not_repeated",
     "rep = (xs[0], xs[0], xs[2])",
     "rep = (xs[0], xs[1], xs[2])",
     "the repeated-challenge adversary uses three distinct challenges"),
    ("required_list_drops_an_adversary",
     '    "repeated challenge",\n'
     ")",
     '    "honest",\n'
     ")",
     "the repeated-challenge arm can vanish without the verdict noticing"),
    ("control_is_another_arm",
     'CONTROL_ADVERSARY = "honest"',
     'CONTROL_ADVERSARY = "spliced transcript from other witness"',
     "the control is an arm that is supposed to be rejected"),
    ("lab_verifier_enforces_fiat_shamir",
     "fx.proof_params, zeta=fx.zeta, challenge_x=x, enforce_fiat_shamir=False,",
     "fx.proof_params, zeta=fx.zeta, challenge_x=x, enforce_fiat_shamir=True,",
     "the fixed-challenge lab rejects every transcript, honest included"),
    ("honest_prover_ignores_the_challenge",
     "fx.proof_params, zeta=fx.zeta, challenge_x=x,\n"
     "        )",
     "fx.proof_params, zeta=fx.zeta, challenge_x=None,\n"
     "        )",
     "the three honest transcripts share one derived challenge"),
)


def campaign(target: str = TARGET, mutants=MUTANTS, slice_files=None) -> dict:
    """Run `mutants` against `target` through the engine's own campaign()."""
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)
    return _campaign(target=target, mutants=mutants, slice_files=slice_files)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--target", default=TARGET)
    args = parser.parse_args(argv)

    report = campaign(target=args.target)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"mutation campaign: {report['target']}")
        print(f"  slice ({len(report['slice'])} files): "
              + ", ".join(Path(p).name for p in report["slice"]))
        print(f"  control (unmutated copy passes): {report['control_passed']}")
        for row in report["results"]:
            print(f"  {row['outcome']:<14} {row['mutant']:<44} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}  "
              f"not measured {report['not_measured']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
