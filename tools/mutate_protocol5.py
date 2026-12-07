"""Adversarial mutation campaign #5: `pqct/protocol5.py`.

WHY THIS MODULE
---------------
`docs/ROADMAP.md` P4's mutation item names four campaigned modules --
`range_policy`, `relations`, `balance_composition` and (as of 57c58dd) the wire
codec `public_transaction` -- and two with none. This is the first of the two, and
it is the one that carries the conservation PROOF: `verify_linear_equation` is
where a transaction proves it did not create value, and `prove_linear_equation`
is what a prover produces to be checked there. Its 22 importing files include the
node admission path, so a hole here is a hole in the only rule standing between a
bug and a mint.

The other remaining module, `transaction_proof`, is the dispatcher that calls
into this one; it is thinner. This module is where the mathematical obligation
actually lives.

WHAT A MUTANT HERE MEANS
------------------------
The weakest link is not a dimension check. It is this line:

    return all(value == 0 for value in total)

That IS the conservation verdict: every coefficient of the weighted sum must be
zero over the integers, not mod q. A mutant that returns True unconditionally
says "conserved" about everything. If the slice does not kill it, the slice does
not test conservation at all, whatever else it tests -- and that single kill is
worth more than every shape check in the file.

The second most load-bearing line is the Fiat-Shamir binding:

    if challenge_x is not None and challenge_x != derived_x:

A prover that could choose its own challenge after seeing the commitments proves
nothing. That guard is what makes the challenge derived rather than stated, and
it is the only place in this module that compares them.

THE THREE RULES (inherited from the harness, not restated by accident)
---------------------------------------------------------------------
1. An UNMUTATED control runs first. A scratch copy that cannot import would
   "kill" every mutant and report a perfect score for a broken instrument.
2. No mutant ever touches the working tree; each is applied in a scratch copy.
3. NOT APPLICABLE is kept apart from KILLED. An anchor that is absent or appears
   twice was never applied, and folding it into the kill count inflates the
   score in exactly the direction that hides a stale campaign. Two anchors in
   this file legitimately appeared twice (`p5.omega_l1` and `p5.account_count`
   are each checked on the verify path AND the prove path), so both are quoted
   with their following `raise` line to make them single sites -- and the
   campaign would have reported NOT APPLICABLE rather than silently mutating the
   verify path while the comment claimed the prove path.

SLICE IS DISCOVERED, FOREIGN SURVIVORS PINS DROPPED
---------------------------------------------------
Same wrapper as campaign #4: drop `ALWAYS_INCLUDE` and every
`test_mutation_survivors_<other>.py`, keep this module's own if one ever exists.

    python -m tools.mutate_protocol5
    python -m tools.mutate_protocol5 --json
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
    discover_slice as _discover_slice,
    repo_root,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/protocol5.py"

#: Used only when discovery finds nothing, so a broken discovery step cannot
#: silently produce an empty -- and therefore perfect -- slice.
FALLBACK_SLICE_PROTOCOL5 = (
    "tests/test_protocol5.py",
    "tests/test_protocol5_adversarial.py",
    "tests/test_protocol5_integer_trace.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, minus FOREIGN survivors pins."""
    subject = Path(target).stem
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    own = "test_mutation_survivors_%s.py" % subject
    kept = tuple(
        p for p in found
        if p not in drop
        and not ("test_mutation_survivors_" in Path(p).name
                 and Path(p).name != own)
    )
    return kept or FALLBACK_SLICE_PROTOCOL5


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target.
MUTANTS = (
    (
        "conservation_always_true",
        "    return all(value == 0 for value in total)",
        "    return True",
        "the conservation verdict itself becomes unconditional: every weighted "
        "sum is reported conserved, so a transaction that creates value proves "
        "clean. This is the mutant the whole campaign exists to kill; if it "
        "survives, nothing here tests conservation",
    ),
    (
        "stated_challenge_accepted",
        "    if challenge_x is not None and challenge_x != derived_x:",
        "    if False:",
        "a prover may supply its own challenge instead of the derived one, so it "
        "can choose the challenge after seeing the commitments and the "
        "Fiat-Shamir transform proves nothing",
    ),
    (
        "challenge_params_not_checked",
        "    if derived_x.params != params:",
        "    if False:",
        "the derived challenge is accepted without matching the ring parameters, "
        "so a challenge derived under a different modulus or degree is used",
    ),
    (
        "t3_dimensions_not_checked",
        "    if min(p, w, k) <= 0:",
        "    if False:",
        "compute_t3 accepts a non-positive p, w or k, so the tail/weight "
        "arithmetic runs on degenerate dimensions and returns a bound that is "
        "not a bound",
    ),
    (
        "empty_mask_reports_conserved",
        "    if not mask:",
        "    if False:",
        "the weighted-sum check no longer refuses an EMPTY mask, so the vacuous "
        "sum over zero elements is reported as conservation holding",
    ),
    (
        "mask_params_not_checked",
        "    if any(value.params != params for value in mask):",
        "    if False:",
        "mask elements are summed without matching the ring parameters, so "
        "coefficients from different rings are added together",
    ),
    (
        "p5_dimensions_not_checked",
        "    if min(self.p, self.w, self.k, self.B, self.m, self.d) <= 0:",
        "    if False:",
        "a Protocol5Parameters with a non-positive dimension is constructed, so "
        "the proof system is defined over an impossible shape",
    ),
    (
        "phi_bounds_not_checked",
        "    if self.phi2 <= 0 or self.phi3 <= 0:",
        "    if False:",
        "the rejection-sampling bounds may be non-positive, so the norm bound "
        "the verifier relies on is not a positive quantity",
    ),
    (
        "account_counts_not_checked",
        "    if self.omega_l1 <= 0 or self.account_count <= 0:",
        "    if False:",
        "the weight and account count may be non-positive, so the identity that "
        "ties the lambda vector to the profile is unanchored",
    ),
    (
        "verifier_bounds_not_checked",
        "    if self.f_bound <= 0 or self.z_bound <= 0:",
        "    if False:",
        "the verifier's own bounds may be non-positive, so every norm check "
        "derived from them is trivially satisfiable",
    ),
    (
        "empty_lambdas_admitted",
        "    if not lambdas:",
        "    if False:",
        "an empty lambda vector is admitted, so parameters are derived for zero "
        "amounts and the conservation statement is about nothing",
    ),
    (
        "zero_lambda_admitted",
        "    if any(value == 0 for value in lambdas):",
        "    if False:",
        "a zero lambda is admitted, so an amount contributes no weight to the "
        "sum and can carry any value while staying 'conserved'",
    ),
    (
        "commitment_count_not_matched",
        "    if len(public) != len(lambdas) or not public:",
        "    if False:",
        "the commitment vector length is not compared to the lambda count, so "
        "the pairing between amounts and commitments is not established",
    ),
    (
        "message_width_not_matched",
        "    if key_c.message_width != p5.k:",
        "    if False:",
        "the HMC message width is not required to equal k, so a bit width the "
        "profile does not declare is accepted on the verify path",
    ),
    (
        "response_tail_length_not_matched",
        "    if len(proof.response_tail) != p5.k - 1:",
        "    if False:",
        "the response tail is accepted at any length, so the k-1 shape that the "
        "t3 bound is computed over is not enforced",
    ),
    (
        "response_z_width_not_matched",
        "    if len(proof.response_z) != key_c.randomness_width:",
        "    if False:",
        "the z response is accepted at any width, so it is not the vector the "
        "commitment was opened with",
    ),
    (
        "commitment_d_rows_not_matched",
        "    if len(proof.commitment_d) != key_c.ring_rows:",
        "    if False:",
        "the D commitment is accepted at any row count, so its shape need not "
        "match the key it is checked against",
    ),
    (
        "prove_empty_statement_admitted",
        "    if not seed or not statement:",
        "    if False:",
        "a proof may be produced over an empty seed or an empty statement, so "
        "the transcript commits to nothing",
    ),
    (
        "prove_attempts_not_checked",
        "    if max_attempts <= 0:",
        "    if False:",
        "a non-positive attempt budget is accepted, so the rejection-sampling "
        "loop can run zero times and the failure it should report is a silent "
        "no-op",
    ),
    (
        "prove_bit_width_not_matched",
        "    if bit_width != p5.k:",
        "    if False:",
        "the prover may state a bit width the profile does not declare, so the "
        "range it proves is not the range the verifier checks",
    ),
)


def campaign(target: str = TARGET, mutants=MUTANTS, slice_files=None) -> dict:
    """Run `mutants` against `target` in an isolated copy of the tree."""
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)
    root = repo_root()
    if not (root / target).exists():
        return {"status": "target_absent", "target": target, "results": [],
                "mutants": 0, "applied": 0, "killed": 0, "survived": 0,
                "not_applicable": 0, "score": None, "control_passed": False,
                "slice": list(slice_files), "control_note": "target absent"}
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
            print(f"  {row['outcome']:<14} {row['mutant']:<32} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    if not report["control_passed"]:
        print("  the unmutated copy failed its own slice: the instrument is "
              "broken, so no mutant outcome is meaningful", file=sys.stderr)
        return 2
    if report["not_applicable"]:
        print("  a mutant could not be applied (stale anchor): the campaign is "
              "incomplete, not clean", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
