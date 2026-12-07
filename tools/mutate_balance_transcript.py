"""THE NINTH MUTATION CAMPAIGN: `pqct/balance_transcript.py`, the composition wire.

WHY THIS MODULE
---------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as ONE open item
whose own text says it "is not one thing", and after the eighth campaign its
denial list was down to two names: `balance_transcript` and `parameters`. The item
calls them, together with the modules already campaigned, "the three whose
failures would be silent in production rather than loud in a test", and
`balance_transcript` is the silent one that touches value.

It is where amounts become a proof: per-amount HMC bit commitments, sampled
Protocol 1 binary proofs, the eq.(11) homomorphic combination check, and the exact
integer conservation relation. Its own docstring makes the claim this campaign
exists to test -- that a `BalanceTranscript` reports `combination_opening_ok` and
`conservation_exact` SEPARATELY and that `all_ok` is the conjunction -- because a
verdict that collapses them, or a combination check that is computed and then
ignored, publishes "conserved" for a transcript nobody verified.

THE FAILURE THIS MODULE'S SHAPE MAKES POSSIBLE
----------------------------------------------
Value composition is not one check. A transcript can hold a valid opening of the
combined commitment (eq.(11) holds: the verifier recomputed C_c and it matched)
while the amounts it commits to do not sum to zero. Both facts are computed here.
Report them as one flag, or let `all_ok` return either one alone, and a
value-creating amount set reads as entirely clean -- which is precisely the
"silent in production" failure the roadmap names.

WHAT MAKES A CAMPAIGN TRUSTWORTHY, REUSED RATHER THAN RESTATED
--------------------------------------------------------------
The engine in `tools/mutate_range_policy.py` already encodes the three rules this
repository settled on, and this tool imports them instead of copying:

  1. an UNMUTATED control runs first, because a copy that cannot import would
     "kill" every mutant and report a perfect score for a broken instrument;
  2. every mutant is applied to a SCRATCH COPY of the tree, so a half-finished
     run leaves no mutation behind;
  3. NOT APPLICABLE is kept separate from KILLED, because a mutant whose anchor
     is absent or ambiguous was never applied.

WHAT IS SPECIFIC TO THIS MODULE
-------------------------------
The slice is discovered here but WITHOUT the range-policy survivors pin that the
engine appends unconditionally: that file defends a different module, and
counting it as coverage of this one would be the "file named after the module is
not the file that defends it" mistake in reverse.

The census/document pins are deliberately KEPT in the slice. They go red the
moment a campaign lands before `docs/ROADMAP.md` names it, which is what makes
the unmutated control fail -- and the correct response is to name the campaign in
the item, not to narrow the slice until the instrument agrees with itself. That
is the trap the eighth campaign already recorded: it printed 11 of 11 killed with
its control failed, and that score was VOID.

Each mutant below encodes a claim the module's own docstring or a `raise` in it
makes, so a survivor is a sentence in this repository that nothing enforces.

RUN:
    python tools/mutate_balance_transcript.py          # human report, exit 0 = measurable
    python tools/mutate_balance_transcript.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    _copy_tree,
    _apply,
    _run_slice,
    campaign as _campaign,
    discover_slice as _discover_slice,
    repo_root,
    structured,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/balance_transcript.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_BALANCE_TRANSCRIPT = (
    "tests/test_balance_transcript.py",
    "tests/test_census_denial_list_is_read_in_full.py",
    "tests/test_prove_input_guards_are_pinned.py",
    "tests/test_roadmap_campaign_count_matches_the_tree.py",
    "tests/test_width_ceiling_is_enforced_where_the_spec_names_it.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT the foreign survivors pin.

    The census/document pins are deliberately KEPT; see the module docstring.
    """
    found = _discover_slice(target)
    drop = {p for p in ALWAYS_INCLUDE}
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_BALANCE_TRANSCRIPT


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- the input guards ---------------------------------------------------
    (
        "empty_seed_and_statement_accepted",
        "if not seed or not statement:",
        "if False:",
        "the domain separator is the WHOLE of the binding between a transcript "
        "and the statement it proves; accepting an empty one lets two "
        "different statements share a transcript. Expected to be killed by the "
        "refusal arms around build_balance_transcript",
    ),
    (
        "empty_amount_set_accepted",
        "if not amounts:",
        "if False:",
        "an EMPTY amount set composes to a transcript whose combined commitment "
        "is the identity and whose columns trivially sum to zero, so it reports "
        "conservation on nothing at all -- the absent-as-zero defect at the "
        "value layer",
    ),
    (
        "bit_width_need_not_match_hmc_width",
        "if bit_width != base_key.message_width:",
        "if False:",
        "the bit width is the message width of the HMC key that commits it; a "
        "mismatch silently truncates or pads the decomposition, so the bits "
        "proved binary are not the bits committed",
    ),
    (
        "proof_parameters_may_forbid_all_vectors",
        "if params.max_vectors < 1:",
        "if False:",
        "max_vectors < 1 makes prove_protocol1_ring_sampled unreachable for the "
        "one vector this module needs, so the refusal exists to keep the failure "
        "at the boundary instead of inside the proof",
    ),
    # ---- the eq.(11) combination -------------------------------------------
    (
        "combination_drops_the_sign",
        "        sign = entry.amount.sign",
        "        sign = 1",
        "SIGN CARRIES CONSERVATION. Every amount is combined as sign_i * B_i, so "
        "forcing the sign to +1 turns a +5/-5 set into +5/+5 -- a value-"
        "creating set -- and the combined commitment no longer equals the "
        "commitment of the summed columns, so eq.(11) must catch it",
    ),
    (
        "combination_check_not_compared",
        "        combination_opening_ok = (\n"
        "            base_key.commit(column_elements, combined_randomness) == combined\n"
        "        )",
        "        combination_opening_ok = (\n"
        "            base_key.commit(column_elements, combined_randomness) == combined\n"
        "        ) or True",
        "THE LOAD-BEARING CHECK. eq.(11) is the verifier recomputing the "
        "c-commitment locally and requiring it to match the prover's; `or True` "
        "publishes combination_opening_ok=True for any transcript, so the "
        "homomorphic combination is computed and then ignored",
    ),
    (
        "combination_failure_fails_open",
        "        combination_opening_ok = False",
        "        combination_opening_ok = True",
        "the commit() call can raise HMCError/TypeError/ValueError on attacker-"
        "supplied ring data; the except branch must FAIL CLOSED, because a "
        "combination that could not be evaluated is not a combination that held",
    ),
    # ---- the verdict --------------------------------------------------------
    (
        "conservation_exact_forced_true",
        "        conservation_exact=columns.conserved,",
        "        conservation_exact=True,",
        "the exact integer relation sum_j 2^j c_j == 0 is the only thing this "
        "module computes about conservation; forcing it True publishes the "
        "conservation verdict of a value-creating set as clean",
    ),
    (
        "all_ok_reports_either_flag_alone",
        "        return self.combination_opening_ok and self.conservation_exact",
        "        return self.combination_opening_ok or self.conservation_exact",
        "THE TWO FLAGS ARE SEPARATE FACTS AND `and` IS THE WHOLE CLAIM: a "
        "transcript can hold a valid opening of the combined commitment while "
        "its amounts do not sum to zero. `or` reports all_ok=True for exactly "
        "that transcript -- value created, opening valid",
    ),
    # ---- domain separation --------------------------------------------------
    (
        "opening_and_proof_share_one_domain",
        '                    seed + b"|opening|" + index.to_bytes(4, "big")',
        '                    seed + b"|proof|" + index.to_bytes(4, "big")',
        "the opening XOF and the proof XOF must be in DIFFERENT domains, or the "
        "same bytes drive the chosen opening and the challenge, which is the "
        "Fiat-Shamir break this module's per-amount derivation exists to avoid",
    ),
    (
        "proof_domain_drops_the_amount_index",
        '                seed + b"|proof|" + index.to_bytes(4, "big"),',
        '                seed + b"|proof|",',
        "the index in the proof seed separates each amount's challenge; drop it "
        "and two amounts in one transcript share a challenge, so one proof's "
        "response is the other's",
    ),
    # ---- what is actually proved -------------------------------------------
    (
        "columns_built_from_a_subset_of_amounts",
        "    columns = build_balance_columns(tuple(amounts), bit_width)",
        "    columns = build_balance_columns(tuple(amounts[:1]), bit_width)",
        "the conservation relation must be over EVERY amount in the transcript; "
        "building the columns from the first amount alone means the conservation "
        "verdict describes a different set than the proofs do",
    ),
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
            print(f"  {row['outcome']:<14} {row['mutant']:<40} {row['claim']}")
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
