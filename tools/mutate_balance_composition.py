"""Adversarial mutation campaign #3: `pqct/balance_composition.py`.

WHY THIS MODULE, AND WHY IT IS THE WORST OF THE REMAINING FOUR
--------------------------------------------------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as one open
item whose own text says it is not one thing, and it names which modules have a
campaign: `range_policy` (10 mutants, 9 killed) and `relations` (9 mutants, 9
killed). It lists four more with none at all, and this module is the one that
most needs it.

The other three are single-purpose readers/writers. `balance_composition` is the
module that DECIDES CONSERVATION: `build_balance_columns` is the executable form
of the only rule that says a transaction may not create or destroy value, and
`build_masked_balance_response` is what makes that rule survive a challenge. A
hole in `range_policy` admits one out-of-range amount; a hole here admits a
transaction that mints.

Its own docstring is the standard this file holds it to:

    Conservation holds iff sum_j 2^j * c_j == 0 (the exact integer relation,
    not mod q).

That sentence has four separate load-bearing clauses -- the shift, the
multiplication by the column, the sign, and the equality -- and every one of
them is a place a hand-written implementation drifts. So each gets a mutant.

THE THREE RULES THIS ENGINE ENFORCES (inherited, not restated by accident)
------------------------------------------------------------------------
1. An UNMUTATED control runs first. A scratch copy that cannot import at all
   would "kill" every mutant and report a perfect score for a broken instrument.
2. No mutant ever touches the working tree; each is applied in a scratch copy.
3. NOT APPLICABLE is kept apart from KILLED. A mutant whose anchor text is absent
   or appears twice was never applied, so folding it into the kill count is the
   ABSENT != ZERO trap and inflates the score in exactly the direction that hides
   a stale campaign.

THE SLICE IS DISCOVERED, WITH THE FOREIGN SURVIVORS PIN DROPPED
---------------------------------------------------------------
`tools/mutate_range_policy.py`'s `discover_slice` unconditionally appends
`tests/test_mutation_survivors_range_policy.py`. That file pins a DIFFERENT
module's survivors, so crediting this campaign with its coverage would be
"the file named after the module is not the file that defends it" in reverse.
The wrapper below drops it, the same way `tools/mutate_relations.py` does, and
every survivors pin is dropped for the same reason -- this campaign must earn
its own kills or report survivors.

    python -m tools.mutate_balance_composition
    python -m tools.mutate_balance_composition --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    _apply,
    _copy_tree,
    _run_slice,
    campaign as _campaign,
    discover_slice as _discover_slice,
    repo_root,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/balance_composition.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty -- and therefore perfect -- slice.
FALLBACK_SLICE_BALANCE = (
    "tests/test_balance_composition.py",
    "tests/test_balance_relation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, minus FOREIGN survivors pins.

    Two reasons to drop a file, and exactly one to keep it:

    * `ALWAYS_INCLUDE` names `test_mutation_survivors_range_policy.py`, which the
      engine appends no matter what the subject is. It defends `range_policy`,
      so its green says nothing about this module.
    * A `test_mutation_survivors_<other module>.py` file is the same problem by
      name rather than by table.

    BUT THIS MODULE'S OWN SURVIVORS PIN IS KEPT. My first version dropped every
    `test_mutation_survivors_` file, including
    `test_mutation_survivors_balance_composition.py` -- and that is a defect in
    the opposite direction: the pin written to close \
    `response_drops_challenge` would be dropped from the campaign's own slice, so
    the campaign would go on reporting SURVIVED for a mutant whose killer is
    sitting in the tree. A stale campaign that over-reports holes is as wrong as
    one that hides them, and it is the more tempting mistake because it looks
    conservative.

    `tools/mutate_relations.py` sets the precedent: it drops the FOREIGN pin and
    keeps its own, which is why its score moved 8/9 -> 9/9 when its survivors pin
    landed. This wrapper does the same, keyed on the subject's own name.
    """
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
    return kept or FALLBACK_SLICE_BALANCE


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
#:
#: Read this table as the list of sentences the module makes about conservation,
#: each paired with the edit that breaks exactly that sentence. A mutant that
#: survives is either a real hole or a claim the tree never actually made -- and
#: the report makes the campaign name which, rather than assuming.
MUTANTS = (
    (
        "width_positive_guard_removed",
        "    if bit_width <= 0:",
        "    if False:",
        "a non-positive width is accepted, so the column loop runs zero or a "
        "negative number of times and returns a 'conserved' result over no "
        "columns at all",
    ),
    (
        "width_ceiling_removed",
        "    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:",
        "    if False:",
        "the k in 1..64 ceiling that range_policy is the sole authority for is "
        "not enforced here, so this layer answers 'legal' where the policy "
        "answers 'impossible'",
    ),
    (
        "empty_amount_set_admitted",
        "    if not amounts:",
        "    if False:",
        "an empty amount set produces columns of all zeros and reports "
        "conserved=True, which reads as a valid zero-value transfer rather than "
        "as an input that was never specified",
    ),
    (
        "sign_guard_removed",
        "        if amount.sign not in (-1, 1):",
        "        if False:",
        "a sign of 0 or 7 enters the column sum as a multiplier, so an amount "
        "contributes a fraction or a multiple of itself depending on the caller",
    ),
    (
        "amount_range_check_skipped",
        "        decompose_unsigned(amount.value, bit_width)  # range check",
        "        pass  # range check",
        "an out-of-range amount is no longer rejected up front; the later "
        "decompose still raises, but the error escapes as a bare ValueError "
        "instead of the named BalanceCompositionError callers catch",
    ),
    (
        "column_sum_drops_sign",
        "        sum(sign * bits[i][j] for i, sign in enumerate(signs))",
        "        sum(bits[i][j] for i, sign in enumerate(signs))",
        "debits are ADDED instead of subtracted, so every transaction is "
        "conserved only if its inputs and outputs happen to be equal in sum -- "
        "the debit side of the identity is gone",
    ),
    (
        "weighted_shift_by_one",
        "    weighted = sum((1 << index) * col for index, col in enumerate(cols))",
        "    weighted = sum((1 << (index + 1)) * col"
        " for index, col in enumerate(cols))",
        "every column is weighted by 2^(j+1) instead of 2^j, so the packing no "
        "longer reconstructs the integer amounts it is supposed to sum",
    ),
    (
        "conserved_flag_inverted",
        "        conserved=weighted == 0,",
        "        conserved=weighted != 0,",
        "the balance is reported conserved exactly when it does NOT balance, "
        "inverting the one boolean a caller reads to decide acceptance",
    ),
    (
        "challenge_positive_guard_removed",
        "    if challenge <= 0:",
        "    if False:",
        "a zero challenge is accepted, and f = 0*c + d collapses the response "
        "to the mask alone, so the challenge proves nothing about the columns",
    ),
    (
        "mask_dimension_mismatch_admitted",
        "    if len(columns) != len(mask.values):",
        "    if False:",
        "a mask of the wrong width zips against the columns and silently "
        "truncates to min(len), producing a response for fewer columns than "
        "were committed",
    ),
    (
        "response_drops_challenge",
        "        challenge * column + value",
        "        column + value",
        "the challenge is not multiplied into the column, so the response is "
        "independent of what the verifier asked and a proof for one challenge "
        "replays under any other",
    ),
    (
        "response_relation_inverted",
        "        response_relation_exact=weighted == 0,",
        "        response_relation_exact=weighted != 0,",
        "the masked response is reported exact exactly when it is not, "
        "inverting the check that says the masking preserved conservation",
    ),
)


def campaign(target: str = TARGET, mutants=MUTANTS, slice_files=None) -> dict:
    """Run `mutants` against `target` in an isolated copy of the tree."""
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)
    root = repo_root()
    target_path = root / target
    if not target_path.exists():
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
            print(f"  {row['outcome']:<14} {row['mutant']:<34} {row['claim']}")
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
