"""THE SECOND MUTATION CAMPAIGN: `pqct/relations.py`, the module the spec NAMES.

WHY A SECOND CAMPAIGN AND NOT A WIDER FIRST ONE
-----------------------------------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as ONE open
item whose own text says it "is not one thing": `tools/mutate_range_policy.py`
covers `pqct/range_policy.py` and names that slice explicitly so the figure is
not read as tree-wide. The sentence that made this module the next target is in
`relations.py`'s own docstring:

    docs/ROADMAP.md states the per-amount bound as `0 <= v < 2^k`, k in 1..64,
    "enforced by `relations.decompose_unsigned`"

A specification names this module as the enforcement site. A guard that a
specification points a reader at is read as evidence the guard exists, so it is
the worst place in the tree to leave unmeasured.

WHAT MAKES A CAMPAIGN TRUSTWORTHY, REUSED RATHER THAN RESTATED
--------------------------------------------------------------
The engine in `tools/mutate_range_policy.py` already encodes the three rules this
repository settled on, and this tool imports them instead of copying:

  1. an UNMUTATED control runs first, because a copy that cannot import would
     "kill" every mutant and report a perfect score for a broken instrument;
  2. every mutant is applied to a SCRATCH COPY of the tree, so a half-finished
     run leaves no mutation behind;
  3. NOT APPLICABLE is kept separate from KILLED, because a mutant whose anchor
     is absent or ambiguous was never applied, and folding it into the kill count
     is ABSENT != ZERO inflating the score exactly where a stale campaign hides.

WHAT IS SPECIFIC TO THIS MODULE
-------------------------------
The slice is discovered here but WITHOUT the range-policy survivors pin that the
engine appends unconditionally: that file exists to defend a different module, and
counting it as coverage of this one would be the "file named after the module is
not the file that defends it" mistake in reverse.

The mutants below are NOT generic "flip an operator" mutations. Each one encodes a
claim the specification or a docstring makes about this module, so a survivor is a
sentence in this repository that nothing enforces.

RUN:
    python tools/mutate_relations.py          # human report, exit 0 = measurable
    python tools/mutate_relations.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    FALLBACK_SLICE,
    _copy_tree,
    _apply,
    _run_slice,
    campaign as _campaign,
    discover_slice as _discover_slice,
    repo_root,
    structured,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/relations.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_RELATIONS = (
    "tests/test_relations.py",
    "tests/test_width_ceiling_is_enforced_where_the_spec_names_it.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT the foreign survivors pin.

    The engine's own `discover_slice` unconditionally appends
    `tests/test_mutation_survivors_range_policy.py`. That file pins a DIFFERENT
    module's survivors; including it here would credit this campaign with coverage
    its subject never received. This wrapper calls the same scan and then drops
    those entries, so the slice is honest about what it measured.
    """
    found = _discover_slice(target)
    drop = {p for p in ALWAYS_INCLUDE}
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_RELATIONS


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    (
        "width_ceiling_removed",
        "    if width > MAX_BIT_WIDTH:",
        "    if False:",
        "the width ceiling the ROADMAP names as enforced here is not enforced "
        "here; decompose_unsigned(1, 100000) builds 100,000 bits from one integer",
    ),
    (
        "width_zero_accepted",
        "    if width <= 0:",
        "    if width < 0:",
        "a zero width is accepted, so a decomposition of no bits is returned "
        "instead of an error; the stated range is 1..MAX_BIT_WIDTH",
    ),
    (
        "value_bound_inclusive",
        "    if value < 0 or value >= (1 << width):",
        "    if value < 0 or value > (1 << width):",
        "the unsigned bound becomes inclusive, admitting exactly 2^width which "
        "needs one more bit than the width allows",
    ),
    (
        "bool_accepted_as_integer",
        "if not isinstance(value, int) or isinstance(value, bool):",
        "if not isinstance(value, int):",
        "True decomposes as bit 1 and False as 0, so a boolean silently enters "
        "an arithmetic relation as a magnitude",
    ),
    (
        "weighted_relation_skips_range_check",
        "    for value in values:\n"
        "        decompose_unsigned(value, width)\n"
        "    return sum(weight * value for value, weight in zip(values, weights))",
        "    return sum(weight * value for value, weight in zip(values, weights))",
        "the exact relation is computed on values that were never range-checked, "
        "so a caller can compare a sum over out-of-range inputs",
    ),
    (
        "conservation_fee_sign_flipped",
        "    weights = (1, 1, -1, -1, -1)",
        "    weights = (1, 1, -1, -1, 1)",
        "the fee is ADDED instead of subtracted, so a transaction that spends a "
        "fee it never had satisfies conservation",
    ),
    (
        "bit_columns_drop_weight",
        "        sum(weight * row[index] for weight, row in zip(weights, bits))",
        "        sum(row[index] for row in bits)",
        "the per-bit column relation ignores its weights, so it no longer "
        "corresponds to the weighted relation it is checked against",
    ),
    (
        "packed_shift_off_by_one",
        "    return sum((1 << index) * column for index, column in "
        "enumerate(bit_columns(values, weights, width)))",
        "    return sum((1 << (index + 1)) * column for index, column in "
        "enumerate(bit_columns(values, weights, width)))",
        "the packed relation shifts every column by one bit, so packing the "
        "columns no longer reproduces the exact relation",
    ),
    (
        "conservation_equality_inverted",
        "    return weighted_relation(values, weights, width) == 0",
        "    return weighted_relation(values, weights, width) != 0",
        "account_conservation returns True exactly when the balances do NOT "
        "balance, inverting the only check that decides it",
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
