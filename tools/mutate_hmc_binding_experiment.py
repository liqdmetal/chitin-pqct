"""Mutation campaign for `pqct/hmc_binding_experiment.py` (the bounded toy HMC binding search).

The module searches every small centred message and opening difference in
a box, skipping every one whose message part is zero, commits each with an
HMC key, and reports the differences that the (nonzero) relaxation sends to
zero in every row, up to a cap, publishing both bounds. This campaign asks whether a wrong box, gate, collision test or result
field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_hmc_binding_experiment.py          # human report, exit 0 = measurable
    python tools/mutate_hmc_binding_experiment.py --json   # machine report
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

TARGET = "pqct/hmc_binding_experiment.py"

FALLBACK_SLICE_HMC_BINDING_EXPERIMENT = (
    "tests/test_hmc_binding_experiment.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_HMC_BINDING_EXPERIMENT


MUTANTS = (
    ("binding_holds_with_one_collision",
     "        return not self.collisions",
     "        return len(self.collisions) <= 1",
     "binding_holds_in_box reports binding when exactly one collision was found"),
    ("elements_gate_off_by_one",
     "    if bound < 0:\n"
     '        raise BindingExperimentError("bound must be nonnegative")',
     "    if bound < -1:\n"
     '        raise BindingExperimentError("bound must be nonnegative")',
     "_elements yields nothing for bound -1 instead of refusing it"),
    ("elements_gate_refuses_zero",
     "    if bound < 0:\n"
     '        raise BindingExperimentError("bound must be nonnegative")',
     "    if bound <= 0:\n"
     '        raise BindingExperimentError("bound must be nonnegative")',
     "_elements refuses bound 0, which is a legal one-point box"),
    ("elements_gate_message_changed",
     '        raise BindingExperimentError("bound must be nonnegative")',
     '        raise BindingExperimentError("bound is out of range")',
     "_elements refuses a negative bound with a message that does not name the rule"),
    ("elements_range_drops_low_end",
     "range(-bound, bound + 1)",
     "range(-bound + 1, bound + 1)",
     "the coefficient box omits the value -bound"),
    ("elements_range_drops_high_end",
     "range(-bound, bound + 1)",
     "range(-bound, bound)",
     "the coefficient box omits the value +bound"),
    ("elements_range_reversed",
     "range(-bound, bound + 1)",
     "range(bound, -bound - 1, -1)",
     "the coefficient box is enumerated from +bound downward, reordering the search"),
    ("elements_repeat_one",
     "repeat=params.n)",
     "repeat=1)",
     "each element is built from one coefficient, so bounded_ring_element refuses it with a width mismatch whenever n > 1"),
    ("vectors_repeat_one",
     "    for values in product(elements, repeat=width):",
     "    for values in product(elements, repeat=1):",
     "every vector has width one whatever width is asked"),
    ("vectors_reversed",
     "        yield tuple(values)",
     "        yield tuple(reversed(values))",
     "vectors are emitted with their entries reversed, reordering the search"),
    ("param_gate_inverted",
     "    if relaxation.params != key.params:",
     "    if relaxation.params == key.params:",
     "a relaxation over the key's own ring is refused and a foreign one accepted"),
    ("param_gate_message_changed",
     '        raise BindingExperimentError("parameter mismatch")',
     '        raise BindingExperimentError("bad relaxation")',
     "a foreign relaxation is refused without saying the parameters differ"),
    ("bounds_gate_and",
     "    if message_bound < 0 or randomness_bound < 0:",
     "    if message_bound < 0 and randomness_bound < 0:",
     "a single negative bound is no longer refused by the bounds gate"),
    ("bounds_gate_message_off_by_one",
     "    if message_bound < 0 or randomness_bound < 0:",
     "    if message_bound < -1 or randomness_bound < 0:",
     "message_bound -1 slips past the bounds gate"),
    ("bounds_gate_randomness_refuses_zero",
     "    if message_bound < 0 or randomness_bound < 0:",
     "    if message_bound < 0 or randomness_bound <= 0:",
     "randomness_bound 0 is refused"),
    ("bounds_gate_message_text_changed",
     '        raise BindingExperimentError("bounds must be nonnegative")',
     '        raise BindingExperimentError("bad bounds")',
     "a negative bound is refused without saying bounds must be nonnegative"),
    ("max_collisions_gate_admits_zero",
     "    if max_collisions <= 0:",
     "    if max_collisions < 0:",
     "max_collisions 0 is accepted and the search stops at the first collision"),
    ("max_collisions_gate_refuses_one",
     "    if max_collisions <= 0:",
     "    if max_collisions <= 1:",
     "max_collisions 1 is refused"),
    ("max_collisions_message_changed",
     '        raise BindingExperimentError("max_collisions must be positive")',
     '        raise BindingExperimentError("bad cap")',
     "a nonpositive cap is refused without naming max_collisions"),
    ("default_cap_31",
     "    max_collisions: int = 32,",
     "    max_collisions: int = 31,",
     "the default collision cap is 31 instead of 32"),
    ("messages_use_randomness_width",
     "_vectors(key.params, key.message_width, message_bound)",
     "_vectors(key.params, key.randomness_width, message_bound)",
     "message differences are enumerated at the randomness width"),
    ("messages_use_randomness_bound",
     "_vectors(key.params, key.message_width, message_bound)",
     "_vectors(key.params, key.message_width, randomness_bound)",
     "message differences are enumerated in the randomness box"),
    ("randomness_use_message_width",
     "_vectors(key.params, key.randomness_width, randomness_bound)",
     "_vectors(key.params, key.message_width, randomness_bound)",
     "opening differences are enumerated at the message width"),
    ("randomness_use_message_bound",
     "_vectors(key.params, key.randomness_width, randomness_bound)",
     "_vectors(key.params, key.randomness_width, message_bound)",
     "opening differences are enumerated in the message box"),
    ("zero_message_wrong_width",
     "RingElement.zero(key.params) for _ in range(key.message_width))",
     "RingElement.zero(key.params) for _ in range(key.randomness_width))",
     "the zero message has the randomness width, so when the widths differ no zero-message difference is skipped"),
    ("zero_relaxation_admitted",
     "    if not any(relaxation.coeffs):",
     "    if False:",
     "a zero relaxation is accepted, and then every difference with a nonzero message part counts as a collision"),
    ("zero_relaxation_message_changed",
     '        raise BindingExperimentError("relaxation must be nonzero")',
     '        raise BindingExperimentError("bad relaxation")',
     "a zero relaxation is refused without saying it must be nonzero"),
    ("zero_skip_removed",
     "if message == zero_message:",
     "if False:",
     "differences whose message part is zero are checked and reported as collisions"),
    ("checked_counts_skipped_zero",
     "        if message == zero_message:\n"
     "            continue\n"
     "        for opening in randomness:\n"
     "            checked += 1",
     "        for opening in randomness:\n"
     "            checked += 1\n"
     "            if message == zero_message:\n"
     "                continue",
     "checked counts the skipped differences whose message part is zero"),
    ("commit_arguments_swapped",
     "difference = key.commit(message, opening)",
     "difference = key.commit(opening, message)",
     "the commitment is taken with message and opening exchanged"),
    ("relaxation_not_applied",
     "scaled = tuple(relaxation.mul(value) for value in difference)",
     "scaled = tuple(value for value in difference)",
     "the zero test ignores the relaxation and looks for exact collisions"),
    ("all_rows_becomes_any_row",
     "if all(value == RingElement.zero(key.params) for value in scaled):",
     "if any(value == RingElement.zero(key.params) for value in scaled):",
     "a difference is a collision when any single row vanishes"),
    ("collision_message_opening_swapped",
     "BindingCollision(message, opening, difference, relaxation)",
     "BindingCollision(opening, message, difference, relaxation)",
     "each collision records the opening as the message difference and vice versa"),
    ("collision_records_scaled",
     "BindingCollision(message, opening, difference, relaxation)",
     "BindingCollision(message, opening, scaled, relaxation)",
     "each collision records the scaled (zero) vector instead of the commitment difference"),
    ("cap_strict",
     "if len(collisions) >= max_collisions:",
     "if len(collisions) > max_collisions:",
     "the search returns one collision more than the cap"),
    ("early_return_removed",
     "                    return BindingSearchResult(relaxation, message_bound, randomness_bound, checked, tuple(collisions))",
     "                    pass",
     "the cap is ignored and the whole box is searched"),
    ("early_return_bounds_swapped",
     "                    return BindingSearchResult(relaxation, message_bound, randomness_bound, checked, tuple(collisions))",
     "                    return BindingSearchResult(relaxation, randomness_bound, message_bound, checked, tuple(collisions))",
     "a capped search publishes the message bound as the randomness bound and vice versa"),
    ("early_return_checked_is_collision_count",
     "                    return BindingSearchResult(relaxation, message_bound, randomness_bound, checked, tuple(collisions))",
     "                    return BindingSearchResult(relaxation, message_bound, randomness_bound, len(collisions), tuple(collisions))",
     "a capped search reports the collision count as the number checked"),
    ("final_return_bounds_swapped",
     "collisions))\n"
     "    return BindingSearchResult(relaxation, message_bound, randomness_bound,",
     "collisions))\n"
     "    return BindingSearchResult(relaxation, randomness_bound, message_bound,",
     "a completed search publishes the message bound as the randomness bound and vice versa"),
    ("loops_swapped",
     "    for message in messages:\n"
     "        if message == zero_message:\n"
     "            continue\n"
     "        for opening in randomness:",
     "    for opening in randomness:\n"
     "        for message in messages:\n"
     "            if message == zero_message:\n"
     "                continue",
     "the search runs over openings in the outer loop, reordering collisions and the capped prefix"),
    ("binding_holds_constant_true",
     "        return not self.collisions",
     "        return True",
     "binding_holds_in_box reports binding whatever collisions were found"),
    ("cap_compares_checked",
     "if len(collisions) >= max_collisions:",
     "if checked >= max_collisions:",
     "the cap is tested against the number of differences checked, so the search stops at the first collision found once checked reaches the cap"),
    ("collision_not_frozen",
     "@dataclass(frozen=True)\n"
     "class BindingCollision:",
     "@dataclass\n"
     "class BindingCollision:",
     "BindingCollision becomes mutable and unhashable"),
    ("result_not_frozen",
     "@dataclass(frozen=True)\n"
     "class BindingSearchResult:",
     "@dataclass\n"
     "class BindingSearchResult:",
     "BindingSearchResult becomes mutable and unhashable"),
    ("all_drops_search",
     '    "search_relaxed_collisions",\n'
     "]",
     "\n"
     "]",
     "search_relaxed_collisions is dropped from the module's __all__"),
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
