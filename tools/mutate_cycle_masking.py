"""Mutation campaign for `pqct/cycle_masking.py` (cycle masking).

The module derives a cycle mask d_j = d'_j - 2 d'_(j+1) whose weighted sum
is exactly zero, masks a relation as f_j = challenge*c_j + d_j, recovers an
omitted f_0 over the integers, and checks whether a response's weighted sum
is exactly zero. This campaign asks whether a wrong derivation, gate or
verdict is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_cycle_masking.py          # human report, exit 0 = measurable
    python tools/mutate_cycle_masking.py --json   # machine report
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

TARGET = "pqct/cycle_masking.py"

FALLBACK_SLICE_CYCLE_MASKING = (
    "tests/test_cycle_masking.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_CYCLE_MASKING


MUTANTS = (
    ("mask_min_coordinates_three",
     "        if len(self.values) < 2:",
     "        if len(self.values) < 3:",
     "a two-coordinate cycle mask is refused although two coordinates are allowed"),
    ("mask_min_coordinates_one",
     "        if len(self.values) < 2:",
     "        if len(self.values) < 1:",
     "a one-coordinate cycle mask is accepted"),
    ("mask_sampled_length_shorter_accepted",
     "        if len(self.sampled_values) != len(self.values) + 1:",
     "        if len(self.sampled_values) > len(self.values) + 1:",
     "a sampled vector no longer than the derived mask is accepted"),
    ("mask_sampled_length_longer_accepted",
     "        if len(self.sampled_values) != len(self.values) + 1:",
     "        if len(self.sampled_values) < len(self.values) + 1:",
     "a sampled vector two or more longer than the derived mask is accepted"),
    ("mask_sampled_length_offset_two",
     "        if len(self.sampled_values) != len(self.values) + 1:",
     "        if len(self.sampled_values) != len(self.values) + 2:",
     "the sampled vector must be two longer than the mask instead of one"),
    ("mask_first_endpoint_unchecked",
     "        if self.sampled_values[0] != 0 or self.sampled_values[-1] != 0:",
     "        if self.sampled_values[-1] != 0:",
     "a cycle mask whose first sampled endpoint is nonzero is accepted"),
    ("mask_endpoints_and_not_or",
     "        if self.sampled_values[0] != 0 or self.sampled_values[-1] != 0:",
     "        if self.sampled_values[0] != 0 and self.sampled_values[-1] != 0:",
     "a cycle mask with only one nonzero sampled endpoint is accepted"),
    ("mask_last_endpoint_is_second_last",
     "        if self.sampled_values[0] != 0 or self.sampled_values[-1] != 0:",
     "        if self.sampled_values[0] != 0 or self.sampled_values[-2] != 0:",
     "the endpoint check reads the second-last sampled value instead of the last"),
    ("mask_derivation_gate_removed",
     "        if self.values != expected:",
     "        if False:",
     "a cycle mask whose values are not derived from its sampled values is accepted"),
    ("mask_derivation_gate_factor_one",
     "            self.sampled_values[index] - 2 * self.sampled_values[index + 1]",
     "            self.sampled_values[index] - 1 * self.sampled_values[index + 1]",
     "the derivation gate expects d'_j - d'_(j+1) and refuses every genuine mask"),
    ("weighted_sum_weights_doubled",
     "        return sum((1 << index) * value for index, value in enumerate(self.values))",
     "        return sum((1 << (index + 1)) * value for index, value in enumerate(self.values))",
     "weighted_sum reports twice the sum of 2^j d_j"),
    ("weighted_sum_unweighted",
     "        return sum((1 << index) * value for index, value in enumerate(self.values))",
     "        return sum(value for index, value in enumerate(self.values))",
     "weighted_sum returns the plain sum of the coordinates"),
    ("max_abs_without_abs",
     "        return max(abs(value) for value in self.values)",
     "        return max(value for value in self.values)",
     "max_abs returns the largest signed coordinate, not the largest magnitude"),
    ("max_abs_min",
     "        return max(abs(value) for value in self.values)",
     "        return min(abs(value) for value in self.values)",
     "max_abs returns the smallest magnitude"),
    ("derive_no_int_coercion",
     "    sampled = tuple(int(value) for value in sampled_values)",
     "    sampled = tuple(value for value in sampled_values)",
     "derive_cycle_mask no longer converts sampled values to integers"),
    ("derive_min_length_two",
     "    if len(sampled) < 3:",
     "    if len(sampled) < 2:",
     "derive_cycle_mask lets two sampled coordinates past its own length gate"),
    ("derive_min_length_four",
     "    if len(sampled) < 3:",
     "    if len(sampled) < 4:",
     "derive_cycle_mask refuses three sampled coordinates, the smallest genuine mask"),
    ("derive_first_endpoint_unchecked",
     "    if sampled[0] != 0 or sampled[-1] != 0:",
     "    if sampled[-1] != 0:",
     "derive_cycle_mask no longer refuses a nonzero first endpoint itself"),
    ("derive_endpoints_and_not_or",
     "    if sampled[0] != 0 or sampled[-1] != 0:",
     "    if sampled[0] != 0 and sampled[-1] != 0:",
     "derive_cycle_mask refuses only when both endpoints are nonzero"),
    ("derive_plus_instead_of_minus",
     "        sampled[index] - 2 * sampled[index + 1]",
     "        sampled[index] + 2 * sampled[index + 1]",
     "the derived coordinate adds twice the next sample instead of subtracting it"),
    ("derive_factor_one",
     "        sampled[index] - 2 * sampled[index + 1]",
     "        sampled[index] - 1 * sampled[index + 1]",
     "the derived coordinate subtracts the next sample once instead of twice"),
    ("derive_previous_sample",
     "        sampled[index] - 2 * sampled[index + 1]",
     "        sampled[index] - 2 * sampled[index - 1]",
     "the derived coordinate uses the previous sample instead of the next"),
    ("derive_one_coordinate_short",
     "        for index in range(len(sampled) - 1)",
     "        for index in range(len(sampled) - 2)",
     "the derived mask has one coordinate fewer than k"),
    ("derive_sampled_reversed",
     "    return CycleMask(derived, sampled)",
     "    return CycleMask(derived, sampled[::-1])",
     "the mask records the sampled vector in reverse order"),
    ("relation_shorter_columns_accepted",
     "    if len(columns) != len(mask.values):",
     "    if len(columns) > len(mask.values):",
     "mask_relation accepts fewer columns than mask coordinates and truncates"),
    ("relation_longer_columns_accepted",
     "    if len(columns) != len(mask.values):",
     "    if len(columns) < len(mask.values):",
     "mask_relation accepts more columns than mask coordinates and truncates"),
    ("relation_bool_challenge_accepted",
     "    if not isinstance(challenge, int) or isinstance(challenge, bool):",
     "    if not isinstance(challenge, int):",
     "mask_relation accepts a boolean challenge"),
    ("relation_float_challenge_accepted",
     "    if not isinstance(challenge, int) or isinstance(challenge, bool):",
     "    if isinstance(challenge, bool):",
     "mask_relation accepts a non-integer challenge"),
    ("relation_challenge_value_error",
     '        raise TypeError("challenge must be an integer")',
     '        raise ValueError("challenge must be an integer")',
     "a non-integer challenge raises ValueError instead of TypeError"),
    ("relation_mask_subtracted",
     "    return tuple(challenge * column + value for column, value in zip(columns, mask.values))",
     "    return tuple(challenge * column - value for column, value in zip(columns, mask.values))",
     "the response subtracts the mask instead of adding it"),
    ("relation_challenge_dropped",
     "    return tuple(challenge * column + value for column, value in zip(columns, mask.values))",
     "    return tuple(column + value for column, value in zip(columns, mask.values))",
     "the response ignores the challenge"),
    ("relation_uses_sampled_values",
     "    return tuple(challenge * column + value for column, value in zip(columns, mask.values))",
     "    return tuple(challenge * column + value for column, value in zip(columns, mask.sampled_values))",
     "the response adds the sampled vector instead of the derived mask"),
    ("reconstruct_sign_lost",
     "    return -sum((1 << (index + 1)) * value for index, value in enumerate(tail))",
     "    return sum((1 << (index + 1)) * value for index, value in enumerate(tail))",
     "the recovered f_0 has the wrong sign"),
    ("reconstruct_weights_unshifted",
     "    return -sum((1 << (index + 1)) * value for index, value in enumerate(tail))",
     "    return -sum((1 << index) * value for index, value in enumerate(tail))",
     "the recovered f_0 weights the tail by 2^j instead of 2^(j+1)"),
    ("reconstruct_no_int_coercion",
     "    tail = tuple(int(value) for value in response_tail)",
     "    tail = tuple(value for value in response_tail)",
     "reconstruct_first_response no longer converts the tail to integers"),
    ("reconstruct_empty_returns_zero",
     "    if not tail:\n"
     '        raise ValueError("response tail cannot be empty")',
     "    if not tail:\n"
     "        return 0",
     "an empty response tail yields f_0 = 0 instead of being refused"),
    ("zero_check_empty_true",
     "    if not values:\n"
     "        return False",
     "    if not values:\n"
     "        return True",
     "an empty response is reported as satisfying the relation"),
    ("zero_check_negated",
     "    return sum((1 << index) * value for index, value in enumerate(values)) == 0",
     "    return sum((1 << index) * value for index, value in enumerate(values)) != 0",
     "the zero check reports True exactly when the weighted sum is nonzero"),
    ("zero_check_non_positive",
     "    return sum((1 << index) * value for index, value in enumerate(values)) == 0",
     "    return sum((1 << index) * value for index, value in enumerate(values)) <= 0",
     "a response with a negative weighted sum is reported as exactly zero"),
    ("zero_check_linear_weights",
     "    return sum((1 << index) * value for index, value in enumerate(values)) == 0",
     "    return sum((index + 1) * value for index, value in enumerate(values)) == 0",
     "the zero check weights coordinate j by j+1 instead of 2^j"),
    ("max_abs_over_sampled",
     "        return max(abs(value) for value in self.values)",
     "        return max(abs(value) for value in self.sampled_values)",
     "max_abs reads the sampled vector instead of the derived mask"),
    ("relation_column_and_mask_swapped",
     "    return tuple(challenge * column + value for column, value in zip(columns, mask.values))",
     "    return tuple(challenge * column + value for column, value in zip(mask.values, columns))",
     "the response multiplies the mask by the challenge and adds the column"),
    ("reconstruct_single_tail_refused",
     "    if not tail:",
     "    if len(tail) < 2:",
     "a one-coordinate response tail is refused"),
    ("mask_not_frozen",
     "@dataclass(frozen=True)",
     "@dataclass(frozen=False)",
     "a CycleMask can be modified after its gates have run"),
    ("zero_check_no_int_coercion",
     "    values = tuple(int(value) for value in raw)",
     "    values = raw",
     "relation_response_is_exactly_zero no longer converts the response to integers"),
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
