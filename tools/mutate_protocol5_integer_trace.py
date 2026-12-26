"""Mutation campaign for `pqct/protocol5_integer_trace.py` (the unreduced integer trace for Protocol 5).

The module traces Protocol 5's conservation chain over Z[X]/(X^d+1): the
cycle-mask telescoping identity, the responses f_j = x c_j + d_j, the f_0
reconstruction and the opening responses, recording whether each stays
inside the centred mod-q window. This campaign asks whether a wrong
expression, window or record is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol5_integer_trace.py          # human report, exit 0 = measurable
    python tools/mutate_protocol5_integer_trace.py --json   # machine report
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

TARGET = "pqct/protocol5_integer_trace.py"

FALLBACK_SLICE_PROTOCOL5_INTEGER_TRACE = (
    "tests/test_protocol5_integer_trace.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL5_INTEGER_TRACE


MUTANTS = (
    ("center_returns_canonical",
     "    return centered_coefficients(value)",
     "    return value.coeffs",
     "ring elements enter the integer trace as canonical 0..q-1 values instead of centered ones"),
    ("add_width_gate_removed",
     "def _add(left: Sequence[int], right: Sequence[int]) -> Poly:\n"
     "    if len(left) != len(right):",
     "def _add(left: Sequence[int], right: Sequence[int]) -> Poly:\n"
     "    if False:",
     "integer polynomials of different widths are added by silent truncation instead of refused"),
    ("add_subtracts",
     "    return tuple(a + b for a, b in zip(left, right))",
     "    return tuple(a - b for a, b in zip(left, right))",
     "integer polynomial addition subtracts"),
    ("sub_width_gate_removed",
     "def _sub(left: Sequence[int], right: Sequence[int]) -> Poly:\n"
     "    if len(left) != len(right):",
     "def _sub(left: Sequence[int], right: Sequence[int]) -> Poly:\n"
     "    if False:",
     "integer polynomials of different widths are subtracted by silent truncation instead of refused"),
    ("scale_adds_scalar",
     "    return tuple(scalar * value for value in values)",
     "    return tuple(scalar + value for value in values)",
     "scaling adds the scalar to each coefficient instead of multiplying"),
    ("mul_width_gate_removed",
     "    if len(right) != n:",
     "    if False:",
     "the negacyclic product accepts operands of different widths"),
    ("mul_zero_left_breaks",
     "        if a == 0:\n"
     "            continue",
     "        if a == 0:\n"
     "            break",
     "the product stops at the first zero coefficient of the left operand"),
    ("mul_cyclic_not_negacyclic",
     "                out[index - n] -= a * b",
     "                out[index - n] += a * b",
     "the product reduces by X^n = 1 instead of X^n = -1"),
    ("mul_wrap_boundary_inclusive",
     "            if index < n:",
     "            if index <= n:",
     "a product term of degree exactly n is indexed at out[n] instead of wrapped, raising IndexError"),
    ("canonical_uses_abs",
     "    return tuple(value % q for value in values)",
     "    return tuple(abs(value) % q for value in values)",
     "canonical reduction drops the sign, so -1 no longer reduces to q-1"),
    ("window_half_shrunk",
     "    low = -((q - 1) // 2)\n"
     "    high = q // 2",
     "    low = -((q - 1) // 2) + 1\n"
     "    high = q // 2 - 1",
     "the centered window excludes both of its end values"),
    ("window_lower_strict",
     "    return all(low <= value <= high for value in values)",
     "    return all(low < value <= high for value in values)",
     "the value -(q-1)//2 is counted as outside the centered window"),
    ("window_upper_strict",
     "    return all(low <= value <= high for value in values)",
     "    return all(low <= value < high for value in values)",
     "the value q//2 is counted as outside the centered window"),
    ("agrees_compares_integer_with_itself",
     "        return _canonical(self.integer_value, self.q) == _canonical(\n"
     "            self.ring_value, self.q",
     "        return _canonical(self.integer_value, self.q) == _canonical(\n"
     "            self.integer_value, self.q",
     "every observation agrees mod q whatever its ring value"),
    ("overflowed_is_in_window",
     "        return not self.in_window",
     "        return self.in_window",
     "an observation is reported overflowed exactly when it stayed in the window"),
    ("max_abs_empty_default",
     "        return max((abs(v) for v in self.integer_value), default=0)",
     "        return max((abs(v) for v in self.integer_value), default=-1)",
     "an empty integer value reports max_abs -1 instead of 0"),
    ("summary_q_half_is_q",
     '            "q_half": self.q // 2,',
     '            "q_half": self.q,',
     "an observation summary publishes q as its q_half"),
    ("summary_overflowed_reads_in_window",
     '            "overflowed": self.overflowed,',
     '            "overflowed": self.in_window,',
     "an observation summary publishes in_window under overflowed"),
    ("all_agree_any",
     "        return all(o.agrees_mod_q for o in self.observations)",
     "        return any(o.agrees_mod_q for o in self.observations)",
     "the report says all agree when any one observation agrees"),
    ("any_overflow_all",
     "        return any(o.overflowed for o in self.observations)",
     "        return all(o.overflowed for o in self.observations)",
     "the report flags overflow only when every observation overflowed"),
    ("safe_vacuous",
     "        return bool(self.observations) and self.all_agree and not self.any_overflow",
     "        return True and self.all_agree and not self.any_overflow",
     "an empty report is called safe"),
    ("safe_ignores_overflow",
     "        return bool(self.observations) and self.all_agree and not self.any_overflow",
     "        return bool(self.observations) and self.all_agree",
     "a report whose values agree mod q but overflowed is called safe"),
    ("overflowed_names_inverted",
     "        return tuple(o.name for o in self.observations if o.overflowed)",
     "        return tuple(o.name for o in self.observations if not o.overflowed)",
     "overflowed_names lists the observations that stayed in range"),
    ("disagreeing_names_inverted",
     "        return tuple(o.name for o in self.observations if not o.agrees_mod_q)",
     "        return tuple(o.name for o in self.observations if o.agrees_mod_q)",
     "disagreeing_names lists the observations that agree"),
    ("cycle_mask_weight_shifted",
     "        total = _add(total, _scale(_center(element), 1 << index))\n"
     "    report = Protocol5TraceReport(q=q)",
     "        total = _add(total, _scale(_center(element), 1 << (index + 1)))\n"
     "    report = Protocol5TraceReport(q=q)",
     "trace_cycle_mask weights d_j by 2^(j+1) instead of 2^j"),
    ("cycle_mask_gate_removed",
     "    if not mask:\n"
     '        raise Protocol5TraceError("mask must not be empty")',
     "    if mask is None:\n"
     '        raise Protocol5TraceError("mask must not be empty")',
     "trace_cycle_mask fails with an IndexError on an empty mask instead of its own refusal"),
    ("cycle_mask_ring_value_is_total",
     '    return report.record("cycle_mask_weighted_sum", total, _zero(n))',
     '    return report.record("cycle_mask_weighted_sum", total, total)',
     "trace_cycle_mask compares the weighted sum with itself, so it always agrees mod q"),
    ("trace_gate_ignores_tail",
     "    if not mask or not response_tail:",
     "    if not mask:",
     "trace_protocol5 accepts an empty response tail"),
    ("x_uses_canonical_challenge",
     "    x_int = _center(challenge)",
     "    x_int = challenge.coeffs",
     "the challenge enters the integer products in canonical, not centered, form"),
    ("protocol5_mask_weight_shifted",
     "    for index, element in enumerate(mask):\n"
     "        total = _add(total, _scale(_center(element), 1 << index))\n"
     "    report.record(",
     "    for index, element in enumerate(mask):\n"
     "        total = _add(total, _scale(_center(element), 1 << (index + 1)))\n"
     "    report.record(",
     "trace_protocol5 weights d_j by 2^(j+1) in the cycle-mask sum"),
    ("column_weight_doubled",
     "        column_sum += (1 << index) * int(value)",
     "        column_sum += (2 << index) * int(value)",
     "the column sum weights c_j by 2^(j+1) instead of 2^j"),
    ("response_break_off_by_one_columns",
     "        if index >= len(columns) or index >= len(mask):",
     "        if index > len(columns) or index >= len(mask):",
     "a response tail entry at index len(columns) is not skipped, so columns[len(columns)] raises IndexError"),
    ("response_break_off_by_one_mask",
     "        if index >= len(columns) or index >= len(mask):",
     "        if index >= len(columns) or index > len(mask):",
     "a response tail entry at index len(mask) is not skipped, so mask[len(mask)] raises IndexError"),
    ("f0_power_unshifted",
     "        power = 1 << (offset + 1)",
     "        power = 1 << offset",
     "the f_0 reconstruction weights f_j by 2^(j-1) instead of 2^j"),
    ("f0_adds_instead_of_subtracts",
     "        reconstructed = _sub(reconstructed, _scale(_center(element), power))",
     "        reconstructed = _add(reconstructed, _scale(_center(element), power))",
     "the f_0 reconstruction drops the minus sign"),
    ("f0_arguments_swapped",
     '    report.record("f0_reconstruction", reconstructed, expected_f0)',
     '    report.record("f0_reconstruction", expected_f0, reconstructed)',
     "the f_0 observation records x*c_0+d_0 as the integer value and the reconstruction as the ring value"),
    ("empty_columns_fallback_nonzero",
     "    c0_poly = (int(columns[0]),) + (0,) * (n - 1) if columns else _zero(n)",
     "    c0_poly = (int(columns[0]),) + (0,) * (n - 1) if columns else (1,) + (0,) * (n - 1)",
     "with no columns, c_0 is taken as 1 instead of 0"),
    ("lambda_sign_dropped",
     "                    aggregate, _scale(_center(opening[position]), int(lam))",
     "                    aggregate, _scale(_center(opening[position]), abs(int(lam)))",
     "the randomness aggregation ignores the sign of lambda_i"),
    ("z_omits_challenge",
     "                    _mul(x_int, aggregate), _center(mask_randomness[position])",
     "                    aggregate, _center(mask_randomness[position])",
     "the expected z drops the challenge factor and uses r_c + r_d"),
    ("z_condition_or",
     "            if position < len(mask_randomness) and position < len(response_z):",
     "            if position < len(mask_randomness) or position < len(response_z):",
     "a z position present in only one of mask_randomness and response_z is not skipped, so the shorter one raises IndexError"),
    ("agrees_reads_constant_only",
     "        return _canonical(self.integer_value, self.q) == _canonical(\n"
     "            self.ring_value, self.q\n"
     "        )",
     "        return _canonical(self.integer_value[:1], self.q) == _canonical(\n"
     "            self.ring_value[:1], self.q\n"
     "        )",
     "mod-q agreement compares only the constant coefficients"),
    ("in_window_reads_constant_only",
     "        return _in_centered_window(self.integer_value, self.q)",
     "        return _in_centered_window(self.integer_value[:1], self.q)",
     "the window check reads only the constant coefficient of the integer value"),
    ("z_gate_ignores_response_z",
     "            if position < len(mask_randomness) and position < len(response_z):",
     "            if position < len(mask_randomness):",
     "a z position with mask randomness but no z response is not skipped, so response_z raises IndexError"),
    ("observation_not_frozen",
     "@dataclass(frozen=True)\n"
     "class Observation:",
     "@dataclass(frozen=False)\n"
     "class Observation:",
     "a recorded observation can be changed after it is recorded"),
    ("error_not_valueerror",
     "class Protocol5TraceError(ValueError):",
     "class Protocol5TraceError(Exception):",
     "a malformed trace input is no longer a ValueError, so callers catching ValueError miss it"),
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
