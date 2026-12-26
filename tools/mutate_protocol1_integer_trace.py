"""Mutation campaign for `pqct/protocol1_integer_trace.py` (the unreduced integer trace of Protocol 1 expressions).

The module keeps a parallel Z[X]/(X^d+1) trace of the witness-response,
quadratic, challenge-power, aggregation and pairwise expressions of a
Protocol 1 proof and records whether each stays inside the centred mod-q
interval and agrees with its R_q counterpart. This campaign asks whether a
wrong expression, range check, gate or report aggregate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_integer_trace.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_integer_trace.py --json   # machine report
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

TARGET = "pqct/protocol1_integer_trace.py"

FALLBACK_SLICE_PROTOCOL1_INTEGER_TRACE = (
    "tests/test_protocol1_integer_trace.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_INTEGER_TRACE


MUTANTS = (
    ("center_returns_canonical_coefficients",
     "    return centered_coefficients(value)",
     "    return tuple(value.coeffs)",
     "ring elements enter the integer trace in [0, q) instead of the centered interval"),
    ("one_is_the_top_monomial",
     "    return (1,) + (0,) * (n - 1)",
     "    return (0,) * (n - 1) + (1,)",
     "the integer unit polynomial is X^(n-1) instead of 1"),
    ("add_subtracts",
     "    return tuple(a + b for a, b in zip(left, right))",
     "    return tuple(a - b for a, b in zip(left, right))",
     "integer polynomial addition subtracts the right operand"),
    ("sub_reversed",
     "    return tuple(a - b for a, b in zip(left, right))",
     "    return tuple(b - a for a, b in zip(left, right))",
     "integer polynomial subtraction computes right minus left"),
    ("add_width_gate_dropped",
     "def _add(left: Sequence[int], right: Sequence[int]) -> Poly:\n"
     "    if len(left) != len(right):",
     "def _add(left: Sequence[int], right: Sequence[int]) -> Poly:\n"
     "    if False:",
     "adding polynomials of different widths silently truncates instead of raising"),
    ("mul_admits_empty_operands",
     "    if len(left) != len(right) or not left:",
     "    if len(left) != len(right):",
     "multiplying two empty polynomials returns an empty product instead of raising"),
    ("mul_wraps_cyclically",
     "                result[degree - n] -= a * b",
     "                result[degree - n] += a * b",
     "the integer product reduces modulo X^n - 1 instead of X^n + 1"),
    ("mul_wrap_lands_one_slot_high",
     "                result[degree - n] -= a * b",
     "                result[degree - n + 1] -= a * b",
     "a wrapped term of the integer product lands one coefficient too high"),
    ("canonical_not_reduced",
     "    return tuple(int(coefficient) % q for coefficient in value)",
     "    return tuple(int(coefficient) for coefficient in value)",
     "the agreement check compares unreduced integers with canonical R_q coefficients"),
    ("weighted_raw_power_not_advanced",
     "        power = _mul(power, zeta)",
     "        power = zeta",
     "the integer aggregate weights every row after the second by zeta instead of its power"),
    ("weighted_raw_admits_empty_row",
     "    if not rows or not rows[0]:\n"
     '        raise IntegerTraceError("cannot aggregate empty rows")',
     "    if not rows:\n"
     '        raise IntegerTraceError("cannot aggregate empty rows")',
     "aggregating rows of width zero returns an empty aggregate instead of raising"),
    ("weighted_ring_unweighted",
     "            total[index] = total[index].add(power.mul(value))",
     "            total[index] = total[index].add(value)",
     "the R_q aggregate sums rows without the zeta-power weights"),
    ("weighted_ring_width_gate_dropped",
     "    if any(len(row) != width for row in rows):\n"
     '        raise IntegerTraceError("aggregate ring row widths differ")',
     "    if False:\n"
     '        raise IntegerTraceError("aggregate ring row widths differ")',
     "ragged R_q rows are aggregated without the width check"),
    ("ring_one_is_zero",
     "    return RingElement.from_coeffs(_one(params.n), params)",
     "    return RingElement.zero(params)",
     "the R_q unit used for zeta powers and aggregates is zero"),
    ("observation_unchecked_is_unsafe",
     "        return self.within_centered_modulus and self.matches_actual is not False",
     "        return self.within_centered_modulus and self.matches_actual is True",
     "an in-range observation without an R_q counterpart is reported unsafe"),
    ("report_max_abs_empty_default_negative",
     "        return max((observation.max_abs for observation in self.observations), default=0)",
     "        return max((observation.max_abs for observation in self.observations), default=-1)",
     "a report with no observations states a maximum magnitude of -1"),
    ("report_checked_values_counts_observations",
     "        return sum(len(observation.raw) for observation in self.observations)",
     "        return len(self.observations)",
     "checked_values counts observations instead of coefficients"),
    ("pair_safe_ignores_pair_report",
     "        return self.first.safe and self.second.safe and self.pair.safe",
     "        return self.first.safe and self.second.safe",
     "a pair trace is safe even when the extraction expressions violate"),
    ("pair_checked_values_drops_pair",
     "        return self.first.checked_values + self.second.checked_values + self.pair.checked_values",
     "        return self.first.checked_values + self.second.checked_values",
     "the pair coefficient count leaves out the extraction expressions"),
    ("builder_admits_modulus_two",
     "    if q <= 2:",
     "    if q < 2:",
     "a trace builder accepts modulus 2"),
    ("record_within_admits_half",
     "        within = all(2 * abs(value) < self.q for value in values)",
     "        within = all(2 * abs(value) <= self.q for value in values)",
     "a coefficient of magnitude exactly q/2 counts as inside the centered interval"),
    ("record_width_gate_dropped",
     "        if actual is not None and len(values) != len(actual.coeffs):",
     "        if False:",
     "an R_q counterpart of a different width is recorded as a disagreement instead of raising"),
    ("record_range_violation_not_logged",
     "        if not within:",
     "        if False:",
     "an out-of-range coefficient no longer produces a violation"),
    ("record_mismatch_violation_not_logged",
     "        if matches is False:",
     "        if matches is None:",
     "a disagreement with the R_q expression no longer produces a violation, and every observation without an R_q counterpart is logged as a disagreement instead"),
    ("rows_gate_ignores_masks",
     "    if count == 0 or len(openings) != count or len(masks_t) != count or len(mask_openings_t) != count:",
     "    if count == 0 or len(openings) != count or len(mask_openings_t) != count:",
     "a mask row count that differs from the bit row count is not refused by the shape check"),
    ("bit_width_gate_admits_zero",
     "    if width == 0 or any(len(row) != width for row in bits):",
     "    if any(len(row) != width for row in bits):",
     "a transcript whose bit rows are empty is traced instead of refused"),
    ("z_g_gate_ignores_f_length",
     "    if len(mask_opening_e) != len(mask_opening_f) or len(mask_opening_e) != len(proof.response_zg):",
     "    if len(mask_opening_e) != len(proof.response_zg):",
     "a short r_f opening vector is silently truncated instead of refused"),
    ("opening_randomness_gate_dropped",
     "    if any(len(row) != len(openings[0]) for row in openings):",
     "    if False:",
     "ragged opening randomness passes the shape check"),
    ("challenge_param_gate_dropped",
     "    if zeta.params != x.params:",
     "    if False:",
     "a zeta from another ring passes the shape check"),
    ("zeta_power_ring_not_advanced",
     "        ring_power = ring_power.mul(zeta)",
     "        ring_power = zeta",
     "the R_q counterpart of zeta^i is zeta for every i >= 1"),
    ("g_drops_challenge",
     "            g_raw = _add(_mul(x_raw, bit_raw), mask_raw)",
     "            g_raw = _add(bit_raw, mask_raw)",
     "the integer g expression is b + t instead of x*b + t"),
    ("h_factor_reversed",
     "            h_raw = _mul(g_raw, _sub(x_raw, g_raw))",
     "            h_raw = _mul(g_raw, _sub(g_raw, x_raw))",
     "the integer quadratic is g(g - x) instead of g(x - g)"),
    ("z_b_row_subtracts_mask",
     "            zbi_raw = _add(_mul(x_raw, opening_raw), r_t_raw)",
     "            zbi_raw = _sub(_mul(x_raw, opening_raw), r_t_raw)",
     "the integer z_b row is x*r - r_t instead of x*r + r_t"),
    ("z_g_openings_swapped",
     "        zg_raw = _add(_mul(x_raw, _center(re_value)), _center(rf_value))",
     "        zg_raw = _add(_mul(x_raw, _center(rf_value)), _center(re_value))",
     "the integer z_g expression is x*r_f + r_e instead of x*r_e + r_f"),
    ("x_z_g_uses_supplied_response",
     '        state.record(f"x_z_g[{index}]", _mul(x_raw, zg_raw), x.mul(zg_actual))',
     '        state.record(f"x_z_g[{index}]", _mul(x_raw, zg_raw), x.mul(response))',
     "x*z_g is compared with x times the supplied response instead of the recomputed one"),
    ("weighted_g_ring_uses_x",
     "    actual_weighted_g = _weighted_ring(proof.responses_g, zeta)",
     "    actual_weighted_g = _weighted_ring(proof.responses_g, x)",
     "the R_q aggregate of g is weighted by powers of x instead of zeta"),
    ("pair_second_traced_with_x_first",
     "    second_report = trace_protocol1_response(second, x_second, zeta,",
     "    second_report = trace_protocol1_response(second, x_first, zeta,",
     "the second transcript is traced against the first challenge"),
    ("pair_param_gate_skips_zeta",
     "    if x_first.params != x_second.params or x_first.params != zeta.params:",
     "    if x_first.params != x_second.params:",
     "a zeta from another ring is not refused by the pair shape check"),
    ("pair_t_hat_raw_cross_swapped",
     '        state.record(f"pair.t_hat[{index}]", _sub(_mul(x0, raw1), _mul(x1, raw0)),',
     '        state.record(f"pair.t_hat[{index}]", _sub(_mul(x0, raw0), _mul(x1, raw1)),',
     "the integer t_hat is x0*M0 - x1*M1 instead of x0*M1 - x1*M0"),
    ("pair_h1_uses_first_challenge",
     "    h1_raw = tuple(tuple(_mul(value, _sub(x1, value)) for value in row) for row in g1_raw)",
     "    h1_raw = tuple(tuple(_mul(value, _sub(x0, value)) for value in row) for row in g1_raw)",
     "the second transcript's integer quadratic uses the first challenge"),
    ("response_width_gate_dropped",
     "    if len(proof.responses_g) != count or any(len(row) != width for row in proof.responses_g):",
     "    if len(proof.responses_g) != count:",
     "response rows whose width differs from the bit width pass the shape check, so the extra entries of a wider row are silently dropped"),
    ("z_b_gate_dropped",
     "    if len(proof.response_zb) != len(mask_openings_t[0]) or len(proof.response_zb) != len(openings[0]):",
     "    if False:",
     "a z_b response of the wrong length passes the shape check"),
    ("transcript_param_gate_dropped",
     "                if value.params != x.params:",
     "                if False:",
     "witness inputs from another ring pass the shape check"),
    ("proof_response_param_gate_dropped",
     "    if any(value.params != x.params for value in (*_flatten(proof.responses_g), *proof.response_zg, *proof.response_zb)):",
     "    if False:",
     "g, z_g and z_b responses from another ring pass the shape check"),
    ("mask_width_gate_dropped",
     "    if any(len(row) != width for row in masks_t):",
     "    if False:",
     "a mask row of the wrong width passes the shape check"),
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
