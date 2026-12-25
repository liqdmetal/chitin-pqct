"""Mutation campaign for `pqct/protocol1_binary_relation.py` (the binary-relation extraction and the equations (38)-(45) oracle).

The module derives a relaxed bit from two transcripts' g values and,
given the true witness, checks eq.(41) mod q at three transcripts, the
unreduced eq.(44) rows and the Vandermonde corollary eq.(45). This
campaign asks whether a wrong extraction, equation, gate or report field
is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_binary_relation.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_binary_relation.py --json   # machine report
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

TARGET = "pqct/protocol1_binary_relation.py"

FALLBACK_SLICE_PROTOCOL1_BINARY_RELATION = (
    "tests/test_protocol1_binary_relation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_BINARY_RELATION


MUTANTS = (
    ("centered_returns_raw_coefficients",
     "    return centered_coefficients(value)",
     "    return value.coeffs",
     "every polynomial is read in canonical 0..q-1 form instead of centered, so negative coefficients become huge"),
    ("extract_min_proofs_one",
     "    if len(proofs) < 2 or len(challenges) < 2:",
     "    if len(proofs) < 1 or len(challenges) < 2:",
     "a single proof given with two or more challenges passes the minimum check and is refused by the count gate instead, with the count-mismatch message"),
    ("extract_min_challenges_one",
     "    if len(proofs) < 2 or len(challenges) < 2:",
     "    if len(proofs) < 2 or len(challenges) < 1:",
     "a single challenge given with two or more proofs passes the minimum check and is refused by the count gate instead, with the count-mismatch message"),
    ("extract_count_gate_one_direction",
     "    if len(proofs) != len(challenges):",
     "    if len(proofs) < len(challenges):",
     "more proofs than challenges is accepted"),
    ("extract_challenge_params_all",
     "    if any(c.params != params for c in challenges):",
     "    if all(c.params != params for c in challenges):",
     "the challenge-parameter gate never fires, because the first challenge always shares its own parameters"),
    ("extract_second_response_unchecked",
     "    if g0.params != params or g1.params != params:",
     "    if g0.params != params:",
     "the second transcript's response is not parameter-checked"),
    ("extract_first_response_unchecked",
     "    if g0.params != params or g1.params != params:",
     "    if g1.params != params:",
     "the first transcript's response is not parameter-checked"),
    ("extract_row_column_swapped",
     "    g0 = proofs[0].responses_g[row][column]",
     "    g0 = proofs[0].responses_g[column][row]",
     "the first response is read at (column, row) instead of (row, column)"),
    ("extract_difference_reversed",
     "    relaxed_bit = tuple(a - b for a, b in zip(left, right))",
     "    relaxed_bit = tuple(b - a for a, b in zip(left, right))",
     "the relaxed bit is g(x1) - g(x0), the negated divided difference"),
    ("extract_reports_column_as_row",
     "    return BinaryWitnessCheck(row=row, column=column, relaxed_bit=relaxed_bit)",
     "    return BinaryWitnessCheck(row=column, column=column, relaxed_bit=relaxed_bit)",
     "the extracted check reports the column index as its row"),
    ("zero_int_one_short",
     "    return (0,) * n",
     "    return (0,) * (n - 1)",
     "the zero polynomial is one coefficient short, so no value ever equals it"),
    ("add_int_subtracts",
     "    return tuple(a + b for a, b in zip(left, right))",
     "    return tuple(a - b for a, b in zip(left, right))",
     "integer polynomial addition subtracts"),
    ("sub_int_adds",
     "    return tuple(a - b for a, b in zip(left, right))\n"
     "\n"
     "\n"
     "def _scale_int",
     "    return tuple(a + b for a, b in zip(left, right))\n"
     "\n"
     "\n"
     "def _scale_int",
     "integer polynomial subtraction adds"),
    ("scale_int_adds_scalar",
     "    return tuple(scalar * value for value in values)",
     "    return tuple(scalar + value for value in values)",
     "scaling adds the scalar to each coefficient instead of multiplying"),
    ("mul_int_cyclic_not_negacyclic",
     "                result[index - n] -= a * b",
     "                result[index - n] += a * b",
     "the integer product wraps with X^n = +1 instead of -1"),
    ("mul_int_stops_at_zero_coefficient",
     "        if a == 0:\n"
     "            continue",
     "        if a == 0:\n"
     "            break",
     "the integer product drops every term after the first zero coefficient of the left factor"),
    ("transcript_gate_needs_both",
     "    if len(xs) != 3 or len(gs) != 3:",
     "    if len(xs) != 3 and len(gs) != 3:",
     "a wrong count in one list is accepted when the other list has three"),
    ("params_gate_skips_responses",
     "    all_elements = xs + gs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "    all_elements = xs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "the g responses are not parameter-checked"),
    ("params_gate_skips_y_zeta",
     "    all_elements = xs + gs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "    all_elements = xs + gs + (y, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "y_zeta on other parameters is accepted"),
    ("params_gate_skips_t",
     "    all_elements = xs + gs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "    all_elements = xs + gs + (y, y_zeta, b_ij, e_hat_ij, s_hat_ij)",
     "a mask t_ij on other parameters is accepted"),
    ("distinct_gate_two_equal_allowed",
     "    if len({x.encode() for x in xs}) != 3:",
     "    if len({x.encode() for x in xs}) < 2:",
     "two equal challenges among three are accepted"),
    ("eq41_h_sign_flipped",
     "        y.mul(g_k.mul(x_k.sub(g_k))) == x_k.mul(e_hat_ij).add(s_hat_ij)",
     "        y.mul(g_k.mul(g_k.sub(x_k))) == x_k.mul(e_hat_ij).add(s_hat_ij)",
     "h_k is taken as g_k*(g_k - x_k), the negated value"),
    ("eq41_drops_y",
     "        y.mul(g_k.mul(x_k.sub(g_k))) == x_k.mul(e_hat_ij).add(s_hat_ij)",
     "        g_k.mul(x_k.sub(g_k)) == x_k.mul(e_hat_ij).add(s_hat_ij)",
     "eq.(41) compares h_k instead of y*h_k"),
    ("eq41_responses_reversed",
     "        for x_k, g_k in zip(xs, gs)",
     "        for x_k, g_k in zip(xs, gs[::-1])",
     "the first and third challenges are paired with each other's responses (the middle pairing is unchanged)"),
    ("y_big_is_y",
     "    yy_int = _mul_int(y_int, yzeta_int)  # Y = y * y_zeta",
     "    yy_int = y_int  # Y = y * y_zeta",
     "Y is taken as y alone, without the y_zeta factor"),
    ("b_hat_scaled_by_y_zeta_only",
     "    b_int = _mul_int(yy_int, b_true_int)  # b_hat = Y * b",
     "    b_int = _mul_int(yzeta_int, b_true_int)  # b_hat = Y * b",
     "b_hat is y_zeta*b instead of y*y_zeta*b"),
    ("t_hat_unscaled",
     "    t_int = _mul_int(yzeta_int, t_int_raw)  # t_hat = y_zeta * t",
     "    t_int = t_int_raw  # t_hat = y_zeta * t",
     "t_hat is the raw mask, without the y_zeta factor"),
    ("linear_term_one_b_hat",
     "_scale_int(b_int, 2)",
     "_scale_int(b_int, 1)",
     "the linear coefficient uses Y - b_hat instead of Y - 2*b_hat"),
    ("linear_term_single_y_zeta",
     "        _mul_int(_mul_int(yzeta_int, yzeta_int), _mul_int(y_int, e_int)),",
     "        _mul_int(yzeta_int, _mul_int(y_int, e_int)),",
     "the e_hat part of the linear coefficient carries y_zeta instead of y_zeta^2"),
    ("constant_term_uses_e",
     "_mul_int(y_int, s_int)",
     "_mul_int(y_int, e_int)",
     "the constant term uses e_hat where s_hat belongs"),
    ("constant_term_sign_kept",
     "    term_const = _scale_int(term_const, -1)",
     "    term_const = _scale_int(term_const, 1)",
     "the constant term is not negated before it is added, so each row carries +t^2 + s (the sign the module had before 2026-12-25)"),
    ("row_x_not_squared",
     "                _mul_int(_mul_int(x_int, x_int), term_quad),",
     "                _mul_int(x_int, term_quad),",
     "each eq.(44) row multiplies u by x instead of x^2"),
    ("vandermonde_third_factor_repeats_first",
     "    d12 = _sub_int(x_ints[1], x_ints[2])",
     "    d12 = _sub_int(x_ints[0], x_ints[1])",
     "D is (x0-x1)^2 (x0-x2) instead of the Vandermonde product"),
    ("rows_published_reversed",
     "        equation_44_rows_ok=tuple(equation_44_rows_ok),",
     "        equation_44_rows_ok=tuple(reversed(equation_44_rows_ok)),",
     "the eq.(44) flags are published in reverse transcript order"),
    ("quadratic_zero_flag_from_b_hat",
     "        quadratic_unknown_is_zero=(term_quad == zero),",
     "        quadratic_unknown_is_zero=(b_int == zero),",
     "u is reported zero only when b_hat is zero"),
    ("witness_zero_flag_from_raw_bit",
     "        witness_matches_zero=(b_int == zero),",
     "        witness_matches_zero=(b_true_int == zero),",
     "the zero comparison reads the raw bit, not b_hat"),
    ("witness_yy_flag_from_raw_bit",
     "        witness_matches_yy=(b_int == yy_int),",
     "        witness_matches_yy=(b_true_int == yy_int),",
     "the Y comparison reads the raw bit, not b_hat"),
    ("fully_consistent_ignores_mod_q",
     "        return all(self.equation_41_mod_q_ok) and all(self.equation_44_rows_ok) and self.equation_45_holds",
     "        return all(self.equation_44_rows_ok) and self.equation_45_holds",
     "fully_consistent ignores the eq.(41) mod-q checks"),
    ("fully_consistent_any_row",
     "        return all(self.equation_41_mod_q_ok) and all(self.equation_44_rows_ok) and self.equation_45_holds",
     "        return all(self.equation_41_mod_q_ok) and any(self.equation_44_rows_ok) and self.equation_45_holds",
     "fully_consistent passes when any single eq.(44) row holds"),
    ("note_claims_implementation",
     '    "codebase (see docs/BINARY_RELATION.md); this module does not "',
     '    "codebase (see docs/BINARY_RELATION.md); this module does "',
     "the published note says the module implements the unbatching it lacks"),
    ("response_count_one_sided",
     "    if len(xs) != 3 or len(gs) != 3:",
     "    if len(xs) != 3 or len(gs) < 3:",
     "more than three responses are accepted"),
    ("params_gate_skips_challenges",
     "    all_elements = xs + gs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "    all_elements = gs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "the x challenges are not parameter-checked"),
    ("params_gate_skips_b",
     "    all_elements = xs + gs + (y, y_zeta, b_ij, t_ij, e_hat_ij, s_hat_ij)",
     "    all_elements = xs + gs + (y, y_zeta, t_ij, e_hat_ij, s_hat_ij)",
     "a bit b_ij on other parameters is accepted"),
    ("eq41_y_from_challenges",
     "        y.mul(g_k.mul(x_k.sub(g_k))) == x_k.mul(e_hat_ij).add(s_hat_ij)",
     "        xs[0].sub(xs[1]).mul(g_k.mul(x_k.sub(g_k))) == x_k.mul(e_hat_ij).add(s_hat_ij)",
     "eq.(41) multiplies h_k by x0 - x1 instead of the caller's y"),
    ("eq45_constant_true",
     "        equation_45_holds=(equation_45_value == zero),",
     "        equation_45_holds=True,",
     "eq.(45) is reported to hold whatever D*u is"),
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
