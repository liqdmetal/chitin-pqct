"""Mutation campaign for `pqct/independent_oracle.py` (the independent slow oracle for HMC arithmetic).

The module is a slow tuple-based oracle for HMC arithmetic: negacyclic
multiplication mod (x^n+1, q), vector addition mod q, the commitment row by
row, and a brute-force list of small vectors whose power-of-two weighted
sum is zero. This campaign asks whether a wrong product, sum, gate or
enumeration is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_independent_oracle.py          # human report, exit 0 = measurable
    python tools/mutate_independent_oracle.py --json   # machine report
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

TARGET = "pqct/independent_oracle.py"

FALLBACK_SLICE_INDEPENDENT_ORACLE = (
    "tests/test_independent_oracle.py",
    "tests/test_ring_commitment_reference.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_INDEPENDENT_ORACLE


MUTANTS = (
    ("mul_empty_polynomials_accepted",
     "    if len(left) != len(right) or not left:",
     "    if len(left) != len(right):",
     "negacyclic_mul returns an empty tuple for two empty polynomials instead of refusing them"),
    ("mul_length_mismatch_accepted",
     "    if len(left) != len(right) or not left:",
     "    if not left:",
     "negacyclic_mul multiplies polynomials of different lengths instead of refusing them"),
    ("mul_refusal_message_changed",
     '        raise ValueError("polynomial dimensions must match")',
     '        raise ValueError("polynomial sizes differ")',
     "negacyclic_mul refuses mismatched polynomials with a different message"),
    ("mul_accumulator_starts_at_one",
     "    out = [0] * n",
     "    out = [1] * n",
     "every product coefficient carries an extra 1"),
    ("mul_right_factor_replaced_by_left",
     "        for j, b in enumerate(right):",
     "        for j, b in enumerate(left):",
     "negacyclic_mul squares the left factor and ignores the right one"),
    ("mul_degree_is_product_of_indices",
     "            degree = i + j",
     "            degree = i * j",
     "terms are placed at degree i*j instead of i+j"),
    ("mul_wrap_boundary_excludes_n",
     "            sign = -1 if degree >= n else 1",
     "            sign = -1 if degree > n else 1",
     "the term of degree exactly n wraps to x^0 with a plus sign instead of a minus sign"),
    ("mul_wrap_signs_swapped",
     "            sign = -1 if degree >= n else 1",
     "            sign = 1 if degree >= n else -1",
     "low-degree terms are negated and wrapped terms are not"),
    ("mul_cyclic_not_negacyclic",
     "            out[degree % n] += sign * a * b",
     "            out[degree % n] += a * b",
     "the product is reduced modulo x^n - 1 instead of x^n + 1"),
    ("mul_terms_subtracted",
     "            out[degree % n] += sign * a * b",
     "            out[degree % n] -= sign * a * b",
     "negacyclic_mul returns the negated product"),
    ("mul_left_coefficient_squared",
     "            out[degree % n] += sign * a * b",
     "            out[degree % n] += sign * a * a",
     "each term uses the left coefficient twice and never the right one"),
    ("mul_not_reduced_mod_q",
     "    return tuple(value % q for value in out)",
     "    return tuple(value for value in out)",
     "product coefficients are returned unreduced, possibly negative or above q"),
    ("add_length_mismatch_accepted",
     "    if not left or len(left) != len(right):",
     "    if not left:",
     "add silently truncates vectors of different lengths instead of refusing them"),
    ("add_refusal_message_changed",
     '        raise ValueError("vector dimensions must match")',
     '        raise ValueError("vector sizes differ")',
     "add refuses mismatched vectors with a different message"),
    ("add_subtracts",
     "    return tuple((a + b) % q for a, b in zip(left, right))",
     "    return tuple((a - b) % q for a, b in zip(left, right))",
     "add returns left minus right"),
    ("add_not_reduced_mod_q",
     "    return tuple((a + b) % q for a, b in zip(left, right))",
     "    return tuple((a + b) for a, b in zip(left, right))",
     "add returns sums unreduced modulo q"),
    ("add_doubles_left",
     "    return tuple((a + b) % q for a, b in zip(left, right))",
     "    return tuple((a + a) % q for a, b in zip(left, right))",
     "add returns twice the left vector and ignores the right"),
    ("commit_zero_rows_accepted",
     "    if rows == 0 or len(gm) != rows:",
     "    if len(gm) != rows:",
     "matrix_commit returns an empty commitment for empty matrices instead of refusing them"),
    ("commit_row_mismatch_accepted",
     "    if rows == 0 or len(gm) != rows:",
     "    if rows == 0:",
     "matrix_commit accepts a G_m with a different row count: extra G_m rows are ignored and a missing one raises IndexError instead of the row refusal"),
    ("commit_row_message_changed",
     '        raise ValueError("matrix row dimensions differ")',
     '        raise ValueError("matrix rows differ")',
     "matrix_commit refuses a row mismatch with a different message"),
    ("commit_gr_column_check_dropped",
     "        if len(gr[row]) != len(randomness) or len(gm[row]) != len(message):",
     "        if len(gm[row]) != len(message):",
     "a G_r row shorter than the randomness vector silently truncates the randomness"),
    ("commit_gm_column_check_dropped",
     "        if len(gr[row]) != len(randomness) or len(gm[row]) != len(message):",
     "        if len(gr[row]) != len(randomness):",
     "a G_m row shorter than the message vector silently truncates the message"),
    ("commit_column_message_changed",
     '            raise ValueError("matrix column dimensions differ")',
     '            raise ValueError("matrix columns differ")',
     "matrix_commit refuses a column mismatch with a different message"),
    ("commit_accumulator_starts_at_one",
     "        total = tuple(0 for _ in randomness[0])",
     "        total = tuple(1 for _ in randomness[0])",
     "every commitment coefficient carries an extra 1"),
    ("commit_randomness_term_dropped",
     "        for coefficient, value in zip(gr[row], randomness):\n"
     "            total = add(total, negacyclic_mul(coefficient, value, q), q)",
     "        for coefficient, value in zip(gr[row], randomness):\n"
     "            total = add(total, tuple(0 for _ in value), q)",
     "the G_r * r term contributes nothing to the commitment"),
    ("commit_message_term_dropped",
     "        for coefficient, value in zip(gm[row], message):\n"
     "            total = add(total, negacyclic_mul(coefficient, value, q), q)",
     "        for coefficient, value in zip(gm[row], message):\n"
     "            total = add(total, tuple(0 for _ in value), q)",
     "the G_m * m term contributes nothing to the commitment"),
    ("commit_message_term_uses_randomness",
     "        for coefficient, value in zip(gm[row], message):",
     "        for coefficient, value in zip(gm[row], randomness):",
     "G_m is multiplied by the randomness vector instead of the message"),
    ("commit_randomness_term_uses_gm",
     "        for coefficient, value in zip(gr[row], randomness):",
     "        for coefficient, value in zip(gm[row], randomness):",
     "the randomness is multiplied by G_m instead of G_r"),
    ("commit_last_row_skipped",
     "    for row in range(rows):",
     "    for row in range(rows - 1):",
     "the last commitment row is never computed"),
    ("commit_rows_reversed",
     "        result.append(total)",
     "        result.insert(0, total)",
     "commitment rows are returned in reverse order"),
    ("relations_width_zero_accepted",
     "    if width <= 0 or modulus <= 2:",
     "    if width < 0 or modulus <= 2:",
     "width 0 returns the single empty vector instead of being refused"),
    ("relations_modulus_two_accepted",
     "    if width <= 0 or modulus <= 2:",
     "    if width <= 0 or modulus < 2:",
     "modulus 2 is enumerated instead of being refused"),
    ("relations_modulus_three_refused",
     "    if width <= 0 or modulus <= 2:",
     "    if width <= 0 or modulus <= 3:",
     "modulus 3 is refused although it is valid"),
    ("relations_refusal_message_changed",
     '        raise ValueError("invalid exhaustive dimensions")',
     '        raise ValueError("invalid dimensions")',
     "exhaustive_scalar_relations refuses bad input with a different message"),
    ("relations_lower_bound_raised",
     "range(-(modulus // 2), (modulus - 1) // 2 + 1)",
     "range(-(modulus // 2) + 1, (modulus - 1) // 2 + 1)",
     "the most negative coefficient value is never enumerated"),
    ("relations_upper_bound_lowered",
     "range(-(modulus // 2), (modulus - 1) // 2 + 1)",
     "range(-(modulus // 2), (modulus - 1) // 2)",
     "the most positive coefficient value is never enumerated"),
    ("relations_width_plus_one",
     "repeat=width)",
     "repeat=width + 1)",
     "vectors have one coordinate more than the requested width"),
    ("relations_linear_weights",
     "sum((1 << index) * value for index, value in enumerate(values)) == 0",
     "sum((index + 1) * value for index, value in enumerate(values)) == 0",
     "coordinates are weighted 1, 2, 3, ... instead of powers of two"),
    ("relations_nonzero_kept",
     "sum((1 << index) * value for index, value in enumerate(values)) == 0",
     "sum((1 << index) * value for index, value in enumerate(values)) != 0",
     "the enumeration returns every vector whose weighted sum is not zero"),
    ("commit_rows_counted_from_gm",
     "    rows = len(gr)",
     "    rows = len(gm)",
     "the row count is taken from G_m, so the row-mismatch half of the gate can never fire: extra G_r rows are dropped and extra G_m rows raise IndexError"),
    ("commit_gr_column_check_reads_row_zero",
     "len(gr[row]) != len(randomness)",
     "len(gr[0]) != len(randomness)",
     "only the first G_r row is checked against the randomness length, so a short later G_r row truncates the randomness"),
    ("commit_gm_column_check_reads_row_zero",
     "len(gm[row]) != len(message)",
     "len(gm[0]) != len(message)",
     "only the first G_m row is checked against the message length, so a short later G_m row truncates the message"),
    ("mul_wrap_starts_one_degree_early",
     "            sign = -1 if degree >= n else 1",
     "            sign = -1 if degree >= n - 1 else 1",
     "the term of degree n - 1 is negated as if it had wrapped"),
    ("relations_sum_reduced_mod_modulus",
     "for index, value in enumerate(values)) == 0",
     "for index, value in enumerate(values)) % modulus == 0",
     "vectors whose weighted sum is a nonzero multiple of the modulus are also returned"),
    ("relations_even_modulus_range_narrowed",
     "range(-(modulus // 2), (modulus - 1) // 2 + 1)",
     "range(-((modulus - 1) // 2), (modulus - 1) // 2 + 1)",
     "for an even modulus the low end -m/2 of the coefficient range is never enumerated, leaving m - 1 values"),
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
