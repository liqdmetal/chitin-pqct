"""Mutation campaign for `pqct/protocol1_rejection_audit.py` (the independent audit of the Protocol 1 rejection tuples).

The module builds the paper's two rejection tuples independently, the
first from the g responses against x at each set bit and the second from
z_g and the per-index z_b against x times r_e and each opening, as centred
coefficients with their l2 norms, after shape, bit-value and ring-parameter
checks.
This campaign asks whether a wrong tuple, norm or gate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_rejection_audit.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_rejection_audit.py --json   # machine report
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

TARGET = "pqct/protocol1_rejection_audit.py"

FALLBACK_SLICE_PROTOCOL1_REJECTION_AUDIT = (
    "tests/test_protocol1_rejection_audit.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_REJECTION_AUDIT


MUTANTS = (
    ("l2_sums_absolute_values",
     "    return Decimal(sum(value * value for value in values)).sqrt()",
     "    return Decimal(sum(abs(value) for value in values)).sqrt()",
     "every norm is the square root of the l1 sum instead of the l2 norm"),
    ("l2_square_root_dropped",
     "    return Decimal(sum(value * value for value in values)).sqrt()",
     "    return Decimal(sum(value * value for value in values))",
     "every norm is the squared l2 norm"),
    ("ring_flat_uncentered",
     "    return tuple(value for element in values for value in centered_coefficients(element))",
     "    return tuple(value for element in values for value in element.coeffs)",
     "the second response tuple carries residues in [0, q) instead of centered coefficients"),
    ("count_zero_gate_dropped",
     "    if count == 0 or len(t) != count",
     "    if count < 0 or len(t) != count",
     "an empty bit vector is not refused as a vector-count error"),
    ("t_count_gate_one_sided",
     "or len(t) != count or",
     "or len(t) < count or",
     "a t with more rows than bits is accepted"),
    ("openings_count_gate_one_sided",
     "len(openings) != count or",
     "len(openings) > count or",
     "fewer openings than bits is not refused as a vector-count error"),
    ("r_t_count_gate_one_sided",
     "len(r_t) != count:",
     "len(r_t) < count:",
     "an r_t with more rows than bits is accepted"),
    ("bit_width_zero_gate_dropped",
     "    if width == 0 or any(len(row) != width for row in bits):",
     "    if width < 0 or any(len(row) != width for row in bits):",
     "bit rows of width zero are accepted and give an empty first tuple"),
    ("bit_rows_after_first_unchecked",
     "    if width == 0 or any(len(row) != width for row in bits):",
     "    if width == 0 or any(len(row) != width for row in bits[:1]):",
     "a ragged later bit row is not refused as a bit-dimension error"),
    ("t_width_gate_one_sided",
     "    if any(len(row) != width for row in t):",
     "    if any(len(row) > width for row in t):",
     "a t row shorter than the bit width is accepted"),
    ("g_response_count_gate_one_sided",
     "    if len(responses_g) != count or",
     "    if len(responses_g) < count or",
     "more g response rows than bit rows is not refused as a g response error"),
    ("g_response_width_gate_one_sided",
     "any(len(row) != width for row in responses_g):",
     "any(len(row) < width for row in responses_g):",
     "a g response row longer than the bit width is not refused as a g response error"),
    ("zb_count_gate_one_sided",
     "    if len(response_zb_by_index) != count:",
     "    if len(response_zb_by_index) > count:",
     "fewer per-index z_b rows than bits is not refused as a per-index z_b error"),
    ("randomness_zero_gate_dropped",
     "    if randomness_width == 0 or len(r_f)",
     "    if randomness_width < 0 or len(r_f)",
     "empty randomness vectors are accepted"),
    ("r_f_width_gate_one_sided",
     "len(r_f) != randomness_width or",
     "len(r_f) < randomness_width or",
     "an r_f longer than r_e is accepted"),
    ("zg_width_gate_one_sided",
     "len(response_zg) != randomness_width:",
     "len(response_zg) < randomness_width:",
     "a z_g longer than r_e is not refused as an opening error"),
    ("opening_width_gate_one_sided",
     "    if any(len(row) != randomness_width for row in openings):",
     "    if any(len(row) > randomness_width for row in openings):",
     "an opening row shorter than r_e is not refused as an opening-width error"),
    ("zb_width_gate_one_sided",
     "    if any(len(row) != randomness_width for row in response_zb_by_index):",
     "    if any(len(row) > randomness_width for row in response_zb_by_index):",
     "a per-index z_b row shorter than r_e is not refused as a z_b width error"),
    ("params_check_skips_r_e",
     "    all_values = [challenge, *r_e, *r_f, *response_zg]",
     "    all_values = [challenge, *r_f, *response_zg]",
     "an r_e under foreign ring parameters is not refused as a parameter mismatch"),
    ("params_check_skips_r_f",
     "    all_values = [challenge, *r_e, *r_f, *response_zg]",
     "    all_values = [challenge, *r_e, *response_zg]",
     "an r_f under foreign ring parameters is accepted"),
    ("params_check_first_t_row_only",
     "    all_values.extend(value for row in t for value in row)",
     "    all_values.extend(value for row in t[:1] for value in row)",
     "a t entry under foreign ring parameters past the first row is accepted"),
    ("params_check_first_opening_row_only",
     "    all_values.extend(value for row in openings for value in row)",
     "    all_values.extend(value for row in openings[:1] for value in row)",
     "an opening under foreign parameters past the first row is not refused as a parameter mismatch"),
    ("params_check_first_zb_row_only",
     "    all_values.extend(value for row in response_zb_by_index for value in row)",
     "    all_values.extend(value for row in response_zb_by_index[:1] for value in row)",
     "a per-index z_b under foreign ring parameters past the first row is accepted"),
    ("params_check_inverted",
     "    if any(value.params != params for value in all_values):",
     "    if any(value.params == params for value in all_values):",
     "every well-formed input is refused as a parameter mismatch"),
    ("challenge_uncentered_in_first_shift",
     "    challenge_coefficients = centered_coefficients(challenge)",
     "    challenge_coefficients = tuple(challenge.coeffs)",
     "the first shift carries the challenge's residues in [0, q) instead of its centered coefficients"),
    ("zero_ring_is_ones",
     "    zero_ring = (0,) * params.n",
     "    zero_ring = (1,) * params.n",
     "a zero bit contributes all-ones coefficients to the first shift"),
    ("first_shift_bit_inverted",
     "        for coefficient in (challenge_coefficients if bit else zero_ring)",
     "        for coefficient in (challenge_coefficients if not bit else zero_ring)",
     "the first shift places x at the zero bits and 0 at the one bits"),
    ("first_response_uncentered",
     "        for coefficient in centered_coefficients(value)\n"
     "    )",
     "        for coefficient in value.coeffs\n"
     "    )",
     "the first response carries residues in [0, q) instead of centered coefficients"),
    ("bit_value_gate_accepts_two",
     "    if any(bit not in (0, 1) for row in bits for bit in row):",
     "    if any(bit not in (0, 1, 2) for row in bits for bit in row):",
     "a bit of 2 is accepted and read as set"),
    ("second_response_uses_r_e",
     "    second_response = _ring_flat((\n"
     "        *response_zg,",
     "    second_response = _ring_flat((\n"
     "        *r_e,",
     "the second response starts with r_e instead of z_g"),
    ("second_response_zb_rows_reversed",
     "        *(value for row in response_zb_by_index for value in row),",
     "        *(value for row in response_zb_by_index[::-1] for value in row),",
     "the second response lists the per-index z_b rows in reverse order"),
    ("second_shift_uses_r_f",
     "    second_shift = ringwise_product((\n"
     "        *r_e,",
     "    second_shift = ringwise_product((\n"
     "        *r_f,",
     "the second shift multiplies r_f instead of r_e by the challenge"),
    ("second_shift_uses_r_t",
     "    second_shift = ringwise_product((\n"
     "        *r_e,\n"
     "        *(value for row in openings for value in row),",
     "    second_shift = ringwise_product((\n"
     "        *r_e,\n"
     "        *(value for row in r_t for value in row),",
     "the second shift multiplies r_t instead of the openings by the challenge"),
    ("second_shift_adds_challenge",
     "            product = challenge.mul(value)",
     "            product = challenge.add(value)",
     "the second shift adds the challenge to each component instead of multiplying"),
    ("second_shift_uncentered",
     "            output.extend(centered_coefficients(product))",
     "            output.extend(product.coeffs)",
     "the second shift carries residues in [0, q) instead of centered coefficients"),
    ("first_response_and_shift_swapped",
     "        first_response, first_shift, second_response, second_shift,",
     "        first_shift, first_response, second_response, second_shift,",
     "the first response and first shift fields are exchanged"),
    ("second_response_and_shift_swapped",
     "        first_response, first_shift, second_response, second_shift,",
     "        first_response, first_shift, second_shift, second_response,",
     "the second response and second shift fields are exchanged"),
    ("first_shift_norm_of_response",
     "        _l2(first_response), _l2(first_shift),",
     "        _l2(first_response), _l2(first_response),",
     "first_shift_norm reports the norm of the first response"),
    ("second_norms_swapped",
     "        _l2(second_response), _l2(second_shift),",
     "        _l2(second_shift), _l2(second_response),",
     "second_norm and second_shift_norm are exchanged"),
    ("second_dimension_is_first",
     "        len(first_response), len(second_response),",
     "        len(first_response), len(first_response),",
     "second_dimension reports the first tuple's length"),
    ("width_from_first_t_row",
     "    width = len(bits[0])",
     "    width = len(t[0])",
     "the width is read from the first t row, so a short first t row is refused as a bit-dimension error"),
    ("params_check_compares_modulus_only",
     "    if any(value.params != params for value in all_values):",
     "    if any(value.params.q != params.q for value in all_values):",
     "only the modulus is compared, so an element with the same q but a different n or k is not refused as a parameter mismatch"),
    ("second_shift_r_e_reversed",
     "    second_shift = ringwise_product((\n"
     "        *r_e,",
     "    second_shift = ringwise_product((\n"
     "        *r_e[::-1],",
     "the second shift multiplies the r_e components in reverse order"),
    ("second_response_zg_reversed",
     "    second_response = _ring_flat((\n"
     "        *response_zg,",
     "    second_response = _ring_flat((\n"
     "        *response_zg[::-1],",
     "the second response lists the z_g components in reverse order"),
    ("second_shift_openings_transposed",
     "        *(value for row in openings for value in row),\n"
     "    ))\n"
     "    return",
     "        *(row[j] for j in range(len(r_e)) for row in openings),\n"
     "    ))\n"
     "    return",
     "the second shift reads the openings column by column instead of row by row"),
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
