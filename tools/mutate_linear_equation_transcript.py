"""Mutation campaign for `pqct/linear_equation_transcript.py` (the linear-equation transcript).

The module commits to a cycle mask, computes the response tail f_j = x c_j
+ d_j for j >= 1, rebuilds f_0 over the integers, checks f_0 fits the
centred range mod q, and checks the commitment equation x C + D = Com(f;
z). This campaign asks whether a wrong response, reconstruction, range or
equation check is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_linear_equation_transcript.py          # human report, exit 0 = measurable
    python tools/mutate_linear_equation_transcript.py --json   # machine report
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

TARGET = "pqct/linear_equation_transcript.py"

FALLBACK_SLICE_LINEAR_EQUATION_TRANSCRIPT = (
    "tests/test_linear_equation_transcript.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_LINEAR_EQUATION_TRANSCRIPT


MUTANTS = (
    ("mask_derivation_valueerror_not_wrapped",
     "    except (TypeError, ValueError) as error:\n"
     "        raise LinearEquationError(str(error)) from error",
     "    except (TypeError,) as error:\n"
     "        raise LinearEquationError(str(error)) from error",
     "a malformed sampled mask escapes as a bare ValueError instead of a LinearEquationError"),
    ("mask_derivation_typeerror_not_wrapped",
     "    except (TypeError, ValueError) as error:\n"
     "        raise LinearEquationError(str(error)) from error",
     "    except (ValueError,) as error:\n"
     "        raise LinearEquationError(str(error)) from error",
     "a non-iterable sampled mask escapes as a bare TypeError instead of a LinearEquationError"),
    ("mask_derivation_message_replaced",
     "        raise LinearEquationError(str(error)) from error",
     '        raise LinearEquationError("invalid cycle mask") from error',
     "a refused sampled mask no longer reports the reason the derivation gave"),
    ("mask_width_compared_with_sampled_length",
     "    if key.message_width != len(mask.values):",
     "    if key.message_width != len(mask.sampled_values):",
     "the key width is compared with the sampled vector, one longer than the mask, so every matching key is refused"),
    ("mask_width_gate_only_refuses_wider_mask",
     "    if key.message_width != len(mask.values):",
     "    if key.message_width < len(mask.values):",
     "a mask shorter than the key width passes the width gate and fails later with another message"),
    ("randomness_width_gate_only_refuses_longer",
     "    if len(randomness_tuple) != key.randomness_width:",
     "    if len(randomness_tuple) > key.randomness_width:",
     "too little randomness passes the width gate and fails later with another message"),
    ("randomness_params_all_instead_of_any",
     "    if any(value.params != key.params for value in randomness_tuple):",
     "    if all(value.params != key.params for value in randomness_tuple):",
     "randomness with only some elements over foreign parameters passes the parameter gate"),
    ("mask_value_placed_in_top_coefficient",
     "        RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)\n"
     "        for value in mask.values",
     "        RingElement.from_coeffs((0,) * (params.n - 1) + (value,), params)\n"
     "        for value in mask.values",
     "each mask value is committed as a multiple of x^(n-1) instead of a constant"),
    ("commitment_fields_swapped",
     "    return CycleMaskCommitment(mask, randomness_tuple, commitment)",
     "    return CycleMaskCommitment(mask, commitment, randomness_tuple)",
     "the published randomness and commitment fields are exchanged"),
    ("randomness_reversed",
     "    randomness_tuple = tuple(randomness)",
     "    randomness_tuple = tuple(randomness)[::-1]",
     "the randomness is used and published in reverse order"),
    ("constant_poly_is_times_x",
     "    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)",
     "    return RingElement.from_coeffs((0, value) + (0,) * (params.n - 2), params)",
     "every column and mask value enters the response as value*x instead of a constant"),
    ("tail_length_gate_admits_longer_columns",
     "    if len(columns) != len(mask.values):",
     "    if len(columns) < len(mask.values):",
     "a column vector longer than the mask passes the length gate"),
    ("tail_includes_f0",
     "    for index in range(1, len(columns)):",
     "    for index in range(0, len(columns)):",
     "the tail includes f_0 instead of omitting it"),
    ("tail_subtracts_mask",
     "        f_j = challenge.mul(_constant_poly(columns[index], params)).add(",
     "        f_j = challenge.mul(_constant_poly(columns[index], params)).sub(",
     "each response subtracts the mask instead of adding it"),
    ("tail_adds_challenge_instead_of_multiplying",
     "        f_j = challenge.mul(_constant_poly(columns[index], params)).add(",
     "        f_j = challenge.add(_constant_poly(columns[index], params)).add(",
     "each response adds the column to the challenge instead of multiplying"),
    ("tail_column_index_shifted",
     "        f_j = challenge.mul(_constant_poly(columns[index], params)).add(",
     "        f_j = challenge.mul(_constant_poly(columns[index - 1], params)).add(",
     "response f_j uses column c_(j-1) instead of c_j"),
    ("tail_uses_sampled_mask",
     "            _constant_poly(mask.values[index], params)",
     "            _constant_poly(mask.sampled_values[index], params)",
     "each response adds the sampled mask value instead of the derived one"),
    ("reconstruct_refuses_single_element_tail",
     "    if not response_tail:",
     "    if len(response_tail) < 2:",
     "a one-element tail is refused as if it were empty"),
    ("reconstruct_params_all_instead_of_any",
     "    if any(value.params != params for value in response_tail):",
     "    if all(value.params != params for value in response_tail):",
     "a tail mixing parameter sets passes the parameter gate"),
    ("reconstruct_power_off_by_one",
     "        power = 1 << (offset + 1)",
     "        power = 1 << offset",
     "f_j is weighted by 2^(j-1) instead of 2^j"),
    ("reconstruct_sign_flipped",
     "            total[index] -= power * coefficient",
     "            total[index] += power * coefficient",
     "f_0 is reconstructed as +sum 2^j f_j instead of its negation"),
    ("reconstruct_uses_canonical_coefficients",
     "        for index, coefficient in enumerate(centered_coefficients(element)):",
     "        for index, coefficient in enumerate(element.coeffs):",
     "the reconstruction uses canonical residues in [0, q) instead of centered ones"),
    ("range_admits_modulus_two",
     "    if q <= 2:",
     "    if q < 2:",
     "a modulus of 2 is accepted"),
    ("range_half_rounded_up",
     "    half = q // 2",
     "    half = (q + 1) // 2",
     "the accepted interval is one wider on each side for odd q"),
    ("range_lower_bound_inclusive",
     "    return all(half - q < value <= half for value in f0_integers)",
     "    return all(half - q <= value <= half for value in f0_integers)",
     "a coefficient equal to floor(q/2) - q, one below the centered range, is accepted"),
    ("range_upper_bound_exclusive",
     "    return all(half - q < value <= half for value in f0_integers)",
     "    return all(half - q < value < half for value in f0_integers)",
     "a coefficient equal to floor(q/2) is refused"),
    ("range_any_instead_of_all",
     "    return all(half - q < value <= half for value in f0_integers)",
     "    return any(half - q < value <= half for value in f0_integers)",
     "f_0 is accepted when a single coefficient is in range"),
    ("equation_row_gate_and_not_or",
     "        if len(c_commitment) != key.ring_rows or len(mask_commitment) != key.ring_rows:",
     "        if len(c_commitment) != key.ring_rows and len(mask_commitment) != key.ring_rows:",
     "a commitment with extra rows on only one side passes the row gate"),
    ("equation_row_gate_ignores_c",
     "        if len(c_commitment) != key.ring_rows or len(mask_commitment) != key.ring_rows:",
     "        if len(mask_commitment) != key.ring_rows:",
     "a C commitment with extra rows passes the row gate"),
    ("equation_row_gate_uses_message_width",
     "        if len(c_commitment) != key.ring_rows or len(mask_commitment) != key.ring_rows:",
     "        if len(c_commitment) != key.message_width or len(mask_commitment) != key.ring_rows:",
     "C is required to have message-width rows, so honest transcripts are refused"),
    ("equation_z_width_gate_accepts",
     "        if len(z_randomness) != key.randomness_width:\n"
     "            return False",
     "        if len(z_randomness) != key.randomness_width:\n"
     "            return True",
     "an opening of the wrong width is accepted outright"),
    ("equation_f0_placed_last",
     "        f_vector = (f0_element, *tuple(response_tail))",
     "        f_vector = (*tuple(response_tail), f0_element)",
     "f_0 is committed in the last slot instead of the first"),
    ("equation_lhs_subtracts_d",
     "            challenge.mul(c_row).add(d_row)",
     "            challenge.mul(c_row).sub(d_row)",
     "the left side is x*C - D instead of x*C + D"),
    ("equation_lhs_uses_c_twice",
     "            for c_row, d_row in zip(c_commitment, mask_commitment)",
     "            for c_row, d_row in zip(c_commitment, c_commitment)",
     "the left side adds C again in place of D"),
    ("equation_result_negated",
     "        return lhs == rhs",
     "        return lhs != rhs",
     "the check accepts exactly the transcripts that fail the equation"),
    ("equation_z_reversed",
     "        rhs = key.commit(f_vector, tuple(z_randomness))",
     "        rhs = key.commit(f_vector, tuple(z_randomness)[::-1])",
     "the opening is applied in reverse order"),
    ("equation_typeerror_escapes",
     "    except (HMCError, EncodingError, TypeError, ValueError):",
     "    except (HMCError, EncodingError, ValueError):",
     "a malformed argument raising TypeError escapes instead of returning False"),
    ("equation_valueerror_escapes",
     "    except (HMCError, EncodingError, TypeError, ValueError):",
     "    except (HMCError, EncodingError, TypeError):",
     "a challenge over foreign parameters raises instead of returning False"),
    ("mask_width_compared_with_randomness_width",
     "    if key.message_width != len(mask.values):",
     "    if key.randomness_width != len(mask.values):",
     "the mask length is compared with the randomness width instead of the message width"),
    ("randomness_params_checked_against_first",
     "    if any(value.params != key.params for value in randomness_tuple):",
     "    if any(value.params != randomness_tuple[0].params for value in randomness_tuple):",
     "randomness is only checked for agreeing with itself, so randomness wholly over foreign parameters passes the parameter gate"),
    ("reconstruct_power_linear",
     "        power = 1 << (offset + 1)",
     "        power = 2 * (offset + 1)",
     "f_j is weighted by 2j instead of 2^j, which differs only from the third tail element on"),
    ("equation_f_width_gate_accepts",
     "        if len(f_vector) != key.message_width:\n"
     "            return False",
     "        if len(f_vector) != key.message_width:\n"
     "            return True",
     "a response vector of the wrong length is accepted outright"),
    ("equation_lhs_drops_challenge",
     "            challenge.mul(c_row).add(d_row)",
     "            c_row.add(d_row)",
     "the left side is C + D, leaving out the challenge"),
    ("equation_constant_true",
     "        return lhs == rhs",
     "        return True",
     "every transcript that reaches the comparison is accepted"),
    ("equation_exception_accepts",
     "    except (HMCError, EncodingError, TypeError, ValueError):\n"
     "        return False",
     "    except (HMCError, EncodingError, TypeError, ValueError):\n"
     "        return True",
     "a malformed transcript that raises is accepted instead of refused"),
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
