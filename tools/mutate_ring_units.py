"""Mutation campaign for `pqct/ring_units.py` (unit test and inversion in the toy negacyclic ring).

The module decides, for a prime q, whether an element of Z_q[x]/(x^n+1) is a
unit by a polynomial gcd against x^n+1, and inverts it with the extended
Euclidean algorithm. This campaign asks whether a wrong product, quotient,
cofactor or primality gate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_ring_units.py          # human report, exit 0 = measurable
    python tools/mutate_ring_units.py --json   # machine report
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

TARGET = "pqct/ring_units.py"

FALLBACK_SLICE_RING_UNITS = (
    "tests/test_ring_units_prime_modulus.py",
    "tests/test_relaxed_binary_exact.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_RING_UNITS


MUTANTS = (
    ("trim_drops_one_zero_only",
     "    while out and out[-1] == 0:",
     "    if out and out[-1] == 0:",
     "only one leading zero is removed, so a polynomial keeps a zero leading coefficient"),
    ("modulus_is_x_n_minus_1",
     "    poly[0] = 1",
     "    poly[0] = -1",
     "the ring modulus is x^n - 1, the cyclic ring"),
    ("modulus_degree_one_short",
     "    poly[params.n] = 1",
     "    poly[params.n - 1] = 1",
     "the ring modulus has degree n - 1"),
    ("one_is_prime",
     "    if value < 2:",
     "    if value < 1:",
     "the primality check calls 1 prime"),
    ("every_even_number_is_prime",
     "        return value == 2",
     "        return True",
     "the primality check calls every even number prime"),
    ("trial_division_starts_at_five",
     "    divisor = 3",
     "    divisor = 5",
     "3 is never tried as a divisor, so an odd composite whose only factor up to its square root is 3, such as 9, 21 or 33, passes as prime"),
    ("trial_division_stops_before_the_square_root",
     "    while divisor * divisor <= value:",
     "    while divisor * divisor < value:",
     "the square of a prime passes as prime"),
    ("trial_division_skips_every_other_odd",
     "        divisor += 2",
     "        divisor += 4",
     "divisors 5, 9, 13 are never tried, so 25 and 65 pass as prime"),
    ("prime_gate_never_trips",
     "    if not _is_prime(params.q):",
     "    if False:",
     "a composite modulus is not refused before the algebra runs"),
    ("prime_gate_names_the_degree",
     "            % params.q)",
     "            % params.n)",
     "the refusal of a composite modulus reports n as if it were q"),
    ("mod_inverse_gate_never_trips",
     "    if old_r != 1:",
     "    if False:",
     "a residue with no inverse gets a wrong number instead of an error"),
    ("mod_inverse_message_swaps_modulus_and_gcd",
     "(value, q, old_r))",
     "(value, old_r, q))",
     "the missing-inverse error reports the gcd as the modulus and the modulus as the gcd"),
    ("mod_inverse_not_reduced",
     "    return old_s % q",
     "    return old_s",
     "the integer inverse can come back negative instead of in 0..q-1"),
    ("sub_truncates_to_the_shorter",
     "    width = max(len(a), len(b))",
     "    width = min(len(a), len(b))",
     "a polynomial difference loses the high terms of the longer operand"),
    ("sub_adds",
     "else 0) - (b[i]",
     "else 0) + (b[i]",
     "polynomial subtraction adds"),
    ("mul_does_not_accumulate",
     "                out[i + j] = (out[i + j] + x * y) % q",
     "                out[i + j] = (x * y) % q",
     "each product coefficient keeps only the last term written to it"),
    ("division_by_zero_gate_never_trips",
     "    if not b:\n"
     '        raise EncodingError("polynomial division by zero")',
     "    if False:\n"
     '        raise EncodingError("polynomial division by zero")',
     "dividing by the zero polynomial is an IndexError, not a refusal"),
    ("quotient_terms_all_land_on_the_constant",
     "        quotient[shift] = factor",
     "        quotient[0] = factor",
     "every quotient term is written to degree 0"),
    ("quotient_ignores_the_leading_coefficient",
     "        quotient[shift] = factor",
     "        quotient[shift] = a[-1]",
     "the quotient is not divided by the divisor's leading coefficient"),
    ("s_cofactor_starts_at_one_one",
     "    old_s, s = [1], []",
     "    old_s, s = [1], [1]",
     "the first Bezout cofactor is s + t"),
    ("t_cofactor_starts_at_one_one",
     "    old_t, t = [], [1]",
     "    old_t, t = [1], [1]",
     "the second Bezout cofactor is s + t"),
    ("s_update_ignores_the_quotient",
     "_sub(old_s, _mul(quotient, s, q), q)",
     "_sub(old_s, s, q)",
     "the first cofactor is updated as if every quotient were 1"),
    ("t_update_ignores_the_quotient",
     "_sub(old_t, _mul(quotient, t, q), q)",
     "_sub(old_t, t, q)",
     "the second cofactor is updated as if every quotient were 1"),
    ("gcd_of_two_zeros_not_handled",
     "    if not old_r:",
     "    if False:",
     "the gcd of two zero polynomials is an IndexError, not the zero polynomial"),
    ("gcd_not_monic",
     "[value * lead_inverse % q for value in old_r]",
     "[value for value in old_r]",
     "the gcd keeps its leading coefficient, so most units are called non-units"),
    ("s_cofactor_not_scaled",
     "[value * lead_inverse % q for value in old_s]",
     "[value for value in old_s]",
     "the inverse comes back multiplied by the leading coefficient of the raw, unscaled gcd"),
    ("t_cofactor_not_scaled",
     "[value * lead_inverse % q for value in old_t]",
     "[value for value in old_t]",
     "the second cofactor does not match the monic gcd"),
    ("is_unit_skips_the_prime_gate",
     "    _require_prime(element.params)",
     "    pass",
     "is_unit runs the gcd over a composite modulus"),
    ("is_unit_ignores_the_top_coefficient",
     "    gcd, _s, _t = _extended_gcd(list(element.coeffs), _modulus(element.params),",
     "    gcd, _s, _t = _extended_gcd(list(element.coeffs[:-1]), _modulus(element.params),",
     "is_unit decides on the element without its x^(n-1) term"),
    ("a_linear_gcd_counts_as_a_unit",
     "    return gcd == [1]",
     "    return len(gcd) <= 2",
     "an element vanishing at exactly one root of x^n+1 is called a unit"),
    ("is_unit_refuses_only_zero",
     "    return gcd == [1]",
     "    return len(gcd) <= element.params.n",
     "every nonzero element is called a unit"),
    ("inverse_skips_the_prime_gate",
     "    params = element.params\n"
     "    _require_prime(params)",
     "    params = element.params\n"
     "    pass",
     "inverse runs the gcd over a composite modulus"),
    ("inverse_reads_the_coefficients_reversed",
     "    gcd, s, _t = _extended_gcd(list(element.coeffs), _modulus(params),",
     "    gcd, s, _t = _extended_gcd(list(element.coeffs)[::-1], _modulus(params),",
     "inverse inverts the element with its coefficients in reverse order"),
    ("inverse_takes_the_modulus_cofactor",
     "    gcd, s, _t = _extended_gcd(",
     "    gcd, _t, s = _extended_gcd(",
     "inverse returns the cofactor of x^n+1 instead of the element's"),
    ("inverse_refuses_only_zero",
     "    if gcd != [1]:",
     "    if len(gcd) > params.n:",
     "inverse returns a value for a nonzero zero divisor"),
    ("inverse_reports_the_degree_one_high",
     "            % (len(gcd) - 1)",
     "            % (len(gcd))",
     "the refusal reports the gcd's length as its degree"),
    ("inverse_returns_the_quotient",
     "    _quotient, remainder = _divmod(",
     "    remainder, _quotient = _divmod(",
     "inverse returns the quotient of the reduction, which is zero"),
    ("inverse_pads_the_low_end",
     "    padded = list(remainder) + [0] * (params.n - len(remainder))",
     "    padded = [0] * (params.n - len(remainder)) + list(remainder)",
     "a short inverse is shifted to the high coefficients"),
    ("trim_pops_the_constant",
     "        out.pop()",
     "        out.pop(0)",
     "while the top coefficient is zero, the constant term is removed instead of the top one"),
    ("trim_does_not_reduce",
     "    out = [value % q for value in poly]",
     "    out = [value for value in poly]",
     "coefficients are not reduced mod q, so a top coefficient equal to q is kept as nonzero"),
    ("modulus_is_all_ones",
     "    poly = [0] * (params.n + 1)",
     "    poly = [1] * (params.n + 1)",
     "the ring modulus is 1 + x + ... + x^n, which is x^n+1 only when n = 1"),
    ("two_is_not_prime",
     "        return value == 2",
     "        return False",
     "the primality check calls 2 composite"),
    ("mod_inverse_skips_the_input_reduction",
     "    value %= q",
     "    value = value",
     "a residue outside 0..q-1 is not reduced first, so the missing-inverse error names the unreduced value"),
    ("gcd_scaled_by_its_constant_term",
     "_mod_inverse(old_r[-1], q)",
     "_mod_inverse(old_r[0], q)",
     "the gcd and cofactors are divided by the gcd's constant term, so a nonconstant gcd is not monic"),
    ("s_update_subtracts_backwards",
     "_sub(old_s, _mul(quotient, s, q), q)",
     "_sub(_mul(quotient, s, q), old_s, q)",
     "the first cofactor is updated as quotient*s - old_s instead of old_s - quotient*s"),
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
