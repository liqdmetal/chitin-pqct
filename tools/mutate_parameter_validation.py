"""Mutation campaign for `pqct/parameter_validation.py` (the paper-grounded parameter validation chain).

The module chains the paper bounds into the core-SVP estimate: it
computes gamma_bin or gamma_LE, checks the Theorem 1 precondition, feeds
the bound as the M-SIS beta and reports the bit estimates with a coverage
note for the range width. This campaign asks whether a wrong bound,
conversion, gate or report field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_parameter_validation.py          # human report, exit 0 = measurable
    python tools/mutate_parameter_validation.py --json   # machine report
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

TARGET = "pqct/parameter_validation.py"

FALLBACK_SLICE_PARAMETER_VALIDATION = (
    "tests/test_parameter_validation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PARAMETER_VALIDATION


MUTANTS = (
    ("beta_accepts_zero_bound",
     "    if gamma <= 0:",
     "    if gamma < 0:",
     "a zero binding bound is accepted and converted to beta 1 instead of refused"),
    ("beta_rounds_down",
     'rounding="ROUND_CEILING"',
     'rounding="ROUND_FLOOR"',
     "a fractional binding bound is rounded down, so the estimator is given a smaller beta than the bound allows"),
    ("integer_gate_admits_bool",
     "    return all(isinstance(v, int) and not isinstance(v, bool) for v in values)",
     "    return all(isinstance(v, int) for v in values)",
     "a bool dimension, width or modulus passes the integer gate, so k = True escapes as a raw RangePolicyError"),
    ("beta_error_message_lost",
     '        raise ParameterValidationError("binding bound must be positive")',
     '        raise ParameterValidationError("bad bound")',
     "a non-positive binding bound is refused without saying what was wrong"),
    ("coverage_note_branch_inverted",
     "    if covers:\n",
     "    if not covers:\n",
     "the coverage note takes the failing branch when coverage holds, so a covering profile raises TypeError unpacking the absent witness, and describes a failing profile as covering"),
    ("coverage_note_states_wrong_width",
     '        return (f"modulus coverage: 2^{bit_width} <= q ({q.bit_length()} bits), "',
     '        return (f"modulus coverage: 2^{bit_width + 1} <= q ({q.bit_length()} bits), "',
     "the covering note states a width one above the one judged"),
    ("failing_note_witness_swapped",
     "    small, large = witness",
     "    large, small = witness",
     "the failing note names the colliding pair in reverse order"),
    ("failing_note_states_wrong_size",
     '        f"modulus coverage FAILS: 2^{bit_width} > q ({q.bit_length()} bits), so "',
     '        f"modulus coverage FAILS: 2^{bit_width} > q ({q.bit_length() - 1} bits), so "',
     "the failing note states a modulus bit count one below the real one"),
    ("p1_dimension_gate_allows_zero",
     "    if min(n, d, w, p, k, B, m) <= 0 or q <= 2:",
     "    if min(n, d, w, p, k, B, m) < 0 or q <= 2:",
     "a zero dimension passes the Protocol 1 dimension gate"),
    ("p1_dimension_gate_skips_n",
     "    if min(n, d, w, p, k, B, m) <= 0 or q <= 2:",
     "    if min(d, w, p, k, B, m) <= 0 or q <= 2:",
     "a zero module rank n passes the Protocol 1 gate and only surfaces as a missing estimate"),
    ("p1_dimension_gate_skips_b_and_m",
     "    if min(n, d, w, p, k, B, m) <= 0 or q <= 2:",
     "    if min(n, d, w, p, k) <= 0 or q <= 2:",
     "a zero B or m is refused by the paper-bound message instead of the dimension gate"),
    ("p1_modulus_gate_admits_two",
     "    if min(n, d, w, p, k, B, m) <= 0 or q <= 2:",
     "    if min(n, d, w, p, k, B, m) <= 0 or q < 2:",
     "q = 2 passes the Protocol 1 gate and escapes later as a raw RangePolicyError"),
    ("p1_modulus_gate_refuses_three",
     "    if min(n, d, w, p, k, B, m) <= 0 or q <= 2:",
     "    if min(n, d, w, p, k, B, m) <= 0 or q <= 3:",
     "q = 3 is refused although the gate promises only q > 2"),
    ("precondition_w_and_p_swapped",
     "        holds = protocol1_q_precondition_holds(q, w, phi1, p, k, d)",
     "        holds = protocol1_q_precondition_holds(q, p, phi1, w, k, d)",
     "the Theorem 1 precondition is evaluated with w and p exchanged"),
    ("precondition_uses_phi2",
     "        holds = protocol1_q_precondition_holds(q, w, phi1, p, k, d)",
     "        holds = protocol1_q_precondition_holds(q, w, phi2, p, k, d)",
     "the Theorem 1 precondition is evaluated with phi2 instead of phi1"),
    ("gamma_bin_phis_swapped",
     "        gb = gamma_bin(p, d, w, k, phi1, phi2, B, m)",
     "        gb = gamma_bin(p, d, w, k, phi2, phi1, B, m)",
     "the binding bound is computed with phi1 and phi2 exchanged"),
    ("gamma_bin_k_and_w_swapped",
     "        gb = gamma_bin(p, d, w, k, phi1, phi2, B, m)",
     "        gb = gamma_bin(p, d, k, w, phi1, phi2, B, m)",
     "the binding bound is computed with w and k exchanged"),
    ("p1_paper_error_text_dropped",
     "    except PaperBoundsError as error:\n"
     "        raise ParameterValidationError(str(error)) from error\n"
     "\n"
     "    # THE THIRD",
     "    except PaperBoundsError as error:\n"
     '        raise ParameterValidationError("paper bound refused") from error\n'
     "\n"
     "    # THE THIRD",
     "a Protocol 1 paper-bound refusal loses the reason the paper bound gave"),
    ("width_gate_excludes_minimum",
     "    if not range_policy.MIN_BIT_WIDTH <= k <= range_policy.MAX_BIT_WIDTH:",
     "    if not range_policy.MIN_BIT_WIDTH < k <= range_policy.MAX_BIT_WIDTH:",
     "a 1-bit amount width is refused"),
    ("width_gate_excludes_maximum",
     "    if not range_policy.MIN_BIT_WIDTH <= k <= range_policy.MAX_BIT_WIDTH:",
     "    if not range_policy.MIN_BIT_WIDTH <= k < range_policy.MAX_BIT_WIDTH:",
     "a 64-bit amount width, the paper profile, is refused"),
    ("width_gate_removed",
     "    if not range_policy.MIN_BIT_WIDTH <= k <= range_policy.MAX_BIT_WIDTH:",
     "    if False:",
     "a width above 64 escapes as a range-policy error instead of a validation error"),
    ("coverage_judged_one_bit_wider",
     "    covers = range_policy.modulus_covers_amounts(k, q)",
     "    covers = range_policy.modulus_covers_amounts(min(k + 1, 64), q)",
     "coverage is judged for one bit more than the profile declares (capped at 64), so the reported verdict disagrees with the witness"),
    ("witness_not_from_policy",
     "    witness = range_policy.collision_witness(k, q)",
     "    witness = None if covers else (0, q)",
     "the carried collision witness is (0, q) instead of the policy module pair, which prefers (1, 1 + q)"),
    ("beta_is_truncated_gamma",
     "    beta = _to_sis_beta(gb)\n"
     "    note",
     "    beta = max(1, int(gb))\n"
     "    note",
     "the Protocol 1 estimator is given the truncated binding bound instead of its ceiling"),
    ("precondition_note_inverted",
     '    note = "precondition OK" if holds else (',
     '    note = "precondition OK" if not holds else (',
     "the note says precondition OK exactly when the precondition fails"),
    ("coverage_note_replaces_verdict",
     '    note = f"{note}; {_coverage_note(k, q, covers, witness)}"',
     '    note = f"{_coverage_note(k, q, covers, witness)}"',
     "the coverage report replaces the precondition verdict instead of being appended"),
    ("p1_estimator_n_and_d_swapped",
     "        hardness = estimate_sis_hardness(n=n, d=d, q=q, beta_bound=beta)\n"
     "    except LatticeEstimateError as error:\n"
     "        return Protocol1Validation(",
     "        hardness = estimate_sis_hardness(n=d, d=n, q=q, beta_bound=beta)\n"
     "    except LatticeEstimateError as error:\n"
     "        return Protocol1Validation(",
     "the Protocol 1 estimate is requested with module rank and ring degree exchanged"),
    ("p1_refusal_note_loses_reason",
     '        return Protocol1Validation(holds, gb, None, note + f"; hardness: {error}",',
     '        return Protocol1Validation(holds, gb, None, note + "; hardness: refused",',
     "a refused Protocol 1 estimate no longer carries the estimator reason in the note"),
    ("p1_refusal_record_coverage_inverted",
     '        return Protocol1Validation(holds, gb, None, note + f"; hardness: {error}",\n'
     "                                   covers, covers, witness)",
     '        return Protocol1Validation(holds, gb, None, note + f"; hardness: {error}",\n'
     "                                   covers, not covers, witness)",
     "when the estimate is refused, the single-ring-element field contradicts the coverage field"),
    ("p1_success_record_precondition_forced_true",
     "    return Protocol1Validation(holds, gb, hardness, note,",
     "    return Protocol1Validation(True, gb, hardness, note,",
     "when an estimate exists, the record claims the precondition holds whatever it was"),
    ("p1_success_record_witness_dropped",
     "    return Protocol1Validation(holds, gb, hardness, note,\n"
     "                               covers, covers, witness)",
     "    return Protocol1Validation(holds, gb, hardness, note,\n"
     "                               covers, covers, None)",
     "when an estimate exists, the record carries no collision witness even though coverage failed"),
    ("p5_dimension_gate_skips_omega",
     "    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q <= 2:",
     "    if min(n, d, w, p, B, m) <= 0 or account_count < 1 or q <= 2:",
     "a zero omega_l1 is refused by the paper-bound message instead of the Protocol 5 gate"),
    ("p5_dimension_gate_skips_n",
     "    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q <= 2:",
     "    if min(d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q <= 2:",
     "a zero module rank passes the Protocol 5 gate"),
    ("p5_account_gate_refuses_one",
     "    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q <= 2:",
     "    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count <= 1 or q <= 2:",
     "a single account is refused"),
    ("p5_modulus_gate_admits_two",
     "    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q <= 2:",
     "    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q < 2:",
     "q = 2 passes the Protocol 5 gate"),
    ("p5_gamma_le_omega_and_accounts_swapped",
     "        gle = gamma_le(phi3, m, d, B, w, p, omega_l1, account_count)",
     "        gle = gamma_le(phi3, m, d, B, w, p, account_count, omega_l1)",
     "the Theorem 2 bound is computed with omega_l1 and the account count exchanged"),
    ("p5_paper_error_text_dropped",
     "        raise ParameterValidationError(str(error)) from error\n"
     "\n"
     "    beta = _to_sis_beta(gle)",
     '        raise ParameterValidationError("paper bound refused") from error\n'
     "\n"
     "    beta = _to_sis_beta(gle)",
     "a Protocol 5 paper-bound refusal loses the reason the paper bound gave"),
    ("p5_beta_is_truncated_gamma",
     "    beta = _to_sis_beta(gle)",
     "    beta = max(1, int(gle))",
     "the Protocol 5 estimator is given the truncated binding bound instead of its ceiling"),
    ("p5_estimator_given_q_minus_one",
     "        hardness = estimate_sis_hardness(n=n, d=d, q=q, beta_bound=beta)\n"
     "    except LatticeEstimateError as error:\n"
     "        return Protocol5Validation(",
     "        hardness = estimate_sis_hardness(n=n, d=d, q=q - 1, beta_bound=beta)\n"
     "    except LatticeEstimateError as error:\n"
     "        return Protocol5Validation(",
     "the Protocol 5 estimate is requested for modulus q - 1"),
    ("p5_refusal_note_loses_reason",
     '        return Protocol5Validation(gle, None, f"hardness: {error}")',
     '        return Protocol5Validation(gle, None, "hardness: refused")',
     "a refused Protocol 5 estimate no longer carries the estimator reason"),
    ("beta_rounds_half_up",
     'rounding="ROUND_CEILING"',
     'rounding="ROUND_HALF_UP"',
     "a binding bound is rounded to the nearest integer, so a fraction below one half is rounded down"),
    ("coverage_strict_at_power_of_two",
     "    covers = range_policy.modulus_covers_amounts(k, q)",
     "    covers = (1 << k) < q",
     "coverage is judged with a strict 2^k < q, so a modulus of exactly 2^k is reported as not covering"),
    ("coverage_constant_true",
     "    covers = range_policy.modulus_covers_amounts(k, q)",
     "    covers = True",
     "every profile is reported as covering its amount range, including the paper profile that does not"),
    ("p1_paper_error_escapes_raw",
     "    except PaperBoundsError as error:\n"
     "        raise ParameterValidationError(str(error)) from error\n"
     "\n"
     "    # THE THIRD",
     "    except PaperBoundsError as error:\n"
     "        raise\n"
     "\n"
     "    # THE THIRD",
     "a Protocol 1 paper-bound refusal escapes as a PaperBoundsError instead of a ParameterValidationError"),
    ("p5_refusal_record_drops_gamma",
     '        return Protocol5Validation(gle, None, f"hardness: {error}")',
     '        return Protocol5Validation(None, None, f"hardness: {error}")',
     "a refused Protocol 5 estimate no longer carries the binding bound it was refused for"),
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
