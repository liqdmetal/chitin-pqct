"""Mutation campaign for `pqct/hmc_binding_reduction.py` (the HMC strong-binding reduction to M-SIS).

The module turns an HMC collision into the M-SIS solution z = (m1 - m0,
r1 - r0), checks that G.z = 0, publishes z with its infinity norm, and
evaluates Gao's Eq.(2) after checking its arguments. This campaign asks
whether a wrong difference, gate, norm or criterion is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_hmc_binding_reduction.py          # human report, exit 0 = measurable
    python tools/mutate_hmc_binding_reduction.py --json   # machine report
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

TARGET = "pqct/hmc_binding_reduction.py"

FALLBACK_SLICE_HMC_BINDING_REDUCTION = (
    "tests/test_hmc_binding_reduction.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_HMC_BINDING_REDUCTION


MUTANTS = (
    ("error_not_a_value_error",
     "class BindingReductionError(ValueError):",
     "class BindingReductionError(Exception):",
     "the reduction error is no longer a ValueError, so callers catching ValueError miss it"),
    ("msis_instance_mutable",
     "@dataclass(frozen=True)\n"
     "class MSISInstance:",
     "@dataclass\n"
     "class MSISInstance:",
     "a derived M-SIS solution can be altered after the checks that produced it"),
    ("non_collision_gate_or",
     "    if message0 == message1 and randomness0 == randomness1:",
     "    if message0 == message1 or randomness0 == randomness1:",
     "a pair sharing only its message or only its randomness is refused as no collision at all"),
    ("non_collision_gate_message_only",
     "    if message0 == message1 and randomness0 == randomness1:",
     "    if message0 == message1:",
     "openings with equal messages are refused as no collision whatever their randomness"),
    ("non_collision_gate_randomness_only",
     "    if message0 == message1 and randomness0 == randomness1:",
     "    if randomness0 == randomness1:",
     "openings with equal randomness are refused as no collision whatever their messages"),
    ("message_width_gate_one_direction",
     "    if len(message0) != len(message1):",
     "    if len(message0) > len(message1):",
     "a second message wider than the first passes the width gate"),
    ("message_width_gate_other_direction",
     "    if len(message0) != len(message1):",
     "    if len(message0) < len(message1):",
     "a first message wider than the second passes the width gate"),
    ("randomness_width_gate_one_direction",
     "    if len(randomness0) != len(randomness1):",
     "    if len(randomness0) > len(randomness1):",
     "a second randomness wider than the first passes the width gate"),
    ("randomness_width_gate_other_direction",
     "    if len(randomness0) != len(randomness1):",
     "    if len(randomness0) < len(randomness1):",
     "a first randomness wider than the second passes the width gate"),
    ("message_param_gate_skips_message1",
     "    if any(m.params != key.params for m in (*message0, *message1)):",
     "    if any(m.params != key.params for m in (*message0,)):",
     "a foreign-parameter element in the second message is not refused by the parameter gate"),
    ("message_param_gate_skips_message0",
     "    if any(m.params != key.params for m in (*message0, *message1)):",
     "    if any(m.params != key.params for m in (*message1,)):",
     "a foreign-parameter element in the first message is not refused by the parameter gate"),
    ("message_param_gate_against_first_message",
     "    if any(m.params != key.params for m in (*message0, *message1)):",
     "    if any(m.params != message0[0].params for m in (*message0, *message1)):",
     "message parameters are compared with the first message element instead of the key, so messages that all carry one foreign parameter set pass the message gate"),
    ("randomness_param_gate_skips_randomness1",
     "    if any(r.params != key.params for r in (*randomness0, *randomness1)):",
     "    if any(r.params != key.params for r in (*randomness0,)):",
     "a foreign-parameter element in the second randomness is not refused by the parameter gate"),
    ("randomness_param_gate_skips_randomness0",
     "    if any(r.params != key.params for r in (*randomness0, *randomness1)):",
     "    if any(r.params != key.params for r in (*randomness1,)):",
     "a foreign-parameter element in the first randomness is not refused by the parameter gate"),
    ("delta_m_reversed",
     "    delta_m = tuple(a.sub(b) for a, b in zip(message1, message0))",
     "    delta_m = tuple(a.sub(b) for a, b in zip(message0, message1))",
     "the message part of z is m0-m1 instead of m1-m0"),
    ("delta_r_reversed",
     "    delta_r = tuple(a.sub(b) for a, b in zip(randomness1, randomness0))",
     "    delta_r = tuple(a.sub(b) for a, b in zip(randomness0, randomness1))",
     "the randomness part of z is r0-r1 instead of r1-r0"),
    ("zero_check_arguments_swapped",
     "    zero_check = key.commit(delta_m, delta_r)",
     "    zero_check = key.commit(delta_r, delta_m)",
     "G.z is evaluated with the message and randomness differences exchanged"),
    ("zero_check_gate_removed",
     "    if zero_check != zero:",
     "    if False:",
     "a pair that does not satisfy G.z=0 is accepted as an M-SIS solution"),
    ("beta_message_part_only",
     "    beta = infinity_norm((*delta_m, *delta_r))",
     "    beta = infinity_norm((*delta_m,))",
     "beta ignores the randomness part of z"),
    ("beta_randomness_part_only",
     "    beta = infinity_norm((*delta_m, *delta_r))",
     "    beta = infinity_norm((*delta_r,))",
     "beta ignores the message part of z"),
    ("beta_uncentered_coefficients",
     "    beta = infinity_norm((*delta_m, *delta_r))",
     "    beta = max(c for e in (*delta_m, *delta_r) for c in e.coeffs)",
     "beta is the largest coefficient in [0, q) instead of the largest centered absolute value"),
    ("beta_counts_relaxation",
     "    beta = infinity_norm((*delta_m, *delta_r))",
     "    beta = infinity_norm((*delta_m, *delta_r, relaxation))",
     "beta also counts the coefficients of the relaxation"),
    ("derived_beta_gate_refuses_norm_one",
     "    if beta <= 0:\n"
     '        raise BindingReductionError("derived z',
     "    if beta <= 1:\n"
     '        raise BindingReductionError("derived z',
     "a genuine collision whose z has infinity norm 1 is refused"),
    ("derived_beta_gate_admits_zero",
     "    if beta <= 0:\n"
     '        raise BindingReductionError("derived z',
     "    if beta < 0:\n"
     '        raise BindingReductionError("derived z',
     "a z of norm 0 (equal openings whose elements compare by identity, which the collision gate does not see as equal) is returned as an M-SIS solution"),
    ("z_message_published_as_delta_r",
     "        z_message=delta_m,",
     "        z_message=delta_r,",
     "the published message part of z is the randomness difference"),
    ("z_randomness_published_as_delta_m",
     "        z_randomness=delta_r,",
     "        z_randomness=delta_m,",
     "the published randomness part of z is the message difference"),
    ("published_beta_off_by_one",
     "        beta=beta,\n"
     "        relaxation=relaxation,",
     "        beta=beta + 1,\n"
     "        relaxation=relaxation,",
     "the published beta is one more than the norm of z"),
    ("relaxation_dropped",
     "        relaxation=relaxation,",
     "        relaxation=None,",
     "the relaxation passed in is not carried into the instance"),
    ("n_gate_admits_zero",
     "    if n <= 0 or d <= 0 or q <= 2:",
     "    if n < 0 or d <= 0 or q <= 2:",
     "n = 0 is accepted"),
    ("d_gate_admits_zero",
     "    if n <= 0 or d <= 0 or q <= 2:",
     "    if n <= 0 or d < 0 or q <= 2:",
     "d = 0 is accepted"),
    ("q_gate_admits_two",
     "    if n <= 0 or d <= 0 or q <= 2:",
     "    if n <= 0 or d <= 0 or q < 2:",
     "q = 2 is accepted"),
    ("delta_gate_admits_one",
     "    if delta <= 1.0:",
     "    if delta < 1.0:",
     "a root Hermite factor of exactly 1.0 is accepted"),
    ("delta_gate_threshold_raised",
     "    if delta <= 1.0:",
     "    if delta <= 1.01:",
     "realistic root Hermite factors such as 1.0045 are refused"),
    ("beta_gate_admits_zero",
     "    if beta <= 0:\n"
     '        raise BindingReductionError("beta must',
     "    if beta < 0:\n"
     '        raise BindingReductionError("beta must',
     "beta = 0 is accepted"),
    ("beta_gate_refuses_one",
     "    if beta <= 0:\n"
     '        raise BindingReductionError("beta must',
     "    if beta <= 1:\n"
     '        raise BindingReductionError("beta must',
     "beta = 1 is refused as not positive"),
    ("exponent_n_plus_d",
     "    exponent = 2.0 * ((n * d * log2(q) * log2(delta)) ** 0.5)",
     "    exponent = 2.0 * (((n + d) * log2(q) * log2(delta)) ** 0.5)",
     "the exponent uses n+d instead of n*d"),
    ("exponent_drops_log_q",
     "    exponent = 2.0 * ((n * d * log2(q) * log2(delta)) ** 0.5)",
     "    exponent = 2.0 * ((n * d * log2(delta)) ** 0.5)",
     "the exponent omits log2(q)"),
    ("exponent_no_square_root",
     "    exponent = 2.0 * ((n * d * log2(q) * log2(delta)) ** 0.5)",
     "    exponent = 2.0 * ((n * d * log2(q) * log2(delta)) ** 1.0)",
     "the exponent omits the square root"),
    ("lattice_bound_max",
     "    lattice_bound = min(float(q), 2.0 ** exponent)",
     "    lattice_bound = max(float(q), 2.0 ** exponent)",
     "the lattice bound takes the larger of q and the root-Hermite term"),
    ("published_lattice_bound_uncapped",
     "        lattice_bound=lattice_bound,",
     "        lattice_bound=2.0 ** exponent,",
     "the published lattice bound ignores the cap at q"),
    ("passes_admits_equality",
     "        passes=lattice_bound > beta,",
     "        passes=lattice_bound >= beta,",
     "beta equal to the lattice bound passes Equation (2)"),
    ("passes_ignores_lattice_term",
     "        passes=lattice_bound > beta,",
     "        passes=float(q) > beta,",
     "the verdict compares beta with q alone and ignores the root-Hermite term"),
    ("published_n_d_swapped",
     "        n=n, d=d, q=q, delta=delta, beta=beta,",
     "        n=d, d=n, q=q, delta=delta, beta=beta,",
     "the published record exchanges n and d"),
    ("published_delta_rounded",
     "        n=n, d=d, q=q, delta=delta, beta=beta,",
     "        n=n, d=d, q=q, delta=round(delta, 2), beta=beta,",
     "the published record rounds delta to two decimals"),
    ("published_beta_minus_one",
     "        n=n, d=d, q=q, delta=delta, beta=beta,",
     "        n=n, d=d, q=q, delta=delta, beta=beta - 1,",
     "the published record reports beta one lower than the beta checked"),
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
