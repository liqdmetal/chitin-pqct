"""Mutation campaign for `pqct/lattice_estimate.py` (the conservative core-SVP hardness estimate).

The module inverts Gao's Eq.(2) for the root-Hermite factor of an M-SIS
instance, bisects the Chen-Nguyen formula for a BKZ block size, and prices
it under three core-SVP coefficients, capping the block size and refusing
trivial instances. This campaign asks whether a wrong formula, gate, cap or
cost is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_lattice_estimate.py          # human report, exit 0 = measurable
    python tools/mutate_lattice_estimate.py --json   # machine report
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

TARGET = "pqct/lattice_estimate.py"

FALLBACK_SLICE_LATTICE_ESTIMATE = (
    "tests/test_lattice_estimate.py",
    "tests/test_parameter_validation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_LATTICE_ESTIMATE


MUTANTS = (
    ("classical_sieve_constant_moved",
     "_CLASSICAL_SIEVE_CONST = 0.292",
     "_CLASSICAL_SIEVE_CONST = 0.290",
     "the classical core-SVP cost uses 0.290 per block dimension instead of the cited 0.292"),
    ("quantum_sieve_constant_moved",
     "_QUANTUM_SIEVE_CONST = 0.265",
     "_QUANTUM_SIEVE_CONST = 0.262",
     "the quantum core-SVP cost uses 0.262 per block dimension instead of the cited 0.265"),
    ("paranoid_sieve_constant_moved",
     "_PARANOID_SIEVE_CONST = 0.2075",
     "_PARANOID_SIEVE_CONST = 0.2085",
     "the paranoid core-SVP cost uses 0.2085 per block dimension instead of the cited 0.2075"),
    ("delta_gate_admits_beta_one",
     "    if beta <= 1:",
     "    if beta < 1:",
     "a blocksize of exactly 1 is no longer refused and crashes with a division by zero"),
    ("delta_pi_beta_becomes_e_beta",
     "    inner = ((pi * beta) ** (1.0 / beta)) * beta / (2.0 * pi * e)",
     "    inner = ((e * beta) ** (1.0 / beta)) * beta / (2.0 * pi * e)",
     "the root Hermite factor uses (e*beta)^(1/beta) instead of (pi*beta)^(1/beta)"),
    ("delta_inner_root_wrong",
     "    inner = ((pi * beta) ** (1.0 / beta)) * beta / (2.0 * pi * e)",
     "    inner = ((pi * beta) ** (1.0 / (beta - 1.0))) * beta / (2.0 * pi * e)",
     "the root Hermite factor takes the (beta-1)-th root of pi*beta instead of the beta-th"),
    ("delta_linear_beta_dropped",
     "    inner = ((pi * beta) ** (1.0 / beta)) * beta / (2.0 * pi * e)",
     "    inner = ((pi * beta) ** (1.0 / beta)) / (2.0 * pi * e)",
     "the root Hermite factor drops the linear beta factor"),
    ("delta_denominator_drops_e",
     "    inner = ((pi * beta) ** (1.0 / beta)) * beta / (2.0 * pi * e)",
     "    inner = ((pi * beta) ** (1.0 / beta)) * beta / (2.0 * pi)",
     "the root Hermite factor divides by 2*pi instead of 2*pi*e"),
    ("delta_outer_exponent_uses_beta",
     "    return inner ** (1.0 / (2.0 * (beta - 1.0)))",
     "    return inner ** (1.0 / (2.0 * beta))",
     "the root Hermite factor takes the 2*beta-th root instead of the 2*(beta-1)-th"),
    ("beta_from_delta_admits_delta_one",
     "    if not delta > 1.0:",
     "    if not delta >= 1.0:",
     "delta of exactly 1.0 is not refused by its own gate and fails on the search-range gate instead"),
    ("lo_default_raised",
     "lo: float = 50.0, hi: float = 200000.0",
     "lo: float = 60.0, hi: float = 200000.0",
     "the default search starts at blocksize 60, so blocksizes between 50 and 60 are refused"),
    ("hi_default_lowered",
     "lo: float = 50.0, hi: float = 200000.0",
     "lo: float = 50.0, hi: float = 100000.0",
     "the default search stops at blocksize 100000, so larger blocksizes are refused"),
    ("lo_gate_threshold_lowered",
     "    if lo < 50.0:",
     "    if lo < 40.0:",
     "a search floor between 40 and 50, below the formula's valid domain, is accepted"),
    ("hi_gate_rejects_equality",
     "    if delta_from_beta(hi) > delta:",
     "    if delta_from_beta(hi) >= delta:",
     "a delta equal to the factor at the search ceiling is refused instead of solved"),
    ("lo_gate_rejects_equality",
     "    if delta_from_beta(lo) < delta:",
     "    if delta_from_beta(lo) <= delta:",
     "a delta equal to the factor at the search floor is refused instead of solved"),
    ("bisection_direction_flipped",
     "        if delta_from_beta(mid) > delta:\n"
     "            lo = mid",
     "        if delta_from_beta(mid) < delta:\n"
     "            lo = mid",
     "the bisection moves the wrong end and converges to a search boundary"),
    ("bisection_iterations_cut",
     "    for _ in range(200):",
     "    for _ in range(30):",
     "the bisection stops after 30 halvings, leaving the blocksize off by up to about 1e-4"),
    ("core_gate_admits_zero",
     "    if beta <= 0:",
     "    if beta < 0:",
     "a blocksize of 0 is costed at 0 bits instead of refused"),
    ("core_default_model_quantum",
     'def core_svp_bits(beta: float, *, model: str = "classical") -> float:',
     'def core_svp_bits(beta: float, *, model: str = "quantum") -> float:',
     "core_svp_bits called without a model costs the quantum sieve instead of the classical one"),
    ("core_classical_maps_to_quantum_constant",
     '        "classical": _CLASSICAL_SIEVE_CONST,',
     '        "classical": _QUANTUM_SIEVE_CONST,',
     "the classical model is costed with the quantum sieve constant"),
    ("core_adds_instead_of_multiplies",
     "    return constants[model] * beta",
     "    return constants[model] + beta",
     "the core-SVP bit cost is c+beta instead of c*beta"),
    ("estimate_n_gate_admits_zero",
     "    if n <= 0 or d <= 0 or q <= 2:",
     "    if n < 0 or d <= 0 or q <= 2:",
     "a module rank of 0 passes the input gate and crashes with a division by zero"),
    ("estimate_q_gate_admits_two",
     "    if n <= 0 or d <= 0 or q <= 2:",
     "    if n <= 0 or d <= 0 or q < 2:",
     "a modulus of 2 is accepted and returns a capped hardness figure"),
    ("estimate_beta_bound_gate_admits_zero",
     "    if beta_bound <= 0:",
     "    if beta_bound < 0:",
     "a norm bound of 0 passes its gate and crashes in log2"),
    ("estimate_trivial_gate_admits_equality",
     "    if beta_bound >= q:",
     "    if beta_bound > q:",
     "a norm bound equal to q is not refused as trivially easy"),
    ("estimate_log_beta_not_squared",
     "    required_log2_delta = (log2_beta ** 2) / denominator",
     "    required_log2_delta = (log2_beta * 2) / denominator",
     "the required log2(delta) uses 2*log2(beta) instead of log2(beta)^2"),
    ("estimate_denominator_factor_two",
     "    denominator = 4.0 * n * d * log2(float(q))",
     "    denominator = 2.0 * n * d * log2(float(q))",
     "the Eq.(2) inversion divides by 2*n*d*log2(q) instead of 4*n*d*log2(q)"),
    ("estimate_denominator_n_plus_d",
     "    denominator = 4.0 * n * d * log2(float(q))",
     "    denominator = 4.0 * (n + d) * log2(float(q))",
     "the Eq.(2) inversion uses n+d instead of n*d"),
    ("estimate_delta_base_e",
     "    required_delta = 2.0 ** required_log2_delta",
     "    required_delta = e ** required_log2_delta",
     "the required delta is e^x instead of 2^x for x = required log2(delta)"),
    ("estimate_max_beta_lowered",
     "    max_beta = 200000.0",
     "    max_beta = 100000.0",
     "the cap moves to blocksize 100000: capped estimates report 100000 instead of 200000, and instances needing a blocksize between 100000 and 200000 are capped too"),
    ("estimate_min_beta_lowered",
     "    min_beta = 50.0",
     "    min_beta = 40.0",
     "a required blocksize between 40 and 50 is not refused by the weak-parameter gate"),
    ("estimate_cap_comparison_flipped",
     "    if required_delta <= delta_from_beta(max_beta):",
     "    if required_delta >= delta_from_beta(max_beta):",
     "every solvable instance is reported as capped at the maximum blocksize, and instances that should be capped reach the solver and are refused"),
    ("estimate_cap_required_delta_replaced",
     "            required_delta=required_delta,\n"
     "            bkz_blocksize=max_beta,",
     "            required_delta=delta_from_beta(max_beta),\n"
     "            bkz_blocksize=max_beta,",
     "the capped estimate reports the factor at the cap instead of the required delta"),
    ("estimate_cap_not_flagged_lower_bound",
     "            is_lower_bound=True,",
     "            is_lower_bound=False,",
     "the capped estimate is not flagged as a lower bound"),
    ("estimate_cap_paranoid_uses_quantum",
     '            paranoid_bits=core_svp_bits(max_beta, model="paranoid"),',
     '            paranoid_bits=core_svp_bits(max_beta, model="quantum"),',
     "the capped estimate reports quantum bits as paranoid bits"),
    ("estimate_beta_search_floor_raised",
     "    bkz_beta = beta_from_delta(required_delta)",
     "    bkz_beta = beta_from_delta(required_delta, lo=60.0)",
     "instances needing a blocksize between 50 and 60 are refused by the solver"),
    ("estimate_final_classical_uses_quantum",
     '        classical_bits=core_svp_bits(bkz_beta, model="classical"),',
     '        classical_bits=core_svp_bits(bkz_beta, model="quantum"),',
     "the solved estimate reports quantum bits as classical bits"),
    ("estimate_final_quantum_uses_paranoid",
     '        quantum_bits=core_svp_bits(bkz_beta, model="quantum"),',
     '        quantum_bits=core_svp_bits(bkz_beta, model="paranoid"),',
     "the solved estimate reports paranoid bits as quantum bits"),
    ("estimate_final_fields_n_d_swapped",
     "        n=n, d=d, q=q, beta_bound=beta_bound,\n"
     "        required_delta=required_delta,\n"
     "        bkz_blocksize=bkz_beta,",
     "        n=d, d=n, q=q, beta_bound=beta_bound,\n"
     "        required_delta=required_delta,\n"
     "        bkz_blocksize=bkz_beta,",
     "the solved estimate publishes n and d exchanged"),
    ("dataclass_default_lower_bound_true",
     "    is_lower_bound: bool = False",
     "    is_lower_bound: bool = True",
     "every estimate built without the flag, including every solved one, claims to be a lower bound"),
    ("estimate_cap_fields_n_d_swapped",
     "            n=n, d=d, q=q, beta_bound=beta_bound,",
     "            n=d, d=n, q=q, beta_bound=beta_bound,",
     "the capped estimate publishes n and d exchanged"),
    ("estimate_integer_gate_skips_beta_bound",
     'in (("n", n), ("d", d), ("q", q), ("beta_bound", beta_bound)):',
     'in (("n", n), ("d", d), ("q", q)):',
     "a nan or fractional norm bound is not refused by the integer gate, and a nan bound returns a solved-looking estimate"),
    ("estimate_cap_boundary_rejects_equality",
     "    if required_delta <= delta_from_beta(max_beta):",
     "    if required_delta < delta_from_beta(max_beta):",
     "a required delta exactly equal to the factor at blocksize 200000 is solved instead of capped, so it loses its lower-bound flag"),
    ("estimate_weak_gate_admits_equality",
     "    if required_delta >= delta_from_beta(min_beta):",
     "    if required_delta > delta_from_beta(min_beta):",
     "a required delta exactly equal to the factor at blocksize 50 is solved to blocksize 50 instead of refused as too weak"),
    ("estimate_beta_bound_gate_rejects_one",
     "    if beta_bound <= 0:",
     "    if beta_bound <= 1:",
     "a norm bound of 1 is refused instead of reported as a capped lower bound"),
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
