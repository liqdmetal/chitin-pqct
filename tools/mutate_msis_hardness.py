"""Mutation campaign for `pqct/msis_hardness.py` (the M-SIS hardness criterion).

The module inverts Gao's Eq.(2) for the root-Hermite factor an attacker
needs, converts it to a BKZ block size, prices that block size under four
core-SVP cost models, and evaluates Eq.(2) at the paper's delta. This
campaign asks whether a wrong formula, gate, cap or report field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_msis_hardness.py          # human report, exit 0 = measurable
    python tools/mutate_msis_hardness.py --json   # machine report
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

TARGET = "pqct/msis_hardness.py"

FALLBACK_SLICE_MSIS_HARDNESS = (
    "tests/test_msis_hardness.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_MSIS_HARDNESS


MUTANTS = (
    ("two_pi_e_loses_its_factor_two",
     "TWO_PI_E = 2.0 * math.pi * math.e",
     "TWO_PI_E = math.pi * math.e",
     "the Chen-Nguyen constant is pi*e instead of 2*pi*e, so every root-Hermite factor is wrong"),
    ("blocksize_gate_admits_one",
     "    if k <= 1:",
     "    if k < 1:",
     "block size 1 is no longer refused and divides by zero instead"),
    ("inner_power_doubled",
     "    inner = (k / TWO_PI_E) * (math.pi * k) ** (1.0 / k)",
     "    inner = (k / TWO_PI_E) * (math.pi * k) ** (2.0 / k)",
     "the (pi*k)^(1/k) factor is squared"),
    ("outer_exponent_drops_minus_one",
     "    return inner ** (1.0 / (2.0 * (k - 1.0)))",
     "    return inner ** (1.0 / (2.0 * k))",
     "the outer exponent is 1/(2k) instead of 1/(2(k-1))"),
    ("delta_gate_admits_one",
     "    if delta <= 1.0:",
     "    if delta < 1.0:",
     "delta = 1 is refused with the unreachable message instead of the must-exceed-1 message"),
    ("default_hi_shrunk",
     "                               hi: float = 100_000.0) -> float:",
     "                               hi: float = 10_000.0) -> float:",
     "the default search ceiling drops to 10000, so block sizes above it are refused"),
    ("unreachable_gate_inclusive",
     "    if root_hermite_from_blocksize(hi) > delta:",
     "    if root_hermite_from_blocksize(hi) >= delta:",
     "a delta exactly reached at the ceiling is refused as unreachable"),
    ("unreachable_message_names_lo",
     '            f"delta={delta} unreachable below block size {hi:.0f}"',
     '            f"delta={delta} unreachable below block size {lo:.0f}"',
     "the unreachable message names the search floor instead of the ceiling"),
    ("bisection_branches_swapped",
     "            lo = mid\n"
     "        else:\n"
     "            hi = mid",
     "            hi = mid\n"
     "        else:\n"
     "            lo = mid",
     "the bisection moves the wrong end and does not converge on the root"),
    ("optdim_delta_gate_admits_zero",
     "    if log2_delta <= 0:",
     "    if log2_delta < 0:",
     "log2(delta) = 0 divides by zero instead of being refused"),
    ("optdim_rank_gate_admits_zero_rank",
     "    if n_int <= 0 or log2_q <= 0:",
     "    if n_int < 0 or log2_q <= 0:",
     "rank 0 is accepted and returns dimension 0"),
    ("optdim_ratio_inverted",
     "    return math.sqrt(n_int * log2_q / log2_delta)",
     "    return math.sqrt(n_int * log2_delta / log2_q)",
     "the optimal sub-dimension uses log2(delta)/log2(q) instead of log2(q)/log2(delta)"),
    ("achievable_drops_factor_two",
     "    return 2.0 * math.sqrt(n_int * log2_q * log2_delta)",
     "    return 1.0 * math.sqrt(n_int * log2_q * log2_delta)",
     "the achievable length exponent is half of Eq.(2)'s"),
    ("required_gate_admits_zero",
     "    if log2_beta <= 0:",
     "    if log2_beta < 0:",
     "log2(beta) = 0 returns delta 1 instead of being refused"),
    ("required_denominator_two",
     "    log2_delta = (log2_beta * log2_beta) / (4.0 * n_int * log2_q)",
     "    log2_delta = (log2_beta * log2_beta) / (2.0 * n_int * log2_q)",
     "the inversion divides by 2*n*log2 q instead of 4*n*log2 q"),
    ("required_uses_natural_exp",
     "    return 2.0 ** log2_delta",
     "    return math.exp(log2_delta)",
     "the required delta is e^x instead of 2^x"),
    ("adps16_classical_coefficient",
     '    "ADPS16_classical": lambda k: 0.292 * k,',
     '    "ADPS16_classical": lambda k: 0.29 * k,',
     "ADPS16 classical costs 0.29k bits instead of 0.292k"),
    ("adps16_quantum_coefficient",
     '    "ADPS16_quantum": lambda k: 0.265 * k,',
     '    "ADPS16_quantum": lambda k: 0.256 * k,',
     "ADPS16 quantum costs 0.256k bits instead of 0.265k"),
    ("bdgl16_drops_offset",
     '    "BDGL16_classical": lambda k: 0.292 * k + 16.4,',
     '    "BDGL16_classical": lambda k: 0.292 * k + 0.0,',
     "BDGL16 drops its 16.4-bit additive term"),
    ("matzov_drops_log_term",
     '    "MATZOV22_quantum": lambda k: 0.2645 * k + 16.4 + math.log2(k),',
     '    "MATZOV22_quantum": lambda k: 0.2645 * k + 16.4 + 0.0,',
     "MATZOV22 drops its log2(k) term"),
    ("legacy_marker_gets_a_value",
     '    "legacy_delta_1_0045_is_128bit": None,',
     '    "legacy_delta_1_0045_is_128bit": lambda k: 128.0,',
     "the legacy marker publishes a flat 128 bits as if it were a cost model"),
    ("min_cost_is_max",
     '        return min(values) if values else float("nan")',
     '        return max(values) if values else float("nan")',
     "min_cost_bits reports the most expensive model"),
    ("min_cost_empty_is_zero",
     '        return min(values) if values else float("nan")',
     "        return min(values) if values else 0.0",
     "an unresolved report claims a minimum cost of 0 bits instead of NaN"),
    ("paper_delta_constant",
     "PAPER_DELTA = 1.0045",
     "PAPER_DELTA = 1.005",
     "the published paper delta is 1.005"),
    ("paper_delta_default_detached",
     "                 paper_delta: float = PAPER_DELTA) -> MSISHardnessReport:",
     "                 paper_delta: float = 1.0046) -> MSISHardnessReport:",
     "analyze_msis defaults to delta 1.0046 rather than PAPER_DELTA"),
    ("ring_gate_max",
     "    if min(n_module, d) <= 0 or q <= 1:",
     "    if max(n_module, d) <= 0 or q <= 1:",
     "a zero module rank with positive d is accepted and later divides by zero"),
    ("modulus_gate_admits_one",
     "    if min(n_module, d) <= 0 or q <= 1:",
     "    if min(n_module, d) <= 0 or q < 1:",
     "q = 1 is accepted and later divides by zero"),
    ("beta_gate_admits_zero",
     "    if beta <= 0:",
     "    if beta < 0:",
     "beta = 0 reaches log2 and raises a math domain error instead of HardnessError"),
    ("rank_is_sum",
     "    n_int = n_module * d",
     "    n_int = n_module + d",
     "the integer rank is n_module + d instead of n_module * d"),
    ("log2_q_is_natural_log",
     "    log2_q = math.log2(q)",
     "    log2_q = math.log(q)",
     "log2(q) is computed as ln(q)"),
    ("optimal_dim_at_paper_delta",
     "    optimal_dim = optimal_sublattice_dimension(n_int, log2_q, required_log2_delta)",
     "    optimal_dim = optimal_sublattice_dimension(n_int, log2_q, math.log2(paper_delta))",
     "the optimal dimension is taken at the paper delta, not the required delta"),
    ("rhs_ignores_paper_delta_argument",
     "    rhs_log2 = achievable_length_log2(n_int, log2_q, math.log2(paper_delta))",
     "    rhs_log2 = achievable_length_log2(n_int, log2_q, math.log2(PAPER_DELTA))",
     "Eq.(2) is always evaluated at 1.0045 whatever paper_delta is passed"),
    ("eq2_rhs_no_q_cap",
     "    eq2_rhs_log2 = min(log2_q, rhs_log2)",
     "    eq2_rhs_log2 = rhs_log2",
     "Eq.(2)'s right side is no longer capped at q"),
    ("eq2_holds_inclusive",
     "    eq2_holds = eq2_rhs_log2 > log2_beta",
     "    eq2_holds = eq2_rhs_log2 >= log2_beta",
     "Eq.(2) is said to hold when beta equals the capped right side"),
    ("beta_ge_q_note_strict",
     "    if beta >= q:",
     "    if beta > q:",
     "beta = q no longer carries the cannot-hold note"),
    ("quarter_q_note_moves_to_half",
     "    if beta > q / 4:",
     "    if beta > q / 2:",
     "beta between q/4 and q/2 is no longer flagged as fragile"),
    ("unresolved_blocksize_is_zero",
     '        blocksize = float("nan")',
     "        blocksize = 0.0",
     "an unresolved block size becomes 0 and is costed, so MATZOV log2(0) raises a bare ValueError instead of the report carrying a NaN block size"),
    ("costs_at_optimal_dimension",
     "        costs[name] = None if fn is None else fn(blocksize)",
     "        costs[name] = None if fn is None else fn(optimal_dim)",
     "cost models are evaluated at the optimal dimension instead of the block size"),
    ("gaussian_note_prints_rank",
     '        f"optimal sub-dimension (~{optimal_dim:.0f} here), not m_total."',
     '        f"optimal sub-dimension (~{n_int:.0f} here), not m_total."',
     "the Gaussian-heuristic note prints the rank instead of the optimal dimension"),
    ("report_beta_lt_q_inclusive",
     "        beta_lt_q=beta < q,",
     "        beta_lt_q=beta <= q,",
     "beta = q is reported as below q"),
    ("blocksize_gate_refuses_below_two",
     "    if k <= 1:",
     "    if k < 2:",
     "block sizes strictly between 1 and 2 are refused although the formula is defined there"),
    ("search_floor_raised",
     "def blocksize_for_root_hermite(delta: float, *, lo: float = 2.0,",
     "def blocksize_for_root_hermite(delta: float, *, lo: float = 50.0,",
     "the default search floor is 50 instead of 2, so a delta above the formula peak returns 50 instead of 2"),
    ("fragile_note_inclusive",
     "    if beta > q / 4:",
     "    if beta >= q / 4:",
     "beta exactly q/4 is flagged as within a small factor of q"),
    ("beta_gate_refuses_up_to_one",
     "    if beta <= 0:",
     "    if beta <= 1:",
     "beta in (0, 1] is refused as non-positive instead of by the log2(beta) gate"),
    ("small_blocksize_note_lost",
     "        if blocksize < 50:",
     "        if blocksize < 2:",
     "a block size of 2 no longer carries the outside-asymptotic-regime note"),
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
