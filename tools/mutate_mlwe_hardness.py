"""Mutation campaign for `pqct/mlwe_hardness.py` (the M-LWE dual-attack hardness estimate).

The module reduces the M-LWE dual attack to Eq.(2) with beta = q/sigma_e,
inverts it for a root-Hermite factor, block size and cost-model bits, and
tests the paper's delta = 1.0045 criterion with a cap at the number of
sample columns. This campaign asks whether a wrong formula, branch, gate or
report field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_mlwe_hardness.py          # human report, exit 0 = measurable
    python tools/mutate_mlwe_hardness.py --json   # machine report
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

TARGET = "pqct/mlwe_hardness.py"

FALLBACK_SLICE_MLWE_HARDNESS = (
    "tests/test_mlwe_hardness.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_MLWE_HARDNESS


MUTANTS = (
    ("sigma_default_bound_is_two",
     "def uniform_ternary_sigma(bound: int = 1) -> float:",
     "def uniform_ternary_sigma(bound: int = 2) -> float:",
     "called without a bound, the sigma is that of {-2..2}, not the ternary one"),
    ("sigma_accepts_bound_zero",
     "    if bound < 1:",
     "    if bound < 0:",
     "a bound of zero is accepted and yields a zero sigma"),
    ("sigma_variance_drops_plus_one",
     "    return math.sqrt(bound * (bound + 1) / 3.0)",
     "    return math.sqrt(bound * bound / 3.0)",
     "the variance is B^2/3 instead of B(B+1)/3"),
    ("beta_accepts_modulus_one",
     "    if q <= 1:",
     "    if q < 1:",
     "a modulus of 1 is accepted"),
    ("beta_accepts_zero_sigma",
     "    if sigma_e <= 0:",
     "    if sigma_e < 0:",
     "a zero error sigma is not refused by its own message and divides by zero"),
    ("beta_is_q_times_sigma",
     "    return q / sigma_e",
     "    return q * sigma_e",
     "the distinguishing threshold is q*sigma_e instead of q/sigma_e"),
    ("length_accepts_zero_samples",
     "    if samples <= 0:",
     "    if samples < 0:",
     "zero samples is not refused by its own message and divides by zero"),
    ("length_drops_secret_dimension",
     "    return samples * log2_delta + log2_q * n_int / samples",
     "    return samples * log2_delta + log2_q / samples",
     "the volume term ignores the secret dimension"),
    ("length_drops_sample_factor",
     "    return samples * log2_delta + log2_q * n_int / samples",
     "    return log2_delta + log2_q * n_int / samples",
     "the delta^samples term is delta^1"),
    ("optimum_accepts_zero_log_delta",
     "    if log2_delta <= 0:\n"
     '        raise HardnessError("log2(delta) must be positive")\n'
     "    return math.sqrt",
     "    if log2_delta < 0:\n"
     '        raise HardnessError("log2(delta) must be positive")\n'
     "    return math.sqrt",
     "log2(delta) of zero is not refused by its own message and divides by zero"),
    ("optimum_drops_log_q",
     "    return math.sqrt(n_int * log2_q / log2_delta)",
     "    return math.sqrt(n_int / log2_delta)",
     "the optimal sample count ignores the modulus"),
    ("min_cost_is_the_maximum",
     '        return min(values) if values else float("nan")',
     '        return max(values) if values else float("nan")',
     "min_cost_bits returns the largest cost"),
    ("max_cost_is_the_minimum",
     '        return max(values) if values else float("nan")',
     '        return min(values) if values else float("nan")',
     "max_cost_bits returns the smallest cost"),
    ("summary_delta_rounded_to_four",
     '            "required_delta": round(self.required_delta, 7),',
     '            "required_delta": round(self.required_delta, 4),',
     "the summary rounds the required delta to four places"),
    ("summary_bits_range_upper_is_minimum",
     '                f"{self.min_cost_bits:.1f}-{self.max_cost_bits:.1f}"',
     '                f"{self.min_cost_bits:.1f}-{self.min_cost_bits:.1f}"',
     "the summary's bits range ends at the minimum cost"),
    ("summary_bits_range_never_na",
     '                if self.costs_bits else "n/a"',
     '                if True else "n/a"',
     "an unresolved report's bits range reads nan-nan instead of n/a"),
    ("rank_gate_ignores_degree",
     "    if min(secret_rank, samples_rank, d) <= 0:",
     "    if min(secret_rank, samples_rank) <= 0:",
     "a zero ring degree is not refused by its own message"),
    ("rank_order_gate_refuses_equal",
     "    if samples_rank < secret_rank:",
     "    if samples_rank <= secret_rank:",
     "equal secret and sample ranks are refused"),
    ("secret_dimension_uses_samples_rank",
     "    n_int = secret_rank * d",
     "    n_int = samples_rank * d",
     "the secret dimension is the sample rank times d"),
    ("available_uses_secret_rank",
     "    available = samples_rank * d",
     "    available = secret_rank * d",
     "the available sample count is the secret rank times d"),
    ("bound_not_passed_to_sigma",
     "    sigma_e = uniform_ternary_sigma(bound)",
     "    sigma_e = uniform_ternary_sigma()",
     "the error sigma is always the ternary one, whatever bound is given"),
    ("optimal_samples_at_paper_delta",
     "    opt = optimal_samples(n_int, log2_q, log2_required)",
     "    opt = optimal_samples(n_int, log2_q, math.log2(paper_delta))",
     "the reported optimal sample count is the one at the paper's delta, not the required delta"),
    ("limiting_direction_inverted",
     "    limiting = opt > available",
     "    limiting = opt < available",
     "an instance is called sample-limited when the optimum fits"),
    ("paper_delta_argument_ignored",
     "    log2_paper_delta = math.log2(paper_delta)",
     "    log2_paper_delta = math.log2(PAPER_DELTA)",
     "a paper_delta argument is ignored"),
    ("paper_delta_default_moved",
     "                 bound: int = 1, paper_delta: float = PAPER_DELTA",
     "                 bound: int = 1, paper_delta: float = 1.005",
     "analyze_mlwe's default delta is 1.005, not the paper's"),
    ("unconstrained_length_halved",
     "    unconstrained = 2.0 * math.sqrt(n_int * log2_q * log2_paper_delta)",
     "    unconstrained = 1.0 * math.sqrt(n_int * log2_q * log2_paper_delta)",
     "the unconstrained length exponent drops its factor 2"),
    ("limited_ignores_sample_cap",
     "        n_int, log2_q, log2_paper_delta, min(available, max(1, int(opt_at_paper)))",
     "        n_int, log2_q, log2_paper_delta, max(1, int(opt_at_paper))",
     "the limited length is evaluated at the optimum even when fewer samples exist"),
    ("limited_rounds_optimum_up",
     "        n_int, log2_q, log2_paper_delta, min(available, max(1, int(opt_at_paper)))",
     "        n_int, log2_q, log2_paper_delta, min(available, max(1, int(opt_at_paper) + 1))",
     "the limited length is evaluated one sample past the truncated optimum"),
    ("operative_always_unconstrained",
     "    operative = limited if opt_at_paper > available else unconstrained",
     "    operative = unconstrained",
     "the criterion ignores the sample cap and uses the unconstrained length"),
    ("criterion_direction_inverted",
     "    holds = operative > log2_beta",
     "    holds = operative < log2_beta",
     "the criterion holds when the attack reaches the threshold"),
    ("sample_limited_note_inverted",
     "    if limiting:",
     "    if not limiting:",
     "the SAMPLE-LIMITED note appears exactly when samples are not limiting"),
    ("paper_delta_note_uses_required_optimum",
     "    if opt_at_paper > available:\n"
     "        notes.append(",
     "    if opt > available:\n"
     "        notes.append(",
     "the paper-delta note is gated on the required-delta optimum"),
    ("unresolved_blocksize_is_zero",
     '        blocksize = float("nan")',
     "        blocksize = 0.0",
     "an unresolved block size becomes 0, the cost models are run on it and log2(0) in MATZOV22 raises"),
    ("costs_evaluated_at_optimum",
     "            costs[name] = None if fn is None else fn(blocksize)",
     "            costs[name] = None if fn is None else fn(opt)",
     "each cost model is fed the optimal sample count instead of the block size"),
    ("small_blocksize_threshold_moved",
     "        if blocksize < 50:",
     "        if blocksize < 60:",
     "block sizes between 50 and 60 are flagged as outside the asymptotic regime"),
    ("report_unconstrained_is_operative",
     "        achievable_log2_at_paper_delta=unconstrained,",
     "        achievable_log2_at_paper_delta=operative,",
     "the published unconstrained length is the operative one"),
    ("report_holds_is_limiting",
     "        criterion_holds_at_paper_delta=holds,",
     "        criterion_holds_at_paper_delta=limiting,",
     "the published criterion is the sample-limit flag"),
    ("report_limiting_at_paper_delta",
     "        samples_are_limiting=limiting,",
     "        samples_are_limiting=opt_at_paper > available,",
     "the published sample-limit flag uses the paper-delta optimum"),
    ("paper_secret_rank_off_by_one",
     "        secret_rank=60 - 29, samples_rank=60, d=64,",
     "        secret_rank=60 - 30, samples_rank=60, d=64,",
     "the paper instance has secret rank 30, not m - n = 31"),
    ("paper_modulus_last_term",
     "        q=2 ** 49 - 2 ** 18 + 2 ** 9 + 1, bound=1,",
     "        q=2 ** 49 - 2 ** 18 + 2 ** 9 - 1, bound=1,",
     "the paper modulus ends in -1 instead of +1"),
    ("operative_always_limited",
     "    operative = limited if opt_at_paper > available else unconstrained",
     "    operative = limited",
     "the criterion always uses the length at the truncated optimum, even when the optimum fits the columns"),
    ("limited_floor_zero",
     "        n_int, log2_q, log2_paper_delta, min(available, max(1, int(opt_at_paper)))",
     "        n_int, log2_q, log2_paper_delta, min(available, max(0, int(opt_at_paper)))",
     "a paper-delta optimum below one sample truncates to zero samples, so the limited length raises"),
    ("paper_note_lengths_swapped",
     '        f"2^{limited:.4f} is used instead of 2^{unconstrained:.4f} "',
     '        f"2^{unconstrained:.4f} is used instead of 2^{limited:.4f} "',
     "the paper-delta note swaps the limited and unconstrained lengths"),
    ("unconstrained_at_required_delta",
     "    unconstrained = 2.0 * math.sqrt(n_int * log2_q * log2_paper_delta)",
     "    unconstrained = 2.0 * math.sqrt(n_int * log2_q * log2_required)",
     "the unconstrained length is taken at the required delta, so it equals log2(beta)"),
    ("paper_delta_constant_moved",
     "PAPER_DELTA = 1.0045",
     "PAPER_DELTA = 1.005",
     "the exported paper delta, and so the default criterion, is 1.005"),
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
