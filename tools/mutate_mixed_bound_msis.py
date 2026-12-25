"""Mutation campaign for `pqct/mixed_bound_msis.py` (the mixed per-column bound M-SIS bracket).

The module brackets the M-SIS instance from an HMC collision, whose
message and randomness blocks have very different bounds, between a
uniform-tight and a uniform-relaxed scalar bound, and reports the
hardness each bracket end gives with the width of the gap. This campaign
asks whether a wrong block, bound, bracket or report field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_mixed_bound_msis.py          # human report, exit 0 = measurable
    python tools/mutate_mixed_bound_msis.py --json   # machine report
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

TARGET = "pqct/mixed_bound_msis.py"

FALLBACK_SLICE_MIXED_BOUND_MSIS = (
    "tests/test_mixed_bound_msis.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_MIXED_BOUND_MSIS


MUTANTS = (
    ("block_columns_gate_admits_zero",
     "        if self.columns <= 0:",
     "        if self.columns < 0:",
     "a column block with zero columns is accepted instead of refused"),
    ("block_bound_gate_admits_zero",
     "        if self.bound <= 0:",
     "        if self.bound < 0:",
     "a column block with bound zero is accepted instead of refused"),
    ("box_volume_drops_the_zero_value",
     "        return self.columns * math.log2(2.0 * self.bound + 1.0)",
     "        return self.columns * math.log2(2.0 * self.bound)",
     "the block's box counts 2b values per coefficient instead of 2b+1"),
    ("box_volume_ignores_columns",
     "        return self.columns * math.log2(2.0 * self.bound + 1.0)",
     "        return math.log2(2.0 * self.bound + 1.0)",
     "the block's log2 box volume is that of a single column"),
    ("report_total_columns_counts_blocks",
     "        return sum(b.columns for b in self.blocks)",
     "        return len(self.blocks)",
     "the report's total column count is the number of blocks"),
    ("abundance_true_at_zero_slack",
     "        return self.slack_bits > 0.0",
     "        return self.slack_bits >= 0.0",
     "zero slack is reported as solutions abundant by counting"),
    ("abundance_direction_flipped",
     "        return self.slack_bits > 0.0",
     "        return self.slack_bits < 0.0",
     "negative slack is reported as solutions abundant and positive slack as not"),
    ("interval_names_relaxed_verdict_for_tight",
     '            f"{self.tight_bound:g} (overstates security: {self.tight_verdict}) "',
     '            f"{self.tight_bound:g} (overstates security: {self.relaxed_verdict}) "',
     "the interval sentence attaches the relaxed verdict to the tight extreme"),
    ("summary_block_volume_two_places",
     '                    "log2_box_volume": round(b.log2_box_volume, 1),',
     '                    "log2_box_volume": round(b.log2_box_volume, 2),',
     "each published block volume is rounded to two places instead of one"),
    ("summary_tight_bound_is_relaxed",
     '            "tight_uniform_bound": self.tight_bound,',
     '            "tight_uniform_bound": self.relaxed_bound,',
     "the published tight uniform bound is the relaxed bound"),
    ("summary_equivalent_three_places",
     '            "equivalent_uniform_bound": round(self.equivalent_uniform_bound, 4),',
     '            "equivalent_uniform_bound": round(self.equivalent_uniform_bound, 3),',
     "the published equivalent bound is rounded to three places instead of four"),
    ("summary_slack_whole_bits",
     '            "slack_bits_counting": round(self.slack_bits, 1),',
     '            "slack_bits_counting": round(self.slack_bits, 0),',
     "the published counting slack is rounded to whole bits"),
    ("empty_blocks_gate_removed",
     "    if not block_tuple:",
     "    if block_tuple is None:",
     "an empty block list is not refused by name and fails later in max()"),
    ("ring_gate_admits_zero_dimension",
     "    if min(n_module, d) <= 0 or q <= 1:",
     "    if min(n_module, d) < 0 or q <= 1:",
     "a zero module rank or ring degree is accepted"),
    ("ring_gate_admits_modulus_one",
     "    if min(n_module, d) <= 0 or q <= 1:",
     "    if min(n_module, d) <= 0 or q < 1:",
     "a modulus of 1 is accepted"),
    ("ring_gate_ignores_degree",
     "    if min(n_module, d) <= 0 or q <= 1:",
     "    if n_module <= 0 or q <= 1:",
     "a non-positive ring degree is accepted"),
    ("n_int_is_sum_not_product",
     "    n_int = n_module * d",
     "    n_int = n_module + d",
     "the integer rank is n_module + d instead of n_module * d"),
    ("log2_q_is_natural_log",
     "    log2_q = math.log2(q)",
     "    log2_q = math.log(q)",
     "the modulus is measured in nats, so slack and log2_q are wrong"),
    ("equivalent_divides_by_block_count",
     "    total_columns = sum(b.columns for b in block_tuple)",
     "    total_columns = len(block_tuple)",
     "the equivalent bound spreads the volume over the number of blocks, not columns"),
    ("tight_is_smallest_block_bound",
     "    tight = max(b.bound for b in block_tuple)",
     "    tight = min(b.bound for b in block_tuple)",
     "the tight extreme is the smallest per-block bound instead of the largest"),
    ("crossed_gate_refuses_equal_extremes",
     "    if relaxed_bound < tight:",
     "    if relaxed_bound <= tight:",
     "a point interval (relaxed equal to tight) is refused as a crossing"),
    ("crossed_message_names_relaxed_as_tight",
     'f"{tight:g} (the largest per-block bound), so the two extremes "',
     'f"{relaxed_bound:g} (the largest per-block bound), so the two extremes "',
     "the crossing refusal prints the relaxed bound where the tight one belongs"),
    ("degenerate_gate_excludes_one",
     "    if tight <= 1.0:",
     "    if tight < 1.0:",
     "a tight bound of exactly 1 is sent to the estimator, which raises"),
    ("tight_estimate_uses_relaxed_bound",
     "            n_module=n_module, d=d, q=q, beta=tight",
     "            n_module=n_module, d=d, q=q, beta=relaxed_bound",
     "the tight verdict is computed at the relaxed bound"),
    ("tight_verdict_range_reversed",
     '            tight_verdict = f"{min(costs):.0f}-{max(costs):.0f} bits"',
     '            tight_verdict = f"{max(costs):.0f}-{min(costs):.0f} bits"',
     "the tight verdict prints its range high-low"),
    ("tight_costs_keep_unresolved_models",
     "        costs = [v for v in tight_report.costs_bits.values() if v is not None]",
     "        costs = [v for v in tight_report.costs_bits.values()]",
     "unresolved (None) cost models enter min/max and the tight verdict raises"),
    ("off_scale_delta_six_places",
     '                f"delta={tight_report.required_delta:.10f} is unreachable by "',
     '                f"delta={tight_report.required_delta:.6f} is unreachable by "',
     "the off-scale verdict prints delta to six places, hiding its distance from 1"),
    ("relaxed_at_q_is_estimated",
     "    if relaxed_bound >= q:",
     "    if relaxed_bound > q:",
     "a relaxed bound equal to q is estimated instead of flagged"),
    ("relaxed_estimate_uses_tight_bound",
     "            n_module=n_module, d=d, q=q, beta=relaxed_bound",
     "            n_module=n_module, d=d, q=q, beta=tight",
     "the relaxed verdict is computed at the tight bound"),
    ("relaxed_fallback_text_changed",
     '            if relaxed_costs else "no cost models resolved"',
     '            if relaxed_costs else "unresolved"',
     "the relaxed fallback verdict no longer says no cost models resolved"),
    ("slack_adds_coset_count",
     "    slack = log2_volume - n_int * log2_q",
     "    slack = log2_volume + n_int * log2_q",
     "the slack adds the coset count instead of subtracting it"),
    ("slack_drops_rank",
     "    slack = log2_volume - n_int * log2_q",
     "    slack = log2_volume - log2_q",
     "the slack subtracts one log2(q) instead of n*d of them"),
    ("equivalent_drops_minus_one",
     "    equivalent = (2.0 ** (log2_volume / total_columns) - 1.0) / 2.0",
     "    equivalent = (2.0 ** (log2_volume / total_columns)) / 2.0",
     "the equivalent bound is half the per-column value count, not (count-1)/2"),
    ("report_relaxed_bound_is_tight",
     "        relaxed_bound=relaxed_bound,\n"
     "        tight_verdict",
     "        relaxed_bound=tight,\n"
     "        tight_verdict",
     "the report stores the tight bound as its relaxed bound"),
    ("paper_default_test_is_falsiness",
     "    if relaxed_bound is None:",
     "    if not relaxed_bound:",
     "an explicit relaxed bound of 0 is replaced by the paper default instead of refused"),
    ("paper_gamma_wrong_randomness_width",
     "            2 * gamma_bin_reduced(8, 64, 56, 64, 2, Decimal(15), Decimal(15), 1, 60)",
     "            2 * gamma_bin_reduced(8, 64, 56, 64, 2, Decimal(15), Decimal(15), 1, 64)",
     "gamma_bin is evaluated with m=64 instead of the paper's m=60"),
    ("paper_message_columns_wrong",
     "            columns=64 * 64,",
     "            columns=63 * 64,",
     "the paper message block has 63*64 columns instead of 64*64"),
    ("paper_randomness_bound_wrong",
     "            bound=2.0,",
     "            bound=3.0,",
     "the paper randomness block is bounded by 3 instead of 2B=2"),
    ("paper_module_rank_wrong",
     "        blocks=blocks, n_module=29, d=64,",
     "        blocks=blocks, n_module=28, d=64,",
     "the paper instance uses module rank 28 instead of 29"),
    ("paper_modulus_wrong",
     "        q=2 ** 49 - 2 ** 18 + 2 ** 9 + 1,",
     "        q=2 ** 49 - 2 ** 17 + 2 ** 9 + 1,",
     "the paper modulus subtracts 2^17 instead of 2^18"),
    ("summary_abundance_constant_false",
     '            "solutions_abundant_by_counting": self.solutions_abundant_by_counting,',
     '            "solutions_abundant_by_counting": False,',
     "the published abundance flag is always False, whatever the slack"),
    ("interval_prints_relaxed_as_tight_bound",
     'f"{self.tight_bound:g} (overstates security: ',
     'f"{self.relaxed_bound:g} (overstates security: ',
     "the interval sentence prints the relaxed bound where the tight bound belongs"),
    ("summary_n_int_is_total_columns",
     '            "n_int": self.n_int,',
     '            "n_int": self.total_columns,',
     "the published integer rank is the total column count"),
    ("summary_relaxed_bound_raw_float",
     '            "relaxed_uniform_bound": f"{self.relaxed_bound:.3e}",',
     '            "relaxed_uniform_bound": self.relaxed_bound,',
     "the published relaxed bound is the raw float instead of three-place scientific text"),
    ("summary_block_bound_is_columns",
     '                    "bound": b.bound,',
     '                    "bound": b.columns,',
     "each published block bound is its column count"),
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
