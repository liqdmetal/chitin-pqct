"""Mutation campaign for `pqct/qrom_bound.py` (the QROM bound).

The module computes the Don-Fehr-Majenz Corollary 13 loss, the placeholder
it replaced, the additive error term, the report that publishes them, and
the one-round alternative. This campaign asks whether a wrong formula, a
silent gate, or a figure published under another name is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_qrom_bound.py          # human report, exit 0 = measurable
    python tools/mutate_qrom_bound.py --json   # machine report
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

TARGET = "pqct/qrom_bound.py"

FALLBACK_SLICE_QROM_BOUND = (
    "tests/test_qrom_bound.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_QROM_BOUND


MUTANTS = (
    ("zero_queries_allowed",
     "    if queries <= 0 or rounds < 1:",
     "    if rounds < 1:",
     "zero queries reach the loss"),
    ("zero_rounds_allowed",
     "    if queries <= 0 or rounds < 1:",
     "    if queries <= 0:",
     "zero rounds give a loss"),
    ("loss_exponent_not_doubled",
     "    return 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    return 1 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "the loss is to the power n, not 2n"),
    ("loss_base_drops_the_two",
     "    return 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    return 2 * n * math.log2(1 * queries + n + 1) - math.log2(math.factorial(n))",
     "the base is q+n+1, not 2q+n+1"),
    ("loss_base_drops_n",
     "    return 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    return 2 * n * math.log2(2 * queries + 0 + 1) - math.log2(math.factorial(n))",
     "the base is 2q+1, not 2q+n+1"),
    ("loss_drops_the_factorial",
     "    return 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    return 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(1))",
     "the n! credit is not applied"),
    ("placeholder_exponent_not_doubled",
     "    return 2 * rounds * math.log2(2 * queries + 1)",
     "    return 1 * rounds * math.log2(2 * queries + 1)",
     "the placeholder is to the power n"),
    ("placeholder_base_gains_n",
     "    return 2 * rounds * math.log2(2 * queries + 1)",
     "    return 2 * rounds * math.log2(2 * queries + rounds + 1)",
     "the placeholder base is the corrected one"),
    ("additive_term_reversed",
     "    return math.log2(math.factorial(rounds)) - math.log2(challenge_size)",
     "    return math.log2(challenge_size) - math.log2(math.factorial(rounds))",
     "the additive term is |C|/n!"),
    ("additive_term_drops_the_factorial",
     "    return math.log2(math.factorial(rounds)) - math.log2(challenge_size)",
     "    return math.log2(math.factorial(1)) - math.log2(challenge_size)",
     "the additive term is 1/|C|"),
    ("residual_subtracts_the_placeholder",
     "        return self.interactive_soundness_bits - self.dfm20_loss_bits",
     "        return self.interactive_soundness_bits - self.placeholder_loss_bits",
     "the residual is taken against the placeholder loss"),
    ("residual_adds_the_loss",
     "        return self.interactive_soundness_bits - self.dfm20_loss_bits",
     "        return self.interactive_soundness_bits + self.dfm20_loss_bits",
     "the residual adds the loss"),
    ("improvement_reversed",
     "        return self.placeholder_loss_bits - self.dfm20_loss_bits",
     "        return self.dfm20_loss_bits - self.placeholder_loss_bits",
     "the improvement has the wrong sign"),
    ("summary_rounds_fixed",
     '            "rounds": self.rounds,',
     '            "rounds": 2,',
     "a one-round report says two rounds"),
    ("summary_queries_rounded_away",
     '            "log2_queries": round(math.log2(self.queries), 1),',
     '            "log2_queries": round(math.log2(self.queries), 0),',
     "the query count loses its decimal"),
    ("summary_soundness_reads_residual",
     '            "interactive_soundness_bits": round(self.interactive_soundness_bits, 1),',
     '            "interactive_soundness_bits": round(self.residual_bits, 1),',
     "the interactive line carries the residual"),
    ("summary_loss_reads_placeholder",
     '            "qrom_loss_bits": round(self.dfm20_loss_bits, 1),',
     '            "qrom_loss_bits": round(self.placeholder_loss_bits, 1),',
     "the loss line carries the placeholder"),
    ("summary_placeholder_reads_loss",
     '            "placeholder_loss_bits": round(self.placeholder_loss_bits, 1),',
     '            "placeholder_loss_bits": round(self.dfm20_loss_bits, 1),',
     "the placeholder line carries the corrected loss"),
    ("summary_improvement_rounded_away",
     '            "improvement_over_placeholder_bits": round(self.improvement_over_placeholder_bits, 2),',
     '            "improvement_over_placeholder_bits": round(self.improvement_over_placeholder_bits, 0),',
     "the improvement loses its decimals"),
    ("summary_residual_reads_soundness",
     '            "residual_bits": round(self.residual_bits, 1),',
     '            "residual_bits": round(self.interactive_soundness_bits, 1),',
     "the residual line carries the pre-loss figure"),
    ("summary_additive_sign_flipped",
     '            "additive_error_log2": round(self.additive_error_bits, 1),',
     '            "additive_error_log2": round(-self.additive_error_bits, 1),',
     "the additive error is published with the wrong sign"),
    ("summary_not_established",
     '            "established": True,',
     '            "established": False,',
     "the report says the bound is not established"),
    ("summary_not_tight",
     '            "tight": True,',
     '            "tight": False,',
     "the report says the bound is not tight"),
    ("report_ignores_the_rounds",
     "    n = shape.rounds if rounds is None else rounds",
     "    n = shape.rounds",
     "a rounds argument is ignored"),
    ("report_soundness_sign",
     "    soundness = -interactive_knowledge_error(shape)",
     "    soundness = interactive_knowledge_error(shape)",
     "the soundness figure is negative"),
    ("report_queries_fixed",
     "        queries=queries,\n"
     "        rounds=n,",
     "        queries=2 ** 64,\n"
     "        rounds=n,",
     "the report records a fixed query count"),
    ("report_placeholder_at_one_round",
     "        placeholder_loss_bits=placeholder_loss_bits(queries, n),",
     "        placeholder_loss_bits=placeholder_loss_bits(queries, 1),",
     "the placeholder is computed for one round"),
    ("report_additive_at_one_round",
     "        additive_error_bits=dfm20_additive_error_bits(shape.challenge_sizes[0], n),",
     "        additive_error_bits=dfm20_additive_error_bits(shape.challenge_sizes[0], 1),",
     "the additive term is computed for one round"),
    ("one_round_soundness_drops_the_bit",
     "    soundness_1round = math.log2(size) - 1.0          # -log2(2/|C|)",
     "    soundness_1round = math.log2(size) - 0.0          # -log2(2/|C|)",
     "the one-round soundness is log2|C|, not log2(|C|/2)"),
    ("one_round_loss_at_two_rounds",
     "    loss = dfm20_multiround_loss_bits(queries, 1)",
     "    loss = dfm20_multiround_loss_bits(queries, 2)",
     "the one-round loss is the two-round loss"),
    ("one_round_ignores_the_queries",
     "    two = qrom_report(queries)",
     "    two = qrom_report()",
     "the two-round side is computed at the default query count"),
    ("one_round_loss_line_reads_two_round",
     '        "one_round_qrom_loss_bits": round(loss, 1),',
     '        "one_round_qrom_loss_bits": round(two.dfm20_loss_bits, 1),',
     "the one-round loss line carries the two-round loss"),
    ("one_round_residual_adds_the_loss",
     '        "one_round_residual_bits": round(soundness_1round - loss, 1),',
     '        "one_round_residual_bits": round(soundness_1round + loss, 1),',
     "the one-round residual adds its loss"),
    ("two_round_line_reads_one_round",
     '        "two_round_residual_bits": round(two.residual_bits, 1),',
     '        "two_round_residual_bits": round(soundness_1round - loss, 1),',
     "the two-round line carries the one-round residual"),
    ("gain_reversed",
     '        "gain_bits": round((soundness_1round - loss) - two.residual_bits, 1),',
     '        "gain_bits": round(two.residual_bits - (soundness_1round - loss), 1),',
     "the gain has the wrong sign"),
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
