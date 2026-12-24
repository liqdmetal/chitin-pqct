"""Mutation campaign for `pqct/forking_bound.py` (the forking-lemma bound).

The module computes the interactive knowledge error of the challenge tree,
the classical Attema-Fehr-Kloss Fiat-Shamir bound, the QROM
measure-and-reprogram bound, and the report that publishes them beside the
challenge population they were computed over. This campaign asks whether a
wrong formula, a silent gate, or a figure published under another name is
noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_forking_bound.py          # human report, exit 0 = measurable
    python tools/mutate_forking_bound.py --json   # machine report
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

TARGET = "pqct/forking_bound.py"

FALLBACK_SLICE_FORKING_BOUND = (
    "tests/test_forking_bound.py",
    "tests/test_forking_report_names_its_challenge_population.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_FORKING_BOUND


MUTANTS = (
    ("rounds_off_by_one",
     "        return len(self.branching)",
     "        return len(self.branching) + 1",
     "a two-round tree reports three rounds"),
    ("leaves_are_summed",
     "            out *= k",
     "            out += k",
     "the leaf count is a sum of the branchings, not their product"),
    ("alignment_unchecked",
     "        if len(self.branching) != len(self.challenge_sizes):",
     "        if False:",
     "a shape with more branchings than challenge sizes is built"),
    ("empty_tree_allowed",
     "        if not self.branching:",
     "        if False:",
     "a tree with no rounds is built"),
    ("branching_of_one_allowed",
     "            if k < 2:",
     "            if k < 1:",
     "a round that cannot be forked is accepted"),
    ("small_challenge_set_allowed",
     "            if c < k:",
     "            if False:",
     "a challenge set smaller than its branching is accepted"),
    ("exact_fit_refused",
     "            if c < k:",
     "            if c <= k:",
     "a challenge set exactly as large as its branching is refused"),
    ("population_unchecked",
     "        if self.population not in CHALLENGE_POPULATIONS:",
     "        if False:",
     "an unknown population label is accepted"),
    ("kappa_uses_k_not_k_minus_one",
     "        p = (k - 1) / c",
     "        p = k / c",
     "the per-round term is k/|C|"),
    ("kappa_reads_only_the_last_round",
     "        log_survive += math.log1p(-p)",
     "        log_survive = math.log1p(-p)",
     "earlier rounds do not count toward the knowledge error"),
    ("kappa_always_linearised",
     "    kappa = -log_survive if log_survive > -1e-6 else 1.0 - math.exp(log_survive)",
     "    kappa = -log_survive",
     "a large knowledge error is reported by its small-error approximation"),
    ("classical_zero_queries_allowed",
     '        raise ForkingError("queries must be positive")\n'
     "    return interactive_knowledge_error(shape) + math.log2(queries + 1)",
     "        pass  # mutant: check removed\n"
     "    return interactive_knowledge_error(shape) + math.log2(queries + 1)",
     "zero queries reach the classical bound"),
    ("classical_drops_the_plus_one",
     "    return interactive_knowledge_error(shape) + math.log2(queries + 1)",
     "    return interactive_knowledge_error(shape) + math.log2(queries)",
     "the classical loss is log2(Q), not log2(Q+1)"),
    ("classical_loss_subtracted",
     "    return interactive_knowledge_error(shape) + math.log2(queries + 1)",
     "    return interactive_knowledge_error(shape) - math.log2(queries + 1)",
     "the classical bound improves with more queries"),
    ("qrom_zero_queries_allowed",
     '        raise ForkingError("queries must be positive")\n'
     "    loss = ",
     "        pass  # mutant: check removed\n"
     "    loss = ",
     "zero queries reach the QROM bound"),
    ("qrom_exponent_not_doubled",
     "    loss = 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    loss = 1 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "the QROM loss is to the power n, not 2n"),
    ("qrom_base_drops_the_two",
     "    loss = 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    loss = 2 * n * math.log2(1 * queries + n + 1) - math.log2(math.factorial(n))",
     "the QROM base is q+n+1, not 2q+n+1"),
    ("qrom_drops_the_factorial",
     "    loss = 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(n))",
     "    loss = 2 * n * math.log2(2 * queries + n + 1) - math.log2(math.factorial(1))",
     "the n! credit is not applied"),
    ("placeholder_charges_every_leaf",
     "    return (shape.leaves - 1) * math.log2(queries) + 2 * shape.rounds * math.log2(queries)",
     "    return (shape.leaves - 0) * math.log2(queries) + 2 * shape.rounds * math.log2(queries)",
     "the placeholder charges leaves*log2(Q)"),
    ("placeholder_ignores_the_rounds",
     "    return (shape.leaves - 1) * math.log2(queries) + 2 * shape.rounds * math.log2(queries)",
     "    return (shape.leaves - 1) * math.log2(queries) + 2 * 1 * math.log2(queries)",
     "the placeholder QROM term does not scale with rounds"),
    ("classical_loss_reversed",
     "        return self.soundness_bits - self.classical_fs_bits",
     "        return self.classical_fs_bits - self.soundness_bits",
     "the classical loss is negative"),
    ("qrom_loss_reads_classical",
     "        return self.soundness_bits - self.qrom_fs_bits",
     "        return self.soundness_bits - self.classical_fs_bits",
     "the QROM loss is the classical loss"),
    ("summary_leaves_read_rounds",
     '                "leaves": self.shape.leaves,',
     '                "leaves": self.shape.rounds,',
     "the summary reports rounds as leaves"),
    ("summary_population_fixed",
     '                "challenge_population": self.shape.population,',
     '                "challenge_population": "paper",',
     "a sampler report is labelled paper"),
    ("summary_queries_rounded_away",
     '            "log2_queries": round(math.log2(self.queries), 1),',
     '            "log2_queries": round(math.log2(self.queries), 0),',
     "the query count loses its decimal"),
    ("summary_soundness_reads_classical",
     '            "interactive_soundness_bits": round(self.soundness_bits, 1),',
     '            "interactive_soundness_bits": round(self.classical_fs_bits, 1),',
     "the interactive figure is the post-loss figure"),
    ("summary_classical_loss_reads_qrom",
     '                "loss_bits": round(self.classical_loss_bits, 1),',
     '                "loss_bits": round(self.qrom_loss_bits, 1),',
     "the classical loss line carries the QROM loss"),
    ("summary_classical_residual_reads_qrom",
     '                "residual_bits": round(self.classical_fs_bits, 1),',
     '                "residual_bits": round(self.qrom_fs_bits, 1),',
     "the classical residual line carries the QROM residual"),
    ("summary_qrom_loss_reads_classical",
     '                "loss_bits": round(self.qrom_loss_bits, 1),',
     '                "loss_bits": round(self.classical_loss_bits, 1),',
     "the QROM loss line carries the classical loss"),
    ("summary_qrom_residual_reads_classical",
     '                "residual_bits": round(self.qrom_fs_bits, 1),',
     '                "residual_bits": round(self.classical_fs_bits, 1),',
     "the QROM residual line carries the classical residual"),
    ("summary_placeholder_error_vs_qrom",
     "                    self.classical_fs_bits - self.placeholder_residual_bits, 1",
     "                    self.qrom_fs_bits - self.placeholder_residual_bits, 1",
     "the placeholder error is measured against the QROM figure"),
    ("summary_note_fixed",
     '            "population_note": POPULATION_NOTES.get(self.shape.population),',
     '            "population_note": POPULATION_NOTES.get("paper"),',
     "a sampler report carries the paper note"),
    ("paper_tree_bound_changed",
     "        size = challenge_space_size(56, 8, 64)          # paper",
     "        size = challenge_space_size(56, 4, 64)          # paper",
     "the paper tree is built at another bound"),
    ("sampler_tree_reads_the_paper_set",
     "        size = sampler_challenge_space_size(56, 8, 64)",
     "        size = challenge_space_size(56, 8, 64)",
     "the sampler tree carries the paper set's size"),
    ("tree_branching_changed",
     "    return TreeShape(branching=(2, 3), challenge_sizes=(size, size),",
     "    return TreeShape(branching=(3, 3), challenge_sizes=(size, size),",
     "the tree forks zeta three ways"),
    ("tree_population_label_fixed",
     "                     population=population)",
     '                     population="paper")',
     "a sampler tree is labelled paper"),
    ("report_ignores_the_population",
     "    shape = chitin_tree(population)",
     "    shape = chitin_tree()",
     "a sampler report is computed over the paper set"),
    ("report_placeholder_added",
     "    placeholder = soundness - placeholder_loss_bits(shape, queries)",
     "    placeholder = soundness + placeholder_loss_bits(shape, queries)",
     "the placeholder residual adds its loss"),
    ("report_queries_fixed",
     "        shape=shape, queries=queries, soundness_bits=soundness,",
     "        shape=shape, queries=2 ** 64, soundness_bits=soundness,",
     "the report records a fixed query count"),
    ("report_figures_swapped",
     "        classical_fs_bits=classical, qrom_fs_bits=qrom,",
     "        classical_fs_bits=qrom, qrom_fs_bits=classical,",
     "the classical and QROM figures are stored under each other's name"),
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
