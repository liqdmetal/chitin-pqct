"""Mutation campaign for `pqct/multiround_qrom.py` (the multi-round Fiat-Shamir analysis).

The module reads the protocol as two challenge rounds, computes the forking
and QROM bookkeeping losses for a round structure, and compares the earlier
three-move figures with the corrected ones. This campaign asks whether a
wrong loss, a silent gate, or the two structures reported under each other's
name is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_multiround_qrom.py          # human report, exit 0 = measurable
    python tools/mutate_multiround_qrom.py --json   # machine report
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

TARGET = "pqct/multiround_qrom.py"

FALLBACK_SLICE_MULTIROUND_QROM = (
    "tests/test_multiround_qrom.py",
    "tests/test_soundness_figure_is_computed_not_stored.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_MULTIROUND_QROM


MUTANTS = (
    ("zero_challenges_allowed",
     "        if self.challenges < 1:",
     "        if self.challenges < 0:",
     "a structure with no challenge is built"),
    ("branch_alignment_unchecked",
     "        if len(self.branches_per_challenge) != self.challenges:",
     "        if False:",
     "a structure with fewer branch counts than challenges is built"),
    ("single_branch_allowed",
     "        if any(b < 2 for b in self.branches_per_challenge):",
     "        if any(b < 1 for b in self.branches_per_challenge):",
     "a round with one branch is accepted"),
    ("moves_drop_the_last",
     "        return 2 * self.challenges + 1",
     "        return 2 * self.challenges",
     "a one-challenge protocol reports two moves"),
    ("leaves_are_summed",
     "            total *= branches",
     "            total += branches",
     "the leaf count is a sum of the branch counts"),
    ("forking_zero_queries_allowed",
     '            raise RoundStructureError("query count must be positive")\n'
     "        return (self.extraction_leaves - 1) * math.log2(queries)",
     "            pass  # mutant: check removed\n"
     "        return (self.extraction_leaves - 1) * math.log2(queries)",
     "zero queries reach the forking loss"),
    ("forking_charges_every_leaf",
     "        return (self.extraction_leaves - 1) * math.log2(queries)",
     "        return (self.extraction_leaves - 0) * math.log2(queries)",
     "the forking loss is leaves*log2(Q)"),
    ("qrom_zero_queries_allowed",
     '            raise RoundStructureError("query count must be positive")\n'
     "        return 2.0 * self.challenges * math.log2(queries)",
     "            pass  # mutant: check removed\n"
     "        return 2.0 * self.challenges * math.log2(queries)",
     "zero queries reach the QROM loss"),
    ("qrom_ignores_the_rounds",
     "        return 2.0 * self.challenges * math.log2(queries)",
     "        return 2.0 * 1 * math.log2(queries)",
     "the QROM loss does not grow with the number of challenges"),
    ("qrom_loss_halved",
     "        return 2.0 * self.challenges * math.log2(queries)",
     "        return 1.0 * self.challenges * math.log2(queries)",
     "the QROM loss is mu*log2(Q)"),
    ("total_drops_the_qrom_loss",
     "        return self.forking_loss_bits(queries) + self.qrom_loss_bits(queries)",
     "        return self.forking_loss_bits(queries)",
     "the total is the forking loss alone"),
    ("total_drops_the_forking_loss",
     "        return self.forking_loss_bits(queries) + self.qrom_loss_bits(queries)",
     "        return self.qrom_loss_bits(queries)",
     "the total is the QROM loss alone"),
    ("chitin_branches_changed",
     "        challenges=2,\n"
     "        branches_per_challenge=(2, 3),",
     "        challenges=2,\n"
     "        branches_per_challenge=(3, 3),",
     "the implemented structure forks zeta three ways"),
    ("three_move_branches_changed",
     "        branches_per_challenge=(3,),",
     "        branches_per_challenge=(2,),",
     "the three-move structure needs two transcripts"),
    ("assumed_total_reads_actual",
     "        return self.assumed.total_loss_bits(self.queries)",
     "        return self.actual.total_loss_bits(self.queries)",
     "the assumed total is the actual total"),
    ("actual_total_reads_assumed",
     "        return self.actual.total_loss_bits(self.queries)",
     "        return self.assumed.total_loss_bits(self.queries)",
     "the actual total is the assumed total"),
    ("assumed_residual_adds_the_loss",
     "        return self.soundness_bits - self.assumed_total",
     "        return self.soundness_bits + self.assumed_total",
     "the assumed residual adds its loss"),
    ("actual_residual_reads_assumed",
     "        return self.soundness_bits - self.actual_total",
     "        return self.soundness_bits - self.assumed_total",
     "the actual residual is the assumed residual"),
    ("correction_reversed",
     "        return self.assumed_residual - self.actual_residual",
     "        return self.actual_residual - self.assumed_residual",
     "the correction has the wrong sign"),
    ("summary_queries_rounded_away",
     '            "queries_log2": round(math.log2(self.queries), 1),',
     '            "queries_log2": round(math.log2(self.queries), 0),',
     "the query count loses its decimal"),
    ("summary_soundness_rounded_away",
     '            "soundness_bits": round(self.soundness_bits, 1),',
     '            "soundness_bits": round(self.soundness_bits, 0),',
     "the soundness figure loses its decimal"),
    ("summary_assumed_moves_read_actual",
     '                "moves": self.assumed.moves,',
     '                "moves": self.actual.moves,',
     "the assumed block reports the actual move count"),
    ("summary_actual_challenges_read_assumed",
     '                "challenges": self.actual.challenges,',
     '                "challenges": self.assumed.challenges,',
     "the actual block reports the assumed challenge count"),
    ("summary_assumed_leaves_read_actual",
     '                "extraction_leaves": self.assumed.extraction_leaves,',
     '                "extraction_leaves": self.actual.extraction_leaves,',
     "the assumed block reports the actual leaf count"),
    ("summary_assumed_forking_reads_qrom",
     "                    self.assumed.forking_loss_bits(self.queries), 1),",
     "                    self.assumed.qrom_loss_bits(self.queries), 1),",
     "the assumed forking line carries the QROM loss"),
    ("summary_actual_qrom_reads_forking",
     "                    self.actual.qrom_loss_bits(self.queries), 1),",
     "                    self.actual.forking_loss_bits(self.queries), 1),",
     "the actual QROM line carries the forking loss"),
    ("summary_assumed_residual_reads_actual",
     '                "residual": round(self.assumed_residual, 1),',
     '                "residual": round(self.actual_residual, 1),',
     "the assumed block reports the actual residual"),
    ("summary_actual_residual_reads_assumed",
     '                "residual": round(self.actual_residual, 1),',
     '                "residual": round(self.assumed_residual, 1),',
     "the actual block reports the assumed residual"),
    ("summary_correction_reads_residual",
     '            "correction_bits": round(self.correction_bits, 1),',
     '            "correction_bits": round(self.actual_residual, 1),',
     "the correction line carries the residual"),
    ("verdict_quotes_the_assumed_residual",
     '                f"the true optimistic residual is {self.actual_residual:.0f} "',
     '                f"the true optimistic residual is {self.assumed_residual:.0f} "',
     "the verdict calls the three-move residual the true one"),
    ("explicit_soundness_ignored",
     "    if soundness_bits is None:",
     "    if True:",
     "a soundness figure the caller states is overwritten"),
    ("comparison_queries_fixed",
     "        queries=queries,\n"
     "        soundness_bits=soundness_bits,",
     "        queries=2 ** 64,\n"
     "        soundness_bits=soundness_bits,",
     "the comparison ignores the query count it is given"),
    ("comparison_structures_swapped",
     "        assumed=three_move_structure(),\n"
     "        actual=chitin_round_structure(),",
     "        assumed=chitin_round_structure(),\n"
     "        actual=three_move_structure(),",
     "the implemented structure is filed as the assumed one"),
    ("accepting_two_rounds_saves_bits",
     '            "saving_bits_at_2_64": 0.0,',
     '            "saving_bits_at_2_64": 64.0,',
     "accepting mu = 2 is reported as a saving"),
    ("current_state_relabelled",
     '            "status": "current state",',
     '            "status": "NOT ATTEMPTED",',
     "the option that is the current state is not marked as such"),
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
