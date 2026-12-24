"""Mutation campaign for `pqct/fiat_shamir_framework.py` (the Fiat-Shamir obligation ledger).

The module computes the challenge-space figures, the bookkeeping losses and
the residual, and carries the ledger of what a Fiat-Shamir proof would have
to establish, with a status per obligation. This campaign asks whether a
wrong figure, a silent gate, or an obligation reported as discharged when it
is open is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_fiat_shamir_framework.py          # human report, exit 0 = measurable
    python tools/mutate_fiat_shamir_framework.py --json   # machine report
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

TARGET = "pqct/fiat_shamir_framework.py"

FALLBACK_SLICE_FIAT_SHAMIR_FRAMEWORK = (
    "tests/test_fiat_shamir_framework.py",
    "tests/test_challenge_space_names_its_population.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_FIAT_SHAMIR_FRAMEWORK


MUTANTS = (
    ("discharged_only_when_code_evidenced",
     "        return self.status in (Status.CODE_EVIDENCED, Status.COMPUTED)",
     "        return self.status in (Status.CODE_EVIDENCED,)",
     "a computed obligation is reported as open"),
    ("open_counts_as_discharged",
     "        return self.status in (Status.CODE_EVIDENCED, Status.COMPUTED)",
     "        return self.status in (Status.CODE_EVIDENCED, Status.COMPUTED, Status.OPEN)",
     "an open obligation is reported as discharged"),
    ("not_attempted_counts_as_discharged",
     "        return self.status in (Status.CODE_EVIDENCED, Status.COMPUTED)",
     "        return self.status is not Status.OPEN",
     "an obligation nobody attempted is reported as discharged"),
    ("space_zero_parameter_allowed",
     "    if min(weight, coefficient_bound, degree) <= 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if weight > degree:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree, weight)",
     "    if min(weight, coefficient_bound, degree) < 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if weight > degree:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree, weight)",
     "a zero weight, bound or degree is counted"),
    ("space_weight_above_degree_allowed",
     "    if min(weight, coefficient_bound, degree) <= 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if weight > degree:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree, weight)",
     "    if min(weight, coefficient_bound, degree) <= 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if False:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree, weight)",
     "a weight above the degree returns a size instead of refusing"),
    ("space_bound_not_doubled",
     "    return math.comb(degree, weight) * (2 * coefficient_bound) ** weight",
     "    return math.comb(degree, weight) * (1 * coefficient_bound) ** weight",
     "the paper set counts p values per coefficient, not 2p"),
    ("space_drops_the_positions",
     "    return math.comb(degree, weight) * (2 * coefficient_bound) ** weight",
     "    return 1 * (2 * coefficient_bound) ** weight",
     "the paper set does not count where the nonzero coefficients sit"),
    ("paper_weight_changed",
     "PAPER_PROFILE_WEIGHT = 56",
     "PAPER_PROFILE_WEIGHT = 55",
     "the paper profile is quoted at another weight"),
    ("paper_bound_changed",
     "PAPER_PROFILE_BOUND = 8",
     "PAPER_PROFILE_BOUND = 4",
     "the paper profile is quoted at another bound"),
    ("published_decimals_changed",
     "PUBLISHED_SOUNDNESS_DECIMALS = 2",
     "PUBLISHED_SOUNDNESS_DECIMALS = 1",
     "the published figure carries one decimal"),
    ("negative_decimals_allowed",
     "    if decimals < 0:",
     "    if False:",
     "a negative rounding is accepted"),
    ("paper_bits_not_rounded",
     "    return round(math.log2(size), decimals)",
     "    return round(math.log2(size), 15)",
     "the derived figure ignores the rounding it was asked for"),
    ("sampler_zero_parameter_allowed",
     "    if min(weight, coefficient_bound, degree) <= 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if weight > degree:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree - 1, weight - 1)",
     "    if min(weight, coefficient_bound, degree) < 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if weight > degree:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree - 1, weight - 1)",
     "the sampler set takes a zero weight, bound or degree"),
    ("sampler_weight_above_degree_allowed",
     "    if min(weight, coefficient_bound, degree) <= 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if weight > degree:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree - 1, weight - 1)",
     "    if min(weight, coefficient_bound, degree) <= 0:\n"
     '        raise FrameworkError("weight, bound and degree must be positive")\n'
     "    if False:\n"
     '        raise FrameworkError("weight cannot exceed the ring degree")\n'
     "    return math.comb(degree - 1, weight - 1)",
     "the sampler set takes a weight above the degree"),
    ("sampler_top_slot_not_pinned",
     "    return math.comb(degree - 1, weight - 1) * 2 ** weight",
     "    return math.comb(degree, weight) * 2 ** weight",
     "the sampler set counts positions the sampler cannot reach"),
    ("sampler_sign_count_wrong",
     "    return math.comb(degree - 1, weight - 1) * 2 ** weight",
     "    return math.comb(degree - 1, weight - 1) * 2 ** (weight - 1)",
     "the sampler set loses one sign choice"),
    ("gap_is_reversed",
     "    return math.log2(published) - math.log2(reachable)",
     "    return math.log2(reachable) - math.log2(published)",
     "the gap is reported with the wrong sign"),
    ("soundness_reads_the_sampler_set",
     "    size = challenge_space_size(weight, coefficient_bound, degree)\n"
     "    return math.log2(size)",
     "    size = sampler_challenge_space_size(weight, coefficient_bound, degree)\n"
     "    return math.log2(size)",
     "soundness bits are taken over the sampler set"),
    ("soundness_is_a_natural_log",
     "    size = challenge_space_size(weight, coefficient_bound, degree)\n"
     "    return math.log2(size)",
     "    size = challenge_space_size(weight, coefficient_bound, degree)\n"
     "    return math.log(size)",
     "soundness is reported in nats and called bits"),
    ("forking_zero_queries_allowed",
     "    if queries <= 0:\n"
     '        raise FrameworkError("query count must be positive")\n'
     "    if transcripts < 2:",
     "    if queries < 0:\n"
     '        raise FrameworkError("query count must be positive")\n'
     "    if transcripts < 2:",
     "zero queries reach the logarithm"),
    ("forking_one_transcript_allowed",
     "    if transcripts < 2:",
     "    if transcripts < 1:",
     "one transcript is accepted as enough to extract"),
    ("forking_charges_every_transcript",
     "    return (transcripts - 1) * math.log2(queries)",
     "    return transcripts * math.log2(queries)",
     "the loss is t*log2(Q), not (t-1)*log2(Q)"),
    ("qrom_zero_queries_allowed",
     "    if queries <= 0:\n"
     '        raise FrameworkError("query count must be positive")\n'
     "    if rounds < 1:",
     "    if queries < 0:\n"
     '        raise FrameworkError("query count must be positive")\n'
     "    if rounds < 1:",
     "zero queries reach the logarithm"),
    ("qrom_zero_rounds_allowed",
     "    if rounds < 1:",
     "    if rounds < 0:",
     "zero rounds give a zero loss"),
    ("qrom_ignores_the_rounds",
     "    return 2.0 * rounds * math.log2(queries)",
     "    return 2.0 * 1 * math.log2(queries)",
     "the loss does not compound per round"),
    ("qrom_loss_halved",
     "    return 2.0 * rounds * math.log2(queries)",
     "    return 1.0 * rounds * math.log2(queries)",
     "the loss is rounds*log2(Q)"),
    ("shvzk_sigma_is_the_old_tail",
     "    sigma = int(ZK_TAIL_SIGMAS)",
     "    sigma = 6",
     "the evidence quotes the 6-sigma tail as shipped"),
    ("shvzk_old_reads_the_shipped_tail",
     "    old = paper_profile_bound(6.0).total_log2",
     "    old = paper_profile_bound(float(sigma)).total_log2",
     "the old-tail figure is the shipped figure"),
    ("protocol5_obligation_marked_evidenced",
     "        status=Status.OPEN,",
     "        status=Status.CODE_EVIDENCED,",
     "the one open obligation is reported as discharged"),
    ("challenge_space_obligation_marked_open",
     "        status=Status.COMPUTED,\n"
     '        evidence="challenge_space_size()',
     "        status=Status.OPEN,\n"
     '        evidence="challenge_space_size()',
     "a computed obligation is listed as open"),
    ("default_transcripts_is_three",
     "    transcripts_needed: int = 6   # 2 zeta branches x 3 x leaves",
     "    transcripts_needed: int = 3   # 2 zeta branches x 3 x leaves",
     "the default tree has three leaves"),
    ("default_rounds_is_one",
     "    challenge_rounds: int = 2     # zeta then x -- see multiround_qrom",
     "    challenge_rounds: int = 1     # zeta then x -- see multiround_qrom",
     "the default protocol has one challenge round"),
    ("forking_loss_reads_the_qrom_figure",
     "        return forking_report(self.quantum_queries).classical_loss_bits",
     "        return forking_report(self.quantum_queries).qrom_loss_bits",
     "the classical loss is the QROM loss"),
    ("qrom_loss_is_the_total",
     "        return report.qrom_loss_bits - report.classical_loss_bits",
     "        return report.qrom_loss_bits",
     "the QROM penalty double-counts the classical loss"),
    ("residual_ignores_the_qrom_loss",
     "        return self.soundness_bits - self.forking_loss - self.qrom_loss",
     "        return self.soundness_bits - self.forking_loss",
     "the residual omits the QROM loss"),
    ("residual_adds_the_forking_loss",
     "        return self.soundness_bits - self.forking_loss - self.qrom_loss",
     "        return self.soundness_bits + self.forking_loss - self.qrom_loss",
     "the residual adds a loss"),
    ("open_lists_the_discharged",
     "        return tuple(o for o in OBLIGATIONS if not o.discharged)",
     "        return tuple(o for o in OBLIGATIONS if o.discharged)",
     "the open list is the discharged list"),
    ("open_is_always_empty",
     "        return tuple(o for o in OBLIGATIONS if not o.discharged)",
     "        return ()",
     "no obligation is ever reported open"),
    ("discharged_lists_everything",
     "        return tuple(o for o in OBLIGATIONS if o.discharged)",
     "        return tuple(o for o in OBLIGATIONS)",
     "every obligation is listed as discharged"),
    ("status_ignores_open_obligations",
     "        if self.open_obligations:\n"
     "            return (",
     "        if False:\n"
     "            return (",
     "the status says all obligations are evidenced while one is open"),
    ("status_sign_inverted",
     '        sign = "NEGATIVE" if residual < 0 else "positive"',
     '        sign = "NEGATIVE" if residual > 0 else "positive"',
     "a positive residual is called negative"),
    ("summary_soundness_not_two_decimals",
     '            "soundness_bits_per_repetition": round(self.soundness_bits, 2),',
     '            "soundness_bits_per_repetition": round(self.soundness_bits, 0),',
     "the summary rounds soundness to a whole number"),
    ("summary_forking_reads_qrom",
     '            "forking_loss_bits": round(self.forking_loss, 2),',
     '            "forking_loss_bits": round(self.qrom_loss, 2),',
     "the summary reports the QROM loss as the forking loss"),
    ("summary_qrom_reads_forking",
     '            "qrom_reprogramming_loss_bits": round(self.qrom_loss, 2),',
     '            "qrom_reprogramming_loss_bits": round(self.forking_loss, 2),',
     "the summary reports the forking loss as the QROM loss"),
    ("summary_residual_reads_soundness",
     '            "residual_bits_optimistic": round(self.residual_bits_optimistic, 2),',
     '            "residual_bits_optimistic": round(self.soundness_bits, 2),',
     "the summary reports soundness as the residual"),
    ("summary_discharged_counts_everything",
     '            "obligations_discharged": len(self.discharged_obligations),',
     '            "obligations_discharged": len(OBLIGATIONS),',
     "the summary counts every obligation as discharged"),
    ("summary_open_list_is_empty",
     '            "obligations_open": [o.name for o in self.open_obligations],',
     '            "obligations_open": [],',
     "the summary names no open obligation"),
    ("summary_queries_not_reported",
     '            "quantum_queries_assumed": self.quantum_queries,',
     '            "quantum_queries_assumed": 2 ** 64,',
     "the summary reports a fixed query count"),
    ("paper_framework_degree_changed",
     "        weight=56, coefficient_bound=8, degree=64,",
     "        weight=56, coefficient_bound=8, degree=128,",
     "the paper framework is built at another degree"),
    ("paper_framework_ignores_queries",
     "        quantum_queries=quantum_queries,",
     "        quantum_queries=2 ** 64,",
     "the paper framework ignores the query count it is given"),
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
