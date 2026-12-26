"""Mutation campaign for `pqct/nonadaptive_zeta.py` (the non-adaptive zeta attempt to reduce mu from 2 to 1).

The module derives the aggregation weight zeta from the transaction
statement alone, measures how much grinding freedom that leaves a prover,
prices the round reduction in QROM and forking bits, and states the
residual soundness question it does not settle. This campaign asks
whether a wrong derivation, gate, saving or report field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_nonadaptive_zeta.py          # human report, exit 0 = measurable
    python tools/mutate_nonadaptive_zeta.py --json   # machine report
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

TARGET = "pqct/nonadaptive_zeta.py"

FALLBACK_SLICE_NONADAPTIVE_ZETA = (
    "tests/test_nonadaptive_zeta.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_NONADAPTIVE_ZETA


MUTANTS = (
    ("zeta_domain_constant_changed",
     'ZETA_DOMAIN = b"CHITIN-ZETA-STATEMENT-BOUND-V1"',
     'ZETA_DOMAIN = b"CHITIN-ZETA-STATEMENT-BOUND-V2"',
     "zeta is hashed under a different domain tag, so every statement maps to a different zeta"),
    ("empty_statement_gate_removed",
     "    if not statement:\n"
     '        raise NonAdaptiveZetaError("statement must not be empty")',
     "    if False:\n"
     '        raise NonAdaptiveZetaError("statement must not be empty")',
     "an empty statement yields a zeta from the domain tag alone instead of being refused"),
    ("statement_zeta_drops_domain",
     "        ZETA_DOMAIN + statement, ring_params, challenge_params, ()",
     "        statement, ring_params, challenge_params, ()",
     "the statement-bound zeta is hashed without its domain tag"),
    ("statement_zeta_hashes_an_empty_row",
     "        ZETA_DOMAIN + statement, ring_params, challenge_params, ()",
     "        ZETA_DOMAIN + statement, ring_params, challenge_params, ((),)",
     "the statement-bound zeta hashes one empty commitment row instead of none"),
    ("distinct_variants_default_one",
     "    distinct_variants: int = 0",
     "    distinct_variants: int = 1",
     "a report built without a variant count claims one distinct variant"),
    ("statement_fixed_hardcoded_true",
     "        return not self.adaptive",
     "        return True",
     "statement_fixed is reported True even for an adaptive derivation"),
    ("adaptive_default_true",
     "    adaptive: bool = False",
     "    adaptive: bool = True",
     "a report built without the adaptive flag is treated as adaptive"),
    ("non_adaptive_probe_not_answered",
     "        if not self.adaptive:\n"
     "            return True",
     "        if not self.adaptive:\n"
     "            return False",
     "a statement-bound run is reported as never having put the question"),
    ("probe_answered_needs_three_variants",
     "        return self.distinct_variants >= 2",
     "        return self.distinct_variants > 2",
     "an adaptive probe over exactly two distinct variants is called degenerate"),
    ("probe_answered_accepts_one_variant",
     "        return self.distinct_variants >= 2",
     "        return self.distinct_variants >= 1",
     "an adaptive probe over a single variant is reported as answered"),
    ("steerable_at_one_zeta",
     "        return self.distinct_zetas > 1",
     "        return self.distinct_zetas >= 1",
     "a single reachable zeta is reported as steerable"),
    ("summary_attempts_publishes_zetas",
     '            "attempts": self.attempts,',
     '            "attempts": self.distinct_zetas,',
     "the summary publishes the distinct zeta count as the attempt count"),
    ("summary_distinct_zetas_publishes_attempts",
     '            "distinct_zetas": self.distinct_zetas,',
     '            "distinct_zetas": self.attempts,',
     "the summary publishes the attempt count as the distinct zeta count"),
    ("summary_statement_fixed_publishes_probe",
     '            "statement_fixed": self.statement_fixed,',
     '            "statement_fixed": self.probe_answered,',
     "the summary publishes probe_answered under statement_fixed"),
    ("summary_steerable_negated",
     '            "steerable": self.steerable,',
     '            "steerable": not self.steerable,',
     "the summary publishes the opposite of steerable"),
    ("summary_probe_answered_publishes_statement_fixed",
     '            "probe_answered": self.probe_answered,',
     '            "probe_answered": self.statement_fixed,',
     "the summary publishes statement_fixed under probe_answered"),
    ("summary_distinct_variants_publishes_attempts",
     '            "distinct_variants": self.distinct_variants,',
     '            "distinct_variants": self.attempts,',
     "the summary publishes the attempt count as the distinct variant count"),
    ("verdict_grindable_requires_answered_probe",
     "        if self.steerable:\n"
     "            return (",
     "        if self.steerable and self.probe_answered:\n"
     "            return (",
     "a steerable report whose probe was not answered is not called grindable"),
    ("verdict_degenerate_branch_inverted",
     "        if not self.probe_answered:\n"
     "            return (",
     "        if self.probe_answered:\n"
     "            return (",
     "answered probes are called degenerate and degenerate ones are called not grindable"),
    ("verdict_degenerate_counts_swapped",
     '"about the derivation." % (self.attempts, self.distinct_variants)',
     '"about the derivation." % (self.distinct_variants, self.attempts)',
     "the degenerate verdict prints the variant count as attempts and vice versa"),
    ("verdict_grindable_text_says_reducible",
     '"adaptive and mu cannot be reduced"',
     '"adaptive and mu can be reduced"',
     "the grindable verdict says mu can be reduced"),
    ("verdict_not_grindable_text_says_adaptive",
     '"it is a public parameter rather than an adaptive challenge"',
     '"it is an adaptive challenge rather than a public parameter"',
     "the not-grindable verdict calls zeta an adaptive challenge"),
    ("empty_variants_gate_removed",
     "    if not variants:\n"
     '        raise NonAdaptiveZetaError("at least one',
     "    if False:\n"
     '        raise NonAdaptiveZetaError("at least one',
     "an empty variant list returns a report of zero attempts instead of being refused"),
    ("variant_identity_is_its_length",
     "            repr(tuple(tuple(row) for row in variant))",
     "            repr(len(variant))",
     "variants of the same row count are counted as one distinct variant"),
    ("adaptive_branch_inverted",
     "        if adaptive:\n"
     "            rows",
     "        if not adaptive:\n"
     "            rows",
     "the adaptive flag selects the statement-bound derivation and vice versa"),
    ("adaptive_zeta_ignores_rows",
     "        ZETA_DOMAIN + statement, ring_params, challenge_params, rows",
     "        ZETA_DOMAIN + statement, ring_params, challenge_params, ()",
     "the adaptive derivation no longer hashes the commitments"),
    ("probe_empty_statement_gate_removed",
     "    if not statement:\n"
     "        raise NonAdaptiveZetaError(\n",
     "    if False:\n"
     "        raise NonAdaptiveZetaError(\n",
     "the probe no longer refuses an empty statement, so the adaptive branch reports on it"),
    ("attempts_counts_distinct_variants",
     "        attempts=len(variants),",
     "        attempts=len(seen_variants),",
     "attempts reports distinct variants rather than every variant tried"),
    ("distinct_zetas_counts_variants",
     "        distinct_zetas=len(seen),",
     "        distinct_zetas=len(seen_variants),",
     "distinct_zetas reports the distinct variant count rather than the zeta count"),
    ("distinct_variants_counts_attempts",
     "        distinct_variants=len(seen_variants),",
     "        distinct_variants=len(variants),",
     "identical copies of one variant are counted as distinct"),
    ("report_adaptive_always_false",
     "        adaptive=bool(adaptive),",
     "        adaptive=False,",
     "the report forgets that the derivation was adaptive"),
    ("saving_default_queries_2_32",
     "def round_reduction_saving(queries: int = 2 ** 64) -> dict:",
     "def round_reduction_saving(queries: int = 2 ** 32) -> dict:",
     "the default query budget is 2^32 instead of 2^64"),
    ("before_challenges_publishes_moves",
     '"challenges": two_round.challenges,',
     '"challenges": two_round.moves,',
     "the before line publishes the move count as the challenge count"),
    ("before_leaves_publishes_challenges",
     '"leaves": two_round.extraction_leaves,',
     '"leaves": two_round.challenges,',
     "the before line publishes the challenge count as the leaf count"),
    ("before_total_ignores_queries",
     '"total_loss_bits": round(two_round.total_loss_bits(queries), 1),',
     '"total_loss_bits": round(two_round.total_loss_bits(2 ** 64), 1),',
     "the before total is always computed at 2^64 queries"),
    ("after_leaves_from_two_round",
     '"leaves": one_round.extraction_leaves,',
     '"leaves": two_round.extraction_leaves,',
     "the after line publishes the six-leaf tree"),
    ("after_total_forking_only",
     '"total_loss_bits": round(one_round.total_loss_bits(queries), 1),',
     '"total_loss_bits": round(one_round.forking_loss_bits(queries), 1),',
     "the after total omits the QROM loss"),
    ("saving_subtracts_qrom_only",
     "            - one_round.total_loss_bits(queries), 1",
     "            - one_round.qrom_loss_bits(queries), 1",
     "the saving subtracts only the one-round QROM loss"),
    ("residual_value_ignores_queries",
     '    saving = round_reduction_saving(queries)["saving_bits"]',
     '    saving = round_reduction_saving()["saving_bits"]',
     "the residual question states the 2^64 saving whatever the query budget"),
    ("residual_status_resolved",
     '"status": "OPEN -- soundness argument required",',
     '"status": "RESOLVED -- soundness argument given",',
     "the residual question is published as resolved"),
    ("single_variant_refused",
     "    if not variants:",
     "    if len(variants) < 2:",
     "a probe over a single commitment variant is refused instead of producing a report"),
    ("adaptive_rows_first_only",
     "            rows = tuple(tuple(row) for row in variant)",
     "            rows = tuple(tuple(row) for row in variant[:1])",
     "the adaptive derivation hashes only the first commitment row of each variant"),
    ("variant_identity_first_element_only",
     "            repr(tuple(tuple(row) for row in variant))",
     "            repr(tuple(tuple(row[:1]) for row in variant))",
     "variants are told apart by the first commitment of each row only"),
    ("variant_identity_first_row_only",
     "            repr(tuple(tuple(row) for row in variant))",
     "            repr(tuple(tuple(row) for row in variant[:1]))",
     "variants are told apart by their first row only"),
    ("residual_question_drops_cancellation",
     '"cancellation attack that randomised aggregation was meant to "',
     '"attack that randomised aggregation was meant to "',
     "the open question no longer names the cancellation attack"),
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
