"""Mutation campaign for `pqct/protocol1_sampled.py` (the sampled abort-and-retry Protocol 1 wrapper).

The module derives a deterministic stream per attempt, samples Protocol 1
masks, runs the two-stage rejection decisions and the equation prover,
retries within a budget, and verifies each accepted transcript
independently. This campaign asks whether a wrong stream, rejection,
retry or verification step is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_sampled.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_sampled.py --json   # machine report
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

TARGET = "pqct/protocol1_sampled.py"

FALLBACK_SLICE_PROTOCOL1_SAMPLED = (
    "tests/test_protocol1_sampled.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_SAMPLED


MUTANTS = (
    ("attempt_source_accepts_empty_seed",
     "    if not seed or not label or attempt < 0:",
     "    if not label or attempt < 0:",
     "an attempt source is built from an empty seed instead of being refused"),
    ("attempt_source_accepts_empty_label",
     "    if not seed or not label or attempt < 0:",
     "    if not seed or attempt < 0:",
     "an attempt source is built from an empty stream label instead of being refused"),
    ("attempt_source_refuses_attempt_zero",
     "    if not seed or not label or attempt < 0:",
     "    if not seed or not label or attempt <= 0:",
     "attempt number zero, a valid nonnegative index, is refused"),
    ("attempt_source_negative_attempt_not_named",
     "    if not seed or not label or attempt < 0:",
     "    if not seed or not label or attempt < -1:",
     "attempt -1 is not refused by the gate and fails later with an unrelated OverflowError"),
    ("attempt_source_domain_tag_changed",
     '        b"PQCT-PROTOCOL1-SAMPLED-V1"',
     '        b"PQCT-PROTOCOL1-SAMPLED-V2"',
     "the attempt stream is derived under a different domain tag"),
    ("attempt_source_seed_length_eight_bytes",
     '        + len(seed).to_bytes(4, "big")',
     '        + len(seed).to_bytes(8, "big")',
     "the seed length prefix is eight bytes wide instead of four"),
    ("attempt_source_seed_replaced_by_label",
     "        + seed\n",
     "        + label\n",
     "the seed bytes are replaced by the label, so every seed of one length gives the same stream"),
    ("attempt_source_attempt_little_endian",
     '        + attempt.to_bytes(8, "big")',
     '        + attempt.to_bytes(8, "little")',
     "the attempt counter is encoded little-endian"),
    ("bit_scalars_accept_two",
     "            if coefficients[0] not in (0, 1) or",
     "            if coefficients[0] not in (0, 1, 2) or",
     "a constant bit polynomial equal to 2 is accepted as a bit"),
    ("bit_scalars_ignore_x_coefficient",
     "any(value != 0 for value in coefficients[1:]):",
     "any(value != 0 for value in coefficients[2:]):",
     "a bit polynomial with a nonzero x coefficient is accepted as constant"),
    ("bit_scalars_both_conditions_needed",
     "            if coefficients[0] not in (0, 1) or any(",
     "            if coefficients[0] not in (0, 1) and any(",
     "a bit polynomial is refused only when its constant term and a higher term are both wrong"),
    ("bit_scalars_record_complement",
     "            values.append(coefficients[0])",
     "            values.append(1 - coefficients[0])",
     "each bit is recorded as its complement for the rejection step"),
    ("bit_scalars_rows_reversed",
     "        result.append(tuple(values))",
     "        result.append(tuple(reversed(values)))",
     "the bits of each row are recorded in reverse order"),
    ("opening_width_short_rows_pass",
     "        if len(row) != randomness_width:",
     "        if len(row) > randomness_width:",
     "an opening row shorter than the HMC randomness width is not refused"),
    ("opening_scalars_reversed",
     "        result.append(coefficient_vector(row))",
     "        result.append(coefficient_vector(row)[::-1])",
     "the opening coefficients are flattened in reverse order"),
    ("prove_accepts_empty_statement",
     "    if not seed or not statement:",
     "    if not seed:",
     "an empty statement is not refused by the wrapper"),
    ("prove_accepts_empty_seed",
     "    if not seed or not statement:",
     "    if not statement:",
     "an empty seed is not refused by the wrapper"),
    ("max_attempts_zero_allowed",
     "    if max_attempts <= 0:",
     "    if max_attempts < 0:",
     "a zero attempt budget is not refused as non-positive"),
    ("max_attempts_one_refused",
     "    if max_attempts <= 0:",
     "    if max_attempts <= 1:",
     "a budget of exactly one attempt is refused"),
    ("default_budget_127",
     "    max_attempts: int = 128,",
     "    max_attempts: int = 127,",
     "the default attempt budget is 127 instead of 128"),
    ("empty_bit_row_allowed",
     "    if not bits_tuple or not bits_tuple[0]:",
     "    if not bits_tuple:",
     "a witness whose first row is empty is not refused as empty"),
    ("commitment_count_unchecked",
     "    if len(commitments_tuple) != len(bits_tuple) or len(openings_tuple)",
     "    if len(openings_tuple)",
     "a commitment list of the wrong length is not refused by the wrapper"),
    ("opening_count_unchecked",
     "or len(openings_tuple) != len(bits_tuple):",
     "or len(openings_tuple) < 0:",
     "an opening list of the wrong length is not refused by the wrapper"),
    ("bit_widths_short_rows_pass",
     "    if any(len(row) != width for row in bits_tuple):",
     "    if any(len(row) > width for row in bits_tuple):",
     "a later bit row shorter than the first is not refused"),
    ("attempts_start_at_zero",
     "    for attempt in range(1, max_attempts + 1):",
     "    for attempt in range(0, max_attempts + 1):",
     "an extra attempt 0 is tried first, so each attempt number moves to a different stream and the budget grows by one"),
    ("last_attempt_skipped",
     "    for attempt in range(1, max_attempts + 1):",
     "    for attempt in range(1, max_attempts):",
     "the final attempt of the budget is never tried"),
    ("mask_stream_label_changed",
     '            _attempt_source(seed, b"masks", attempt),',
     '            _attempt_source(seed, b"mask", attempt),',
     "masks are drawn from a stream with a different label"),
    ("mask_and_rejection_share_stream",
     '            _attempt_source(seed, b"rejection", attempt),',
     '            _attempt_source(seed, b"masks", attempt),',
     "the rejection coins are drawn from the same stream as the masks"),
    ("mask_count_and_width_swapped",
     "            len(bits_tuple),\n"
     "            width,\n",
     "            width,\n"
     "            len(bits_tuple),\n",
     "masks are sampled with the vector count and bit width exchanged"),
    ("p_and_w_swapped",
     "            p,\n"
     "            w,\n",
     "            w,\n"
     "            p,\n",
     "the mask distribution is computed with p and w exchanged"),
    ("r_e_and_r_f_swapped",
     "                masks.r_e,\n"
     "                masks.r_f,\n",
     "                masks.r_f,\n"
     "                masks.r_e,\n",
     "the prover commits r_f as r_e and r_e as r_f"),
    ("norm_failure_stops_search",
     "        except RingProtocol1Error:\n"
     "            continue",
     "        except RingProtocol1Error:\n"
     "            break",
     "an attempt whose responses exceed a norm bound ends the search instead of retrying"),
    ("x_derived_with_e_and_f_swapped",
     "            (proof.commitment_e, proof.commitment_f, proof.commitment_g),",
     "            (proof.commitment_f, proof.commitment_e, proof.commitment_g),",
     "the challenge x is hashed over commitments E and F in the wrong order"),
    ("rejection_uses_zeta",
     "            centered_coefficients(x),",
     "            centered_coefficients(zeta),",
     "the rejection shifts are computed with zeta instead of the challenge x"),
    ("rejection_ignored",
     "        if not rejection.accepted:",
     "        if False:",
     "a transcript is returned even when rejection sampling rejects it"),
    ("only_first_stage_checked",
     "        if not rejection.accepted:",
     "        if not rejection.first[0]:",
     "a transcript is returned when only the first rejection stage accepts it"),
    ("verifier_verdict_inverted",
     "        if not verify_protocol1_ring(",
     "        if verify_protocol1_ring(",
     "an honest transcript is refused and a failing one returned"),
    ("verifier_failure_retried",
     '            raise SampledProtocol1Error("accepted transcript failed independent verification")',
     "            continue",
     "a transcript the verifier refuses is silently retried instead of reported"),
    ("result_zeta_and_x_swapped",
     "        return SampledProtocol1Result(proof, masks, rejection, zeta, x, attempt)",
     "        return SampledProtocol1Result(proof, masks, rejection, x, zeta, attempt)",
     "the result publishes x as zeta and zeta as x"),
    ("result_attempts_is_budget",
     "        return SampledProtocol1Result(proof, masks, rejection, zeta, x, attempt)",
     "        return SampledProtocol1Result(proof, masks, rejection, zeta, x, max_attempts)",
     "the result reports the attempt budget instead of the accepted attempt number"),
    ("verifier_skipped",
     "        if not verify_protocol1_ring(",
     "        if False and not verify_protocol1_ring(",
     "the independent verifier is never consulted, so a transcript it would refuse is returned"),
    ("rejection_stream_next_attempt",
     '            _attempt_source(seed, b"rejection", attempt),',
     '            _attempt_source(seed, b"rejection", attempt + 1),',
     "the rejection coins of each attempt come from the stream numbered for the next attempt"),
    ("zeta_derived_over_seed",
     "        statement, base_key, key_e, key_f, key_g, commitments_tuple, params,",
     "        seed, base_key, key_e, key_f, key_g, commitments_tuple, params,",
     "zeta is hashed over the sampling seed instead of the statement, so the prover uses a zeta the verifier does not derive"),
    ("rejection_uses_uncentered_x",
     "            centered_coefficients(x),",
     "            x.coeffs,",
     "the rejection shifts use the coefficients of x in [0, q) instead of their centered values"),
    ("opening_scalars_uncentered",
     "        result.append(coefficient_vector(row))",
     "        result.append(tuple(c for e in row for c in e.coeffs))",
     "opening coefficients are flattened in [0, q) instead of as centered values"),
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
