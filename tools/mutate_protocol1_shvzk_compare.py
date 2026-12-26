"""Mutation campaign for `pqct/protocol1_shvzk_compare.py` (the fixed-challenge honest/simulator comparison).

The module runs the honest prover and the simulator at one fixed challenge
over a finite sample, counts acceptances and rejections, and reports
total-variation distances and binned collision statistics over responses
and transcripts. This campaign asks whether a wrong sample, count,
distance or statistic is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_shvzk_compare.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_shvzk_compare.py --json   # machine report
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

TARGET = "pqct/protocol1_shvzk_compare.py"

FALLBACK_SLICE_PROTOCOL1_SHVZK_COMPARE = (
    "tests/test_protocol1_shvzk_compare.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_SHVZK_COMPARE


MUTANTS = (
    ("weighted_power_starts_at_zeta",
     "    power = RingElement.from_coeffs((1,) + (0,) * (zeta.params.n - 1), zeta.params)",
     "    power = zeta",
     "the zeta weighting starts at zeta instead of 1, so row i is weighted by zeta^(i+1)"),
    ("weighted_power_never_advances",
     "        power = power.mul(zeta)",
     "        power = power",
     "every row is weighted by 1, so the aggregate is a plain sum instead of a zeta-weighted one"),
    ("frame_length_prefix_four_bytes",
     '        output.extend(len(part).to_bytes(8, "big"))',
     '        output.extend(len(part).to_bytes(4, "big"))',
     "each part's length prefix is four bytes instead of eight"),
    ("rows_flattened_without_inner_frames",
     "    return _frame(*(_encode_vector(row) for row in values))",
     "    return _frame(*(value.encode() for row in values for value in row))",
     "a matrix is encoded as one flat list of elements, losing its row boundaries"),
    ("response_tuple_repeats_zg_for_zb",
     "        _encode_vector(proof.response_zg),\n"
     "        _encode_vector(proof.response_zb),",
     "        _encode_vector(proof.response_zg),\n"
     "        _encode_vector(proof.response_zg),",
     "the response encoding carries z_g twice and never z_b"),
    ("transcript_empty_statement_admitted",
     "    if not statement:\n"
     '        raise SHVZKComparisonError("statement cannot be empty")',
     "    if False:\n"
     '        raise SHVZKComparisonError("statement cannot be empty")',
     "an empty statement is encoded instead of refused"),
    ("transcript_key_g_replaced_by_key_f",
     "        base_key.encode(), key_e.encode(), key_f.encode(), key_g.encode(),",
     "        base_key.encode(), key_e.encode(), key_f.encode(), key_f.encode(),",
     "the transcript encodes key F twice and never key G"),
    ("source_negative_attempt_admitted",
     "    if not seed or not label or index < 0 or attempt < 0:",
     "    if not seed or not label or index < 0:",
     "a negative attempt number reaches the integer encoder instead of the module's refusal"),
    ("histogram_not_sorted",
     "    return tuple(sorted(counter.items()))",
     "    return tuple(counter.items())",
     "published histograms follow insertion order instead of sorted byte order"),
    ("tv_zero_samples_admitted",
     "    if sample_count <= 0:\n"
     '        raise SHVZKComparisonError("sample count must be positive")',
     "    if sample_count < 0:\n"
     '        raise SHVZKComparisonError("sample count must be positive")',
     "a zero sample count reaches the division instead of the module's refusal"),
    ("tv_half_factor_dropped",
     "(Fraction(abs(left[key] - right[key]), 2 * sample_count) for key in keys)",
     "(Fraction(abs(left[key] - right[key]), sample_count) for key in keys)",
     "the total-variation distance is twice the L1 half-distance"),
    ("tv_cap_removed",
     "    return _exact_decimal(min(Fraction(1), sum(\n"
     "        (Fraction(abs(left[key] - right[key]), 2 * sample_count)",
     "    return _exact_decimal(min(Fraction(9), sum(\n"
     "        (Fraction(abs(left[key] - right[key]), 2 * sample_count)",
     "a distance above 1 is reported instead of capped at 1"),
    ("dataclass_rejection_default_one",
     "    honest_rejection_rate: Decimal = Decimal(0)",
     "    honest_rejection_rate: Decimal = Decimal(1)",
     "a comparison built without a rejection rate reports total honest rejection"),
    ("binned_default_prefix_one",
     "    def binned_stats(self, prefix_bytes: int = 2)",
     "    def binned_stats(self, prefix_bytes: int = 1)",
     "binned statistics default to one-byte prefixes instead of two"),
    ("digest_default_one_byte",
     "    def digest_stats(self, digest_bytes: int = 2)",
     "    def digest_stats(self, digest_bytes: int = 1)",
     "digest statistics default to one-byte digests instead of two"),
    ("honest_rate_uses_simulator_accepts",
     "        return _exact_decimal(Fraction(self.honest_accepts, self.samples))",
     "        return _exact_decimal(Fraction(self.simulator_accepts, self.samples))",
     "the honest acceptance rate reports the simulator's accept count"),
    ("simulator_zg_drawn_from_t_profile",
     "    response_zg = sample_gaussian_ring_vector(\n"
     "        source, ring_params, randomness_width, masks.opening_profile,",
     "    response_zg = sample_gaussian_ring_vector(\n"
     "        source, ring_params, randomness_width, masks.t_profile,",
     "the simulator draws z_g from the g law D1 instead of the opening law D2"),
    ("simulator_zb_weighted_in_reverse",
     "        _weighted(response_zb_components, zeta),",
     "        _weighted(response_zb_components[::-1], zeta),",
     "the simulator weights its per-index z_b in reverse order, so z_b,0 carries zeta^(S-1)"),
    ("constant_bits_admit_two",
     "            if coefficients[0] not in (0, 1) or any(value != 0 for value in coefficients[1:]):",
     "            if coefficients[0] not in (0, 1, 2) or any(value != 0 for value in coefficients[1:]):",
     "a constant 2 is accepted as a bit"),
    ("rejection_for_masks_always_accepts",
     '    return plan.accepted, probability.ln() if probability > 0 else Decimal("-Infinity")',
     '    return True, probability.ln() if probability > 0 else Decimal("-Infinity")',
     "the helper reports acceptance even when the rejection plan refuses"),
    ("conditioned_zero_accepts_reports_zero",
     "    if left_accepts <= 0 or right_accepts <= 0:\n"
     "        return Decimal(1)",
     "    if left_accepts <= 0 or right_accepts <= 0:\n"
     "        return Decimal(0)",
     "a side with no accepted sample reports conditioned distance 0 instead of 1"),
    ("conditioned_reject_key_kept",
     "    keys = (set(left) | set(right)) - {_REJECT}",
     "    keys = (set(left) | set(right))",
     "the reject marker is counted in the conditioned distance"),
    ("g_position_negative_column_admitted",
     "    if len(g_position) != 2 or g_position[0] < 0 or g_position[1] < 0:",
     "    if len(g_position) != 2 or g_position[0] < 0:",
     "a negative g column is accepted and indexes from the end"),
    ("samples_zero_admitted",
     "    if not seed or not statement or samples <= 0:",
     "    if not seed or not statement or samples < 0:",
     "zero samples pass the input gate and fail later with another message"),
    ("key_g_params_unchecked",
     "    if any(key.params != base_key.params for key in (key_e, key_f, key_g)):",
     "    if any(key.params != base_key.params for key in (key_e, key_f)):",
     "a key G from another ring is not refused"),
    ("openings_count_unchecked",
     "    if not public or len(public) != len(normalized_bits) or len(public) != len(normalized_openings):",
     "    if not public or len(public) != len(normalized_bits):",
     "an opening matrix with the wrong row count is not refused"),
    ("g_position_row_bound_off_by_one",
     "    if g_position[0] >= len(normalized_bits) or g_position[1] >= width:",
     "    if g_position[0] > len(normalized_bits) or g_position[1] >= width:",
     "a g row equal to the row count passes the bounds gate"),
    ("g_position_default_moved",
     "    g_position: tuple[int, int] = (0, 0),",
     "    g_position: tuple[int, int] = (0, 1),",
     "the default g marginal is collected at (0, 1) instead of (0, 0)"),
    ("opening_profile_width_and_m_swapped",
     "    _, opening_profile, _, _ = distribution.profiles(p, w, width, base_key.randomness_width, base_key.params.n)",
     "    _, opening_profile, _, _ = distribution.profiles(p, w, base_key.randomness_width, width, base_key.params.n)",
     "the simulator's E randomness is drawn with bit width and randomness width exchanged"),
    ("honest_rejection_reuses_mask_source",
     '                    _source(seed, b"honest-rejection", index),',
     '                    _source(seed, b"honest-masks", index),',
     "the honest rejection coins are the same byte stream as the honest masks"),
    ("honest_rejection_decision_ignored",
     "                honest_ok = plan.accepted",
     "                honest_ok = True",
     "honest transcripts the rejection step refuses are counted as accepted"),
    ("honest_zb_sample_from_aggregate",
     "                    centered_coefficients(honest_per_index_zb[0][0])",
     "                    centered_coefficients(honest_proof.response_zb[0])",
     "honest z_b marginal samples come from the zeta aggregate instead of index 0"),
    ("honest_g_sample_column_is_row",
     "honest_g_coeffs.extend(centered_coefficients(honest_proof.responses_g[g_position[0]][g_position[1]]))",
     "honest_g_coeffs.extend(centered_coefficients(honest_proof.responses_g[g_position[0]][g_position[0]]))",
     "the honest g marginal reads column g_position[0] instead of g_position[1]"),
    ("simulator_e_randomness_reuses_response_source",
     '                    _source(seed, b"simulator-E-randomness", index),',
     '                    _source(seed, b"simulator-responses", index),',
     "the simulator's E randomness repeats the byte stream of its responses"),
    ("honest_reject_not_counted_in_transcripts",
     "            honest_response[_REJECT] += 1; honest_transcript[_REJECT] += 1",
     "            honest_response[_REJECT] += 1; honest_transcript[_REJECT] += 0",
     "an honest rejection adds 0 to the transcript reject bin, so the transcript histogram lists the reject marker with count 0"),
    ("transcript_tv_divides_by_honest_accepts",
     "transcript_tv=_tv(honest_transcript, simulator_transcript, samples)",
     "transcript_tv=_tv(honest_transcript, simulator_transcript, honest_accepts)",
     "the transcript distance divides by the honest accept count instead of the sample count"),
    ("conditioned_histogram_includes_rejects",
     "honest_conditioned_response_histogram=_histogram_key(honest_conditioned_response)",
     "honest_conditioned_response_histogram=_histogram_key(honest_response)",
     "the honest conditioned response histogram includes the reject marker"),
    ("mean_log_divides_by_samples",
     "honest_mean_log_acceptance=sum(honest_logs, Decimal(0)) / Decimal(len(honest_logs))",
     "honest_mean_log_acceptance=sum(honest_logs, Decimal(0)) / Decimal(samples)",
     "the mean log acceptance divides by all samples instead of accepted ones"),
    ("marginal_g_sides_swapped",
     "marginal_integer_stats(honest_g_coeffs, simulator_g_coeffs) if",
     "marginal_integer_stats(simulator_g_coeffs, honest_g_coeffs) if",
     "the g marginal statistics report the simulator as the left (honest) side"),
    ("honest_zb_samples_publish_zg",
     "        honest_zb_samples=tuple(honest_zb_coeffs),",
     "        honest_zb_samples=tuple(honest_zg_coeffs),",
     "the published honest z_b samples are the z_g samples"),
    ("honest_verifier_verdict_ignored",
     "            honest_ok = verify_protocol1_ring(",
     "            honest_ok = True or verify_protocol1_ring(",
     "an honest transcript the verifier refuses still goes on to the rejection step"),
    ("simulator_rows_and_width_swapped",
     "                base_key.params, len(normalized_bits), width,\n",
     "                base_key.params, width, len(normalized_bits),\n",
     "the simulator responses are drawn with the row count and the bit width exchanged"),
    ("honest_masks_rows_and_width_swapped",
     "base_key.params, len(normalized_bits), width, base_key.randomness_width, p, w, distribution)",
     "base_key.params, width, len(normalized_bits), base_key.randomness_width, p, w, distribution)",
     "the honest masks are drawn with the row count and the bit width exchanged"),
    ("marginal_zb_gate_either_side",
     "if honest_zb_coeffs and simulator_zb_coeffs else None",
     "if honest_zb_coeffs or simulator_zb_coeffs else None",
     "the z_b marginal is attempted when only one side has samples, so a run with no honest accept raises instead of reporting None"),
    ("g_column_bound_uses_rows",
     "    if g_position[0] >= len(normalized_bits) or g_position[1] >= width:",
     "    if g_position[0] >= len(normalized_bits) or g_position[1] >= len(normalized_bits):",
     "the g column is bounded by the row count instead of the bit width"),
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
