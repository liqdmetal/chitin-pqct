"""Mutation campaign for `pqct/three_transcript_extraction.py` (three-transcript binary-witness extraction).

The module divides differences of accepting Protocol 1 transcripts to expose a
relaxed witness bit and its consistency across a grid of positions, and refuses
forgeries and malformed inputs. This campaign asks whether a wrong division,
relaxed-bit rule, column check or gate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_three_transcript_extraction.py          # human report, exit 0 = measurable
    python tools/mutate_three_transcript_extraction.py --json   # machine report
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

TARGET = "pqct/three_transcript_extraction.py"

FALLBACK_SLICE_THREE_TRANSCRIPT_EXTRACTION = (
    "tests/test_three_transcript_extraction.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_THREE_TRANSCRIPT_EXTRACTION


MUTANTS = (
    ("bit_coeffs_read_the_mask",
     "        return centered_coefficients(self.relaxed_bit)",
     "        return centered_coefficients(self.relaxed_mask)",
     "relaxed_bit_coeffs reports the mask's coefficients instead of the bit's"),
    ("mask_coeffs_not_centered",
     "        return centered_coefficients(self.relaxed_mask)",
     "        return self.relaxed_mask.coeffs",
     "relaxed_mask_coeffs reports raw residues in [0, q) instead of centered ones"),
    ("accepted_ignores_cross_consistency",
     "            self.cross_consistent\n            and all(self.binary_ok)",
     "            True\n            and all(self.binary_ok)",
     "an extraction is accepted even when the three-point line test failed"),
    ("accepted_needs_only_one_binary_pass",
     "and all(self.binary_ok)",
     "and any(self.binary_ok)",
     "an extraction is accepted when only one of its three relaxed bits is a bit"),
    ("accepted_ignores_pairwise_agreement",
     "and self.pairwise_bits_agree",
     "and True",
     "an extraction is accepted even when the pairwise bits disagree"),
    ("summary_row_reports_column",
     '"row": self.row,',
     '"row": self.column,',
     "the summary's row entry carries the column index"),
    ("summary_cross_reports_pairwise",
     '"cross_consistent": self.cross_consistent,',
     '"cross_consistent": self.pairwise_bits_agree,',
     "the summary's cross_consistent entry carries the pairwise-agreement flag"),
    ("summary_binary_ok_left_a_tuple",
     '"binary_ok": list(self.binary_ok),',
     '"binary_ok": self.binary_ok,',
     "the summary publishes binary_ok as a tuple, not a list"),
    ("summary_accepted_reports_cross",
     '"accepted": self.accepted,',
     '"accepted": self.cross_consistent,',
     "the summary's accepted entry is the line test alone"),
    ("witness_g_a_read_from_second_proof",
     "    g_a = proofs[first].responses_g[row][column]",
     "    g_a = proofs[second].responses_g[row][column]",
     "both responses of a pair are read from the second transcript, so the relaxed bit is always zero"),
    ("witness_g_b_transposed",
     "    g_b = proofs[second].responses_g[row][column]",
     "    g_b = proofs[second].responses_g[column][row]",
     "the second response of a pair is read at (column, row) instead of (row, column)"),
    ("witness_param_check_skips_responses",
     "    for element in (x_b, g_a, g_b):",
     "    for element in (x_b,):",
     "a response from another ring raises a bare ValueError instead of ThreeTranscriptError"),
    ("relaxation_reversed",
     "    relaxation = x_a.sub(x_b)",
     "    relaxation = x_b.sub(x_a)",
     "the reported relaxation is x_second - x_first, the opposite sign of the relaxed bit's scale"),
    ("relaxed_mask_sign_flipped",
     "    relaxed_mask = x_b.mul(g_a).sub(x_a.mul(g_b))",
     "    relaxed_mask = x_a.mul(g_b).sub(x_b.mul(g_a))",
     "the relaxed mask is +y*t instead of the documented -y*t"),
    ("relaxed_mask_not_crossed",
     "    relaxed_mask = x_b.mul(g_a).sub(x_a.mul(g_b))",
     "    relaxed_mask = x_a.mul(g_a).sub(x_b.mul(g_b))",
     "the mask combination multiplies each response by its own challenge, so b is not cancelled"),
    ("witness_pair_reversed",
     "pair=(first, second)",
     "pair=(second, first)",
     "the witness reports its transcript pair in reverse order"),
    ("witness_row_column_swapped",
     "row=row, column=column, pair=(first, second),",
     "row=column, column=row, pair=(first, second),",
     "the witness reports its row as the column and its column as the row"),
    ("cross_left_uses_x0",
     "    left = x1.sub(x2).mul(g0.sub(g1))",
     "    left = x0.sub(x2).mul(g0.sub(g1))",
     "the line test scales g0-g1 by x0-x2, so honest one-bit positions fail it"),
    ("cross_right_uses_g0",
     "    right = x0.sub(x1).mul(g1.sub(g2))",
     "    right = x0.sub(x1).mul(g0.sub(g2))",
     "the line test compares against g0-g2 instead of g1-g2"),
    ("cross_g2_read_from_proof1",
     "    g2 = proofs[2].responses_g[row][column]",
     "    g2 = proofs[1].responses_g[row][column]",
     "the line test reads the third response from the second transcript"),
    ("binary_zero_branch_rejects",
     "        return True\n    return B == witness.relaxation",
     "        return False\n    return B == witness.relaxation",
     "a relaxed bit of zero (an honest 0 bit) is refused"),
    ("binary_compares_to_mask",
     "    return B == witness.relaxation",
     "    return B == witness.relaxed_mask",
     "a nonzero relaxed bit is accepted when it equals the relaxed mask rather than y"),
    ("binary_accepts_minus_y",
     "    return B == witness.relaxation",
     "    return B == witness.relaxation or B.add(witness.relaxation) == RingElement.zero(B.params)",
     "a relaxed value of -y, the relaxation of the non-bit -1, is accepted as a bit"),
    ("binary_identity_restored",
     "    return B == witness.relaxation",
     "    return B.mul(witness.relaxation.sub(B)) == RingElement.zero(B.params)",
     "the check decides by the identity B*(y-B) == 0 and accepts idempotent non-bits"),
    ("binary_zero_test_on_relaxation",
     "    if B == RingElement.zero(B.params):",
     "    if witness.relaxation == RingElement.zero(B.params):",
     "the zero branch tests the relaxation instead of the relaxed bit, so an honest 0 bit is refused"),
    ("pairwise_only_adjacent_pairs",
     "        for second in items[index + 1:]:",
     "        for second in items[index + 1:index + 2]:",
     "the first and third witnesses are never compared"),
    ("pairwise_left_not_crossed",
     "            left = second.relaxation.mul(first.relaxed_bit)",
     "            left = first.relaxation.mul(first.relaxed_bit)",
     "the agreement test scales the first bit by its own relaxation, refusing agreeing bits of different scale"),
    ("pairwise_mismatch_ignored",
     "                return False",
     "                return True",
     "a disagreeing pair ends the loop with agreement reported"),
    ("count_gate_ignores_proofs",
     "    if len(challenge_tuple) != 3 or len(proof_tuple) != 3:",
     "    if len(challenge_tuple) != 3:",
     "three challenges with a wrong number of proofs pass the count gate"),
    ("challenge_param_gate_removed",
     "    if any(c.params != params for c in challenge_tuple):",
     "    if False:",
     "challenges from different rings are not refused as a challenge mismatch"),
    ("distinct_gate_by_identity",
     "    encoded = {c.encode() for c in challenge_tuple}",
     "    encoded = {id(c) for c in challenge_tuple}",
     "equal challenges built as separate objects count as distinct and are accepted"),
    ("grid_gate_ignores_column",
     "        if row >= len(proof.responses_g) or column >= len(proof.responses_g[row]):",
     "        if row >= len(proof.responses_g):",
     "a column outside the grid is not refused with the grid message"),
    ("grid_gate_checks_first_proof_only",
     "    for proof in proof_tuple:",
     "    for proof in proof_tuple[:1]:",
     "a later transcript with a smaller grid is not refused with the grid message"),
    ("witness_pairs_repeat_0_2",
     "for a, b in ((0, 1), (0, 2), (1, 2))",
     "for a, b in ((0, 1), (0, 2), (0, 2))",
     "the third witness re-extracts pair (0, 2) and pair (1, 2) is never examined"),
    ("witness_call_row_column_swapped",
     "extract_relaxed_witness(challenge_tuple, proof_tuple, row, column, a, b)",
     "extract_relaxed_witness(challenge_tuple, proof_tuple, column, row, a, b)",
     "the witnesses are extracted at (column, row) instead of (row, column)"),
    ("extraction_row_column_swapped",
     "        row=row,\n        column=column,\n        witnesses=witnesses,",
     "        row=column,\n        column=row,\n        witnesses=witnesses,",
     "the extraction reports its row as the column and its column as the row"),
    ("pairwise_field_constant_true",
     "pairwise_bits_agree=check_pairwise_bits_agree(witnesses),",
     "pairwise_bits_agree=True,",
     "the extraction always reports that the pairwise bits agree"),
    ("empty_gate_removed",
     "    if not proof_tuple:",
     "    if False:",
     "an empty transcript list raises IndexError instead of ThreeTranscriptError"),
    ("width_read_from_first_row",
     "        width = len(proof_tuple[0].responses_g[row])",
     "        width = len(proof_tuple[0].responses_g[0])",
     "every row is walked with the first row's width, so a ragged grid is mis-enumerated"),
    ("columns_skip_the_first",
     "        for column in range(width):",
     "        for column in range(1, width):",
     "column 0 of every row is never extracted"),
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
