"""Mutation campaign for `pqct/two_transcript_extraction.py` (two-transcript extraction).

The module takes two accepting transcripts that share a first message and
differ in the challenge, extracts the relaxed witness and its relaxed bit,
and records what two transcripts cannot recover. This campaign asks whether
a wrong gate, index, subtraction or published field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_two_transcript_extraction.py          # human report, exit 0 = measurable
    python tools/mutate_two_transcript_extraction.py --json   # machine report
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

TARGET = "pqct/two_transcript_extraction.py"

FALLBACK_SLICE_TWO_TRANSCRIPT_EXTRACTION = (
    "tests/test_two_transcript_extraction.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_TWO_TRANSCRIPT_EXTRACTION


MUTANTS = (
    ("extraction_not_frozen",
     "@dataclass(frozen=True)\n"
     "class TwoTranscriptExtraction:",
     "@dataclass(frozen=False)\n"
     "class TwoTranscriptExtraction:",
     "the extraction record can be modified after it is built"),
    ("bit_coeffs_read_the_mask",
     "        return centered_coefficients(self.relaxed_bit)",
     "        return centered_coefficients(self.relaxed_mask)",
     "relaxed_bit_coeffs reports the coefficients of the relaxed mask"),
    ("mask_coeffs_read_the_bit",
     "        return centered_coefficients(self.relaxed_mask)",
     "        return centered_coefficients(self.relaxed_bit)",
     "relaxed_mask_coeffs reports the coefficients of the relaxed bit"),
    ("affine_check_claimed_available",
     "        return False\n"
     "\n"
     "    def summary",
     "        return True\n"
     "\n"
     "    def summary",
     "the extraction claims an affineness check is available at t=2"),
    ("summary_row_is_column",
     '            "row": self.row,',
     '            "row": self.column,',
     "the summary publishes the column as the row"),
    ("summary_column_is_row",
     '            "column": self.column,',
     '            "column": self.row,',
     "the summary publishes the row as the column"),
    ("summary_binary_ok_negated",
     '            "binary_ok": self.binary_ok,',
     '            "binary_ok": not self.binary_ok,',
     "the summary publishes the opposite of the binary verdict"),
    ("summary_affine_line_hardcoded_true",
     '            "affine_check_available": self.affine_check_available,',
     '            "affine_check_available": True,',
     "the summary says an affineness check is available"),
    ("summary_limitation_says_second_transcript",
     '"without a third transcript"',
     '"without a second transcript"',
     "the published limitation names the wrong transcript count"),
    ("count_gate_and_not_or",
     "    if len(challenge_tuple) != 2 or len(proof_tuple) != 2:",
     "    if len(challenge_tuple) != 2 and len(proof_tuple) != 2:",
     "the count gate fires only when both counts are wrong, so a wrong count of just one of them gets past it"),
    ("count_gate_proofs_at_least_two",
     "    if len(challenge_tuple) != 2 or len(proof_tuple) != 2:",
     "    if len(challenge_tuple) != 2 or len(proof_tuple) < 2:",
     "three proofs with two challenges are accepted and the third is ignored"),
    ("count_gate_challenges_at_least_two",
     "    if len(challenge_tuple) != 2 or len(proof_tuple) != 2:",
     "    if len(challenge_tuple) < 2 or len(proof_tuple) != 2:",
     "three challenges with two proofs are accepted and the third is ignored"),
    ("count_gate_message_says_three",
     '        raise ThreeTranscriptError("exactly two transcripts are required")',
     '        raise ThreeTranscriptError("exactly three transcripts are required")',
     "the count refusal names the wrong number of transcripts"),
    ("param_gate_all_not_any",
     "    if any(c.params != params for c in challenge_tuple):",
     "    if all(c.params != params for c in challenge_tuple):",
     "a challenge on other ring parameters is not refused by the parameter gate"),
    ("param_gate_inverted",
     "    if any(c.params != params for c in challenge_tuple):",
     "    if any(c.params == params for c in challenge_tuple):",
     "every well-formed input is refused as a parameter mismatch"),
    ("distinct_gate_inverted",
     "    if challenge_tuple[0].encode() == challenge_tuple[1].encode():",
     "    if challenge_tuple[0].encode() != challenge_tuple[1].encode():",
     "distinct challenges are refused and a repeated challenge is accepted"),
    ("distinct_gate_removed",
     "    if challenge_tuple[0].encode() == challenge_tuple[1].encode():",
     "    if False:",
     "a repeated challenge is accepted and extracts with y = 0"),
    ("distinct_gate_message_changed",
     '            "challenges must be distinct: y = 0 makes extraction vacuous"',
     '            "challenges must differ"',
     "the distinctness refusal no longer explains that y = 0 is vacuous"),
    ("row_gate_off_by_one",
     "        if row >= len(proof.responses_g) or column",
     "        if row > len(proof.responses_g) or column",
     "a row one past the grid escapes the gate and fails with an IndexError"),
    ("column_gate_off_by_one",
     "or column >= len(proof.responses_g[row]):",
     "or column > len(proof.responses_g[row]):",
     "a column one past the grid escapes the gate and fails with an IndexError"),
    ("grid_gate_and_not_or",
     "        if row >= len(proof.responses_g) or column >= len(proof.responses_g[row]):",
     "        if row >= len(proof.responses_g) and column >= len(proof.responses_g[row]):",
     "an out-of-range column on a valid row escapes the grid gate"),
    ("grid_gate_checks_first_proof_only",
     "    for proof in proof_tuple:",
     "    for proof in proof_tuple[:1]:",
     "a second proof with a smaller grid escapes the grid gate"),
    ("extraction_pair_reversed",
     "        challenge_tuple, proof_tuple, row, column, 0, 1",
     "        challenge_tuple, proof_tuple, row, column, 1, 0",
     "extraction uses the pair (1, 0), negating relaxation, bit and mask"),
    ("extraction_row_column_swapped",
     "        challenge_tuple, proof_tuple, row, column, 0, 1",
     "        challenge_tuple, proof_tuple, column, row, 0, 1",
     "the witness is extracted at the transposed grid position"),
    ("record_row_is_column",
     "        row=row,\n"
     "        column=column,\n"
     "        relaxation",
     "        row=column,\n"
     "        column=column,\n"
     "        relaxation",
     "the extraction record stores the column as its row"),
    ("record_column_is_row",
     "        row=row,\n"
     "        column=column,\n"
     "        relaxation",
     "        row=row,\n"
     "        column=row,\n"
     "        relaxation",
     "the extraction record stores the row as its column"),
    ("record_relaxation_is_bit",
     "        relaxation=witness.relaxation,",
     "        relaxation=witness.relaxed_bit,",
     "the recorded relaxation is the relaxed bit instead of x0 - x1"),
    ("record_bit_is_mask",
     "        relaxed_bit=witness.relaxed_bit,",
     "        relaxed_bit=witness.relaxed_mask,",
     "the recorded relaxed bit is the relaxed mask"),
    ("record_mask_is_relaxation",
     "        relaxed_mask=witness.relaxed_mask,",
     "        relaxed_mask=witness.relaxation,",
     "the recorded relaxed mask is the relaxation"),
    ("binary_ok_negated",
     "        binary_ok=check_relaxed_binary(witness),",
     "        binary_ok=not check_relaxed_binary(witness),",
     "honest bits are reported non-binary and non-bits binary"),
    ("verify_extracts_transposed_position",
     "    extraction = extract_from_two_transcripts(challenges, proofs, row, column)",
     "    extraction = extract_from_two_transcripts(challenges, proofs, column, row)",
     "the consistency identity compares one position's responses with another position's witness"),
    ("verify_g1_reads_first_proof",
     "    g1 = proofs[1].responses_g[row][column]",
     "    g1 = proofs[0].responses_g[row][column]",
     "the second response is read from the first transcript, so the second equation fails wherever y*(g0 - g1) is nonzero"),
    ("verify_mask_sign_dropped",
     "    y_times_t = RingElement.zero(y.params).sub(extraction.relaxed_mask)",
     "    y_times_t = extraction.relaxed_mask",
     "the identity uses -y*t where y*t belongs, so honest input fails wherever y*t is nonzero"),
    ("verify_right0_uses_x1",
     "    right0 = x0.mul(extraction.relaxed_bit).add(y_times_t)",
     "    right0 = x1.mul(extraction.relaxed_bit).add(y_times_t)",
     "the first equation uses the second challenge, so honest input fails wherever y*y*b is nonzero"),
    ("verify_right1_uses_x0",
     "    right1 = x1.mul(extraction.relaxed_bit).add(y_times_t)",
     "    right1 = x0.mul(extraction.relaxed_bit).add(y_times_t)",
     "the second equation uses the first challenge, so honest input fails wherever y*y*b is nonzero"),
    ("source_t2_loss_moved",
     '"forking_loss_bits_at_2_64": {"t=2": 64.0, "t=3": 128.0},',
     '"forking_loss_bits_at_2_64": {"t=2": 32.0, "t=3": 128.0},',
     "the published t=2 forking loss is 32 bits instead of 64"),
    ("source_t3_loss_moved",
     '"forking_loss_bits_at_2_64": {"t=2": 64.0, "t=3": 128.0},',
     '"forking_loss_bits_at_2_64": {"t=2": 64.0, "t=3": 192.0},',
     "the published t=3 forking loss is 192 bits instead of 128"),
    ("source_status_resolved",
     '        "status": "UNRESOLVED -- needs a lattice/ZK cryptographer",',
     '        "status": "RESOLVED -- needs a lattice/ZK cryptographer",',
     "the open question is published as resolved"),
    ("all_drops_binary_relation_source",
     '    "binary_relation_source",\n'
     '    "extract_from',
     '    "extract_from_two_transcripts",\n'
     '    "extract_from',
     "__all__ no longer exports binary_relation_source"),
    ("column_gate_reads_first_row",
     "or column >= len(proof.responses_g[row]):",
     "or column >= len(proof.responses_g[0]):",
     "the column bound is taken from row 0, so on a ragged grid the wrong row length decides"),
    ("grid_gate_skips_first_proof",
     "    for proof in proof_tuple:",
     "    for proof in proof_tuple[1:]:",
     "a first proof with a smaller grid escapes the grid gate"),
    ("param_gate_checks_first_challenge_only",
     "    if any(c.params != params for c in challenge_tuple):",
     "    if any(c.params != params for c in challenge_tuple[:1]):",
     "the parameter gate compares the first challenge only with itself, so a second challenge on other parameters gets past it and is refused later as a ring parameter mismatch"),
    ("extraction_reads_raw_arguments",
     "        challenge_tuple, proof_tuple, row, column, 0, 1",
     "        challenges, proofs, row, column, 0, 1",
     "the witness is extracted from the raw arguments, which an iterator has already exhausted"),
    ("binary_ok_always_true",
     "        binary_ok=check_relaxed_binary(witness),",
     "        binary_ok=True,",
     "every extraction is reported to open a bit"),
    ("record_fields_row_column_swapped",
     "    row: int\n"
     "    column: int\n"
     "    relaxation",
     "    column: int\n"
     "    row: int\n"
     "    relaxation",
     "the record declares column before row, so positional construction swaps them"),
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
