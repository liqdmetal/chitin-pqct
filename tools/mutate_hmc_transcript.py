"""Mutation campaign for `pqct/hmc_transcript.py` (the reduced transcript over the toy HMC commitment).

The module commits to columns satisfying sum 2^i col_i = 0 and to a mask,
derives a scalar challenge from a length-framed SHA-256 transcript, and
publishes the masked response tail and opening; the verifier rebuilds the
first coordinate, checks the exact integer relation (which refuses a
reconstruction that wraps q) and checks the commitment equation. This
campaign asks whether a wrong frame, gate, challenge or verifier check is
noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_hmc_transcript.py          # human report, exit 0 = measurable
    python tools/mutate_hmc_transcript.py --json   # machine report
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

TARGET = "pqct/hmc_transcript.py"

FALLBACK_SLICE_HMC_TRANSCRIPT = (
    "tests/test_hmc_transcript.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_HMC_TRANSCRIPT


MUTANTS = (
    ("frame_magic_changed",
     '    out = bytearray(b"PQCT-HMC-TRANSCRIPT-V1")',
     '    out = bytearray(b"PQCT-HMC-TRANSCRIPT-V2")',
     "the transcript frame starts with a different domain tag, so every challenge changes"),
    ("frame_length_prefix_little_endian",
     '        out.extend(len(part).to_bytes(4, "big"))',
     '        out.extend(len(part).to_bytes(4, "little"))',
     "each framed part's length prefix is written little-endian"),
    ("encode_vector_not_framed",
     "    return _frame(*(value.encode() for value in values))",
     '    return b"".join(value.encode() for value in values)',
     "a commitment vector is encoded as a bare concatenation without the frame tag or lengths"),
    ("zero_is_one",
     "    return RingElement.zero(params)",
     "    return RingElement.from_coeffs((1,) + (0,) * (params.n - 1), params)",
     "the zero helper returns the constant 1, so the reconstructed first coordinate is off by one"),
    ("add_vectors_dimension_gate_removed",
     "    if len(left) != len(right):\n"
     '        raise HMCTranscriptError("vector dimensions differ")',
     "    if False:\n"
     '        raise HMCTranscriptError("vector dimensions differ")',
     "vectors of different lengths are silently truncated to the shorter instead of refused"),
    ("scale_vector_off_by_one",
     "    return tuple(value.scalar_mul(scalar) for value in values)",
     "    return tuple(value.scalar_mul(scalar + 1) for value in values)",
     "vector scaling multiplies by one more than the scalar"),
    ("verify_boundary_check_removed",
     "        if not _relation_is_exactly_zero(response):\n"
     "            return False",
     "        if False:\n"
     "            return False",
     "a tail whose integer reconstruction wraps q reaches the commitment check and a forged mask passes it"),
    ("relation_checked_mod_q",
     "    return all(total == 0 for total in totals)",
     "    return all(total % params.q == 0 for total in totals)",
     "the exact relation is checked modulo q, so a reconstruction that wraps q is accepted"),
    ("empty_statement_admitted",
     "    if not statement:",
     "    if statement is None:",
     "an empty statement is accepted and hashed instead of refused"),
    ("relation_commitment_dimension_unchecked",
     "    if len(relation_commitment) != key.ring_rows or len(mask_commitment) != key.ring_rows:",
     "    if len(mask_commitment) != key.ring_rows:",
     "a relation commitment of the wrong length is hashed instead of refused"),
    ("mask_commitment_dimension_unchecked",
     "    if len(relation_commitment) != key.ring_rows or len(mask_commitment) != key.ring_rows:",
     "    if len(relation_commitment) != key.ring_rows:",
     "a mask commitment of the wrong length is hashed instead of refused"),
    ("challenge_omits_key",
     '        _frame(b"challenge", key.encode(), statement,',
     '        _frame(b"challenge", statement,',
     "the challenge hash no longer binds the commitment key"),
    ("challenge_omits_statement",
     '        _frame(b"challenge", key.encode(), statement,',
     '        _frame(b"challenge", key.encode(),',
     "the challenge hash no longer binds the statement"),
    ("challenge_commitments_swapped",
     "_encode_vector(relation_commitment), _encode_vector(mask_commitment))",
     "_encode_vector(mask_commitment), _encode_vector(relation_commitment))",
     "the challenge hash binds the mask commitment before the relation commitment"),
    ("challenge_bound_cap_32",
     "    toy_challenge_bound = min(key.params.q - 1, 31)",
     "    toy_challenge_bound = min(key.params.q - 1, 32)",
     "the challenge ranges over 1..32 instead of 1..31"),
    ("challenge_bound_small_q_uses_q",
     "    toy_challenge_bound = min(key.params.q - 1, 31)",
     "    toy_challenge_bound = min(key.params.q, 31)",
     "for a small modulus the challenge can reach q, which is zero in the ring"),
    ("challenge_can_be_zero",
     '    return 1 + (int.from_bytes(digest, "big") % toy_challenge_bound)',
     '    return 0 + (int.from_bytes(digest, "big") % toy_challenge_bound)',
     "the challenge ranges from 0 instead of 1, so it can be zero"),
    ("reconstruct_empty_tail_admitted",
     "    if not tail:\n"
     '        raise HMCTranscriptError("response tail cannot be empty")',
     "    if False:\n"
     '        raise HMCTranscriptError("response tail cannot be empty")',
     "an empty response tail fails with an IndexError instead of the transcript refusal"),
    ("reconstruct_index_from_zero",
     "    for index, value in enumerate(tail, start=1):\n"
     "        result = result.sub(",
     "    for index, value in enumerate(tail, start=0):\n"
     "        result = result.sub(",
     "the first coordinate is reconstructed with weights 1, 2, 4 instead of 2, 4, 8"),
    ("reconstruct_linear_weight",
     "        result = result.sub(value.scalar_mul(1 << index))",
     "        result = result.sub(value.scalar_mul(index + 1))",
     "the reconstruction weights grow linearly (2, 3, 4) instead of as powers of two"),
    ("reconstruct_adds",
     "        result = result.sub(value.scalar_mul(1 << index))",
     "        result = result.add(value.scalar_mul(1 << index))",
     "the first coordinate is rebuilt as +sum 2^i t_i instead of -sum 2^i t_i"),
    ("verify_tail_width_off_by_one",
     "        if len(proof.response_tail) != key.message_width - 1:",
     "        if len(proof.response_tail) != key.message_width:",
     "the verifier demands a tail as wide as the message and rejects honest proofs"),
    ("verify_first_placed_last",
     "        response = (first, *proof.response_tail)",
     "        response = (*proof.response_tail, first)",
     "the verifier puts the rebuilt first coordinate at the end of the response"),
    ("verify_reconstructs_from_short_tail",
     "        first = _reconstruct_first(proof.response_tail)",
     "        first = _reconstruct_first(proof.response_tail[1:])",
     "the verifier rebuilds the first coordinate without the tail's first entry"),
    ("prove_publishes_relation_commitment_as_mask",
     "    return HMCProof(tuple(mask_commitment), tuple(response[1:]), tuple(opening_response))",
     "    return HMCProof(tuple(relation_commitment), tuple(response[1:]), tuple(opening_response))",
     "the proof carries the relation commitment where the mask commitment belongs"),
    ("relation_empty_is_zero",
     "    if not values:\n"
     "        return False",
     "    if not values:\n"
     "        return True",
     "an empty vector is reported as satisfying the exact relation"),
    ("relation_unweighted",
     "            totals[component] += (1 << index) * coefficient",
     "            totals[component] += coefficient",
     "the relation sums the coordinates without powers of two"),
    ("relation_any_component",
     "    return all(total == 0 for total in totals)",
     "    return any(total == 0 for total in totals)",
     "the relation holds when any single component sums to zero"),
    ("prove_columns_width_unchecked",
     "    if len(columns) != key.message_width or len(mask) != key.message_width:",
     "    if len(mask) != key.message_width:",
     "columns of the wrong width pass the transcript's width gate"),
    ("prove_mask_width_unchecked",
     "    if len(columns) != key.message_width or len(mask) != key.message_width:",
     "    if len(columns) != key.message_width:",
     "a mask of the wrong width passes the transcript's width gate"),
    ("prove_relation_gate_removed",
     "    if not _relation_is_exactly_zero(columns):",
     "    if False:",
     "columns that do not satisfy the relation are not refused by their own gate"),
    ("prove_mask_committed_with_relation_opening",
     "    mask_commitment = key.commit(mask, mask_opening)",
     "    mask_commitment = key.commit(mask, relation_opening)",
     "the mask is committed under the relation opening instead of the mask opening"),
    ("prove_response_drops_mask",
     "    response = _add_vectors(_scale_vector(challenge, columns), mask)",
     "    response = _scale_vector(challenge, columns)",
     "the response is the scaled columns alone, unmasked"),
    ("prove_opening_unscaled",
     "    opening_response = _add_vectors(_scale_vector(challenge, relation_opening), mask_opening)",
     "    opening_response = _add_vectors(_scale_vector(1, relation_opening), mask_opening)",
     "the opening response does not scale the relation opening by the challenge"),
    ("prove_masked_gate_removed",
     "    if not _relation_is_exactly_zero(response):\n"
     '        raise HMCTranscriptError("masked response relation failed")',
     "    if False:\n"
     '        raise HMCTranscriptError("masked response relation failed")',
     "a mask that breaks the relation yields a published proof instead of a refusal"),
    ("prove_tail_drops_last",
     "    return HMCProof(tuple(mask_commitment), tuple(response[1:]), tuple(opening_response))",
     "    return HMCProof(tuple(mask_commitment), tuple(response[:-1]), tuple(opening_response))",
     "the published tail is the response without its last coordinate instead of without its first"),
    ("verify_opening_width_uses_message_width",
     "        if len(proof.opening_response) != key.randomness_width:",
     "        if len(proof.opening_response) != key.message_width:",
     "the verifier checks the opening against the message width and rejects honest proofs"),
    ("verify_expected_scale_off_by_one",
     "        expected = _add_vectors(_scale_vector(challenge, relation_commitment), proof.mask_commitment)",
     "        expected = _add_vectors(_scale_vector(challenge + 1, relation_commitment), proof.mask_commitment)",
     "the verifier scales the relation commitment by one more than the challenge"),
    ("verify_ignores_commitment_check",
     "        return actual == expected",
     "        return True",
     "a proof that satisfies the relation is accepted whatever it commits to"),
    ("verify_lets_value_error_escape",
     "    except (HMCError, HMCTranscriptError, EncodingError, TypeError, ValueError, OverflowError):",
     "    except (HMCError, HMCTranscriptError, EncodingError, TypeError, OverflowError):",
     "a ring parameter mismatch raises ValueError out of the verifier instead of returning False"),
    ("challenge_digest_little_endian",
     '    return 1 + (int.from_bytes(digest, "big") % toy_challenge_bound)',
     '    return 1 + (int.from_bytes(digest, "little") % toy_challenge_bound)',
     "the digest is read as a little-endian integer before the reduction"),
    ("challenge_bound_max",
     "    toy_challenge_bound = min(key.params.q - 1, 31)",
     "    toy_challenge_bound = max(key.params.q - 1, 31)",
     "the challenge bound takes the larger of q-1 and 31, so for a large modulus the challenge spans 1..q-1"),
    ("relation_raw_coefficients",
     "        for component, coefficient in enumerate(centered_coefficients(value)):\n"
     "            totals",
     "        for component, coefficient in enumerate(value.coeffs):\n"
     "            totals",
     "the exact relation is summed over canonical residues in 0..q-1 instead of centered coefficients"),
    ("verify_errors_accept",
     "OverflowError):\n"
     "        return False",
     "OverflowError):\n"
     "        return True",
     "a malformed proof or input that raises inside the verifier is accepted instead of rejected"),
    ("prove_challenge_commitments_swapped",
     "    challenge = derive_hmc_challenge(key, statement, relation_commitment, mask_commitment)",
     "    challenge = derive_hmc_challenge(key, statement, mask_commitment, relation_commitment)",
     "the prover derives its challenge with the two commitments in swapped order, unlike the verifier"),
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
