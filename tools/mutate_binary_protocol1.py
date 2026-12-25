"""Mutation campaign for `pqct/binary_protocol1.py` (the literal Protocol-1-shaped binary proof reference).

The module is a reference oracle for Gao et al. Protocol 1 with at most two
vectors: it checks binary bit commitments, builds the E/F and
per-vector G_i mask commitments and a hashed scalar challenge, returns
responses under norm bounds, and has a verifier for the per-vector G and the E
equations. This campaign asks
whether a wrong gate, hash input, response or verifier path is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_binary_protocol1.py          # human report, exit 0 = measurable
    python tools/mutate_binary_protocol1.py --json   # machine report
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

TARGET = "pqct/binary_protocol1.py"

FALLBACK_SLICE_BINARY_PROTOCOL1 = (
    "tests/test_binary_protocol1.py",
    "tests/test_protocol1_dimensions.py",
    "tests/test_protocol1_verifier_does_not_raise_on_malformed_proof.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_BINARY_PROTOCOL1


MUTANTS = (
    ("frame_magic_changed",
     'out = bytearray(b"PQCT-PBIN-V1")',
     'out = bytearray(b"PQCT-PBIN-V2")',
     "every framed transcript starts with a different domain tag, so the challenge changes"),
    ("encode_rows_flattens_rows",
     "    return _frame(*(_encode_vec(row) for row in values))",
     "    return _encode_vec(_flatten(values))",
     "the bit commitments are hashed as one flat vector, losing their row boundaries"),
    ("verify_g_checks_first_vector_only",
     "        for i in range(count):\n"
     "            lhs_g = _add(_scale(challenge, bit_commitments[i]), proof.commitment_g[i])",
     "        for i in range(1):\n"
     "            lhs_g = _add(_scale(challenge, bit_commitments[i]), proof.commitment_g[i])",
     "only vector 0's G equation is checked, so B_1 may commit anything"),
    ("add_dimension_gate_removed",
     "def _add(left: Sequence[RingElement], right: Sequence[RingElement]) -> tuple[RingElement, ...]:\n"
     "    if len(left) != len(right):",
     "def _add(left: Sequence[RingElement], right: Sequence[RingElement]) -> tuple[RingElement, ...]:\n"
     "    if False:",
     "vector addition silently truncates to the shorter vector instead of refusing"),
    ("flatten_reads_first_row_only",
     "    return tuple(element for row in rows for element in row)",
     "    return tuple(element for row in rows[:1] for element in row)",
     "flattening drops every row after the first, so later vectors escape the norm bounds"),
    ("scalar_in_top_coefficient",
     "    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)",
     "    return RingElement.from_coeffs((0,) * (params.n - 1) + (value,), params)",
     "the integer embedding puts the value in the top coefficient instead of the constant term"),
    ("challenge_bound_zero_admitted",
     "    if not statement or challenge_bound <= 0:",
     "    if not statement or challenge_bound < 0:",
     "a zero challenge bound reaches the modulo and divides by zero instead of being refused"),
    ("challenge_empty_statement_admitted",
     "    if not statement or challenge_bound <= 0:",
     "    if challenge_bound <= 0:",
     "an empty statement is accepted and hashed"),
    ("challenge_omits_commitment_g",
     "_encode_vec(commitment_f), _encode_rows(commitment_g),",
     "_encode_vec(commitment_f), _encode_vec(commitment_f),",
     "the challenge hashes commitment F twice and never binds commitment G"),
    ("challenge_drops_plus_one",
     '    return 1 + int.from_bytes(sha256(transcript).digest(), "big") % challenge_bound',
     '    return int.from_bytes(sha256(transcript).digest(), "big") % challenge_bound',
     "the challenge ranges over 0..bound-1, so it can be zero, instead of 1..bound"),
    ("params_zero_bound_admitted",
     "        if min(self.response_bound, self.opening_bound, self.challenge_bound) <= 0:",
     "        if min(self.response_bound, self.opening_bound, self.challenge_bound) < 0:",
     "a zero bound is accepted as positive"),
    ("params_max_vectors_default_one",
     "    max_vectors: int = 2",
     "    max_vectors: int = 1",
     "the default supports only one vector instead of two"),
    ("params_max_vectors_three_admitted",
     "        if not 1 <= self.max_vectors <= 2:",
     "        if not 1 <= self.max_vectors <= 3:",
     "S = 3 is accepted although the reference supports only S <= 2"),
    ("check_openings_count_unchecked",
     "    if len(bit_commitments) != len(bits) or len(bits) != len(openings):",
     "    if len(bit_commitments) != len(bits):",
     "a short openings list is not refused, and zip silently checks fewer vectors"),
    ("check_empty_bit_vector_admitted",
     "        if not message:\n"
     '            raise Protocol1Error("empty bit vector")',
     "        if False:\n"
     '            raise Protocol1Error("empty bit vector")',
     "an empty bit vector is not refused by its own message"),
    ("check_minus_one_is_a_bit",
     "            if any(value not in (0, 1) for value in coefficients):",
     "            if any(value not in (-1, 0, 1) for value in coefficients):",
     "a constant -1 passes the 0/1 scalar check"),
    ("check_constant_gate_skips_x",
     "            if any(value != 0 for value in coefficients[1:]):",
     "            if any(value != 0 for value in coefficients[2:]):",
     "a 0/1 coefficient on x is accepted as a constant polynomial"),
    ("prove_full_count_refused",
     "    count = len(bits)\n"
     "    if count == 0 or count > params.max_vectors:",
     "    count = len(bits)\n"
     "    if count == 0 or count >= params.max_vectors:",
     "a proof with exactly max_vectors vectors is refused"),
    ("prove_zero_count_admitted",
     "    count = len(bits)\n"
     "    if count == 0 or count > params.max_vectors:",
     "    count = len(bits)\n"
     "    if count > params.max_vectors:",
     "an empty bit list is not refused by the vector-count gate"),
    ("prove_e_width_ignores_count",
     "    if key_e.message_width != count * width:",
     "    if key_e.message_width != width:",
     "the E key width is checked against one vector instead of all flattened bits"),
    ("prove_f_width_unchecked",
     "    if key_f.message_width != key_e.message_width:",
     "    if False:",
     "an F key of the wrong width is not refused by its own message"),
    ("prove_g_width_unchecked",
     "    if key_g.message_width != width:",
     "    if False:",
     "a G key of the wrong width is not refused by its own message"),
    ("prove_e_message_sign_flipped",
     "        t[i][j][0].scalar_mul(1 - 2 * centered_coefficients(bits[i][j])[0])",
     "        t[i][j][0].scalar_mul(2 * centered_coefficients(bits[i][j])[0] - 1)",
     "E commits t(2b-1) instead of t(1-2b)"),
    ("prove_f_message_sign_dropped",
     "        t[i][j][0].mul(t[i][j][0]).scalar_mul(-1)",
     "        t[i][j][0].mul(t[i][j][0]).scalar_mul(1)",
     "F commits t^2 instead of -t^2"),
    ("verify_key_g_gate_removed",
     "        if key_g != base_key:\n"
     "            return False",
     "        if False:\n"
     "            return False",
     "a verifier given a G key other than the base key checks the G equations under that key, so they say nothing about the B_i under the base key"),
    ("prove_commitment_g_under_base_key",
     "        key_g.commit(tuple(t[i][j][0] for j in range(width)), mask_openings_g[i])",
     "        base_key.commit(tuple(t[i][j][0] for j in range(width)), mask_openings_g[i])",
     "each G_i is made under the base key instead of key G"),
    ("prove_response_drops_challenge",
     "_scalar(params_ring, challenge * centered_coefficients(bits[i][j])[0])",
     "_scalar(params_ring, centered_coefficients(bits[i][j])[0])",
     "per-bit responses add b instead of c*b"),
    ("prove_zg_openings_swapped",
     "    response_zg = _add(_scale(challenge, mask_opening_e), mask_opening_f)",
     "    response_zg = _add(_scale(challenge, mask_opening_f), mask_opening_e)",
     "z_g scales the F opening by c instead of the E opening"),
    ("prove_zb_uses_first_opening",
     "        _add(_scale(challenge, openings[i]), mask_openings_g[i])",
     "        _add(_scale(challenge, openings[0]), mask_openings_g[i])",
     "every z_b uses the first vector's opening"),
    ("prove_norm_omits_zg",
     "    all_responses = _flatten(responses_g) + response_zg + _flatten(response_zb)",
     "    all_responses = _flatten(responses_g) + _flatten(response_zb)",
     "z_g escapes the response norm bound"),
    ("prove_response_norm_at_bound_refused",
     "    if infinity_norm(all_responses) > params.response_bound:",
     "    if infinity_norm(all_responses) >= params.response_bound:",
     "a response norm equal to the bound is refused"),
    ("prove_opening_norm_omits_g",
     "    if infinity_norm((*mask_opening_e, *mask_opening_f, *_flatten(mask_openings_g))) > params.opening_bound:",
     "    if infinity_norm((*mask_opening_e, *mask_opening_f)) > params.opening_bound:",
     "the G mask openings escape the opening norm bound"),
    ("verify_typeerror_not_caught",
     "    except (HMCError, Protocol1Error, EncodingError, TypeError, ValueError, OverflowError):",
     "    except (HMCError, Protocol1Error, EncodingError, ValueError, OverflowError):",
     "a TypeError escapes the verifier instead of returning False, so a malformed proof (a None response row) raises"),
    ("verify_e_drops_challenge",
     "        lhs_e = _add(_scale(challenge, proof.commitment_e), proof.commitment_f)",
     "        lhs_e = _add(proof.commitment_e, proof.commitment_f)",
     "the E equation adds E unscaled, so c * E + F is never checked"),
    ("prove_ragged_widths_admitted",
     "    if width == 0 or any(len(vector) != width for vector in bits):",
     "    if width == 0:",
     "bit vectors of differing widths are not refused by the width gate"),
    ("prove_mask_count_unchecked",
     "    if len(masks) != count or any(len(row) != width for row in masks):",
     "    if any(len(row) != width for row in masks):",
     "a masks list with extra vectors is accepted"),
    ("verify_count_gate_accepts",
     "        if count == 0 or count > params.max_vectors:\n"
     "            return False",
     "        if count == 0 or count > params.max_vectors:\n"
     "            return True",
     "a transcript with more vectors than max_vectors is accepted outright"),
    ("verify_response_shape_gate_accepts",
     "        if width == 0 or len(proof.responses_g) != count:\n"
     "            return False",
     "        if width == 0 or len(proof.responses_g) != count:\n"
     "            return True",
     "a transcript whose response row count differs from the commitment count is accepted outright"),
    ("verify_zb_gate_accepts",
     "        if len(proof.response_zb) != count or len(proof.commitment_g) != count or any(len(row) != base_key.randomness_width for row in proof.response_zb):\n"
     "            return False",
     "        if len(proof.response_zb) != count or len(proof.commitment_g) != count or any(len(row) != base_key.randomness_width for row in proof.response_zb):\n"
     "            return True",
     "a transcript with a malformed z_b or G list is accepted outright"),
    ("verify_norm_gate_accepts",
     "        if infinity_norm((*_flatten(proof.responses_g), *proof.response_zg, *_flatten(proof.response_zb))) > params.response_bound:\n"
     "            return False",
     "        if infinity_norm((*_flatten(proof.responses_g), *proof.response_zg, *_flatten(proof.response_zb))) > params.response_bound:\n"
     "            return True",
     "a transcript over the response bound is accepted outright"),
    ("check_commitment_count_unchecked",
     "    if len(bit_commitments) != len(bits) or len(bits) != len(openings):",
     "    if len(bits) != len(openings):",
     "fewer public commitments than bit vectors is not refused, and zip silently checks only the vectors that have one"),
    ("prove_count_ignores_max_vectors",
     "    count = len(bits)\n"
     "    if count == 0 or count > params.max_vectors:",
     "    count = len(bits)\n"
     "    if count == 0 or count > 2:",
     "the prover compares the vector count with a hard-coded 2, so two vectors pass under max_vectors=1"),
    ("prove_mask_width_unchecked",
     "    if len(masks) != count or any(len(row) != width for row in masks):",
     "    if len(masks) != count:",
     "a mask vector wider than the bit vectors is accepted and its extra entries ignored"),
    ("params_not_frozen",
     "@dataclass(frozen=True)\n"
     "class Protocol1Parameters:",
     "@dataclass(frozen=False)\n"
     "class Protocol1Parameters:",
     "validated parameters can be reassigned afterwards, e.g. to a zero bound that __post_init__ would refuse"),
    ("verify_ragged_rows_gate_accepts",
     "        if any(len(row) != width for row in proof.responses_g):\n"
     "            return False",
     "        if any(len(row) != width for row in proof.responses_g):\n"
     "            return True",
     "a transcript whose response rows have differing widths is accepted outright"),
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
