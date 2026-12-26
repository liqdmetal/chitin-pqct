"""Mutation campaign for `pqct/binary_hmc.py` (the Protocol-1-shaped binary transcript scaffold).

The module proves and verifies a research-only binary transcript over HMC
commitments: commitments to the bits and masks, a hashed challenge, masked
responses, and the verifier's E check and per-vector G checks. This
campaign asks whether a wrong gate, hash input, response or verifier check
is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_binary_hmc.py          # human report, exit 0 = measurable
    python tools/mutate_binary_hmc.py --json   # machine report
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

TARGET = "pqct/binary_hmc.py"

FALLBACK_SLICE_BINARY_HMC = (
    "tests/test_binary_hmc.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_BINARY_HMC


MUTANTS = (
    ("scalar_ring_value_in_top_coefficient",
     "    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)",
     "    return RingElement.from_coeffs((0,) * (params.n - 1) + (value,), params)",
     "a bit or challenge multiple is placed in the top coefficient instead of the constant term"),
    ("frame_length_prefix_dropped",
     '        result.extend(len(part).to_bytes(4, "big"))',
     "        pass",
     "transcript parts are concatenated without their length prefixes"),
    ("encode_vector_reversed",
     "    return _frame(*(value.encode() for value in values))",
     "    return _frame(*(value.encode() for value in reversed(values)))",
     "a vector is hashed in reverse element order"),
    ("encode_commitments_only_first_row",
     "    return _frame(*(_encode_vector(row) for row in values))",
     "    return _frame(*(_encode_vector(row) for row in values[:1]))",
     "only the first public bit commitment is bound into the challenge"),
    ("add_accepts_unequal_lengths",
     "    if len(left) != len(right):\n"
     '        raise BinaryTranscriptError("vector dimensions differ")',
     "    if False:\n"
     '        raise BinaryTranscriptError("vector dimensions differ")',
     "vector addition silently truncates to the shorter vector"),
    ("check_vector_accepts_wider_column",
     "    if len(result) != width:",
     "    if len(result) < width:",
     "a mask column longer than its declared width is accepted"),
    ("check_vector_skips_param_check",
     "    if any(value.params != key.params for value in result):\n"
     '        raise BinaryTranscriptError("ring parameter mismatch")',
     "    if False:\n"
     '        raise BinaryTranscriptError("ring parameter mismatch")',
     "mask elements over a different ring are not refused at the vector check"),
    ("check_opening_accepts_short_opening",
     "    if len(result) != key.randomness_width:",
     "    if len(result) > key.randomness_width:",
     "a bit opening shorter than the key's randomness width passes the opening check"),
    ("check_opening_skips_param_check",
     "    if any(value.params != key.params for value in result):\n"
     '        raise BinaryTranscriptError("opening parameter mismatch")',
     "    if False:\n"
     '        raise BinaryTranscriptError("opening parameter mismatch")',
     "bit openings over a different ring are not refused when they are checked"),
    ("response_bound_zero_rejected",
     "        if self.response_bound < 0 or self.opening_bound < 0:",
     "        if self.response_bound <= 0 or self.opening_bound < 0:",
     "a response bound of zero is refused as negative"),
    ("bounds_rejected_only_when_both_negative",
     "        if self.response_bound < 0 or self.opening_bound < 0:",
     "        if self.response_bound < 0 and self.opening_bound < 0:",
     "a single negative bound is accepted"),
    ("empty_statement_accepted",
     "    if not statement:",
     "    if statement is None:",
     "an empty statement is hashed instead of refused"),
    ("challenge_label_dropped",
     '        b"challenge", statement, base_key.encode(),',
     "        statement, base_key.encode(),",
     "the challenge transcript omits its challenge label"),
    ("challenge_base_key_not_bound",
     '        b"challenge", statement, base_key.encode(), key_e.encode(),',
     '        b"challenge", statement, key_g.encode(), key_e.encode(),',
     "the challenge hashes key G in place of the base key"),
    ("challenge_key_f_not_bound",
     "key_e.encode(), key_f.encode(), key_g.encode(),",
     "key_e.encode(), key_e.encode(), key_g.encode(),",
     "the challenge hashes key E in place of key F"),
    ("challenge_commitment_g_not_bound",
     "_encode_vector(commitment_f), _encode_commitments(commitment_g),",
     "_encode_vector(commitment_f), _encode_commitments(bit_commitments),",
     "the challenge does not bind commitment G"),
    ("challenge_modulus_32",
     "% min(31, base_key.params.q - 1))",
     "% min(32, base_key.params.q - 1))",
     "the challenge is drawn from 1..32 instead of 1..31"),
    ("challenge_range_uses_q",
     "% min(31, base_key.params.q - 1))",
     "% min(31, base_key.params.q))",
     "for small q the challenge can reach q, which is zero in the ring"),
    ("public_check_uses_flipped_bits",
     "        message = tuple(_scalar_ring(base_key.params, bit) for bit in vector)",
     "        message = tuple(_scalar_ring(base_key.params, 1 - bit) for bit in vector)",
     "public bit commitments are checked against the complemented bits"),
    ("prove_accepts_three_vectors",
     "        if count == 0 or count > 2:\n"
     '            raise BinaryTranscriptError("toy Protocol 1',
     "        if count == 0 or count > 3:\n"
     '            raise BinaryTranscriptError("toy Protocol 1',
     "the prover does not refuse three bit vectors with its count message"),
    ("prove_ignores_extra_openings",
     "len(bit_openings) != count or len(masks) != count:",
     "len(masks) != count:",
     "the prover accepts more bit openings than bit vectors"),
    ("prove_accepts_bit_two",
     "any(bit not in (0, 1) for bit in vector):",
     "any(bit not in (0, 1, 2) for bit in vector):",
     "a bit equal to 2 passes the binary check"),
    ("prove_accepts_extra_mask_column",
     "            if len(masks[index]) != width:",
     "            if len(masks[index]) < width:",
     "a mask with more columns than the key width is accepted"),
    ("prove_accepts_distinct_e_f_keys",
     "        if key_e != key_f:\n"
     '            raise BinaryTranscriptError("toy scaffold requires compatible',
     "        if False:\n"
     '            raise BinaryTranscriptError("toy scaffold requires compatible',
     "the prover accepts different E and F keys"),
    ("prove_accepts_distinct_g_key",
     "        if key_g != base_key:\n"
     '            raise BinaryTranscriptError("toy scaffold requires G',
     "        if False:\n"
     '            raise BinaryTranscriptError("toy scaffold requires G',
     "the prover accepts a G key different from the base key"),
    ("prove_e_width_fixed_at_two_vectors",
     "if key_e.message_width != count * width or",
     "if key_e.message_width != 2 * width or",
     "a one-vector proof is refused unless key E is two vectors wide"),
    ("e_message_sign_flipped",
     "scalar_mul(1 - 2 * checked_bits[i][j])",
     "scalar_mul(2 * checked_bits[i][j] - 1)",
     "commitment E commits t*(2b-1) instead of t*(1-2b)"),
    ("f_message_positive",
     "t[i][j].mul(t[i][j]).scalar_mul(-1)",
     "t[i][j].mul(t[i][j]).scalar_mul(1)",
     "commitment F commits +t^2 instead of -t^2"),
    ("commitment_g_uses_first_mask",
     "commitment_g = tuple(key_g.commit(t[i], tuple(mask_openings_g[i]))",
     "commitment_g = tuple(key_g.commit(t[0], tuple(mask_openings_g[i]))",
     "every G_i commits the first mask vector t_0 instead of its own t_i"),
    ("response_zb_uses_first_opening",
     "_scale(challenge, checked_openings[i]), mask_openings_g[i])",
     "_scale(challenge, checked_openings[0]), mask_openings_g[i])",
     "every z_b,i folds the first bit opening r_0 instead of its own r_i"),
    ("response_zb_unscaled",
     "response_zb = tuple(_add(_scale(challenge, checked_openings[i]), ",
     "response_zb = tuple(_add(checked_openings[i], ",
     "z_b,i adds the bit opening without multiplying it by the challenge"),
    ("prove_response_norm_omits_zb",
     "        if infinity_norm((*_flatten(responses), *response_zg, *_flatten(response_zb))) > params.response_bound:",
     "        if infinity_norm((*_flatten(responses), *response_zg)) > params.response_bound:",
     "the prover's response bound ignores z_b"),
    ("prove_opening_bound_inclusive",
     "*_flatten(mask_openings_g))) > params.opening_bound:",
     "*_flatten(mask_openings_g))) >= params.opening_bound:",
     "mask openings exactly at the opening bound are refused"),
    ("prove_does_not_wrap_type_error",
     "    except (HMCError, EncodingError, TypeError, ValueError) as error:",
     "    except (HMCError, EncodingError, ValueError) as error:",
     "a TypeError inside the prover escapes instead of becoming BinaryTranscriptError"),
    ("verify_accepts_three_vectors",
     "        if count == 0 or count > 2 or len(proof.responses_g) != count:",
     "        if count == 0 or count > 3 or len(proof.responses_g) != count:",
     "the verifier admits a three-vector transcript"),
    ("verify_skips_response_count_check",
     "        if count == 0 or count > 2 or len(proof.responses_g) != count:",
     "        if count == 0 or count > 2:",
     "the verifier admits more response vectors than bit commitments"),
    ("verify_norm_omits_zb",
     "        if infinity_norm((*_flatten(proof.responses_g), *proof.response_zg, *_flatten(proof.response_zb))) > params.response_bound:",
     "        if infinity_norm((*_flatten(proof.responses_g), *proof.response_zg)) > params.response_bound:",
     "the verifier's response bound ignores z_b"),
    ("verify_response_bound_inclusive",
     "*_flatten(proof.response_zb))) > params.response_bound:",
     "*_flatten(proof.response_zb))) >= params.response_bound:",
     "the verifier refuses responses exactly at the bound"),
    ("verify_g_skips_first_vector",
     "        for i in range(count):",
     "        for i in range(count - 1, count):",
     "the verifier checks only the last G equation, so B_0 of two is never checked"),
    ("verify_lhs_g_unscaled",
     "            lhs_g = _add(_scale(challenge, bit_commitments[i]), proof.commitment_g[i])",
     "            lhs_g = _add(bit_commitments[i], proof.commitment_g[i])",
     "the verifier does not multiply B_i by the challenge"),
    ("verify_skips_g_check",
     "            if lhs_g != expected_g:",
     "            if False:",
     "the verifier accepts once the E check passes, without comparing any c*B_i + G_i with Com(f_i; z_b,i)"),
    ("verify_skips_e_check",
     "        if lhs_e != expected_e:\n"
     "            return False",
     "        if False:\n"
     "            return False",
     "the verifier never compares cE + F with Com(cg - g^2; z_g)"),
    ("verify_accepts_distinct_g_key",
     "        if key_g != base_key:\n"
     "            return False",
     "        if False:\n"
     "            return False",
     "the verifier accepts a G key other than the base key, which the prover refuses"),
    ("verify_accepts_distinct_e_f_keys",
     "        if key_e != key_f:\n"
     "            return False",
     "        if False:\n"
     "            return False",
     "the verifier accepts an F key other than the E key, which the prover refuses"),
    ("public_commitment_mismatch_accepted",
     "        if tuple(public) != expected:",
     "        if False:",
     "the prover accepts public bit commitments that do not open to the witness bits"),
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
