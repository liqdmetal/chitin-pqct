"""Mutation campaign for `pqct/binary_relation.py` (the arithmetic boundary of the partially amortized binary proof).

The module builds the Protocol 1 bit/mask identity g = x*b + t with its
quadratic and linear masks, checks g(x-g) = x*e + f per coordinate, and
checks a weighted batched opening equation modulo q. This campaign asks
whether a wrong formula, gate or batch check is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_binary_relation.py          # human report, exit 0 = measurable
    python tools/mutate_binary_relation.py --json   # machine report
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

TARGET = "pqct/binary_relation.py"

FALLBACK_SLICE_BINARY_RELATION = (
    "tests/test_binary_relation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_BINARY_RELATION


MUTANTS = (
    ("identity_width_ignores_linear_mask",
     "len(self.quadratic_mask), len(self.linear_mask)}",
     "len(self.quadratic_mask)}",
     "a directly built identity whose linear mask has a different width is accepted"),
    ("identity_admits_empty_width",
     "        if len(widths) != 1 or not self.bits:",
     "        if len(widths) != 1:",
     "a directly built identity with all vectors empty is accepted"),
    ("identity_admits_bit_two",
     "or bit not in (0, 1) for bit in self.bits):",
     "or bit not in (0, 1, 2) for bit in self.bits):",
     "a directly built identity with a bit equal to 2 is accepted"),
    ("empty_vector_accepted",
     "    if not result:",
     "    if result is None:",
     "an empty bit or mask vector is not refused as empty; it fails later under another message"),
    ("bool_coordinate_accepted",
     "    if any(not isinstance(value, int) or isinstance(value, bool) for value in result):",
     "    if any(not isinstance(value, int) for value in result):",
     "a boolean coordinate is accepted as an integer"),
    ("non_integer_coordinate_accepted",
     "    if any(not isinstance(value, int) or isinstance(value, bool) for value in result):",
     "    if any(isinstance(value, bool) for value in result):",
     "a float coordinate is accepted"),
    ("checked_vector_returns_list",
     "    result = tuple(values)",
     "    result = list(values)",
     "the identity stores bits and mask as lists instead of tuples"),
    ("dimension_gate_one_sided",
     "    if len(b) != len(t):",
     "    if len(b) < len(t):",
     "bits longer than the mask are not refused as a dimension mismatch"),
    ("build_challenge_bool_accepted",
     "    if not isinstance(challenge, int) or isinstance(challenge, bool):\n"
     '        raise TypeError("challenge must be an integer")\n'
     "    response",
     "    if not isinstance(challenge, int):\n"
     '        raise TypeError("challenge must be an integer")\n'
     "    response",
     "a boolean challenge is accepted by build_binary_identity"),
    ("build_challenge_float_accepted",
     "    if not isinstance(challenge, int) or isinstance(challenge, bool):\n"
     '        raise TypeError("challenge must be an integer")\n'
     "    response",
     "    if isinstance(challenge, bool):\n"
     '        raise TypeError("challenge must be an integer")\n'
     "    response",
     "a float challenge is accepted by build_binary_identity"),
    ("response_drops_challenge",
     "    response = tuple(challenge * bit + value for",
     "    response = tuple(bit + value for",
     "the response is b+t instead of x*b+t"),
    ("response_subtracts_mask",
     "    response = tuple(challenge * bit + value for",
     "    response = tuple(challenge * bit - value for",
     "the response is x*b-t instead of x*b+t"),
    ("quadratic_mask_sign_flipped",
     "value * (1 - 2 * bit) for",
     "value * (2 * bit - 1) for",
     "the quadratic mask is t*(2b-1) instead of t*(1-2b)"),
    ("quadratic_mask_drops_factor_two",
     "value * (1 - 2 * bit) for",
     "value * (1 - bit) for",
     "the quadratic mask is t*(1-b) instead of t*(1-2b)"),
    ("linear_mask_positive",
     "    linear_mask = tuple(-value * value for",
     "    linear_mask = tuple(value * value for",
     "the linear mask is t^2 instead of -t^2"),
    ("linear_mask_not_squared",
     "    linear_mask = tuple(-value * value for",
     "    linear_mask = tuple(-value for",
     "the linear mask is -t instead of -t^2"),
    ("identity_masks_swapped",
     "    return BinaryIdentity(b, t, challenge, response, quadratic_mask, linear_mask)",
     "    return BinaryIdentity(b, t, challenge, response, linear_mask, quadratic_mask)",
     "the quadratic and linear masks are stored in each other's fields"),
    ("identity_challenge_not_stored",
     "    return BinaryIdentity(b, t, challenge, response, quadratic_mask, linear_mask)",
     "    return BinaryIdentity(b, t, 0, response, quadratic_mask, linear_mask)",
     "the identity records challenge 0 instead of the challenge used"),
    ("verify_any_coordinate",
     "    return all(\n"
     "        g * (identity.challenge - g)",
     "    return any(\n"
     "        g * (identity.challenge - g)",
     "an identity passes when any one coordinate satisfies the equation"),
    ("verify_drops_challenge_on_quadratic",
     "== identity.challenge * e + f",
     "== e + f",
     "the verifier checks g*(x-g) = e + f, dropping the challenge on the quadratic mask"),
    ("verify_subtracts_linear_mask",
     "== identity.challenge * e + f",
     "== identity.challenge * e - f",
     "the verifier subtracts the linear mask instead of adding it"),
    ("verify_masks_swapped",
     "zip(identity.response, identity.quadratic_mask, identity.linear_mask)",
     "zip(identity.response, identity.linear_mask, identity.quadratic_mask)",
     "the verifier reads the linear mask as e and the quadratic mask as f"),
    ("batch_admits_empty",
     "    if not (count and len(bit_commitments)",
     "    if not (len(bit_commitments)",
     "an empty batch is accepted as a valid opening"),
    ("batch_weights_length_unchecked",
     "len(mask_openings) == len(weights) == count",
     "len(mask_openings) == count",
     "a weight list of the wrong length is truncated silently"),
    ("batch_commitments_length_unchecked",
     "len(bit_commitments) == len(masks) ==",
     "len(masks) ==",
     "a bit-commitment list of the wrong length is truncated silently"),
    ("canonical_admits_modulus",
     "or not 0 <= value < key.modulus for value",
     "or not 0 <= value <= key.modulus for value",
     "a bit commitment equal to q is accepted as canonical"),
    ("canonical_refuses_zero",
     "or not 0 <= value < key.modulus for value",
     "or not 0 < value < key.modulus for value",
     "a bit commitment equal to 0 is refused as non-canonical"),
    ("canonical_admits_negative",
     "or not 0 <= value < key.modulus for value",
     "or not value < key.modulus for value",
     "a negative bit commitment is accepted as canonical"),
    ("canonical_admits_bool",
     "or isinstance(value, bool) or not 0 <= value",
     "or not 0 <= value",
     "a boolean bit commitment is accepted as canonical"),
    ("width_gate_checks_bits_only",
     "for vector in (*bits, *masks)):",
     "for vector in (*bits,)):",
     "a mask of the wrong width is not refused by the batch width gate"),
    ("width_gate_one_sided",
     "    if any(len(vector) != key.width for vector",
     "    if any(len(vector) < key.width for vector",
     "vectors wider than the key are accepted and their extra coordinates ignored"),
    ("aggregate_bits_unweighted",
     "sum(weight * identity.response[j] for",
     "sum(identity.response[j] for",
     "the aggregated response ignores the weights"),
    ("weight_gate_admits_q",
     "    if any(weight % key.modulus == 0 for weight in weights):",
     "    if any(weight == 0 for weight in weights):",
     "a weight equal to q, zero modulo q, is accepted and drops that member from the check"),
    ("aggregate_opening_drops_challenge",
     "sum(weight * (challenge * rb + rt) for",
     "sum(weight * (rb + rt) for",
     "the aggregated opening is sum w*(rb+rt) instead of sum w*(x*rb+rt)"),
    ("aggregate_opening_unweighted",
     "sum(weight * (challenge * rb + rt) for",
     "sum((challenge * rb + rt) for",
     "the aggregated opening ignores the weights"),
    ("mask_opening_unweighted",
     "sum(weight * c for weight, c in zip(weights, mask_commitments))",
     "sum(c for weight, c in zip(weights, mask_commitments))",
     "the batched mask commitment sums the public mask commitments without weights"),
    ("left_drops_challenge",
     "    left = (challenge * sum(",
     "    left = (sum(",
     "the left side does not scale the bit commitments by the challenge"),
    ("left_commitments_unweighted",
     "sum(weight * commitment for weight, commitment",
     "sum(commitment for weight, commitment",
     "the left side sums the bit commitments without weights"),
    ("left_not_reduced",
     "+ batched_mask_commitment) % key.modulus",
     "+ batched_mask_commitment)",
     "the left side is compared unreduced against the reduced right side"),
    ("challenge_gate_admits_q",
     "    if challenge % key.modulus == 0:",
     "    if challenge == 0:",
     "a challenge equal to q, zero modulo q, is accepted and the bit commitments drop out of the equation"),
    ("build_binary_gate_removed",
     "    if any(bit not in (0, 1) for bit in b):\n"
     '        raise ValueError("bits must be binary")',
     "    if False:\n"
     '        raise ValueError("bits must be binary")',
     'build_binary_identity no longer checks the bits before the challenge, so a non-binary bit with a non-integer challenge raises the challenge TypeError instead of "bits must be binary"'),
    ("count_from_masks",
     "    count = len(bits)",
     "    count = len(masks)",
     "the batch size is taken from masks, so a bit list of the wrong length is not refused and zip truncates it"),
    ("canonical_refuses_q_minus_one",
     "or not 0 <= value < key.modulus for value",
     "or not 0 <= value < key.modulus - 1 for value",
     "a bit commitment equal to q-1 is refused as non-canonical"),
    ("width_gate_checks_masks_only",
     "for vector in (*bits, *masks)):",
     "for vector in (*masks,)):",
     "a bit vector of the wrong width is not refused by the batch width gate; it fails later as a bits/mask dimension mismatch"),
    ("batch_challenge_gate_removed",
     '        raise ValueError("batched vector width differs from commitment key")\n'
     "    if not isinstance(challenge, int) or isinstance(challenge, bool):",
     '        raise ValueError("batched vector width differs from commitment key")\n'
     "    if False:",
     'batch_linear_opening no longer checks the challenge before building identities, so a non-integer challenge with a non-binary bit raises "bits must be binary" instead of the challenge TypeError'),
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
