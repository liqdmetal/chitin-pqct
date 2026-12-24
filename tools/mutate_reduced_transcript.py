"""Mutation campaign for `pqct/reduced_transcript.py` (the reduced transcript harness).

The module is a toy, non-lattice harness: a scalar vector commitment, a
hashed challenge, and a prover and verifier for the cycle-masked response
relation with the first response coordinate omitted. This campaign asks
whether a dropped binding in the challenge hash, a silent gate, or a
verifier that accepts without checking is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_reduced_transcript.py          # human report, exit 0 = measurable
    python tools/mutate_reduced_transcript.py --json   # machine report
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

TARGET = "pqct/reduced_transcript.py"

FALLBACK_SLICE_REDUCED_TRANSCRIPT = (
    "tests/test_reduced_transcript.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_REDUCED_TRANSCRIPT


MUTANTS = (
    ("sequence_exhaustion_unchecked",
     "        if self._index >= len(self._values):",
     "        if False:",
     "an exhausted test sampler does not say so"),
    ("sequence_above_upper_allowed",
     "        if value < lower or value > upper:",
     "        if value < lower:",
     "a test sample above the interval is returned"),
    ("sequence_below_lower_allowed",
     "        if value < lower or value > upper:",
     "        if value > upper:",
     "a test sample below the interval is returned"),
    ("sequence_not_advanced",
     "        self._index += 1",
     "        self._index += 0",
     "the test sampler returns its first value every time"),
    ("uint_negative_not_refused",
     "    if not isinstance(value, int) or isinstance(value, bool) or value < 0:",
     "    if not isinstance(value, int) or isinstance(value, bool):",
     "a negative value reaches the unsigned encoder"),
    ("uint_bool_allowed",
     "    if not isinstance(value, int) or isinstance(value, bool) or value < 0:",
     "    if not isinstance(value, int) or value < 0:",
     "a bool is encoded as an integer"),
    ("uint_drops_its_length",
     '    return len(raw).to_bytes(4, "big") + raw',
     "    return raw",
     "an unsigned integer is encoded without its length"),
    ("sint_drops_its_sign",
     '    sign = b"-" if value < 0 else b"+"',
     '    sign = b"+"',
     "a negative integer encodes as its magnitude"),
    ("frame_drops_the_domain",
     '    out = bytearray(b"PQCT-REDUCED-TRANSCRIPT-V1")',
     '    out = bytearray(b"")',
     "frames carry no domain tag"),
    ("frame_drops_part_lengths",
     '        out.extend(len(part).to_bytes(4, "big"))',
     '        out.extend(b"")',
     "bytes can move between framed parts"),
    ("one_generator_allowed",
     "        if len(self.generators) < 2:",
     "        if len(self.generators) < 1:",
     "a key with one message generator is built"),
    ("modulus_two_allowed",
     "        if self.modulus <= 2:",
     "        if self.modulus < 2:",
     "a key with modulus two is built"),
    ("zero_randomness_generator_allowed",
     "        if self.randomness_generator % self.modulus == 0:",
     "        if False:",
     "a key whose randomness generator is zero is built"),
    ("zero_message_generator_allowed",
     "        if any(generator % self.modulus == 0 for generator in self.generators):",
     "        if False:",
     "a key with a zero message generator is built"),
    ("key_encoding_drops_the_modulus",
     "            _encode_uint(self.modulus),",
     "            _encode_uint(0),",
     "two keys with different moduli encode the same"),
    ("key_encoding_drops_the_generators",
     "            *(_encode_uint(generator % self.modulus) for generator in self.generators),",
     "            *(_encode_uint(0) for generator in self.generators),",
     "two keys with different generators encode the same"),
    ("key_encoding_drops_the_randomness_generator",
     "            _encode_uint(self.randomness_generator % self.modulus),",
     "            _encode_uint(0),",
     "two keys with different randomness generators encode the same"),
    ("commit_width_unchecked",
     "        if len(message) != self.width:",
     "        if False:",
     "a message of the wrong width is committed"),
    ("commit_randomness_type_unchecked",
     "        if not isinstance(randomness, int) or isinstance(randomness, bool):",
     "        if False:",
     "a bool is accepted as commitment randomness"),
    ("commit_ignores_randomness",
     "        value += self.randomness_generator * randomness",
     "        value += 0 * randomness",
     "the commitment does not depend on its randomness"),
    ("commit_not_reduced",
     "        return value % self.modulus",
     "        return value",
     "the commitment is not reduced modulo q"),
    ("empty_statement_allowed",
     "    if not statement:",
     "    if False:",
     "a challenge is derived with no statement"),
    ("noncanonical_relation_commitment_allowed",
     "    if not 0 <= relation_commitment < key.modulus:\n"
     "        raise",
     "    if False:\n"
     "        raise",
     "a relation commitment outside [0, q) is hashed"),
    ("noncanonical_mask_commitment_allowed",
     "    if not 0 <= mask_commitment < key.modulus:\n"
     "        raise",
     "    if False:\n"
     "        raise",
     "a mask commitment outside [0, q) is hashed"),
    ("challenge_drops_the_key",
     "                key.encode(),",
     '                b"",',
     "the challenge does not bind the key"),
    ("challenge_drops_the_statement",
     "                statement,\n",
     '                b"",\n',
     "the challenge does not bind the statement"),
    ("challenge_drops_the_relation_commitment",
     "                _encode_uint(relation_commitment),",
     "                _encode_uint(0),",
     "the challenge does not bind the relation commitment"),
    ("challenge_drops_the_mask_commitment",
     "                _encode_uint(mask_commitment),",
     "                _encode_uint(0),",
     "the challenge does not bind the mask commitment"),
    ("challenge_can_be_zero",
     "            return 1 + (candidate % span)",
     "            return 0 + (candidate % span)",
     "the challenge can be zero"),
    ("negative_bounds_allowed",
     "        if min(self.mask_sample_bound, self.response_bound, self.opening_bound) < 0:",
     "        if False:",
     "negative bounds are accepted"),
    ("prove_width_unchecked",
     "    if len(c) != key.width:",
     "    if False:",
     "the prover takes columns of the wrong width"),
    ("prove_relation_unchecked",
     "    if not relation_response_is_exactly_zero(c):",
     "    if False:",
     "the prover takes columns that do not satisfy the relation"),
    ("prove_response_bound_unchecked",
     "    if max(abs(value) for value in response) > params.response_bound:\n"
     '        raise TranscriptError("response exceeds configured norm bound")',
     "    if False:\n"
     '        raise TranscriptError("response exceeds configured norm bound")',
     "the prover emits a response above its bound"),
    ("prove_opening_bound_unchecked",
     "    if abs(opening_response) > params.opening_bound:",
     "    if False:",
     "the prover emits an opening response above its bound"),
    ("mask_opening_is_zero",
     "    mask_opening = sampler.sample(-params.opening_bound, params.opening_bound)",
     "    mask_opening = 0 * sampler.sample(-params.opening_bound, params.opening_bound)",
     "the opening response is not masked"),
    ("verify_opening_bound_unchecked",
     "        if abs(proof.opening_response) > params.opening_bound:",
     "        if False:",
     "an opening response above its bound is accepted"),
    ("verify_first_coordinate_unbounded",
     "        if max(abs(value) for value in response) > params.response_bound:\n"
     "            return False",
     "        if False:\n"
     "            return False",
     "a reconstructed first coordinate above the bound is accepted"),
    ("verify_expected_drops_the_mask",
     "        expected = (challenge * relation_commitment + proof.mask_commitment) % key.modulus",
     "        expected = (challenge * relation_commitment) % key.modulus",
     "the verifier equation omits the mask commitment"),
    ("verify_always_true",
     "        return actual == expected",
     "        return True",
     "the verifier accepts without comparing"),
    ("verify_errors_accept",
     "    except (TranscriptError, TypeError, ValueError, OverflowError):\n"
     "        return False",
     "    except (TranscriptError, TypeError, ValueError, OverflowError):\n"
     "        return True",
     "a malformed proof is accepted"),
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
