"""Mutation campaign for `pqct/ring_challenge.py` (the ring challenge derivation).

The module hashes a full transcript (domain, statement, ring parameters and
every commitment row) into a seed and samples the sparse ring challenge from
it. This campaign asks whether a field dropped from that hash, a lost row
boundary, or a silent gate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_ring_challenge.py          # human report, exit 0 = measurable
    python tools/mutate_ring_challenge.py --json   # machine report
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

TARGET = "pqct/ring_challenge.py"

FALLBACK_SLICE_RING_CHALLENGE = (
    "tests/test_ring_challenge.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_RING_CHALLENGE


MUTANTS = (
    ("zero_weight_allowed",
     "        if self.weight <= 0 or self.coefficient_bound <= 0:",
     "        if self.coefficient_bound <= 0:",
     "challenge parameters with weight zero are built"),
    ("zero_bound_allowed",
     "        if self.weight <= 0 or self.coefficient_bound <= 0:",
     "        if self.weight <= 0:",
     "challenge parameters with a zero coefficient bound are built"),
    ("empty_domain_allowed",
     "        if not self.domain or len(self.domain) > 255:",
     "        if len(self.domain) > 255:",
     "an empty domain is accepted"),
    ("long_domain_allowed",
     "        if not self.domain or len(self.domain) > 255:",
     "        if not self.domain:",
     "a domain above 255 bytes is accepted"),
    ("domain_of_255_bytes_refused",
     "        if not self.domain or len(self.domain) > 255:",
     "        if not self.domain or len(self.domain) >= 255:",
     "a domain of exactly 255 bytes is refused"),
    ("frame_drops_its_tag",
     '    output = bytearray(b"PQCT-RING-FS-V1")',
     '    output = bytearray(b"")',
     "frames carry no tag"),
    ("frame_drops_part_lengths",
     '        output.extend(len(part).to_bytes(8, "big"))',
     '        output.extend(b"")',
     "bytes can move between framed parts"),
    ("empty_statement_allowed",
     "    if not statement:",
     "    if False:",
     "a challenge is derived with no statement"),
    ("parameter_mismatch_allowed",
     "    if any(element.params != params for row in commitments for element in row):",
     "    if False:",
     "a commitment over another ring is hashed"),
    ("seed_drops_the_domain",
     "        challenge_params.domain,\n",
     '        b"",\n',
     "the challenge does not bind its domain"),
    ("seed_drops_the_statement",
     "        statement,\n"
     "        params.n",
     '        b"",\n'
     "        params.n",
     "the challenge does not bind the statement"),
    ("seed_drops_n",
     '        params.n.to_bytes(4, "big"),',
     '        (0).to_bytes(4, "big"),',
     "the challenge does not bind the ring degree"),
    ("seed_drops_q",
     '        params.q.to_bytes(8, "big"),',
     '        (0).to_bytes(8, "big"),',
     "the challenge does not bind the modulus"),
    ("seed_drops_k",
     '        params.k.to_bytes(4, "big"),',
     '        (0).to_bytes(4, "big"),',
     "the challenge does not bind the module rank"),
    ("seed_drops_the_commitments",
     "        *(_frame(*(element.encode() for element in row)) for row in commitments),",
     "        *(_frame() for row in commitments),",
     "the challenge binds how many rows there are and nothing in them"),
    ("seed_loses_row_boundaries",
     "        *(_frame(*(element.encode() for element in row)) for row in commitments),",
     "        _frame(*(element.encode() for row in commitments for element in row)),",
     "an element can move from one commitment row to the next"),
    ("seed_is_sixteen_bytes",
     "    return shake_256(encoded).digest(32)",
     "    return shake_256(encoded).digest(16)",
     "the seed is half as long"),
    ("retry_tag_dropped",
     '            seed + shake_256(seed + b"/retry").digest(32),',
     '            seed + shake_256(seed + b"").digest(32),',
     "the second half of the sampler seed is hashed without its tag"),
    ("sampler_seed_is_the_seed_twice",
     '            seed + shake_256(seed + b"/retry").digest(32),',
     "            seed + seed,",
     "the sampler seed repeats the transcript seed"),
    ("weight_and_bound_swapped",
     "            challenge_params.weight,\n"
     "            challenge_params.coefficient_bound,",
     "            challenge_params.coefficient_bound,\n"
     "            challenge_params.weight,",
     "the sampler is given the bound as the weight"),
    ("sampler_error_not_wrapped",
     "        raise RingChallengeError(str(error)) from error",
     "        raise",
     "a sampler failure escapes as the sampler's own error type"),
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
