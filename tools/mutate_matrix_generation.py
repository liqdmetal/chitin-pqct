"""Mutation campaign for `pqct/matrix_generation.py` (seeded public HMC keys).

This module turns a seed into the generator matrices every commitment uses.
It has tests that the output is reproducible and canonical, but no known-answer
vector, so a campaign asks what the suite actually defends: the SHAKE stream
construction, domain separation, rejection sampling, and the wire-ceiling guard.

The shared engine in `tools/mutate_range_policy.py` supplies the control run,
scratch-copy isolation, and NOT APPLICABLE / NOT MEASURED accounting. The
survivors' pin for a different module is dropped from this slice, as in the
other wrappers.

RUN:
    python tools/mutate_matrix_generation.py          # human report, exit 0 = measurable
    python tools/mutate_matrix_generation.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    _apply,
    campaign as _campaign,
    campaign_exit,
    discover_slice as _discover_slice,
    structured,
)

TARGET = "pqct/matrix_generation.py"

FALLBACK_SLICE_MATRIX_GENERATION = (
    "tests/test_matrix_generation.py",
    "tests/test_a_generated_key_can_be_read_back.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_MATRIX_GENERATION


MUTANTS = (
    (
        "seed_validation_drops_empty_seed",
        "if not seed or not label or count <= 0 or q <= 1:",
        "if not label or count <= 0 or q <= 1:",
        "an empty seed is accepted, so callers sharing a label share a stream",
    ),
    (
        "count_zero_accepted",
        "if not seed or not label or count <= 0 or q <= 1:",
        "if not seed or not label or q <= 1:",
        "a zero or negative sample count is accepted instead of refused",
    ),
    (
        "rejection_limit_ignores_modulus_bias",
        "limit = (1 << (8 * width)) - ((1 << (8 * width)) % q)",
        "limit = 1 << (8 * width)",
        "every candidate is accepted, so coefficient residues are biased mod q",
    ),
    (
        "candidate_bound_inclusive",
        "if candidate < limit:",
        "if candidate <= limit:",
        "the rejection bound is inclusive, admitting one out-of-range candidate",
    ),
    (
        "coefficient_not_reduced_mod_q",
        "values.append(candidate % q)",
        "values.append(candidate)",
        "sampled values are not reduced mod q, so coefficients can exceed q",
    ),
    (
        "counter_encoding_little_endian",
        'counter.to_bytes(8, "big")',
        'counter.to_bytes(8, "little")',
        "block counters are little-endian, changing every derived matrix",
    ),
    (
        "seed_label_concatenation_swapped",
        'seed + label + counter.to_bytes(8, "big")',
        'label + seed + counter.to_bytes(8, "big")',
        "seed+label concatenation is ambiguous: (ab,c) collides with (a,bc)",
    ),
    (
        "seed_dropped_from_stream",
        'seed + label + counter.to_bytes(8, "big")',
        'label + counter.to_bytes(8, "big")',
        "the seed is omitted from the SHAKE input, so seeds produce one key",
    ),
    (
        "matrix_label_dropped_from_domain",
        'b"PQCT-HMC-MATRIX-V1|" + matrix_label',
        'b"PQCT-HMC-MATRIX-V1|"',
        "G_r and G_m draw from the same stream; R/M domain separation is gone",
    ),
    (
        "width_rounds_up_extra_byte",
        "width = (q.bit_length() + 7) // 8",
        "width = (q.bit_length() + 8) // 8",
        "coefficient width gains a byte when q's bit length is a multiple of 8",
    ),
    (
        "ceiling_check_inclusive",
        "if value > MAX_RING_ROWS:",
        "if value >= MAX_RING_ROWS:",
        "the wire ceiling 64 is itself refused, narrowing the format",
    ),
    (
        "message_width_exempt_from_ceiling",
        "if value > MAX_RING_ROWS:",
        'if value > MAX_RING_ROWS and label != "message_width":',
        "message_width above the wire ceiling is built into an unreadable key",
    ),
    (
        "rows_positive_guard_removed",
        "if rows <= 0:",
        "if rows < 0:",
        "ring_rows=0 is accepted instead of refused",
    ),
    (
        "default_ring_rows_plus_one",
        "rows = ring_rows if ring_rows is not None else params.n",
        "rows = (ring_rows if ring_rows is not None else params.n) + 1",
        "the default row count is one more than the ring degree",
    ),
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
            print(f"  {row['outcome']:<14} {row['mutant']:<36} {row['claim']}")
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
