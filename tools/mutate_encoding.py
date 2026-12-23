"""Mutation campaign for `pqct/encoding.py` (bounded canonical encoding).

`uint`, `bigint` and `ring_parameters` write the integers and the ring header
that transcripts and the wire format share. Their stated contract is that the
writer accepts exactly what the reader accepts. This campaign asks what the
slice defends about the type and width guards, the bounds, the length prefix,
byte order and field order.

RUN:
    python tools/mutate_encoding.py          # human report, exit 0 = measurable
    python tools/mutate_encoding.py --json   # machine report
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

TARGET = "pqct/encoding.py"

FALLBACK_SLICE_ENCODING = (
    "tests/test_encoding.py",
    "tests/test_wire_codec.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_ENCODING


MUTANTS = (
    ("uint_width_zero_accepted",
     "if type(width) is not int or width < 1:",
     "if type(width) is not int or width < 0:",
     "a zero-width field encodes zero as no bytes at all"),
    ("uint_bool_value_accepted",
     "if type(value) is not int or not 0 <= value < 1 << (8 * width):",
     "if not isinstance(value, int) or not 0 <= value < 1 << (8 * width):",
     "True and False are encoded as the integers 1 and 0"),
    ("uint_upper_bound_inclusive",
     "not 0 <= value < 1 << (8 * width):",
     "not 0 <= value <= 1 << (8 * width):",
     "the first value that does not fit escapes as OverflowError, not ValueError"),
    ("uint_little_endian",
     'return value.to_bytes(width, "big")',
     'return value.to_bytes(width, "little")',
     "fixed-width integers are written little-endian"),
    ("bigint_ceiling_inclusive",
     "not 0 <= value < 1 << MAX_MODULUS_BITS:",
     "not 0 <= value <= 1 << MAX_MODULUS_BITS:",
     "2**512 is encoded although the bound excludes it"),
    ("bigint_length_prefix_dropped",
     "return uint(len(raw), 1) + raw",
     "return raw",
     "a variable-length integer carries no length, so a reader cannot split it"),
    ("bigint_extra_leading_byte",
     'raw = value.to_bytes((value.bit_length() + 7) // 8, "big")',
     'raw = value.to_bytes((value.bit_length() + 8) // 8, "big")',
     "a leading zero byte makes the encoding non-canonical"),
    ("ring_parameter_type_guard_removed",
     '        if type(value) is not int:\n            raise ValueError(\n                f"ring parameter',
     '        if False:\n            raise ValueError(\n                f"ring parameter',
     "a non-int parameter escapes as TypeError instead of ValueError"),
    ("degree_ceiling_refuses_the_ceiling",
     "if not 1 <= n <= MAX_RING_DEGREE:",
     "if not 1 <= n < MAX_RING_DEGREE:",
     "the legal degree 4096 is refused"),
    ("power_of_two_guard_removed",
     "    if n & (n - 1):\n",
     "    if False:\n",
     "a non-power-of-two degree writes a header the reader refuses"),
    ("rows_ceiling_off_by_one",
     "if not 1 <= k <= MAX_RING_ROWS:",
     "if not 1 <= k <= MAX_RING_ROWS + 1:",
     "k = 65 is written although the format bounds it at 64"),
    ("modulus_ceiling_guard_removed",
     "    if q >= 1 << MAX_MODULUS_BITS:\n",
     "    if False:\n",
     "an over-ceiling modulus is refused by bigint with a message naming no field"),
    ("ntt_congruence_guard_removed",
     "    if q % (2 * n) != 1:\n",
     "    if False:\n",
     "a modulus with q != 1 mod 2n writes a header the reader refuses"),
    ("header_fields_reordered",
     "return uint(n, 4) + bigint(q) + uint(k, 4)",
     "return uint(k, 4) + bigint(q) + uint(n, 4)",
     "the header writes k where the reader expects n"),
    ("rows_field_narrowed",
     "+ bigint(q) + uint(k, 4)",
     "+ bigint(q) + uint(k, 2)",
     "the rows field shrinks to two bytes, shifting everything after it"),
    ("rows_ceiling_constant_lowered",
     "MAX_RING_ROWS = 64",
     "MAX_RING_ROWS = 63",
     "the shared row ceiling drops to 63, refusing 64-row keys"),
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
