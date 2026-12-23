"""Mutation campaign for `pqct/challenge.py` (sparse ring challenge sampler).

`SparseChallenge` validates its own metadata and the sampler draws a
weight-`w`, magnitude-`p`, degree-`n-1` element. This campaign asks what the
slice defends about the constructor's membership checks, the bounded-uniform
rejection sampler and the weight-1/weight-n derivations.

RUN:
    python tools/mutate_challenge.py          # human report, exit 0 = measurable
    python tools/mutate_challenge.py --json   # machine report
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

TARGET = "pqct/challenge.py"

FALLBACK_SLICE_CHALLENGE = (
    "tests/test_challenge.py",
    "tests/test_challenge_weight_n_is_drawn.py",
    "tests/test_a_challenge_outside_the_named_set_is_refused.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_CHALLENGE


MUTANTS = (
    (
        "position_coefficient_length_check_dropped",
        "if len(self.positions) != len(self.coefficients):",
        "if False:",
        "metadata lists of different lengths are accepted",
    ),
    (
        "duplicate_positions_accepted",
        "if len(set(self.positions)) != len(self.positions):",
        "if False:",
        "the same position may be listed twice",
    ),
    (
        "unsorted_positions_accepted",
        "if tuple(sorted(self.positions)) != self.positions:",
        "if False:",
        "positions need not be in sorted order",
    ),
    (
        "zero_coefficient_accepted",
        "if any(coefficient == 0 for coefficient in self.coefficients):",
        "if False:",
        "a zero coefficient is accepted as a nonzero challenge term",
    ),
    (
        "empty_challenge_accepted",
        "if not self.positions:",
        "if False:",
        "a weight-0 challenge with no positions is accepted",
    ),
    (
        "top_coefficient_degree_check_dropped",
        "if max(self.positions) != self.element.params.n - 1:",
        "if False:",
        "a challenge whose top coefficient is zero is accepted, not degree n-1",
    ),
    (
        "mixed_magnitudes_accepted",
        "if len({abs(coefficient) for coefficient in self.coefficients}) != 1:",
        "if False:",
        "coefficients of different magnitudes are accepted in one challenge",
    ),
    (
        "element_metadata_mismatch_accepted",
        "if self.element != RingElement.from_coeffs(expected, self.element.params):",
        "if False:",
        "metadata that does not match the ring element is accepted",
    ),
    (
        "uniform_bias_limit_ignores_modulus",
        "limit = (1 << (8 * width)) - ((1 << (8 * width)) % bound)",
        "limit = 1 << (8 * width)",
        "the bounded-uniform rejection accepts biased candidates mod bound",
    ),
    (
        "uniform_value_not_reduced_mod_bound",
        "result.append(value % bound)",
        "result.append(value)",
        "drawn positions/signs are not reduced into their advertised range",
    ),
    (
        "weight_guard_refuses_full_weight",
        "if weight <= 0 or weight > params.n:",
        "if weight <= 0 or weight >= params.n:",
        "the legal weight == n case is refused as out of range",
    ),
    (
        "weight_one_position_not_top",
        "positions = (params.n - 1,)",
        "positions = (0,)",
        "a weight-1 challenge puts its coefficient at index 0, not n-1",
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
