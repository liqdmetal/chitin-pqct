"""Mutation campaign for `pqct/quantum_rewinding.py` (the quantum-rewinding obstruction).

The module checks the six hypotheses of Don-Fehr-Majenz Corollary 13 against
this codebase and reports whether all of them hold. This campaign asks
whether a hypothesis that is made to hold whatever the code says, or a
report that says all hold when one does not, is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_quantum_rewinding.py          # human report, exit 0 = measurable
    python tools/mutate_quantum_rewinding.py --json   # machine report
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

TARGET = "pqct/quantum_rewinding.py"

FALLBACK_SLICE_QUANTUM_REWINDING = (
    "tests/test_quantum_rewinding.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_QUANTUM_REWINDING


MUTANTS = (
    ("h1_always_holds",
     "        shape.rounds in (1, 2) and all(s > 1 for s in shape.challenge_sizes),",
     "        True,",
     "H1 holds whatever the tree is"),
    ("h1_three_rounds_allowed",
     "        shape.rounds in (1, 2) and all(s > 1 for s in shape.challenge_sizes),",
     "        shape.rounds in (1, 2, 3) and all(s > 1 for s in shape.challenge_sizes),",
     "a three-round tree passes H1"),
    ("h1_ignores_the_round_count",
     "        shape.rounds in (1, 2) and all(s > 1 for s in shape.challenge_sizes),",
     "        all(s > 1 for s in shape.challenge_sizes),",
     "H1 does not look at the number of rounds"),
    ("h1_one_element_set_allowed",
     "        shape.rounds in (1, 2) and all(s > 1 for s in shape.challenge_sizes),",
     "        shape.rounds in (1, 2) and all(s > 0 for s in shape.challenge_sizes),",
     "a challenge set of one element passes H1"),
    ("h2_always_holds",
     "        includes_prior_zeta,\n",
     "        True,\n",
     "H2 holds whatever _derive_x hashes"),
    ("h2_marker_weakened",
     '    includes_prior_zeta = "prior=(zeta.encode(),)" in src',
     '    includes_prior_zeta = "prior=" in src',
     "any prior argument passes H2, zeta or not"),
    ("h3_always_holds",
     "        has_map,",
     "        True,",
     "H3 holds whatever ring_challenge exports"),
    ("h3_needs_only_one_function",
     '    has_map = hasattr(rc, "derive_ring_challenge") and hasattr(rc, "challenge_ring_element")',
     '    has_map = hasattr(rc, "derive_ring_challenge") or hasattr(rc, "challenge_ring_element")',
     "H3 passes with one of the two mapping functions"),
    ("h4_always_holds",
     "        log_err < -200,",
     "        True,",
     "H4 holds for any additive error"),
    ("h4_threshold_is_zero",
     "        log_err < -200,",
     "        log_err < 0,",
     "an additive error of 2^-1 is called negligible"),
    ("h4_drops_the_factorial",
     "    log_err = math.log2(math.factorial(rounds)) - math.log2(size)",
     "    log_err = math.log2(math.factorial(1)) - math.log2(size)",
     "the additive error is 1/|C|, not n!/|C|"),
    ("h4_set_changed",
     "    size = challenge_space_size(56, 8, 64)",
     "    size = challenge_space_size(56, 4, 64)",
     "H4 is computed over another challenge set"),
    ("h5_always_holds",
     "        queries > 0,",
     "        True,",
     "H5 holds for any query count"),
    ("h6_always_holds",
     '        report["all_hold"],\n',
     "        True,\n",
     "H6 holds whatever special_soundness reports"),
    ("h4_not_checked",
     "        check_h4_additive_error(),",
     "        check_h3_range_is_challenge_set(),",
     "H4 is replaced by a second copy of H3"),
    ("h5_ignores_the_queries",
     "        check_h5_query_bound(queries),",
     "        check_h5_query_bound(),",
     "H5 is checked at the default query count"),
    ("report_ignores_the_queries",
     "    hs = all_hypotheses(queries)",
     "    hs = all_hypotheses()",
     "the report is built at the default query count"),
    ("report_all_hold_is_any",
     '        "all_hold": all(h.holds for h in hs),',
     '        "all_hold": any(h.holds for h in hs),',
     "one hypothesis holding is reported as all holding"),
    ("report_all_hold_is_true",
     '        "all_hold": all(h.holds for h in hs),',
     '        "all_hold": True,',
     "the report says all hold whatever the hypotheses say"),
    ("report_lists_every_hypothesis_as_holding",
     '            {"name": h.name, "holds": h.holds, "evidence": h.evidence} for h in hs',
     '            {"name": h.name, "holds": True, "evidence": h.evidence} for h in hs',
     "a failed hypothesis is listed as holding"),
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
