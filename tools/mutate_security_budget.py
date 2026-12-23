"""Mutation campaign for `pqct/security_budget.py` (the bit-security ledger).

The module is the ledger an end-to-end security claim would have to balance:
a minimum over certified components, minus reduction losses, and a refusal to
publish a number while any component is uncertified. The shipped budget is NO
CLAIM for several reasons at once, so a single disabled refusal is hidden by
the others. This campaign asks which refusals the slice defends one at a time.

Every mutant keeps the file's line count, because `docs/EVIDENCE.md` and
`docs/PROOF-READINESS-MAP.md` cite its line numbers.

RUN:
    python tools/mutate_security_budget.py          # human report, exit 0 = measurable
    python tools/mutate_security_budget.py --json   # machine report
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

TARGET = "pqct/security_budget.py"

FALLBACK_SLICE_SECURITY_BUDGET = (
    "tests/test_security_budget.py",
    "tests/test_budget_unmeasured_minimum_is_not_zero.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_SECURITY_BUDGET


MUTANTS = (
    ("nan_figure_accepted",
     "    if math.isnan(value):\n"
     "        raise BudgetError(",
     "    if False:\n"
     "        raise BudgetError(",
     "a NaN figure is refused as an infinity, so the caller is told the wrong remedy"),
    ("non_finite_figure_accepted",
     "    if math.isfinite(value):\n"
     "        return",
     "    if True:\n"
     "        return",
     "a NaN or infinite figure enters the ledger"),
    ("component_low_unchecked",
     '        _refuse_non_finite(self.name, "bits_low", self.bits_low)',
     "        pass  # mutant: bits_low not checked",
     "a non-finite low bound enters a component"),
    ("component_high_unchecked",
     '        _refuse_non_finite(self.name, "bits_high", self.bits_high)',
     "        pass  # mutant: bits_high not checked",
     "a non-finite high bound enters a component"),
    ("component_order_unchecked",
     "        if self.bits_low > self.bits_high:",
     "        if False:",
     "a component whose low bound exceeds its high bound is accepted"),
    ("loss_bits_unchecked",
     '        _refuse_non_finite(self.name, "bits", self.bits)',
     "        pass  # mutant: loss bits not checked",
     "a NaN loss sums into the residual"),
    ("unanalysed_counts_as_certified",
     "        return self.certification is not Certification.UNANALYSED",
     "        return True",
     "a component nobody analysed is certified"),
    ("range_flag_inverted",
     "        return self.bits_high > self.bits_low",
     "        return self.bits_high >= self.bits_low",
     "a point figure is published as a range"),
    ("override_is_computed_exact",
     "        bits_high=bits,\n"
     "        certification=Certification.UNANALYSED,",
     "        bits_high=bits,\n"
     "        certification=Certification.COMPUTED_EXACT,",
     "a caller-supplied challenge figure carries the computed-exact label"),
    ("zk_leak_not_clamped",
     '        "leak_bits": max(0.0, 100.0 + shipped_log2),',
     '        "leak_bits": 100.0 + shipped_log2,',
     "a ZK bound better than the target becomes a negative loss that adds security"),
    ("zk_leak_reads_the_old_tail",
     '        "leak_bits": max(0.0, 100.0 + shipped_log2),',
     '        "leak_bits": max(0.0, 100.0 + old_log2),',
     "the ZK loss quotes the retired 6-sigma tail"),
    ("certified_filter_dropped",
     "        return tuple(c for c in self.components if c.certified)",
     "        return tuple(c for c in self.components)",
     "the minimum is taken over uncertified components too"),
    ("uncertified_never_listed",
     "        return tuple(c for c in self.components if not c.certified)",
     "        return tuple(c for c in self.components if False)",
     "no component is ever reported as uncertified"),
    ("minimum_basis_constant",
     "        return ('over_certified_components' if self.certified_components",
     "        return ('over_certified_components' if True",
     "a budget with nothing certified says its minimum was measured"),
    ("minimum_low_is_the_best",
     "        return min(c.bits_low for c in certified)",
     "        return max(c.bits_low for c in certified)",
     "the weakest component no longer caps the minimum"),
    ("minimum_high_is_the_best",
     "        return min(c.bits_high for c in certified)",
     "        return max(c.bits_high for c in certified)",
     "the high end of the minimum is the strongest component"),
    ("minimum_high_reads_low",
     "        return min(c.bits_high for c in certified)",
     "        return min(c.bits_low for c in certified)",
     "the range collapses to its low end"),
    ("losses_not_subtracted",
     "        return self.minimum_low - self.total_loss",
     "        return self.minimum_low",
     "the residual ignores every reduction loss"),
    ("residual_high_not_reduced",
     "        return self.minimum_high - self.total_loss",
     "        return self.minimum_high",
     "the high residual ignores every reduction loss"),
    ("losses_added",
     "        return self.minimum_low - self.total_loss",
     "        return self.minimum_low + self.total_loss",
     "a loss increases the residual"),
    ("capped_by_the_strongest",
     "        return min(certified, key=lambda c: c.bits_low)",
     "        return max(certified, key=lambda c: c.bits_low)",
     "the budget names its strongest component as the cap"),
    ("claimable_ignores_uncertified",
     "            not self.uncertified_components\n"
     "            and all(",
     "            True\n"
     "            and all(",
     "a budget with an uncertified component is claimable"),
    ("claimable_ignores_unestablished_losses",
     "            and all(l.established for l in self.losses)",
     "            and True",
     "a budget with an unestablished loss is claimable"),
    ("claimable_ignores_the_residual",
     "            and self.residual_low > 0.0",
     "            and True",
     "a budget with nothing left after losses is claimable"),
    ("claimable_at_zero_residual",
     "            and self.residual_low > 0.0",
     "            and self.residual_low >= 0.0",
     "a residual of exactly zero bits is claimable"),
    ("verdict_omits_uncertified",
     "        if self.uncertified_components:\n"
     "            names",
     "        if False:\n"
     "            names",
     "the verdict does not name uncertified components"),
    ("verdict_omits_unestablished",
     "        if unestablished:",
     "        if False:",
     "the verdict does not name unestablished losses"),
    ("verdict_omits_no_certified",
     "        if not self.certified_components:\n"
     "            # Named BEFORE",
     "        if False:\n"
     "            # Named BEFORE",
     "an all-unanalysed budget is reported as short of bits instead of unassessed"),
    ("verdict_omits_the_residual",
     "        elif self.residual_low <= 0.0:",
     "        elif False:",
     "the verdict does not say the residual is gone"),
    ("verdict_zero_residual_passes",
     "        elif self.residual_low <= 0.0:",
     "        elif self.residual_low < 0.0:",
     "a residual of exactly zero is not a reason"),
    ("summary_cap_unguarded",
     '            "capped_by": self.binding_component.name if self.certified_components else None,',
     '            "capped_by": self.binding_component.name if True else None,',
     "the summary of an all-unanalysed budget raises instead of answering"),
    ("summary_publishes_absent_minimum",
     '                f"{self.minimum_low:.1f}-{self.minimum_high:.1f}"\n'
     "                if self.certified_components else None",
     '                f"{self.minimum_low:.1f}-{self.minimum_high:.1f}"\n'
     "                if True else None",
     "a minimum nobody measured is published as 0.0-0.0"),
    ("summary_publishes_absent_residual",
     '                f"{self.residual_low:.1f}-{self.residual_high:.1f}"\n'
     "                if self.certified_components else None",
     '                f"{self.residual_low:.1f}-{self.residual_high:.1f}"\n'
     "                if True else None",
     "a residual over an absent minimum is published as a number"),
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
