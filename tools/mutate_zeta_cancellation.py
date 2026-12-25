"""Mutation campaign for `pqct/zeta_cancellation.py` (the attack on the non-adaptive zeta proposal).

The module builds the trivial cancellation of the aggregate check under a
non-adaptive zeta, measures the norm inflation it costs, and assesses
whether the aggregate check contributes soundness at a given budget. This
campaign asks whether a wrong deviation, norm, comparison or verdict is
noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_zeta_cancellation.py          # human report, exit 0 = measurable
    python tools/mutate_zeta_cancellation.py --json   # machine report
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

TARGET = "pqct/zeta_cancellation.py"

FALLBACK_SLICE_ZETA_CANCELLATION = (
    "tests/test_zeta_cancellation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_ZETA_CANCELLATION


MUTANTS = (
    ("within_budget_strict",
     "        return self.max_coefficient <= self.norm_budget",
     "        return self.max_coefficient < self.norm_budget",
     "a deviation whose peak equals the budget is reported as outside it"),
    ("exploitable_ignores_found",
     "        return self.found and self.within_budget",
     "        return self.within_budget",
     "a result is exploitable whenever it is within budget, even with no cancellation found"),
    ("exploitable_ignores_budget",
     "        return self.found and self.within_budget",
     "        return self.found",
     "a result is exploitable whenever a cancellation is found, whatever its size"),
    ("summary_zeta_known_negated",
     '            "zeta_known": self.zeta_known,',
     '            "zeta_known": not self.zeta_known,',
     "the summary reports the opposite of whether zeta was known"),
    ("summary_found_is_budget",
     '            "found_cancellation": self.found,',
     '            "found_cancellation": self.within_budget,',
     "the summary reports the budget test as whether a cancellation was found"),
    ("summary_max_is_budget",
     '            "max_coefficient": self.max_coefficient,',
     '            "max_coefficient": self.norm_budget,',
     "the summary reports the budget as the deviation's peak coefficient"),
    ("summary_budget_is_max",
     '            "norm_budget": self.norm_budget,',
     '            "norm_budget": self.max_coefficient,',
     "the summary reports the peak coefficient as the budget"),
    ("summary_within_is_exploitable",
     '            "within_norm_budget": self.within_budget,',
     '            "within_norm_budget": self.exploitable,',
     "the summary reports exploitability as the budget test"),
    ("summary_exploitable_is_within",
     '            "exploitable": self.exploitable,',
     '            "exploitable": self.within_budget,',
     "the summary reports the budget test alone as exploitability"),
    ("verdict_keyed_on_budget",
     "                if self.exploitable else",
     "                if self.within_budget else",
     "the verdict says no soundness whenever the deviation is within budget, even if nothing cancels"),
    ("accounts_gate_off_by_one",
     "    if accounts < 2:",
     "    if accounts < 3:",
     "two accounts are refused although two suffice to cancel"),
    ("accounts_gate_admits_one",
     "    if accounts < 2:",
     "    if accounts < 1:",
     "a single account is accepted"),
    ("accounts_gate_message",
     '        raise CancellationError("need at least two accounts to cancel")',
     '        raise CancellationError("need at least one account to cancel")',
     "the refusal names the wrong minimum"),
    ("default_budget_zero",
     "                         norm_budget: int = 1) -> CancellationResult:",
     "                         norm_budget: int = 0) -> CancellationResult:",
     "the default norm budget of trivial_cancellation is 0 instead of 1"),
    ("unit_doubled",
     "    # Smallest possible nonzero deviation on the second account.\n"
     "    unit = bounded_ring_element((1,) + (0,) * (params.n - 1), params)",
     "    # Smallest possible nonzero deviation on the second account.\n"
     "    unit = bounded_ring_element((2,) + (0,) * (params.n - 1), params)",
     "the second account's deviation is 2 instead of the unit 1"),
    ("forced_sign_dropped",
     "    forced = zeta.mul(unit).scalar_mul(-1)",
     "    forced = zeta.mul(unit).scalar_mul(1)",
     "the forced deviation is +zeta*d_1, which does not cancel"),
    ("forced_ignores_zeta",
     "    forced = zeta.mul(unit).scalar_mul(-1)",
     "    forced = unit.scalar_mul(-1)",
     "the forced deviation is -d_1 instead of -zeta*d_1"),
    ("padding_one_too_many",
     "        RingElement.zero(params) for _ in range(accounts - 2)",
     "        RingElement.zero(params) for _ in range(accounts - 1)",
     "one more deviation than there are accounts is returned"),
    ("check_not_accumulated",
     "        total = total.add(power.mul(deviation))",
     "        total = power.mul(deviation)",
     "the cancellation check keeps only the last weighted term"),
    ("check_power_not_advanced",
     "        power = power.mul(zeta)",
     "        power = power",
     "every account is weighted by 1 instead of zeta^i in the check"),
    ("check_all_nonzero",
     "    cancels = all(value == 0 for value in total.coeffs)",
     "    cancels = all(value != 0 for value in total.coeffs)",
     "the check reports a cancellation only when every coefficient of the sum is nonzero"),
    ("largest_signed",
     "        (max((abs(c) for c in centered_coefficients(d)), default=0)",
     "        (max((c for c in centered_coefficients(d)), default=0)",
     "the peak coefficient ignores negative coefficients"),
    ("largest_raw_coeffs",
     "        (max((abs(c) for c in centered_coefficients(d)), default=0)",
     "        (max((abs(c) for c in d.coeffs), default=0)",
     "the peak coefficient is taken over canonical residues, not centred ones"),
    ("largest_min_over_accounts",
     "    largest = max(",
     "    largest = min(",
     "the reported peak is the smallest per-account peak"),
    ("result_zeta_unknown",
     "        zeta_known=True,",
     "        zeta_known=False,",
     "the result says zeta was not known"),
    ("result_budget_dropped",
     "        norm_budget=norm_budget,\n"
     "    )",
     "        norm_budget=1,\n"
     "    )",
     "the result ignores the budget passed in and records 1"),
    ("inflation_unit_doubled",
     "    unit = bounded_ring_element((1,) + (0,) * (params.n - 1), params)\n"
     "    product = zeta.mul(unit)",
     "    unit = bounded_ring_element((2,) + (0,) * (params.n - 1), params)\n"
     "    product = zeta.mul(unit)",
     "the inflation is measured on a deviation of 2, not the unit"),
    ("inflation_zeta_raw",
     "    zeta_coeffs = centered_coefficients(zeta)",
     "    zeta_coeffs = zeta.coeffs",
     "zeta's peak is taken over canonical residues, not centred ones"),
    ("inflation_product_raw",
     "    product_coeffs = centered_coefficients(product)",
     "    product_coeffs = product.coeffs",
     "the product's norm is taken over canonical residues, not centred ones"),
    ("nonzero_counts_positive",
     "    nonzero = sum(1 for c in zeta_coeffs if c != 0)",
     "    nonzero = sum(1 for c in zeta_coeffs if c > 0)",
     "only positive coefficients of zeta are counted as nonzero"),
    ("peak_signed",
     "    peak = max((abs(c) for c in zeta_coeffs), default=0)",
     "    peak = max((c for c in zeta_coeffs), default=0)",
     "zeta's peak ignores negative coefficients"),
    ("unit_norm_published_wrong",
     '        "unit_infinity_norm": 1,',
     '        "unit_infinity_norm": 2,',
     "the published unit infinity norm is 2"),
    ("product_norm_signed",
     '        "product_infinity_norm": max(\n'
     "            (abs(c) for c in product_coeffs), default=0",
     '        "product_infinity_norm": max(\n'
     "            (c for c in product_coeffs), default=0",
     "the product's infinity norm ignores negative coefficients"),
    ("inflation_is_sparsity",
     '        "inflation": max((abs(c) for c in product_coeffs), default=0),',
     '        "inflation": nonzero,',
     "the published inflation is zeta's count of nonzero coefficients"),
    ("assessment_three_accounts",
     "    result = trivial_cancellation(zeta, accounts=2, norm_budget=norm_budget)",
     "    result = trivial_cancellation(zeta, accounts=3, norm_budget=norm_budget)",
     "the assessment searches over three accounts instead of two"),
    ("assessment_budget_dropped",
     "    result = trivial_cancellation(zeta, accounts=2, norm_budget=norm_budget)",
     "    result = trivial_cancellation(zeta, accounts=2)",
     "the assessment's search ignores the budget passed in"),
    ("assessment_default_budget",
     "def assessment(zeta: RingElement, norm_budget: int = 1) -> dict:",
     "def assessment(zeta: RingElement, norm_budget: int = 2) -> dict:",
     "the default norm budget of assessment is 2 instead of 1"),
    ("finding_quotes_sparsity",
     '            f"{inflation[\'product_infinity_norm\']}, versus a budget of "',
     '            f"{inflation[\'zeta_nonzero_coefficients\']}, versus a budget of "',
     "the finding quotes zeta's sparsity as the inflated norm"),
    ("finding_keyed_on_found",
     "               if result.exploitable else",
     "               if result.found else",
     "the finding says WITHIN budget whenever a cancellation was found"),
    ("status_closed",
     '        "status": "NARROWED, not closed",',
     '        "status": "CLOSED",',
     "the assessment claims the question is closed"),
    ("verdict_always_yes",
     "                if self.exploitable else",
     "                if True else",
     "the verdict always says the aggregate check contributes no soundness"),
    ("padding_with_unit",
     "        RingElement.zero(params) for _ in range(accounts - 2)",
     "        unit for _ in range(accounts - 2)",
     "the extra accounts are padded with the unit instead of zero, so nothing cancels beyond two accounts"),
    ("found_negated",
     "        found=cancels,",
     "        found=not cancels,",
     "the result reports a cancellation exactly when the check fails"),
    ("finding_quotes_peak_as_budget",
     '            f"{norm_budget}. On this instance the forced deviation is "',
     '            f"{result.max_coefficient}. On this instance the forced deviation is "',
     "the finding quotes the deviation's peak as the budget"),
    ("gap_minimum_below_p",
     '            "the minimum is ALSO p (flat across q from 97 to 12289), so "',
     '            "the minimum is BELOW p (flat across q from 97 to 12289), so "',
     "the residual gap says the brute-force minimum is below p"),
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
