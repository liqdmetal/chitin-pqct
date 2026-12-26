"""Mutation campaign for `pqct/cancellation_bound.py` (the shortest-cancellation bound).

The module computes the Gaussian-heuristic estimate for the shortest
small-norm cancellation sum zeta^i d_i = 0, brute-forces the true shortest
over a small coefficient box, checks whether zeta annihilates a small
monomial, and publishes an assessment. This campaign asks whether a wrong
term, search, gate or published field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_cancellation_bound.py          # human report, exit 0 = measurable
    python tools/mutate_cancellation_bound.py --json   # machine report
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

TARGET = "pqct/cancellation_bound.py"

FALLBACK_SLICE_CANCELLATION_BOUND = (
    "tests/test_cancellation_bound.py",
    "tests/test_zeta_cancellation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_CANCELLATION_BOUND


MUTANTS = (
    ("lattice_bound_not_refuted_by_default",
     "    refuted: bool = field(default=True, init=False)",
     "    refuted: bool = field(default=False, init=False)",
     "a LatticeBound built without the flag no longer marks itself refuted"),
    ("dimension_ignores_accounts",
     "        return self.accounts * self.ring_degree",
     "        return 2 * self.ring_degree",
     "the lattice dimension is always 2n, whatever the account count"),
    ("log2_determinant_scales_with_accounts",
     "        return self.ring_degree * math.log2(self.modulus)",
     "        return self.dimension * math.log2(self.modulus)",
     "the determinant is q^(S*n) instead of q^n"),
    ("log2_determinant_natural_log",
     "        return self.ring_degree * math.log2(self.modulus)",
     "        return self.ring_degree * math.log(self.modulus)",
     "the log2 determinant is computed with a natural log"),
    ("root_determinant_divides_by_degree",
     "        root_determinant = 2.0 ** (self.log2_determinant / dimension)",
     "        root_determinant = 2.0 ** (self.log2_determinant / self.ring_degree)",
     "the root determinant is det^(1/n) instead of det^(1/dim)"),
    ("heuristic_drops_pi",
     "        return math.sqrt(dimension / (2.0 * math.pi * math.e)) \\",
     "        return math.sqrt(dimension / (2.0 * math.e)) \\",
     "the Gaussian heuristic prefactor omits pi"),
    ("exceeds_budget_inclusive",
     "        return self.gaussian_heuristic > norm_budget",
     "        return self.gaussian_heuristic >= norm_budget",
     "a heuristic exactly equal to the budget counts as exceeding it"),
    ("summary_default_budget_two",
     "    def summary(self, norm_budget: float = 1.0) -> dict:",
     "    def summary(self, norm_budget: float = 2.0) -> dict:",
     "the summary's default norm budget is 2 instead of 1"),
    ("summary_dimension_is_degree",
     '            "lattice_dimension": self.dimension,',
     '            "lattice_dimension": self.ring_degree,',
     "the summary publishes n as the lattice dimension"),
    ("summary_exceeded_ignores_budget",
     '            "budget_exceeded": self.exceeds_budget(norm_budget),',
     '            "budget_exceeded": self.exceeds_budget(1.0),',
     "the summary's budget_exceeded flag always tests against a budget of 1"),
    ("margin_bits_clamp_dropped",
     "                self.log2_gaussian_heuristic - math.log2(max(norm_budget, 1)),",
     "                self.log2_gaussian_heuristic - math.log2(norm_budget),",
     "a budget below 1 is no longer clamped to 1 in the margin bits"),
    ("paper_default_three_accounts",
     "def paper_bound(accounts: int = 2) -> LatticeBound:",
     "def paper_bound(accounts: int = 3) -> LatticeBound:",
     "the paper bound defaults to three accounts"),
    ("paper_modulus_last_term_negated",
     "        modulus=2 ** 49 - 2 ** 18 + 2 ** 9 + 1,",
     "        modulus=2 ** 49 - 2 ** 18 + 2 ** 9 - 1,",
     "the paper modulus is two lower than 2^49 - 2^18 + 2^9 + 1"),
    ("paper_accounts_not_passed",
     "        accounts=accounts,\n"
     "    )",
     "        accounts=2,\n"
     "    )",
     "paper_bound ignores its accounts argument"),
    ("negacyclic_wrap_adds",
     "                out[index - n] = (out[index - n] - a * b) % q",
     "                out[index - n] = (out[index - n] + a * b) % q",
     "products past degree n wrap with a plus sign, i.e. modulo x^n - 1"),
    ("negacyclic_skips_unit_left",
     "        if a == 0:",
     "        if a == 1:",
     "terms whose left coefficient is 1 are dropped from the product"),
    ("centered_maps_half_negative",
     "    return tuple(v - q if v > half else v for v in values)",
     "    return tuple(v - q if v >= half else v for v in values)",
     "the residue q//2 is mapped to a negative representative"),
    ("gate_admits_zero_degree",
     "    if n <= 0 or q <= 1:",
     "    if n < 0 or q <= 1:",
     "n = 0 is accepted instead of refused"),
    ("gate_admits_unit_modulus",
     "    if n <= 0 or q <= 1:",
     "    if n <= 0 or q < 1:",
     "q = 1 is accepted instead of refused"),
    ("gate_admits_zero_radius",
     "    if search_radius < 1:",
     "    if search_radius < 0:",
     "a search radius of 0 is accepted instead of refused"),
    ("space_limit_raised",
     "    if (2 * search_radius + 1) ** n > 3_000_000:",
     "    if (2 * search_radius + 1) ** n > 5_000_000:",
     "search spaces between three and five million are accepted"),
    ("space_limit_lowered",
     "    if (2 * search_radius + 1) ** n > 3_000_000:",
     "    if (2 * search_radius + 1) ** n > 1_000_000:",
     "search spaces between one and three million are refused"),
    ("search_omits_top_value",
     "    values = range(-search_radius, search_radius + 1)",
     "    values = range(-search_radius, search_radius)",
     "the coefficient +radius is never tried"),
    ("zero_skip_inverted",
     "        if all(value == 0 for value in candidate):",
     "        if all(value != 0 for value in candidate):",
     "d = 0 is searched and every fully nonzero d is skipped"),
    ("forced_block_not_centered",
     "        forced = _centered(product, q)",
     "        forced = product",
     "the zeta*d block is measured on residues in [0, q) instead of centered"),
    ("norm_drops_d_block",
     "            max(abs(value) for value in candidate),\n",
     "            0,\n",
     "the norm ignores the d block"),
    ("norm_drops_forced_block",
     "            max(abs(value) for value in forced),\n",
     "            0,\n",
     "the norm ignores the zeta*d block"),
    ("ties_replace_witness",
     "        if best_norm is None or norm < best_norm:",
     "        if best_norm is None or norm <= best_norm:",
     "a later d of equal norm replaces the first witness found"),
    ("default_radius_two",
     "                        search_radius: int = 1) -> dict:",
     "                        search_radius: int = 2) -> dict:",
     "the default search radius is 2 instead of 1"),
    ("degenerate_skips_minus_two",
     "        for value in (1, -1, 2, -2):",
     "        for value in (1, -1, 2):",
     "the monomial -2*x^i is never tested as an annihilator"),
    ("degenerate_any_zero_entry",
     "            if all(entry == 0 for entry in product):",
     "            if any(entry == 0 for entry in product):",
     "a product with a single zero coefficient counts as annihilated"),
    ("annihilator_list_three",
     '        "annihilators": annihilators[:4],',
     '        "annihilators": annihilators[:3],',
     "only three annihilators are published"),
    ("degenerate_verdict_inverted",
     "            if annihilators else",
     "            if not annihilators else",
     "the degenerate and non-degenerate verdicts are swapped"),
    ("assessment_peak_four",
     "    challenge_peak = 8          # paper profile (d, w, p) = (64, 56, 8)",
     "    challenge_peak = 4          # paper profile (d, w, p) = (64, 56, 8)",
     "the corrected margin uses a challenge peak of 4 instead of the paper's 8"),
    ("assessment_blocked_inclusive",
     '            "blocked": challenge_peak > norm_budget,',
     '            "blocked": challenge_peak >= norm_budget,',
     "a budget equal to the peak is reported as still blocking cancellations"),
    ("assessment_margin_clamped_at_one",
     '            "margin_factor": round(challenge_peak / max(norm_budget, 1e-9), 2),',
     '            "margin_factor": round(challenge_peak / max(norm_budget, 1.0), 2),',
     "a budget below 1 is clamped to 1 in the margin factor"),
    ("assessment_accounts_not_passed",
     "    bound = paper_bound(accounts)",
     "    bound = paper_bound()",
     "the refuted heuristic is always the two-account one"),
    ("assessment_budget_not_passed",
     "    heuristic = bound.summary(norm_budget)",
     "    heuristic = bound.summary()",
     "the refuted heuristic's summary always uses a budget of 1"),
    ("assessment_default_budget_two",
     "def assessment(norm_budget: float = 1.0, accounts: int = 2) -> dict:",
     "def assessment(norm_budget: float = 2.0, accounts: int = 2) -> dict:",
     "the assessment's default norm budget is 2 instead of 1"),
    ("assessment_margin_budget_constant",
     '            "norm_budget": norm_budget,\n'
     '            "blocked"',
     '            "norm_budget": 1.0,\n'
     '            "blocked"',
     "the corrected margin always publishes a norm budget of 1"),
    ("summary_budget_constant",
     '            "norm_budget": norm_budget,\n'
     '            "budget_exceeded"',
     '            "norm_budget": 1.0,\n'
     '            "budget_exceeded"',
     "the summary always publishes a norm budget of 1, whatever budget it was given"),
    ("witness_published_as_residues",
     "            best_d = candidate",
     "            best_d = reduced",
     "the witness d is published as residues in [0, q) instead of signed coefficients"),
    ("zero_divisor_always_true",
     '        "zero_divisor_found": bool(annihilators),',
     '        "zero_divisor_found": True,',
     "every challenge is reported as a zero divisor"),
    ("annihilators_last_four",
     '        "annihilators": annihilators[:4],',
     '        "annihilators": annihilators[-4:],',
     "the last four annihilators found are published instead of the first four"),
    ("annihilator_coeff_mod_q_minus_one",
     "            coeffs[position] = value % q",
     "            coeffs[position] = value % (q - 1)",
     "the monomial coefficients are reduced mod q - 1, so -1 and -2 become q - 2 and q - 3"),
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
