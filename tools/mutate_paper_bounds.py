"""Mutation campaign for `pqct/paper_bounds.py` (the Gao et al. bound formulas and preconditions).

The module transcribes the stated bounds of Gao et al. 2021/1674:
gamma_bin and its reduced form, the R_bin and R'_bin relation bounds, the
Theorem 1 q/2 precondition, gamma_LE, mu(phi) and both completeness
errors, and the right side of Eq.(2). This campaign asks whether a wrong
formula, constant, gate or refusal is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_paper_bounds.py          # human report, exit 0 = measurable
    python tools/mutate_paper_bounds.py --json   # machine report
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

TARGET = "pqct/paper_bounds.py"

FALLBACK_SLICE_PAPER_BOUNDS = (
    "tests/test_paper_bounds.py",
    "tests/test_parameter_validation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PAPER_BOUNDS


MUTANTS = (
    ("mu_first_term_drops_the_two",
     "Decimal(1) / (Decimal(2) * phi) + Decimal(1)",
     "Decimal(1) / phi + Decimal(1)",
     "mu(phi) uses 1/phi instead of 1/(2*phi) as its first exponent term"),
    ("mu_second_term_phi_not_squared",
     "Decimal(1) / (Decimal(2) * phi * phi)).exp()",
     "Decimal(1) / (Decimal(2) * phi)).exp()",
     "mu(phi) uses 1/(2*phi) instead of 1/(2*phi^2) as its second exponent term"),
    ("mu_returns_the_exponent",
     "* phi * phi)).exp()",
     "* phi * phi))",
     "mu(phi) returns the exponent instead of its exponential"),
    ("mu_gate_admits_zero",
     "    if phi <= 0:",
     "    if phi < 0:",
     "mu(0) divides by zero instead of raising PaperBoundsError"),
    ("mu_skips_decimal_coercion",
     "    phi = Decimal(phi)\n"
     "    if phi <= 0:",
     "    phi = phi\n"
     "    if phi <= 0:",
     "mu(phi) raises TypeError on a float phi instead of coercing it to Decimal"),
    ("kappa_uses_s_plus_one",
     "    return s * (s - 1) // 2",
     "    return s * (s + 1) // 2",
     "kappa is S(S+1)/2 instead of S(S-1)/2"),
    ("kappa_gate_admits_zero",
     "    if s < 1:",
     "    if s < 0:",
     "kappa_for_s(0) returns 0 instead of raising"),
    ("precondition_lhs_is_full_q",
     "    lhs = Decimal(q) / Decimal(2)",
     "    lhs = Decimal(q)",
     "the Theorem 1 precondition compares q instead of q/2"),
    ("precondition_w_phi1_not_squared",
     "    rhs = Decimal(16) * (Decimal(w) * phi1) ** 2 * Decimal(p * k * d)",
     "    rhs = Decimal(16) * (Decimal(w) * phi1) ** 1 * Decimal(p * k * d)",
     "the precondition uses w*phi1 instead of (w*phi1)^2"),
    ("precondition_drops_d",
     "    rhs = Decimal(16) * (Decimal(w) * phi1) ** 2 * Decimal(p * k * d)",
     "    rhs = Decimal(16) * (Decimal(w) * phi1) ** 2 * Decimal(p * k)",
     "the precondition right-hand side omits the ring degree d"),
    ("precondition_not_strict",
     "    return lhs > rhs",
     "    return lhs >= rhs",
     "the precondition holds when q/2 equals the right-hand side, not only when it exceeds it"),
    ("precondition_gate_drops_q",
     "    if min(q, w, p, k, d) <= 0:",
     "    if min(w, p, k, d) <= 0:",
     "a non-positive q returns False instead of raising"),
    ("precondition_phi1_gate_admits_zero",
     "    if phi1 <= 0:\n"
     '        raise PaperBoundsError("phi1 must be positive")',
     "    if phi1 < 0:\n"
     '        raise PaperBoundsError("phi1 must be positive")',
     "phi1 = 0 makes the precondition hold instead of raising"),
    ("gamma_bin_k_squared",
     "Decimal(32) * Decimal(d) * Decimal(p * p) * Decimal(k ** 3) * phi1 ** 4",
     "Decimal(32) * Decimal(d) * Decimal(p * p) * Decimal(k ** 2) * phi1 ** 4",
     "gamma_bin's first inner term uses k^2 instead of k^3"),
    ("gamma_bin_3_becomes_2",
     "+ Decimal(3) * phi2 ** 2 * Decimal(B * B) * Decimal(m * m)",
     "+ Decimal(2) * phi2 ** 2 * Decimal(B * B) * Decimal(m * m)",
     "gamma_bin's second inner term uses 2 instead of 3"),
    ("gamma_bin_front_w_squared",
     "(Decimal(d ** 3) * Decimal(w ** 3)).sqrt()",
     "(Decimal(d ** 3) * Decimal(w ** 2)).sqrt()",
     "gamma_bin's prefactor uses w^2 instead of w^3 under the root"),
    ("gamma_bin_inner_not_rooted",
     "    return front * inner.sqrt()",
     "    return front * inner",
     "gamma_bin multiplies by the inner sum instead of its square root"),
    ("gamma_bin_gate_drops_k",
     "    if min(p, d, w, k, B, m) <= 0:",
     "    if min(p, d, w, B, m) <= 0:",
     "gamma_bin accepts k = 0 instead of raising"),
    ("gamma_bin_phi2_gate_dropped",
     "    if phi1 <= 0 or phi2 <= 0:\n"
     '        raise PaperBoundsError("phi1 and phi2 must be positive")\n'
     "    inner = (",
     "    if phi1 <= 0:\n"
     '        raise PaperBoundsError("phi1 and phi2 must be positive")\n'
     "    inner = (",
     "gamma_bin accepts phi2 = 0 instead of raising"),
    ("rbin_not_rooted",
     "    return Decimal(B) * Decimal(m * d).sqrt()",
     "    return Decimal(B) * Decimal(m * d)",
     "R_bin's bound is B*m*d instead of B*sqrt(m*d)"),
    ("rbin_prime_drops_phi2",
     "Decimal(8) * Decimal(m * d) * Decimal(w * w) * Decimal(p * p) * phi2 * Decimal(B)",
     "Decimal(8) * Decimal(m * d) * Decimal(w * w) * Decimal(p * p) * Decimal(B)",
     "R'_bin's bound omits phi2"),
    ("rbin_prime_root_drops_3",
     "        * Decimal(3 * m * d).sqrt()",
     "        * Decimal(m * d).sqrt()",
     "R'_bin's bound uses sqrt(m*d) instead of sqrt(3*m*d)"),
    ("rbin_prime_phi2_gate_admits_zero",
     "    if phi2 <= 0:",
     "    if phi2 < 0:",
     "R'_bin's bound returns 0 for phi2 = 0 instead of raising"),
    ("completeness1_uses_phi1_twice",
     "    return Decimal(1) - Decimal(1) / (mu_phi(Decimal(phi1)) * mu_phi(Decimal(phi2)))",
     "    return Decimal(1) - Decimal(1) / (mu_phi(Decimal(phi1)) * mu_phi(Decimal(phi1)))",
     "Protocol 1 completeness error ignores phi2 and squares mu(phi1)"),
    ("completeness1_not_complemented",
     "    return Decimal(1) - Decimal(1) / (mu_phi(Decimal(phi1)) * mu_phi(Decimal(phi2)))",
     "    return Decimal(1) / (mu_phi(Decimal(phi1)) * mu_phi(Decimal(phi2)))",
     "Protocol 1 completeness error returns the acceptance probability instead of 1 minus it"),
    ("completeness5_drops_phi3",
     "mu_phi(Decimal(phi1)) * mu_phi(Decimal(phi2)) * mu_phi(Decimal(phi3))",
     "mu_phi(Decimal(phi1)) * mu_phi(Decimal(phi2))",
     "Protocol 5 completeness error omits mu(phi3)"),
    ("reduced_bbin_s_squared",
     "Decimal(S ** 3)",
     "Decimal(S ** 2)",
     "B_Bin uses S^2 instead of S^3"),
    ("reduced_bbin_s_not_plus_one",
     "Decimal(m * m) * Decimal(S + 1)",
     "Decimal(m * m) * Decimal(S)",
     "B_Bin's second term uses S instead of S+1"),
    ("reduced_wp_sum_extra_term",
     "for i in range(S))",
     "for i in range(S + 1))",
     "the (wp)^i sum in B_Amor runs to S instead of S-1"),
    ("reduced_amor_w_exponent_kappa",
     "Decimal(w) ** (kap - 1)",
     "Decimal(w) ** kap",
     "B_Amor uses w^kappa instead of w^(kappa-1)"),
    ("reduced_min_not_max",
     "    return max(b_bin, b_amor)",
     "    return min(b_bin, b_amor)",
     "the reduced gamma_bin is the smaller of B_Bin and B_Amor instead of the larger"),
    ("reduced_kappa_of_s_plus_one",
     "    kap = kappa_for_s(S)",
     "    kap = kappa_for_s(S + 1)",
     "B_Amor uses kappa of S+1 instead of kappa of S"),
    ("reduced_gate_drops_s",
     "    if min(p, d, w, k, S, B, m) <= 0:",
     "    if min(p, d, w, k, B, m) <= 0:",
     "S = 0 reaches kappa_for_s and raises its message instead of the reduced bound's own"),
    ("eq2_drops_d",
     "    exponent = 2.0 * sqrt(n_module * d * log2(q) * log2(float(delta)))",
     "    exponent = 2.0 * sqrt(n_module * log2(q) * log2(float(delta)))",
     "the Eq.(2) exponent omits the ring degree d"),
    ("eq2_max_not_min",
     "    return min(Decimal(q), Decimal(2) ** Decimal(str(exponent)))",
     "    return max(Decimal(q), Decimal(2) ** Decimal(str(exponent)))",
     "Eq.(2)'s right-hand side is the larger of q and the power instead of the smaller"),
    ("eq2_delta_gate_admits_one",
     "delta <= 1:",
     "delta < 1:",
     "delta = 1 returns 1 instead of raising"),
    ("gamma_le_omega_not_squared",
     "    inner = Decimal(omega_l1 * omega_l1 + s + 1)",
     "    inner = Decimal(omega_l1 + s + 1)",
     "gamma_LE uses ||omega||_1 instead of its square under the root"),
    ("gamma_le_drops_phi3",
     "    return Decimal(4) * phi3 * Decimal(m * d)",
     "    return Decimal(4) * Decimal(m * d)",
     "gamma_LE omits phi3"),
    ("gamma_le_s_gate_admits_zero",
     " or s < 1:",
     " or s < 0:",
     "gamma_LE accepts S = 0 instead of raising"),
    ("gamma_le_gate_drops_omega",
     "    if min(m, d, B, w, p, omega_l1) <= 0",
     "    if min(m, d, B, w, p) <= 0",
     "gamma_LE accepts omega_l1 = 0 instead of raising"),
    ("gamma_bin_phi1_squared",
     "Decimal(k ** 3) * phi1 ** 4",
     "Decimal(k ** 3) * phi1 ** 2",
     "gamma_bin's first inner term uses phi1^2 instead of phi1^4"),
    ("reduced_returns_b_bin_only",
     "    return max(b_bin, b_amor)",
     "    return b_bin",
     "the reduced gamma_bin ignores B_Amor and always returns B_Bin"),
    ("eq2_log2_q_is_bit_length",
     "log2(q) * log2(float(delta))",
     "q.bit_length() * log2(float(delta))",
     "the Eq.(2) exponent uses q.bit_length() (floor(log2 q) + 1) instead of log2(q)"),
    ("eq2_gate_drops_q",
     "    if min(n_module, d, q) <= 0",
     "    if min(n_module, d) <= 0",
     "q = 0 or q < 0 reaches math.log2 and raises a plain ValueError instead of PaperBoundsError"),
    ("phi3_gate_admits_zero",
     "    if phi3 <= 0:",
     "    if phi3 < 0:",
     "gamma_LE returns 0 for phi3 = 0 instead of raising"),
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
