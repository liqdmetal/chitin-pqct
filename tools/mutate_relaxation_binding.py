"""Mutation campaign for `pqct/relaxation_binding.py` (the relaxation-binding accounting).

The module measures the relaxation factor y = x_i - x_j on sampled challenge
pairs, measures the norm of the strict-collision vector that clearing two
relaxations produces, and compares the inflation with the 4p^2 the paper's
binding parameter carries. This campaign asks whether a wrong norm, a bound
that is always met, or a measurement taken over the wrong vector is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_relaxation_binding.py          # human report, exit 0 = measurable
    python tools/mutate_relaxation_binding.py --json   # machine report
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

TARGET = "pqct/relaxation_binding.py"

FALLBACK_SLICE_RELAXATION_BINDING = (
    "tests/test_relaxation_binding.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_RELAXATION_BINDING


MUTANTS = (
    ("centering_removed",
     "    return tuple(c if c <= q // 2 else c - q for c in value.coeffs)",
     "    return tuple(c if True else c - q for c in value.coeffs)",
     "coefficients above q/2 are not centred"),
    ("centering_boundary_moved",
     "    return tuple(c if c <= q // 2 else c - q for c in value.coeffs)",
     "    return tuple(c if c < q // 2 else c - q for c in value.coeffs)",
     "the coefficient q//2 is centred to a negative value"),
    ("inf_norm_is_the_signed_maximum",
     "    return max(abs(c) for c in _centered(value))",
     "    return max(c for c in _centered(value))",
     "a large negative coefficient does not count toward the norm"),
    ("weight_counts_only_positives",
     "    return sum(1 for c in _centered(value) if c != 0)",
     "    return sum(1 for c in _centered(value) if c > 0)",
     "negative coefficients are not counted in the weight"),
    ("structural_inf_bound_is_p",
     "        return 2 * self.challenge_peak",
     "        return 1 * self.challenge_peak",
     "the structural bound on |y| is p, not 2p"),
    ("structural_weight_bound_is_w",
     "        return 2 * self.challenge_weight",
     "        return 1 * self.challenge_weight",
     "the structural weight bound is w, not 2w"),
    ("within_ignores_the_inf_norm",
     "        return (self.max_y_inf <= self.structural_inf_bound\n"
     "                and self.max_y_weight <= self.structural_weight_bound)",
     "        return (True\n"
     "                and self.max_y_weight <= self.structural_weight_bound)",
     "a relaxation above 2p is within the structural bound"),
    ("within_ignores_the_weight",
     "        return (self.max_y_inf <= self.structural_inf_bound\n"
     "                and self.max_y_weight <= self.structural_weight_bound)",
     "        return (self.max_y_inf <= self.structural_inf_bound\n"
     "                and True)",
     "a relaxation heavier than 2w is within the structural bound"),
    ("within_needs_only_one",
     "        return (self.max_y_inf <= self.structural_inf_bound\n"
     "                and self.max_y_weight <= self.structural_weight_bound)",
     "        return (self.max_y_inf <= self.structural_inf_bound\n"
     "                or self.max_y_weight <= self.structural_weight_bound)",
     "one of the two bounds is enough"),
    ("within_excludes_the_bound_itself",
     "        return (self.max_y_inf <= self.structural_inf_bound\n"
     "                and self.max_y_weight <= self.structural_weight_bound)",
     "        return (self.max_y_inf < self.structural_inf_bound\n"
     "                and self.max_y_weight <= self.structural_weight_bound)",
     "a relaxation exactly at 2p is outside the bound"),
    ("all_samples_are_one_challenge",
     '            sample_sparse_challenge(b"relax" + i.to_bytes(4, "big"), params, weight_w, peak_p)',
     '            sample_sparse_challenge(b"relax" + (0).to_bytes(4, "big"), params, weight_w, peak_p)',
     "every sampled challenge is the same one, so every y is zero"),
    ("pairs_are_added",
     "            y = xs[i].sub(xs[j])",
     "            y = xs[i].add(xs[j])",
     "the measured element is x_i + x_j"),
    ("max_inf_keeps_only_the_last_pair",
     "            max_inf = max(max_inf, inf_norm(y))",
     "            max_inf = inf_norm(y)",
     "the reported maximum is the last pair's norm"),
    ("max_weight_keeps_only_the_last_pair",
     "            max_w = max(max_w, weight(y))",
     "            max_w = weight(y)",
     "the reported maximum weight is the last pair's"),
    ("bound_fields_swapped",
     "    return RelaxationBound(peak_p, weight_w, samples, max_inf, max_w)",
     "    return RelaxationBound(peak_p, weight_w, samples, max_w, max_inf)",
     "the maximum norm and maximum weight are stored under each other's name"),
    ("collision_inf_is_the_smaller",
     "        return max(self.collision_message_inf, self.collision_randomness_inf)",
     "        return min(self.collision_message_inf, self.collision_randomness_inf)",
     "the collision norm is the smaller of its two parts"),
    ("honest_inf_is_the_smaller",
     "        return max(self.honest_message_inf, self.honest_randomness_inf)",
     "        return min(self.honest_message_inf, self.honest_randomness_inf)",
     "the honest norm is the smaller of its two parts"),
    ("inflation_not_divided",
     "        return self.collision_inf / max(1, self.honest_inf)",
     "        return self.collision_inf / max(1, 1)",
     "the inflation factor is the collision norm itself"),
    ("paper_factor_is_4p",
     "        return 4 * peak_p * peak_p",
     "        return 4 * peak_p * 1",
     "the paper factor is 4p, not 4p^2"),
    ("accounting_always_within",
     "        return self.inflation_factor <= self.paper_factor(peak_p)",
     "        return True",
     "any inflation is within the paper accounting"),
    ("accounting_excludes_the_factor_itself",
     "        return self.inflation_factor <= self.paper_factor(peak_p)",
     "        return self.inflation_factor < self.paper_factor(peak_p)",
     "an inflation of exactly 4p^2 is outside the accounting"),
    ("cross_term_added",
     "            ya.mul(a).sub(yb.mul(b)) for a, b in zip(a_list, b_list)",
     "            ya.mul(a).add(yb.mul(b)) for a, b in zip(a_list, b_list)",
     "the collision vector adds its two terms"),
    ("message_cross_uses_the_wrong_relaxations",
     "    msg = cross(d_ij, d_jk, y_jk, y_ij)",
     "    msg = cross(d_ij, d_jk, y_ij, y_jk)",
     "each message opening is scaled by its own relaxation"),
    ("randomness_cross_reads_the_messages",
     "    rnd = cross(r_ij, r_jk, y_jk, y_ij)",
     "    rnd = cross(d_ij, d_jk, y_jk, y_ij)",
     "the randomness part of the collision is the message part"),
    ("honest_message_reads_one_opening",
     "        honest_message_inf=max(inf_norm(v) for v in (*d_ij, *d_jk)),",
     "        honest_message_inf=max(inf_norm(v) for v in (*d_ij, *d_ij)),",
     "the honest message norm ignores the second opening"),
    ("honest_randomness_reads_the_messages",
     "        honest_randomness_inf=max(inf_norm(v) for v in (*r_ij, *r_jk)),",
     "        honest_randomness_inf=max(inf_norm(v) for v in (*d_ij, *d_jk)),",
     "the honest randomness norm is the message norm"),
    ("relaxation_inf_is_the_smaller",
     "        relaxation_inf=max(inf_norm(y_ij), inf_norm(y_jk)),",
     "        relaxation_inf=min(inf_norm(y_ij), inf_norm(y_jk)),",
     "the relaxation norm is the smaller of the two"),
    ("collision_message_reads_the_randomness",
     "        collision_message_inf=max(inf_norm(v) for v in msg),",
     "        collision_message_inf=max(inf_norm(v) for v in rnd),",
     "the collision message norm is the randomness norm"),
    ("collision_randomness_reads_the_messages",
     "        collision_randomness_inf=max(inf_norm(v) for v in rnd),",
     "        collision_randomness_inf=max(inf_norm(v) for v in msg),",
     "the collision randomness norm is the message norm"),
    ("accounting_ignores_its_arguments",
     "    gb = gamma_bin_reduced(peak_p, *profile)",
     "    gb = gamma_bin_reduced(8, 64, 56, 64, 2, Decimal(15), Decimal(15), 1, 60)",
     "gamma_bin is computed at the default profile whatever is passed"),
    ("two_relaxations_is_a_cube",
     "    two_relaxations = RelaxationBound(peak_p, weight_w, 0, 0, 0).structural_inf_bound ** 2",
     "    two_relaxations = RelaxationBound(peak_p, weight_w, 0, 0, 0).structural_inf_bound ** 3",
     "two relaxation factors are (2p)^3"),
    ("leading_factor_is_4p",
     '        "gamma_bin_leading_factor": float(leading),',
     '        "gamma_bin_leading_factor": float(leading / peak_p),',
     "the reported leading factor is 4p"),
    ("gamma_bin_not_reported",
     '        "gamma_bin_reduced": float(gb),',
     '        "gamma_bin_reduced": float(0),',
     "the reported gamma_bin is zero"),
    ("assessment_ignores_its_parameters",
     "    params = params or ToyParameters(n=8, q=12289, k=1)",
     "    params = ToyParameters(n=8, q=12289, k=1)",
     "the assessment runs on the default ring whatever is passed"),
    ("assessment_inf_reads_weight",
     '            "max_y_inf_seen": rb.max_y_inf,',
     '            "max_y_inf_seen": rb.max_y_weight,',
     "the assessment reports the weight as the norm"),
    ("assessment_bound_reads_weight_bound",
     '            "bound_2p": rb.structural_inf_bound,',
     '            "bound_2p": rb.structural_weight_bound,',
     "the assessment reports 2w as 2p"),
    ("assessment_weight_reads_inf",
     '            "max_y_weight_seen": rb.max_y_weight,',
     '            "max_y_weight_seen": rb.max_y_inf,',
     "the assessment reports the norm as the weight"),
    ("assessment_within_fixed",
     '            "within": rb.within_structural,',
     '            "within": True,',
     "the assessment says within whatever was measured"),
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
