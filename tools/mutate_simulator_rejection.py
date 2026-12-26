"""Mutation campaign for `pqct/simulator_rejection.py` (the SHVZK simulator's accept-or-abort decision).

The module makes the SHVZK simulator's accept or abort decision: it draws a
uniform value from an injected XOF source and accepts when that value is below
1/mu(phi), with a gate requiring the probability to lie in (0,1]. It also counts
acceptances over seeded draws and compares honest and simulator acceptance rates
against a target within a tolerance. This campaign asks whether a wrong rate,
draw, gate or tolerance check is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_simulator_rejection.py          # human report, exit 0 = measurable
    python tools/mutate_simulator_rejection.py --json   # machine report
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

TARGET = "pqct/simulator_rejection.py"

FALLBACK_SLICE_SIMULATOR_REJECTION = (
    "tests/test_simulator_rejection.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_SIMULATOR_REJECTION


MUTANTS = (
    ('target_rate_squares_mu',
     '            return Decimal(1) / self.policy_mu',
     '            return Decimal(1) / self.policy_mu ** 2',
     'a decision reports 1/mu^2 as its target rate instead of 1/mu'),
    ('acceptance_probability_is_mu',
     '            return Decimal(1) / policy.mu',
     '            return policy.mu',
     'the acceptance probability is mu itself, not its reciprocal'),
    ('acceptance_probability_uses_log_mu',
     '            return Decimal(1) / policy.mu',
     '            return Decimal(1) / policy.log_mu',
     'the acceptance probability is 1/log(mu) instead of 1/mu'),
    ('acceptance_probability_uses_gamma',
     '            return Decimal(1) / policy.mu',
     '            return Decimal(1) / policy.gamma',
     'the acceptance probability is 1/gamma instead of 1/mu'),
    ('gate_admits_zero',
     '    if not Decimal(0) < probability <= Decimal(1):',
     '    if not Decimal(0) <= probability <= Decimal(1):',
     'an acceptance probability of exactly zero passes the gate'),
    ('gate_refuses_one',
     '    if not Decimal(0) < probability <= Decimal(1):',
     '    if not Decimal(0) < probability < Decimal(1):',
     'an acceptance probability of exactly one is refused'),
    ('gate_upper_bound_two',
     '    if not Decimal(0) < probability <= Decimal(1):',
     '    if not Decimal(0) < probability <= Decimal(2):',
     'acceptance probabilities between one and two pass the gate'),
    ('gate_removed',
     '    if not Decimal(0) < probability <= Decimal(1):',
     '    if False:',
     'no acceptance probability is ever refused'),
    ('gate_message_wrong_interval',
     '            f"acceptance probability {probability} outside (0,1]"',
     '            f"acceptance probability {probability} outside [0,1]"',
     'the refusal names the closed interval [0,1] instead of (0,1]'),
    ('draw_from_fixed_source',
     '    draw = _uniform_unit(source)',
     '    draw = _uniform_unit(XofByteSource(b"sim"))',
     'every decision uses the same fixed draw and ignores the supplied source'),
    ('accept_on_equality',
     '        accepted=draw < probability,',
     '        accepted=draw <= probability,',
     'a draw equal to the acceptance probability is accepted'),
    ('accept_direction_flipped',
     '        accepted=draw < probability,',
     '        accepted=draw > probability,',
     'a decision accepts when the draw exceeds the probability'),
    ('always_accept',
     '        accepted=draw < probability,',
     '        accepted=True,',
     'every decision accepts, so the simulator never aborts'),
    ('published_probability_is_draw',
     '        acceptance_probability=probability,',
     '        acceptance_probability=draw,',
     'a decision publishes its draw as the acceptance probability'),
    ('published_draw_is_probability',
     '        draw=draw,',
     '        draw=probability,',
     'a decision publishes the acceptance probability as its draw'),
    ('published_mu_is_log_mu',
     '        policy_mu=policy.mu,',
     '        policy_mu=policy.log_mu,',
     'a decision publishes log(mu) as mu'),
    ('honest_rate_zero_attempts_is_one',
     '        _check_counts("honest", self.honest_attempts, self.honest_accepts)',
     '        _check_counts("honest", self.honest_attempts or 1, self.honest_accepts)',
     'zero honest attempts are checked as one attempt, so an empty honest side is admitted'),
    ('honest_rate_numerator_simulator',
     '        return Decimal(self.honest_accepts) / Decimal(self.honest_attempts)',
     '        return Decimal(self.simulator_accepts) / Decimal(self.honest_attempts)',
     'the honest rate counts simulator acceptances'),
    ('honest_rate_denominator_simulator',
     '        return Decimal(self.honest_accepts) / Decimal(self.honest_attempts)',
     '        return Decimal(self.honest_accepts) / Decimal(self.simulator_attempts)',
     'the honest rate divides by the simulator attempt count'),
    ('simulator_rate_zero_attempts_is_one',
     '        _check_counts("simulator", self.simulator_attempts, self.simulator_accepts)',
     '        _check_counts("simulator", self.simulator_attempts or 1, self.simulator_accepts)',
     'zero simulator attempts are checked as one attempt, so an empty simulator side is admitted'),
    ('simulator_rate_denominator_honest',
     '        return Decimal(self.simulator_accepts) / Decimal(self.simulator_attempts)',
     '        return Decimal(self.simulator_accepts) / Decimal(self.honest_attempts)',
     'the simulator rate divides by the honest attempt count'),
    ('rate_gap_signed',
     '        return abs(self.honest_rate - self.simulator_rate)',
     '        return self.honest_rate - self.simulator_rate',
     'the rate gap is signed and goes negative when the simulator accepts more'),
    ('rate_gap_against_target',
     '        return abs(self.honest_rate - self.simulator_rate)',
     '        return abs(self.honest_rate - self.target_rate)',
     'the rate gap measures honest against target, not honest against simulator'),
    ('within_honest_strict',
     '            abs(self.honest_rate - self.target_rate) <= tolerance',
     '            abs(self.honest_rate - self.target_rate) < tolerance',
     'an honest rate exactly tolerance away from the target fails'),
    ('within_honest_signed',
     '            abs(self.honest_rate - self.target_rate) <= tolerance',
     '            self.honest_rate - self.target_rate <= tolerance',
     'an honest rate more than tolerance below the target passes'),
    ('within_drops_simulator_term',
     '            and abs(self.simulator_rate - self.target_rate) <= tolerance',
     '            and True',
     'a simulator rate more than tolerance from the target passes when the honest rate and the gap are each within tolerance'),
    ('within_or_simulator_term',
     '            and abs(self.simulator_rate - self.target_rate) <= tolerance',
     '            or abs(self.simulator_rate - self.target_rate) <= tolerance',
     'an honest rate within tolerance of the target passes whatever the simulator rate and the gap are'),
    ('within_drops_gap_term',
     '            and self.rate_gap <= tolerance',
     '            and True',
     'two rates on opposite sides of the target pass even when their gap exceeds tolerance'),
    ('within_gap_strict',
     '            and self.rate_gap <= tolerance',
     '            and self.rate_gap < tolerance',
     'a gap exactly equal to tolerance fails'),
    ('summary_target_is_simulator_rate',
     '            "target_rate_1_over_mu": str(self.target_rate),',
     '            "target_rate_1_over_mu": str(self.simulator_rate),',
     'the summary publishes the simulator rate as the target'),
    ('summary_gap_is_honest_rate',
     '            "rate_gap": str(self.rate_gap),',
     '            "rate_gap": str(self.honest_rate),',
     'the summary publishes the honest rate as the gap'),
    ('summary_honest_fraction_inverted',
     '            "honest": f"{self.honest_accepts}/{self.honest_attempts}",',
     '            "honest": f"{self.honest_attempts}/{self.honest_accepts}",',
     'the summary prints the honest fraction upside down'),
    ('summary_simulator_uses_honest_counts',
     '            "simulator": f"{self.simulator_accepts}/{self.simulator_attempts}",',
     '            "simulator": f"{self.honest_accepts}/{self.honest_attempts}",',
     'the summary prints the honest counts on the simulator line'),
    ('measure_admits_zero_samples',
     '    if samples <= 0:',
     '    if samples < 0:',
     'a request for zero samples returns (0, 0) instead of being refused'),
    ('measure_refuses_one_sample',
     '    if samples <= 0:',
     '    if samples <= 1:',
     'a request for a single sample is refused'),
    ('measure_message_changed',
     '        raise SimulatorRejectionError("samples must be positive")',
     '        raise SimulatorRejectionError("samples must be nonzero")',
     'the sample-count refusal no longer says positive'),
    ('measure_starts_at_one',
     '    accepts = 0',
     '    accepts = 1',
     'the acceptance count starts at one'),
    ('measure_indices_shifted',
     '    for index in range(samples):',
     '    for index in range(1, samples + 1):',
     'the per-draw seeds use indices 1..n instead of 0..n-1'),
    ('measure_domain_separator_changed',
     '        source = XofByteSource(seed + b"|sim-rej|" + index.to_bytes(8, "big"))',
     '        source = XofByteSource(seed + b"|sim-rej:" + index.to_bytes(8, "big"))',
     'the per-draw seeds use a different domain separator'),
    ('measure_little_endian_index',
     '        source = XofByteSource(seed + b"|sim-rej|" + index.to_bytes(8, "big"))',
     '        source = XofByteSource(seed + b"|sim-rej|" + index.to_bytes(8, "little"))',
     'the per-draw seeds encode the index little-endian'),
    ('gate_raises_sampling_error',
     '        raise SimulatorRejectionError(\n            f"acceptance',
     '        raise SamplingError(\n            f"acceptance',
     'an out-of-range acceptance probability raises SamplingError, which a caller catching SimulatorRejectionError does not catch'),
    ('measure_returns_swapped',
     '    return samples, accepts',
     '    return accepts, samples',
     'the measured rate is returned as (accepts, attempts) instead of (attempts, accepts)'),
    ('within_drops_honest_term',
     '            abs(self.honest_rate - self.target_rate) <= tolerance',
     '            True',
     'an honest rate more than tolerance from the target passes when the simulator rate and the gap are each within tolerance'),
    ('within_simulator_signed',
     '            and abs(self.simulator_rate - self.target_rate) <= tolerance',
     '            and self.simulator_rate - self.target_rate <= tolerance',
     'a simulator rate more than tolerance below the target passes'),
    ('within_simulator_strict',
     '            and abs(self.simulator_rate - self.target_rate) <= tolerance',
     '            and abs(self.simulator_rate - self.target_rate) < tolerance',
     'a simulator rate exactly tolerance away from the target fails'),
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
