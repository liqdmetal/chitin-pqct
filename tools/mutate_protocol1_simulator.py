"""Mutation campaign for `pqct/protocol1_simulator.py` (the tiny-ring SHVZK simulator for Protocol 1).

The module follows Appendix B's construction: it takes sampled public
responses, makes E a hiding commitment to zero and solves F and G from the
verifier equations, with an abort draw in front. This campaign asks
whether a wrong commitment, solved equation, gate or abort is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_simulator.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_simulator.py --json   # machine report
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

TARGET = "pqct/protocol1_simulator.py"

FALLBACK_SLICE_PROTOCOL1_SIMULATOR = (
    "tests/test_protocol1_simulator.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_SIMULATOR


MUTANTS = (
    ("weighted_empty_gate_ignores_empty_row",
     "    if not values or not values[0]:",
     "    if not values:",
     "_weighted accepts a matrix whose first row is empty and returns an empty tuple instead of refusing it"),
    ("weighted_power_starts_at_x",
     "        (1,) + (0,) * (zeta.params.n - 1), zeta.params,",
     "        (0, 1) + (0,) * (zeta.params.n - 2), zeta.params,",
     "the zeta weighting starts at x instead of 1, so every weighted sum is multiplied by x"),
    ("weighted_power_frozen_at_zeta",
     "        power = power.mul(zeta)",
     "        power = zeta",
     "the row weights are 1, zeta, zeta, ... instead of the powers of zeta, which differs only from the third row on"),
    ("weighted_width_gate_only_longer_rows",
     "        if len(row) != width or any(value.params != zeta.params for value in row):",
     "        if len(row) > width or any(value.params != zeta.params for value in row):",
     "_weighted silently accepts a row shorter than the first one"),
    ("weighted_parameter_gate_dropped",
     "        if len(row) != width or any(value.params != zeta.params for value in row):",
     "        if len(row) != width:",
     "_weighted no longer refuses entries from another ring by its own message"),
    ("commitment_subtract_length_gate_one_sided",
     "    if len(left) != len(right):",
     "    if len(left) < len(right):",
     "subtracting a shorter commitment from a longer one truncates silently instead of refusing"),
    ("commitment_subtract_adds",
     "    return tuple(a.sub(scalar.mul(b)) for a, b in zip(left, right))",
     "    return tuple(a.add(scalar.mul(b)) for a, b in zip(left, right))",
     "F and G are formed as left + c*right instead of left - c*right"),
    ("abort_decision_inverted",
     "    if not decision.accepted:",
     "    if decision.accepted:",
     "the abort-stage simulator aborts on acceptance and simulates on rejection"),
    ("abort_returns_decision_first",
     "        return None, decision",
     "        return decision, None",
     "an abort returns (decision, None) instead of (None, decision)"),
    ("abort_accept_drops_decision",
     "    return simulate_protocol1_ring(*args, **kwargs), decision",
     "    return simulate_protocol1_ring(*args, **kwargs), None",
     "an accepted draw returns the transcript with None in place of the decision"),
    ("abort_rejection_arguments_swapped",
     "    decision = simulate_rejection(rejection_source, rejection_policy)",
     "    decision = simulate_rejection(rejection_policy, rejection_source)",
     "the rejection draw is called with the policy as source and the source as policy"),
    ("abort_drops_forwarded_keywords",
     "    return simulate_protocol1_ring(*args, **kwargs), decision",
     "    return simulate_protocol1_ring(*args, commitment_e_randomness=kwargs['commitment_e_randomness']), decision",
     "the abort-stage simulator drops every keyword except the E randomness, losing the z_b components"),
    ("key_parameter_gate_skips_key_g",
     "    if any(key.params != base_key.params for key in (key_e, key_f, key_g)):",
     "    if any(key.params != base_key.params for key in (key_e, key_f)):",
     "a G key from another ring passes the commitment-key parameter gate"),
    ("zeta_parameter_gate_dropped",
     "    if zeta.params != base_key.params or challenge.params != base_key.params:",
     "    if challenge.params != base_key.params:",
     "a zeta from another ring passes the ring parameter gate"),
    ("empty_public_vector_accepted",
     "    if not public or len(rows) != len(public) or not rows[0]:",
     "    if len(rows) != len(public) or not rows[0]:",
     "an empty bit-commitment list is not refused by the dimension gate"),
    ("fewer_response_rows_accepted",
     "    if not public or len(rows) != len(public) or not rows[0]:",
     "    if not public or len(rows) > len(public) or not rows[0]:",
     "fewer response rows than bit commitments pass the dimension gate"),
    ("response_width_gate_one_sided",
     "    if any(len(row) != width for row in rows):",
     "    if any(len(row) > width for row in rows):",
     "a response row shorter than the first passes the width gate"),
    ("public_row_count_checked_against_key_g",
     "    if any(len(row) != base_key.ring_rows for row in public):",
     "    if any(len(row) != key_g.ring_rows for row in public):",
     "bit commitments are sized against the G key's rows instead of the base key's"),
    ("zg_width_checked_against_key_g",
     "    if len(response_zg) != key_e.randomness_width:",
     "    if len(response_zg) != key_g.randomness_width:",
     "z_g is sized against the G key's randomness width instead of the E key's"),
    ("opening_parameter_gate_skips_e_randomness",
     "    all_openings = (*response_zg, *response_zb, *commitment_e_randomness)",
     "    all_openings = (*response_zg, *response_zb)",
     "E randomness from another ring passes the opening parameter gate"),
    ("opening_parameter_gate_skips_zg",
     "    all_openings = (*response_zg, *response_zb, *commitment_e_randomness)",
     "    all_openings = (*response_zb, *commitment_e_randomness)",
     "a z_g from another ring passes the opening parameter gate"),
    ("e_message_width_gate_dropped",
     "    if key_e.message_width != len(rows) * width or key_f.message_width != len(rows) * width:",
     "    if key_f.message_width != len(rows) * width:",
     "an E key of the wrong message width passes the E/F gate"),
    ("ef_message_width_rows_plus_width",
     "    if key_e.message_width != len(rows) * width or key_f.message_width != len(rows) * width:",
     "    if key_e.message_width != len(rows) + width or key_f.message_width != len(rows) + width:",
     "the E/F message width is required to be rows plus width instead of rows times width"),
    ("g_message_width_against_row_count",
     "    if key_g.message_width != width:",
     "    if key_g.message_width != len(rows):",
     "the G message width is required to equal the number of rows instead of the row width"),
    ("components_default_none",
     "        components: tuple[tuple[RingElement, ...], ...] = ()",
     "        components: tuple[tuple[RingElement, ...], ...] = None",
     "a call without z_b components publishes None instead of an empty tuple"),
    ("component_count_gate_one_sided",
     "        if len(components) != len(rows):",
     "        if len(components) > len(rows):",
     "fewer z_b components than response rows pass the count gate"),
    ("component_width_against_key_e",
     "        if any(len(row) != key_g.randomness_width for row in components):",
     "        if any(len(row) != key_e.randomness_width for row in components):",
     "z_b components are sized against the E key instead of the G key"),
    ("component_parameter_gate_dropped",
     "        if any(value.params != base_key.params for row in components for value in row):",
     "        if False:",
     "z_b components from another ring are not refused by their own message"),
    ("component_aggregate_weighted_by_challenge",
     "        if _weighted(components, zeta) != tuple(response_zb):",
     "        if _weighted(components, challenge) != tuple(response_zb):",
     "the z_b components are aggregated with powers of the challenge instead of zeta"),
    ("component_aggregate_gate_dropped",
     "        if _weighted(components, zeta) != tuple(response_zb):",
     "        if False:",
     "z_b components that do not aggregate to z_b are accepted"),
    ("quadratic_uses_challenge_plus_value",
     "        value.mul(challenge.sub(value)) for row in rows for value in row",
     "        value.mul(challenge.add(value)) for row in rows for value in row",
     "the committed quadratic is g(c+g) instead of g(c-g)"),
    ("e_commits_to_quadratic",
     "    commitment_e = key_e.commit(zero, commitment_e_randomness)",
     "    commitment_e = key_e.commit(quadratic, commitment_e_randomness)",
     "E commits to the quadratic instead of to zero"),
    ("h_uses_e_randomness",
     "    h_commitment = key_f.commit(quadratic, response_zg)",
     "    h_commitment = key_f.commit(quadratic, commitment_e_randomness)",
     "the F-side commitment is opened with E's randomness instead of z_g"),
    ("f_scaled_by_zeta",
     "    commitment_f = _commitment_subtract(h_commitment, commitment_e, challenge)",
     "    commitment_f = _commitment_subtract(h_commitment, commitment_e, zeta)",
     "F subtracts zeta*E instead of c*E"),
    ("g_operands_swapped",
     "    commitment_g = _commitment_subtract(target, weighted_public, challenge)",
     "    commitment_g = _commitment_subtract(weighted_public, target, challenge)",
     "G is formed as public - c*target instead of target - c*public"),
    ("proof_f_and_g_swapped",
     "            commitment_e, commitment_f, commitment_g,",
     "            commitment_e, commitment_g, commitment_f,",
     "the proof publishes G in the F slot and F in the G slot"),
    ("proof_zg_and_zb_swapped",
     "            rows, tuple(response_zg), tuple(response_zb),",
     "            rows, tuple(response_zb), tuple(response_zg),",
     "the proof publishes z_b as z_g and z_g as z_b"),
    ("published_challenge_is_zeta",
     "        challenge=challenge,",
     "        challenge=zeta,",
     "the result publishes zeta as its challenge"),
    ("published_e_randomness_is_zg",
     "        commitment_e_randomness=tuple(commitment_e_randomness),",
     "        commitment_e_randomness=tuple(response_zg),",
     "the result publishes z_g as the randomness that created E"),
    ("published_components_dropped",
     "        response_zb_components=components,",
     "        response_zb_components=(),",
     "the result drops the checked z_b components it was given"),
    ("key_parameter_gate_skips_key_e",
     "    if any(key.params != base_key.params for key in (key_e, key_f, key_g)):",
     "    if any(key.params != base_key.params for key in (key_f, key_g)):",
     "an E key from another ring passes the commitment-key parameter gate"),
    ("public_row_count_checked_against_row_width",
     "    if any(len(row) != base_key.ring_rows for row in public):",
     "    if any(len(row) != width for row in public):",
     "bit commitments are sized against the response row width instead of the base key's rows"),
    ("zg_width_checked_against_row_width",
     "    if len(response_zg) != key_e.randomness_width:",
     "    if len(response_zg) != width:",
     "z_g is sized against the response row width instead of the E key's randomness width"),
    ("zb_width_checked_against_row_count",
     "    if len(response_zb) != key_g.randomness_width:",
     "    if len(response_zb) != len(rows):",
     "z_b is sized against the number of response rows instead of the G key's randomness width"),
    ("component_count_against_key_g_width",
     "        if len(components) != len(rows):",
     "        if len(components) != key_g.randomness_width:",
     "the number of z_b components is compared with the G key's randomness width instead of the row count"),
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
