"""Mutation campaign for `pqct/binary_protocol1_ring.py` (ring Protocol 1).

This is the equation prover and the verifier for the binary proof. A verifier
that skips one check still accepts every honest proof, so honest round trips
cannot show that the check exists. This campaign asks what the slice defends
about the two Fiat-Shamir challenges, the two public equations, the three norm
caps, the witness checks and the bounds computed from the paper's formulas.

RUN:
    python tools/mutate_binary_protocol1_ring.py          # human report, exit 0 = measurable
    python tools/mutate_binary_protocol1_ring.py --json   # machine report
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

TARGET = "pqct/binary_protocol1_ring.py"

FALLBACK_SLICE_PROTOCOL1_RING = (
    "tests/test_protocol1_challenge_injection.py",
    "tests/test_protocol1_cross_implementation.py",
    "tests/test_protocol1_ring.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_RING


MUTANTS = (
    ("supplied_zeta_not_compared",
     "            if zeta is not None and zeta != derived_zeta:\n"
     "                return False\n"
     "            zeta = derived_zeta\n",
     "            zeta = zeta if zeta is not None else derived_zeta\n",
     "the enforcing verifier uses a caller-chosen zeta"),
    ("supplied_x_not_compared",
     "            if challenge_x is not None and challenge_x != derived_x:\n"
     "                return False\n"
     "            x = derived_x\n",
     "            x = challenge_x if challenge_x is not None else derived_x\n",
     "the enforcing verifier uses a caller-chosen x, which makes proofs forgeable"),
    ("x_not_bound_to_efg",
     '        proof_commitments, params, stage=b"x"',
     '        (), params, stage=b"x"',
     "x no longer depends on E, F and G, so they can be solved for afterwards"),
    ("x_not_bound_to_zeta",
     "prior=(zeta.encode(),)",
     "prior=()",
     "x no longer depends on zeta"),
    ("key_g_not_bound",
     "        key_g.encode(),\n"
     "        stage,",
     "        stage,",
     "the transcript no longer names the G commitment key"),
    ("statement_not_bound",
     "        statement,\n"
     "        base_key.encode(),",
     "        base_key.encode(),",
     "a proof verifies under any statement"),
    ("frame_length_prefix_dropped",
     '        output.extend(len(part).to_bytes(8, "big"))\n',
     "",
     "adjacent transcript parts can be re-split into the same bytes"),
    ("empty_statement_accepted",
     "    if not statement or not stage:",
     "    if not stage:",
     "a challenge is derived for an empty statement"),
    ("verifier_g_norm_unchecked",
     "        if any(\n"
     "            _l2_norm((value,)) > Decimal(params.g_bound)\n"
     "            for row in proof",
     "        if False and any(\n"
     "            _l2_norm((value,)) > Decimal(params.g_bound)\n"
     "            for row in proof",
     "the verifier accepts g responses of any size"),
    ("verifier_zg_norm_unchecked",
     "        if _l2_norm(proof.response_zg) > Decimal(params.zg_bound):",
     "        if False:",
     "the verifier accepts a z_g response of any size"),
    ("verifier_zb_norm_unchecked",
     "        if _l2_norm(proof.response_zb) > Decimal(params.zb_bound):",
     "        if False:",
     "the verifier accepts a z_b response of any size"),
    ("g_equation_unchecked",
     "        if lhs_g != rhs_g:",
     "        if False:",
     "the aggregated opening equation is not enforced"),
    ("e_equation_unchecked",
     "        return lhs_e == rhs_e",
     "        return True",
     "the bit equation g(x - g) is not enforced"),
    ("verifier_vector_count_uncapped",
     "        if count == 0 or count > params.max_vectors:",
     "        if count == 0:",
     "the verifier accepts more vectors than the policy allows"),
    ("prover_vector_count_uncapped",
     "    if count > params.max_vectors:\n"
     "        raise",
     "    if False:\n"
     "        raise",
     "the prover builds a proof over more vectors than the policy allows"),
    ("prover_zb_norm_unchecked",
     "    if _l2_norm(response_zb) > Decimal(params.zb_bound):",
     "    if False:",
     "the prover returns a z_b response its own verifier refuses"),
    ("bit_two_accepted",
     "coefficients[0] not in (0, 1)",
     "coefficients[0] not in (0, 1, 2)",
     "a witness value of 2 passes the bit check"),
    ("nonconstant_bit_accepted",
     " or any(value != 0 for value in coefficients[1:])",
     "",
     "a polynomial with a 0/1 constant term passes as a bit"),
    ("witness_commitment_unchecked",
     "        if public_tuple != key.commit(vector, checked_opening):",
     "        if False:",
     "the prover accepts a commitment that does not open to the witness"),
    ("key_g_shape_unchecked",
     "        and _same_key_shape(base_key, key_g)\n",
     "",
     "a G key of another shape passes the key check"),
    ("aggregation_unweighted",
     "powers.append(powers[-1].mul(base))",
     "powers.append(powers[-1])",
     "every zeta power is 1, so vectors are summed instead of batched"),
    ("infinite_bound_accepted",
     "    if not converted.is_finite():",
     "    if False:",
     "an infinite cap never binds"),
    ("zero_bound_accepted",
     "    if converted <= 0:",
     "    if converted < 0:",
     "a zero norm cap is accepted"),
    ("three_vectors_allowed",
     "if not 1 <= self.max_vectors <= 2:",
     "if not 1 <= self.max_vectors <= 3:",
     "the policy allows S = 3, past Theorem 1"),
    ("domain_limit_off_by_one",
     "len(self.challenge_domain) > 220:",
     "len(self.challenge_domain) > 221:",
     "a 221-byte domain is accepted"),
    ("paper_g_bound_doubled",
     "g_bound = Decimal(2) * phi1",
     "g_bound = Decimal(4) * phi1",
     "the g cap is twice the paper's formula"),
    ("paper_t2_factor_changed",
     "Decimal(3 * m * d).sqrt()",
     "Decimal(2 * m * d).sqrt()",
     "t2 uses 2md where the formula has 3md"),
    ("paper_zb_plus_one_dropped",
     "Decimal(challenge_weight * p + 1)",
     "Decimal(challenge_weight * p)",
     "the z_b cap loses the + 1 from the formula"),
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
