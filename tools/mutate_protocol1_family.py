"""Mutation campaign for `pqct/protocol1_family.py` (the extraction-tree harness).

This module builds the rewinding families the Protocol 1 extractor is run on --
three x transcripts per zeta branch, two branches -- and audits every response
twice: against the verifier's norm caps, and in unreduced integer arithmetic so a
modular equality cannot hide coefficient wraparound. Each self-check guards
against a broken extractor or a silently wrapped coefficient, and an honest
family passes all of them, so honest runs cannot show any check is there. This
campaign asks what the slice defends.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_family.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_family.py --json   # machine report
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

TARGET = "pqct/protocol1_family.py"

FALLBACK_SLICE_PROTOCOL1_FAMILY = (
    "tests/test_protocol1_family.py",
    "tests/test_protocol1_binary_relation.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_FAMILY


MUTANTS = (
    ("integer_product_is_cyclic",
     "                result[index - n] -= a * b",
     "                result[index - n] += a * b",
     "the unreduced reference product wraps with + instead of -, so it is not the ring the verifier uses"),
    ("wraparound_bound_inclusive",
     "if 2 * abs(value) >= self.modulus:",
     "if 2 * abs(value) > self.modulus:",
     "a coefficient of exactly q/2 is not flagged, though its sign is ambiguous mod q"),
    ("wraparound_bound_removed",
     "            if 2 * abs(value) >= self.modulus:\n",
     "            if False:\n",
     "no integer coefficient is ever reported as too large"),
    ("reduction_mismatch_ignored",
     "        if tuple(expected) != actual_coefficients:",
     "        if False:",
     "an integer identity that disagrees with the ring value passes"),
    ("compare_skips_the_size_check",
     "        self.observe(label, expected)\n"
     "        assert self.violations",
     "        pass\n"
     "        assert self.violations",
     "compared values are never checked against q/2"),
    ("checker_modulus_unguarded",
     "        if self.modulus <= 2:",
     "        if False:",
     "a checker is built for a modulus where every value wraps"),
    ("audit_ok_ignores_norms",
     "return self.wraparound.safe and self.norm_ok",
     "return self.wraparound.safe",
     "a response over its norm cap audits as ok"),
    ("audit_ok_ignores_wraparound",
     "return self.wraparound.safe and self.norm_ok",
     "return self.norm_ok",
     "a wrapped coefficient audits as ok"),
    ("audit_g_norm_unchecked",
     "    if any(value > Decimal(params.g_bound) for value in g_norms):",
     "    if False:",
     "the audit never reports a g response over its cap"),
    ("audit_zg_norm_unchecked",
     "    if zg_norm > Decimal(params.zg_bound):",
     "    if False:",
     "the audit never reports z_g over its cap"),
    ("audit_zb_norm_unchecked",
     "    if zb_norm > Decimal(params.zb_bound):",
     "    if False:",
     "the audit never reports z_b over its cap"),
    ("bit_identity_not_compared",
     '            checker.compare(f"h[{vector_index}][{bit_index}]", h_expected, response.mul(x.sub(response)))',
     '            checker.observe(f"h[{vector_index}][{bit_index}]", h_expected)',
     "g(x - g) is sized but never compared with the ring value"),
    ("zb_aggregate_drops_zeta",
     "_add_int(aggregate_expected[coordinate], _mul_int(power, value))",
     "_add_int(aggregate_expected[coordinate], value)",
     "the integer z_b reference sums rows instead of batching them by zeta"),
    ("weighted_g_drops_zeta",
     "_add_int(total[column], _mul_int(power, _centered(element)))",
     "_add_int(total[column], _centered(element))",
     "the integer weighted-g reference ignores zeta"),
    ("weighted_public_drops_zeta",
     "total[index] = total[index].add(power.mul(element))",
     "total[index] = total[index].add(element)",
     "the sum-B relaxed opening is checked against an unweighted sum"),
    ("unsafe_family_returned",
     "    if reject_unsafe and any(not audit.ok for audit in audits):",
     "    if False and any(not audit.ok for audit in audits):",
     "a family whose audit failed is returned as if it passed"),
    ("family_verifier_result_ignored",
     '            raise FamilyError("generated transcript failed explicit verifier")',
     "            pass  # mutant: check removed",
     "a transcript the verifier refuses joins the family"),
    ("family_x_need_not_be_distinct",
     "    if len(challenges) != 3 or len({challenge.encode() for challenge in challenges}) != 3:",
     "    if len(challenges) != 3:",
     "a family with a repeated x reaches the extractor"),
    ("family_not_restricted_to_s2",
     "    if params.max_vectors != 2:",
     "    if False:",
     "the S=2 extraction runs under a policy that allows one vector"),
    ("shared_efg_not_required",
     '        raise FamilyError("x transcripts do not share E/F/G")',
     "        pass  # mutant: check removed",
     "three transcripts with different first messages are differenced"),
    ("pairwise_inconsistency_ignored",
     '        raise FamilyError("pairwise second-layer extraction is inconsistent")',
     "        pass  # mutant: check removed",
     "an inconsistent pair extraction is accepted"),
    ("negation_failure_ignored",
     '        raise FamilyError("reversed second-layer pair failed negation check")',
     "        pass  # mutant: check removed",
     "a pair extraction that is not antisymmetric is accepted"),
    ("third_transcript_inconsistency_ignored",
     '        raise FamilyError("third x transcript is inconsistent with extracted openings")',
     "        pass  # mutant: check removed",
     "openings the third transcript contradicts are accepted"),
    ("relaxed_opening_always_verifies",
     "        return key.commit(message, randomness) == tuple(relaxation.mul(value) for value in commitment)",
     "        return True",
     "every extracted relaxed opening is reported as verifying"),
    ("tree_zeta_need_not_be_distinct",
     "    if len(zetas) != 2 or len({value.encode() for value in zetas}) != 2:",
     "    if len(zetas) != 2:",
     "a tree with one zeta twice reaches the first-layer extractor"),
    ("branch_relaxations_need_not_agree",
     '        raise FamilyError("first-layer branches have different relaxations")',
     "        pass  # mutant: check removed",
     "two branches with different relaxations are combined"),
    ("first_layer_relation_ignored",
     '            raise FamilyError("first-layer extracted relation failed")',
     "            pass  # mutant: check removed",
     "a first-layer extraction that fails its own relation is returned"),
    ("first_layer_opening_ignored",
     '            raise FamilyError(f"first-layer B[{index}] relaxed opening failed")',
     "            pass  # mutant: check removed",
     "a first-layer opening of B that does not verify is returned"),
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
