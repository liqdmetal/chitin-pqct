"""Mutation campaign for `pqct/parameterization.py` (the research parameter candidates and their review record).

The module defines a frozen parameter candidate that checks its ring,
matrix, width and bound fields on construction and derives modulus bits,
message columns, element counts and a rough response budget; it ships two
toy NTT candidates and renders them as a sorted JSON review report. This
campaign asks whether a wrong gate, derived figure or record is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_parameterization.py          # human report, exit 0 = measurable
    python tools/mutate_parameterization.py --json   # machine report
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

TARGET = "pqct/parameterization.py"

FALLBACK_SLICE_PARAMETERIZATION = (
    "tests/test_parameterization.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PARAMETERIZATION


MUTANTS = (
    ("n_gate_admits_zero",
     "if self.n <= 0 or",
     "if self.n < 0 or",
     "a ring degree of zero passes the dimension check, so construction fails with ZeroDivisionError in the NTT check"),
    ("q_gate_admits_two",
     "self.q <= 2 or",
     "self.q <= 1 or",
     "a modulus of 2 is refused by the NTT check instead of the dimension check"),
    ("m_gate_admits_zero",
     "self.m <= 0 or",
     "self.m < 0 or",
     "a candidate with zero commitment columns is accepted"),
    ("d_gate_admits_zero",
     "self.d <= 0 or",
     "self.d < 0 or",
     "a candidate with zero rows is accepted"),
    ("w_gate_admits_zero",
     "self.w <= 0:",
     "self.w < 0:",
     "a zero weight budget is refused as a transaction-limit excess, not as a dimension"),
    ("ntt_check_mod_n_not_2n",
     "if self.q % (2 * self.n) != 1:",
     "if self.q % (self.n) != 1:",
     "a modulus that is 1 mod n but not 1 mod 2n is accepted"),
    ("ntt_check_admits_zero_residue",
     "if self.q % (2 * self.n) != 1:",
     "if self.q % (2 * self.n) > 1:",
     "a modulus divisible by 2n is accepted"),
    ("bits_gate_ignores_precision",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) <= 0:",
     "if min(self.amount_bits, self.max_inputs, self.max_outputs) <= 0:",
     "a zero precision width is accepted"),
    ("bits_gate_ignores_max_outputs",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) <= 0:",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs) <= 0:",
     "a transaction with zero outputs allowed is accepted"),
    ("bits_gate_admits_zero",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) <= 0:",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) < 0:",
     "a zero precision width, amount width, input limit or output limit is accepted"),
    ("inputs_limit_refuses_equal",
     "if self.max_inputs > self.w or",
     "if self.max_inputs >= self.w or",
     "an input limit equal to the weight budget is refused"),
    ("outputs_limit_refuses_equal",
     "or self.max_outputs > self.w:",
     "or self.max_outputs >= self.w:",
     "an output limit equal to the weight budget is refused"),
    ("outputs_limit_checks_inputs",
     "or self.max_outputs > self.w:",
     "or self.max_inputs > self.w:",
     "an output limit above the weight budget is accepted"),
    ("sigma_mask_gate_admits_zero",
     "if self.sigma_mask <= 0 or",
     "if self.sigma_mask < 0 or",
     "a zero masking width is accepted"),
    ("sigma_opening_gate_admits_zero",
     "or self.sigma_opening <= 0:",
     "or self.sigma_opening < 0:",
     "a zero opening width is accepted"),
    ("bounds_gate_ignores_challenge",
     "if min(self.challenge_bound, self.response_bound, self.opening_bound) <= 0:",
     "if min(self.response_bound, self.opening_bound) <= 0:",
     "a zero challenge bound is accepted"),
    ("bounds_gate_ignores_opening",
     "if min(self.challenge_bound, self.response_bound, self.opening_bound) <= 0:",
     "if min(self.challenge_bound, self.response_bound) <= 0:",
     "a zero opening bound is accepted"),
    ("challenge_gate_admits_quarter",
     "if self.challenge_bound >= self.q // 4:",
     "if self.challenge_bound > self.q // 4:",
     "a challenge bound equal to q//4 is accepted"),
    ("challenge_gate_half_not_quarter",
     "if self.challenge_bound >= self.q // 4:",
     "if self.challenge_bound >= self.q // 2:",
     "challenge bounds up to q//2 are accepted"),
    ("modulus_bits_off_by_one",
     "return self.q.bit_length()",
     "return self.q.bit_length() - 1",
     "the modulus bit count is one short"),
    ("message_columns_from_precision",
     "return self.amount_bits",
     "return self.precision_bits",
     "the message column count follows the precision width, not the amount width"),
    ("commitment_elements_use_n",
     "return self.d * self.m",
     "return self.n * self.m",
     "the commitment element count uses the ring degree instead of d"),
    ("public_matrix_drops_m",
     "return self.d * (self.m + self.w)",
     "return self.d * (0 + self.w)",
     "the public matrix count omits the m commitment columns"),
    ("budget_drops_factor_two",
     "return self.challenge_bound + 2 * self.sigma_mask * self.amount_bits",
     "return self.challenge_bound + 1 * self.sigma_mask * self.amount_bits",
     "the response budget counts the masking term once instead of twice"),
    ("budget_uses_response_bound",
     "return self.challenge_bound + 2 * self.sigma_mask * self.amount_bits",
     "return self.response_bound + 2 * self.sigma_mask * self.amount_bits",
     "the response budget starts from the response bound instead of the challenge bound"),
    ("budget_uses_sigma_opening",
     "return self.challenge_bound + 2 * self.sigma_mask * self.amount_bits",
     "return self.challenge_bound + 2 * self.sigma_opening * self.amount_bits",
     "the response budget uses the opening width instead of the masking width"),
    ("record_drops_fields",
     "data = asdict(self)",
     "data = {}",
     "the review record omits every declared parameter"),
    ("record_modulus_bits_is_q",
     "modulus_bits=self.modulus_bits,",
     "modulus_bits=self.q,",
     "the review record publishes q as its modulus bit count"),
    ("record_message_columns_is_precision",
     "message_columns=self.message_columns,",
     "message_columns=self.precision_bits,",
     "the review record publishes the precision width as its message column count"),
    ("record_commitment_elements_is_m",
     "ring_commitment_elements=self.ring_commitment_elements,",
     "ring_commitment_elements=self.m,",
     "the review record publishes m as its commitment element count"),
    ("record_public_matrix_is_w",
     "public_matrix_coefficients=self.public_matrix_coefficients,",
     "public_matrix_coefficients=self.w,",
     "the review record publishes w as its public matrix count"),
    ("record_budget_is_response_bound",
     "rough_response_budget=self.rough_response_budget,",
     "rough_response_budget=self.response_bound,",
     "the review record publishes the response bound as its budget"),
    ("record_warning_dropped",
     '"Do not use for money, keys, or consensus.",',
     '',
     "the review record no longer warns against use for money, keys or consensus"),
    ("default_label_secure",
     'security_label: str = "UNASSESSED_RESEARCH_CANDIDATE"',
     'security_label: str = "SECURE"',
     "candidates are labelled secure by default"),
    ("toy32_challenge_bound_moved",
     "challenge_bound=15,",
     "challenge_bound=16,",
     "the 32-degree candidate publishes a challenge bound of 16"),
    ("toy64_sigma_mask_moved",
     "sigma_mask=4.0,",
     "sigma_mask=4.5,",
     "the 64-degree candidate publishes a masking width of 4.5"),
    ("report_ignores_argument",
     "selected = candidate_set() if candidates is None else candidates",
     "selected = candidate_set()",
     "the report always lists the shipped candidates, whatever was passed"),
    ("report_unindented",
     "indent=2,",
     "indent=None,",
     "the report is rendered on one line"),
    ("report_keys_unsorted",
     "sort_keys=True,",
     "sort_keys=False,",
     "the report keys come out in insertion order"),
    ("report_status_changed",
     '"status": "research-only",',
     '"status": "reviewed",',
     "the report claims a reviewed status"),
    ("dataclass_not_frozen",
     "@dataclass(frozen=True)",
     "@dataclass(frozen=False)",
     "a candidate can be changed after construction, so its fields no longer pass through the gates"),
    ("dims_gate_refuses_one",
     "if self.n <= 0 or self.q <= 2 or self.m <= 0 or self.d <= 0 or self.w <= 0:",
     "if self.n <= 1 or self.q <= 2 or self.m <= 1 or self.d <= 1 or self.w <= 1:",
     "a ring degree, column count, row count or weight budget of one is refused as not positive"),
    ("bits_gate_refuses_one",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) <= 0:",
     "if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) <= 1:",
     "a width or transaction limit of one is refused as not positive"),
    ("bounds_gate_refuses_one",
     "if min(self.challenge_bound, self.response_bound, self.opening_bound) <= 0:",
     "if min(self.challenge_bound, self.response_bound, self.opening_bound) <= 1:",
     "a challenge, response or opening bound of one is refused as not positive"),
    ("modulus_bits_float_log",
     "return self.q.bit_length()",
     "return math.ceil(math.log2(self.q))",
     "the modulus bit count goes through a float logarithm, which is one short for q = 2**60 + 1"),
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
