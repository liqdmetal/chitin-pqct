"""THE TENTH MUTATION CAMPAIGN: `pqct/parameters.py`, where the bounds are declared.

WHY THIS MODULE, AND WHY IT IS LAST
-----------------------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as one item that
"is not one thing". After the ninth campaign its denial list held exactly one
name, and the item had already said which one it was: `parameters` "has no
campaign at all, and it is the one whose failure would be silent in production
rather than loud in a test."

That sentence is why this campaign exists rather than the nine before it. Every
other campaigned module fails at a check: a proof that does not verify, a codec
that rejects, a conservation sum that is not zero. This module has no verifier.
It publishes the NUMBERS every other check is sized against -- the ring degree,
the modulus, the challenge weight, the response bound, the cycle-mask bound --
so a wrong value here does not raise anywhere. It makes a different proof pass.

THE FAILURE THIS MODULE'S SHAPE MAKES POSSIBLE
----------------------------------------------
`response_bound(c, w, m) = c*w + m` is the conservative infinity bound quoted for
a masked response. Drop the `+ m` and the number is smaller than the value it is
supposed to bound: the bound stops bounding, nothing raises, and every caller
that sizes a modulus or a range from it inherits an understatement that reads as
a tight bound rather than a wrong one.

`cycle_mask_bound(b, width) = 3*b` is the worst case for `d_j - 2*d'_(j+1)`, a
difference of three terms of magnitude `b`. Change it to `2*b` and the bound
describes a different expression than the one the code composes. Same shape:
silent, plausible, and smaller than the truth.

`ToyProfile.validate()` refusing `security_bits != 0` is the module's own
strongest sentence -- the profile is small and executable and must never be read
as a security claim -- and it is enforced by one `raise`.

WHAT MAKES A CAMPAIGN TRUSTWORTHY, REUSED RATHER THAN RESTATED
--------------------------------------------------------------
The engine in `tools/mutate_range_policy.py` already encodes the three rules this
repository settled on, and this tool imports them instead of copying:

  1. an UNMUTATED control runs first, because a copy that cannot import would
     "kill" every mutant and report a perfect score for a broken instrument;
  2. every mutant is applied to a SCRATCH COPY of the tree, so a half-finished
     run leaves no mutation behind;
  3. NOT APPLICABLE is kept separate from KILLED, because a mutant whose anchor
     is absent or ambiguous was never applied.

The census/document pins are deliberately KEPT in the slice. They go red the
moment a campaign lands before `docs/ROADMAP.md` names it, which is what makes
the unmutated control fail -- and the correct response is to name the campaign in
the item, not to narrow the slice until the instrument agrees with itself. The
FOREIGN survivors pin is dropped: `tests/test_mutation_survivors_range_policy.py`
defends a different module, and counting it as coverage of this one would be the
"file named after the module is not the file that defends it" mistake in reverse.

Each mutant below encodes a claim the module's own docstring or a `raise` makes,
so a survivor is a sentence in this repository that nothing enforces.

RUN:
    python tools/mutate_parameters.py          # human report, exit 0 = measurable
    python tools/mutate_parameters.py --json   # machine report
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
    structured,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/parameters.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_PARAMETERS = (
    "tests/test_parameters.py",
    "tests/test_bound3_coverage_is_reported.py",
    "tests/test_census_denial_list_is_read_in_full.py",
    "tests/test_roadmap_campaign_count_matches_the_tree.py",
    "tests/test_range_witness_totality.py",
    "tests/test_amount_ceiling.py",
    "tests/test_paper_bounds.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PARAMETERS


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- the toy profile must never be read as security ---------------------
    (
        "toy_profile_may_claim_security",
        "if self.security_bits != 0:",
        "if False:",
        "ToyProfile's docstring says 'security level is exactly zero' and its "
        "own `raise` is the only thing enforcing it; without it a toy profile "
        "carrying security_bits=128 validates and every bound derived from it "
        "is read as a 128-bit claim",
    ),
    # ---- the ring degree ----------------------------------------------------
    (
        "degree_need_not_be_a_power_of_two",
        "if self.d <= 1 or self.d & (self.d - 1):",
        "if False:",
        "d is the challenge-set dimension a d-choose-w weight enumerates over; "
        "a non-power-of-two degree is not a ring, and the profile goes on to "
        "report a challenge_count_lower_bound computed from it",
    ),
    (
        "challenge_weight_may_exceed_the_degree",
        "if not (0 < self.w <= self.d and self.p > 0):",
        "if not (0 < self.w and self.p > 0):",
        "choosing w weights from d requires w <= d; drop that and comb(d, w) "
        "silently evaluates a challenge set that does not exist",
    ),
    (
        "module_rows_may_equal_the_ring_dimension",
        "if self.q <= 2 or self.n <= 0 or self.m <= self.n:",
        "if self.q <= 2 or self.n <= 0 or self.m < self.n:",
        "m > n is the module structure; at m == n the module rank is the ring "
        "dimension and the MLWE account the paper profile claims is not the one "
        "being described",
    ),
    (
        "amount_bits_may_be_zero",
        "if self.amount_bits <= 0 or self.outputs <= 0:",
        "if self.outputs <= 0:",
        "amount_bits is the width the range proof is sized for; a zero width "
        "profile validates and every amount silently truncates to nothing",
    ),
    # ---- the two published bounds ------------------------------------------
    (
        "response_bound_drops_the_mask_term",
        "return challenge_bound * witness_bound + mask_bound",
        "return challenge_bound * witness_bound",
        "the masking term is half of what makes the response hide the witness; "
        "dropping it publishes a bound SMALLER than the value it must bound, so "
        "the bound stops bounding and nothing raises",
    ),
    (
        "negative_bounds_are_accepted",
        "if min(challenge_bound, witness_bound, mask_bound) < 0:",
        "if False:",
        "a negative bound is not a conservative bound; accepting one publishes "
        "a response bound below zero for a masked response",
    ),
    (
        "cycle_mask_bound_understates_the_worst_case",
        "return 3 * sample_bound",
        "return 2 * sample_bound",
        "the docstring names the expression d_j = d'_j - 2*d'_(j+1): three "
        "terms of magnitude `sample_bound`. 2*understates a worst case that the "
        "code actually composes, and the smaller number looks tighter, not wrong",
    ),
    (
        "cycle_mask_accepts_a_width_of_one",
        "if sample_bound < 0 or width < 2:",
        "if sample_bound < 0:",
        "a cycle needs at least two coefficients; width 1 is not a cycle and "
        "the function returns a confident bound for it anyway",
    ),
    # ---- the reported figures ----------------------------------------------
    (
        "challenge_count_drops_the_modulus_factor",
        "return comb(self.d, self.w) * (2 * self.p) ** self.w",
        "return comb(self.d, self.w)",
        "the lower bound is d-choose-w TIMES (2p)^w; dropping the modulus "
        "factor understates the challenge set by an exponent, and the figure is "
        "published as a lower bound the paper profile rests on",
    ),
    (
        "modulus_bits_loses_one",
        "return self.q.bit_length()",
        "return self.q.bit_length() - 1",
        "modulus_bits is the width every fixed-size encoding of q is sized "
        "from; one bit short is a silent truncation at the wire, not an error "
        "here",
    ),
    (
        "toy_challenge_bound_may_reach_the_modulus",
        "if not 1 <= self.challenge_bound < self.q:",
        "if not 1 <= self.challenge_bound <= self.q:",
        "a challenge equal to the modulus is congruent to zero, so every "
        "challenge-dependent term vanishes and the verification still passes",
    ),
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--target", default=TARGET)
    args = parser.parse_args(argv)
    report = _campaign(target=args.target, mutants=MUTANTS,
                       slice_files=discover_slice(args.target))
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "ok" else 1
    print("target            %s" % report["target"])
    print("slice             %d file(s)" % len(report.get("slice") or ()))
    print("control           %s" % ("GREEN" if report.get("control_passed") else "FAILED"))
    print("mutants           %s" % report.get("mutants"))
    print("applied           %s" % report.get("applied"))
    print("killed            %s" % report.get("killed"))
    print("survived          %s" % report.get("survived"))
    print("not applicable    %s" % report.get("not_applicable"))
    score = report.get("score")
    print("score             %s" % ("VOID (control failed)" if score is None and not report.get("control_passed") else score))
    for row in report.get("results") or ():
        print("  %-12s %s" % (row["outcome"], row["mutant"]))
    # `return 0 if report["status"] == "ok" else 1` answered a campaign whose
    # mutant slices never ran with rc 1 -- which in this engine already means "a
    # mutant survived", a finding about the module. Deciding it in one place
    # keeps an unmeasured run (rc 2) apart from a real one (rc 1).
    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
