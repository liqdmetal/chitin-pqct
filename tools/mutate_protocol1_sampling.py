"""THE THIRTEENTH MUTATION CAMPAIGN: `pqct/protocol1_sampling.py`.

WHY THIS MODULE
---------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as one item that
"is not one thing", and after the twelfth campaign its denial list still named
this module first among the uncovered:

    `challenge`, `encoding`, `gaussian`, `matrix_generation` and
    `protocol1_sampling` have no campaign at all. `protocol1_sampling` is the
    largest of them at 532 lines across 13 importing files and is measured
    2026-11-28 to leak its SAMPLES by operation count rather than by timing, so a
    campaign there tests a different axis than the algebra ones do.
    [Quote corrected: at 13bd182 (2026-12-17) the module held 719 lines and 42 files
    imported it (9 in `pqct/`, 11 in `tools/`, 22 under `tests/`). The 532 lines were the
    2026-11-28 tree's figure, which held 28 importers; the 13 matches no census
    of that tree -- it was the importer count of a 2026-09-08 revision holding
    451 lines. See docs/ROADMAP.md P4.]

Both halves of that sentence shape this campaign. It is the largest uncovered
module, and the axis is different: the algebra campaigns ask whether a commitment
still binds what it claims. This module does not commit to anything. It DECIDES
WHICH VALUES EVERY OTHER MODULE WORKS ON, so its failures are distributional --
a wrong sampler returns a well-formed element, every downstream check passes, and
the security argument the proof rests on is about samples nobody actually drew.

That is why the leak measurement above is the framing and not a footnote. An
observer who recovers the sample from the operation count has broken the sampler
without any equality assertion being able to see it, so this campaign's mutants
are written to be invisible to shape checks and visible only to a test that asks
what the distribution IS.

WHAT MAKES A CAMPAIGN TRUSTWORTHY, REUSED RATHER THAN RESTATED
--------------------------------------------------------------
The engine in `tools/mutate_range_policy.py` encodes the three rules this
repository settled on, and this tool imports them instead of copying: an
UNMUTATED control runs first; every mutant is applied to a SCRATCH COPY (a
half-finished run leaves no mutation behind, and the real tree is never edited);
and NOT APPLICABLE is kept separate from KILLED because a mutant whose anchor is
absent or ambiguous was never applied.

THE TWO CENSUS PINS ARE HELD OUT OF THE MUTANT RUNS, and the reason is recorded
because the pattern looks like cheating and is the opposite. `test_roadmap_
campaign_count_matches_the_tree.py` and `test_census_denial_list_is_read_in_full
.py` assert that this very paragraph names this very campaign, so before the
roadmap edit lands they are red for EVERY mutant equally -- leaving them in would
print N of N killed in exactly the direction that hides a broken instrument. This
campaign's score is therefore measured with them dropped, and the control is
verified GREEN with them included once the roadmap names the campaign. The
`ring_commitment` campaign set the same precedent for the same reason.

RUN:
    python tools/mutate_protocol1_sampling.py          # human report
    python tools/mutate_protocol1_sampling.py --json   # machine report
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

#: The module under campaign, relative to the repository root.
TARGET = "pqct/protocol1_sampling.py"

#: The census/document pins, dropped from the mutant runs. Named rather than
#: described so the exclusion cannot grow silently.
CENSUS_PINS = (
    "tests/test_roadmap_campaign_count_matches_the_tree.py",
    "tests/test_census_denial_list_is_read_in_full.py",
)

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_SAMPLING = (
    "tests/test_protocol1_sampling.py",
    "tests/test_protocol1_sampled.py",
    "tests/test_gaussian.py",
    "tests/test_rejection_sampling.py",
    "tests/test_sampling_leak_instrument.py",
    "tests/test_truncation_distance.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, without the foreign pin or the
    two census pins (see the module docstring for why those are dropped)."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE) | set(CENSUS_PINS) | {__file__.replace("\\", "/")}
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_SAMPLING


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- the support the Gaussian is truncated to ---------------------------
    (
        "gaussian_accepts_a_negative_tail",
        "if self.sigma <= 0 or self.tail < 0:",
        "if self.sigma <= 0:",
        "`tail` is the truncation radius and `support()` is range(-tail, tail+1); "
        "a negative tail produces an EMPTY support, so `weights` is empty, "
        "`total_weight` is 0, and every draw falls to the clamp below -- the "
        "profile returns one value forever while still being a valid object",
    ),
    (
        "gaussian_accepts_a_zero_sigma",
        "if self.sigma <= 0 or self.tail < 0:",
        "if self.tail < 0:",
        "sigma is the Gaussian's standard deviation and it divides the exponent "
        "(2*sigma*sigma); at 0 the division raises ZeroDivisionError only if the "
        "guard is gone, and a negative sigma gives the same weights as its "
        "absolute value -- so the two are not the same defect and the guard "
        "covers both",
    ),
    (
        "truncation_support_is_half_open",
        "return tuple(range(-self.tail, self.tail + 1))",
        "return tuple(range(-self.tail, self.tail))",
        "the support must be symmetric about zero: dropping the +1 loses the "
        "top endpoint, which makes the distribution asymmetric by one weight "
        "and biases every sampled coefficient upward",
    ),
    (
        "gaussian_clamp_returns_the_first_endpoint",
        "return self.support[-1]",
        "return self.support[0]",
        "the clamp exists for the case where the cumulative table's last entry "
        "is exceeded by rounding; returning the BOTTOM of the support instead of "
        "the top turns a rare overflow into a large negative sample, which is "
        "the wrong direction for a bounded response",
    ),
    (
        "cumulative_search_returns_the_previous_index",
        "index = bisect_right(self._cumulative, target)",
        "index = bisect_left(self._cumulative, target)",
        "bisect_right returns the first index whose cumulative weight EXCEEDS "
        "the target; bisect_left returns the first that is >= it, so a draw "
        "landing exactly on a cumulative boundary takes the neighbouring value "
        "-- a shifted distribution that still round-trips and still has the "
        "right support",
    ),
    # ---- the injected byte source ------------------------------------------
    (
        "xof_accepts_an_empty_seed",
        "if not seed:",
        "if False:",
        "the seed is the ONLY entropy in this reference sampler; an empty seed "
        "makes every XofByteSource in the tree produce the same stream for the "
        "same counter, so two 'independent' samplings are byte-identical and "
        "nothing raises",
    ),
    (
        "xof_read_accepts_a_negative_count",
        "if count < 0:\n            raise SamplingError(\"byte count cannot be negative\")",
        "if False:\n            raise SamplingError(\"byte count cannot be negative\")",
        "`read(-1)` returns b'' through the while loop's trivially-false test, "
        "so a caller asking for a negative number of bytes gets silence instead "
        "of an error and the next short read shifts every subsequent sample",
    ),
    (
        "xof_counter_is_not_advanced",
        "self._counter += 1",
        "self._counter += 0",
        "the counter is what makes successive blocks distinct; pinning it makes "
        "the stream PERIODIC at one block, so a sampler that reads more than 128 "
        "bytes in a call silently repeats its own prefix",
    ),
    (
        "xof_seed_length_prefix_is_dropped",
        "                + len(self._seed).to_bytes(4, \"big\")",
        "                + b\"\"",
        "the length prefix is the domain separation between seeds of different "
        "length; without it a 2-byte seed and a 3-byte seed sharing a prefix "
        "hash the same, and the 'PQCT-PROTOCOL1-RNG-V2' tag alone no longer "
        "identifies the derivation",
    ),
    # ---- uniform rejection --------------------------------------------------
    (
        "uniform_bounded_accepts_a_zero_bound",
        "if bound <= 0:",
        "if bound < 0:",
        "bound 0 makes the caller's span 2*0+1 = 1, so every candidate is taken "
        "modulo 1 and the sampler returns 0 forever -- a degenerate 'uniform' "
        "distribution with no error, which is exactly the absent-as-zero shape "
        "this repository keeps finding",
    ),
    (
        "uniform_bounded_keeps_the_biased_range",
        "        if candidate < limit:",
        "        if True:",
        "the `limit` rejection is what removes modulo bias: without it the top "
        "`modulus % bound` residues are more likely than the rest. Measured "
        "effect is small per draw and therefore invisible to any assertion that "
        "only checks the support",
    ),
    (
        "uniform_bounded_modulus_ignores_the_bound",
        "    limit = modulus - (modulus % bound)",
        "    limit = modulus",
        "this is the same bias as above reached the other way; both are kept "
        "because a fix that only restores the comparison would still be biased "
        "if the limit itself were wrong",
    ),
    # ---- box and ring-vector shaping ---------------------------------------
    (
        "sample_box_is_not_centred",
        "return tuple(_uniform_bounded(source, 2 * bound + 1) - bound for _ in range(count))",
        "return tuple(_uniform_bounded(source, 2 * bound + 1) for _ in range(count))",
        "the box is specified as [-bound, bound]; dropping the centring shifts "
        "it to [0, 2*bound], a one-sided distribution whose entries are all "
        "non-negative. Every consumer still receives well-formed coefficients, "
        "and the response's norm grows with the bound instead of staying at it",
    ),
    (
        "sample_box_accepts_a_negative_bound",
        "if count < 0 or bound < 0:",
        "if count < 0:",
        "a negative bound makes the span 2*(-b)+1 negative, which reaches "
        "_uniform_bounded as a non-positive bound -- so the guard here is the "
        "one that keeps the error at the call site instead of two frames down, "
        "and the message names the box rather than the modulus",
    ),
    (
        "gaussian_sample_count_is_not_checked",
        "if count < 0:\n        raise SamplingError(\"Gaussian sample count cannot be negative\")",
        "if False:\n        raise SamplingError(\"Gaussian sample count cannot be negative\")",
        "range() over a negative count yields nothing, so this returns an empty "
        "tuple rather than an error and a caller pairing it with another vector "
        "gets a silent length mismatch one level up",
    ),
    (
        "ring_vector_accepts_a_short_value_list",
        "if width < 0 or len(values) != width * params.n:",
        "if width < 0:",
        "this is the absent-as-zero shape at the RING boundary: a values list "
        "shorter than width*n means the final RingElement is built from a "
        "truncated slice, and RingElement.from_coeffs pads or raises depending "
        "on its own guard -- so the length mismatch is resolved by whatever "
        "happens downstream instead of at the constructor",
    ),
    # ---- the rejection policy ----------------------------------------------
    (
        "rejection_policy_accepts_a_zero_phi",
        "if self.phi <= 0 or self.T <= 0:",
        "if self.T <= 0:",
        "phi divides log_mu's first term; at 0 that term is infinite and the "
        "policy's acceptance probability collapses, so every candidate is "
        "rejected and the response is never produced -- a retry loop with no "
        "exit that reports nothing",
    ),
    (
        "rejection_bound_compares_the_wrong_side",
        "if policy.response_bound is not None and response_norm > policy.response_bound:",
        "if policy.response_bound is not None and response_norm >= policy.response_bound:",
        "the published bound is inclusive: a response AT the bound is inside it. "
        "Making the comparison strict rejects exactly the boundary value, which "
        "shrinks the effective support by one shell and changes the distribution "
        "the ZK distance is computed over",
    ),
    (
        "rejection_shift_bound_is_strict",
        "if shift_norm >= policy.T:",
        "if shift_norm > policy.T:",
        "T is the policy's own bound on the shift; the tie at T is the case the "
        "acceptance probability is derived AT, so admitting it means the region "
        "the analysis excludes is sampled after all",
    ),
    (
        "rejection_dimensions_need_not_match",
        "if len(response) != len(shift) or not response:",
        "if not response:",
        "the norm comparison a few lines down is between norms of two vectors; "
        "if the lengths differ the squared-L2 sum is over different coordinates "
        "and the probability is computed from two different points. Nothing "
        "raises and the acceptance decision looks perfectly ordinary",
    ),
    (
        "rejection_infinite_probability_accepts",
        "    if log_probability.is_infinite():\n        return False, Decimal(0)",
        "    if log_probability.is_infinite():\n        return True, Decimal(0)",
        "-Infinity is the policy's way of saying the candidate must be refused. "
        "Returning True turns every out-of-bound candidate into an acceptance "
        "with probability reported as 0 -- a caller that logs the probability "
        "reads the refusal as a certainty of acceptance",
    ),
    # ---- the negacyclic product behind ringwise multiplication --------------
    (
        "negacyclic_wrap_adds_instead_of_subtracts",
        "output[index - n] -= left_value * right_value",
        "output[index - n] += left_value * right_value",
        "the wrap term is what makes this Z_q[x]/(x^n + 1) rather than "
        "Z_q[x]/(x^n - 1). Every product becomes a different ring element, the "
        "module still returns a well-formed tuple, and no shape check anywhere "
        "notices -- the same defect class measured in `ring_commitment`'s "
        "campaign one module over",
    ),
    (
        "negacyclic_accepts_unequal_lengths",
        "if len(left) != len(right) or not left:",
        "if not left:",
        "the product is defined only for equal lengths; with unequal ones the "
        "wrap index `index - n` uses the LEFT length as n while the right "
        "operand may run past it, indexing negative positions in the output "
        "list and folding terms onto the wrong coefficients",
    ),
    (
        "ringwise_accepts_a_partial_block",
        "if len(challenge) != n or len(flat_values) % n:",
        "if len(challenge) != n:",
        "the modulo test is what refuses a flat_values length that is not a "
        "whole number of ring blocks; without it the final slice is short and "
        "the last element of the result is computed from fewer than n "
        "coefficients -- zip never complains about a shorter iterable",
    ),
    # ---- the tail derivation the ZK bound rests on --------------------------
    (
        "tail_scaling_still_uses_the_old_multiplier",
        "ZK_TAIL_SIGMAS = 13",
        "ZK_TAIL_SIGMAS = 6",
        "the module's own comment records the measurement: at 6 sigma the "
        "composed SHVZK distance over the paper profile's 15,872 coordinates is "
        "2^-15, a 15-bit distinguisher, i.e. not zero-knowledge in any usable "
        "sense. Reverting the default silently restores that bound while every "
        "test that only checks the support size still passes",
    ),
    (
        "tail_floor_overrides_the_multiplier",
        "return max(minimum, scaled)",
        "return minimum",
        "the floor exists so a tiny sigma still gets a usable support; letting "
        "it WIN means every profile with sigma*multiplier below the floor gets "
        "the same tail regardless of its sigma, which is the fixed-tail footgun "
        "the function's own docstring says it was written to remove",
    ),
    (
        "tail_accepts_a_zero_multiplier",
        "if multiplier <= 0 or minimum < 0:",
        "if minimum < 0:",
        "a zero multiplier makes `scaled` zero for every sigma, so the floor "
        "decides the tail alone -- the same defect as above reached through an "
        "argument rather than through the constant, and it is the route a "
        "fixture would take",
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
    else:
        print(f"mutation campaign: {report.get('target', args.target)}")
        slice_files = report.get("slice") or ()
        print(f"  slice ({len(slice_files)} files)")
        for name in slice_files:
            print(f"    {name}")
        results = report.get("results") or ()
        killed = sum(1 for r in results if r.get("outcome") == "KILLED")
        survived = sum(1 for r in results if r.get("outcome") == "SURVIVED")
        na = sum(1 for r in results if r.get("outcome") == "NOT APPLICABLE")
        for r in results:
            print(f"  {r.get('outcome', '?'):<15} {r.get('mutant', '?')}")
        # `len(results)` counted a NOT MEASURED slice as applied, the same
        # inflation the engine refuses in its own tally: a mutant whose slice
        # never ran was not applied in any sense that scores.
        print(f"\n  mutants {report.get('mutants', len(results))}  "
              f"applied {killed + survived}  killed {killed}  "
              f"survived {survived}  n/a {na}  "
              f"not measured {report.get('not_measured', 0)}")
        # THE SCORE IS THE ENGINE'S ANSWER, NOT A LOCAL RECOMPUTATION.
        #
        # This block used to compute `killed / survived` from the result rows
        # it had just printed, ignoring `report["score"]` entirely -- and this
        # is the ONLY wrapper of the eleven that does so; the other ten read
        # the engine's key. So the engine's own refusal could not reach here:
        # MEASURED 2026-12-08, with the engine taught that a failed control
        # publishes no score, this wrapper still printed `score 1.000` on a
        # forced control failure, because it never asked.
        #
        # That is the defect the item's own record names three times -- a void
        # campaign printing a perfect score (20/20, 11/11, 1.000) with its
        # control failed -- and a wrapper that recomputes the figure is how it
        # survives a fix one layer down. The reader is now the report, so the
        # three nothing-was-measured states (failed control, blind slice,
        # absent target) all render "n/a" on the line a human reads first.
        applied = killed + survived
        score = report.get("score")
        print("  score %s (killed / applied)"
              % ("n/a" if score is None else f"{score:.3f}"))
        if score is None and applied:
            print("  no score is published above: the unmutated control did "
                  "not pass, so no mutant outcome is meaningful whatever the "
                  "rows say")
        # `report.get("control")` is always None: the engine writes
        # `control_passed` and `control_note`, never `control`, so this tool
        # printed no control state at all on every real campaign.
        print(f"  control: {'GREEN' if report.get('control_passed') else 'FAILED'}"
              f"  {report.get('control_note', '')}")
    # rc 0 was unconditional here, so a campaign that measured nothing and a
    # campaign that measured everything left the same exit code. One shared
    # decision now answers every cause.
    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
