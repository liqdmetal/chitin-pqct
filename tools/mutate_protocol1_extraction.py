"""Mutation campaign for `pqct/protocol1_extraction.py` (the Protocol 1 extractor).

The module derives relaxed openings from rewound Protocol 1 transcripts: four
second-layer openings from three x transcripts, and the two first-layer
openings of B0 and B1 from two zeta branches. It also carries the validators
that check an extraction against the transcripts it came from. This campaign
asks whether a wrong equation or a silent validator is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_extraction.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_extraction.py --json   # machine report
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

TARGET = "pqct/protocol1_extraction.py"

FALLBACK_SLICE_PROTOCOL1_EXTRACTION = (
    "tests/test_protocol1_extraction.py",
    "tests/test_three_transcript_extraction.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_EXTRACTION


MUTANTS = (
    ("three_transcripts_not_required",
     "    if len(transcripts) != 3:",
     "    if False:",
     "the three-transcript extractor takes another count"),
    ("shared_efg_not_required",
     '        raise ExtractionError("transcripts do not share E/F/G commitments")',
     "        pass  # mutant: check removed",
     "transcripts with different first messages are differenced"),
    ("zeta_metadata_length_unchecked",
     '            raise ExtractionError("transcript zeta metadata length differs")',
     "            pass  # mutant: check removed",
     "zeta metadata of the wrong length is accepted"),
    ("zeta_metadata_value_unchecked",
     '            raise ExtractionError("transcripts do not share the supplied zeta")',
     "            pass  # mutant: check removed",
     "transcripts recorded under another zeta are differenced"),
    ("x_need_not_be_distinct",
     '        raise ExtractionError("x challenges must be distinct")',
     "        pass  # mutant: check removed",
     "a repeated x gives a zero relaxation"),
    ("pair_count_unchecked",
     '        raise ExtractionError("pair extraction requires exactly two transcripts")',
     "        pass  # mutant: check removed",
     "pair extraction takes another count"),
    ("pair_efg_not_required",
     '        raise ExtractionError("pair transcripts do not share E/F/G commitments")',
     "        pass  # mutant: check removed",
     "a pair with different first messages is differenced"),
    ("pair_zeta_value_unchecked",
     '            raise ExtractionError("pair transcripts do not share the supplied zeta")',
     "            pass  # mutant: check removed",
     "a pair recorded under another zeta is differenced"),
    ("pair_x_need_not_be_distinct",
     '        raise ExtractionError("pair x challenges must be distinct")',
     "        pass  # mutant: check removed",
     "a pair with one x twice gives a zero relaxation"),
    ("first_layer_zeta_need_not_be_distinct",
     '        raise ExtractionError("aggregation challenges must be distinct")',
     "        pass  # mutant: check removed",
     "one zeta twice gives a zero first-layer relaxation"),
    ("aggregate_widths_unchecked",
     '        raise ExtractionError("aggregate message widths differ")',
     "        pass  # mutant: check removed",
     "aggregate openings of different widths are combined"),
    ("g_response_widths_unchecked",
     '            raise ExtractionError("g response widths differ")',
     "            pass  # mutant: check removed",
     "ragged g responses are aggregated"),
    ("second_delta_wrong_pair",
     "    y02 = _difference(xs[0], xs[2])",
     "    y02 = _difference(xs[1], xs[2])",
     "the second relaxation is x1 - x2, not x0 - x2"),
    ("sum_b_randomness_reversed",
     "            _weighted_g(second.responses_g, zeta),\n"
     "        ),\n"
     "        _sub_vectors(first.response_zb, second.response_zb),",
     "            _weighted_g(second.responses_g, zeta),\n"
     "        ),\n"
     "        _sub_vectors(second.response_zb, first.response_zb),",
     "the sum-B opening pairs a message with the negated randomness"),
    ("opening_g_scalars_swapped",
     "            _scale_vector(xs[0], weighted_second),\n"
     "            _scale_vector(xs[1], weighted_first),",
     "            _scale_vector(xs[1], weighted_second),\n"
     "            _scale_vector(xs[0], weighted_first),",
     "the G opening uses x1*M1 - x0*M0"),
    ("opening_e_message_reversed",
     "        _sub_vectors(h_first, h_second),\n"
     "        _sub_vectors(first.response_zg, second.response_zg),\n"
     "    )\n"
     "    # y*F",
     "        _sub_vectors(h_second, h_first),\n"
     "        _sub_vectors(first.response_zg, second.response_zg),\n"
     "    )\n"
     "    # y*F",
     "the E opening message is negated against its randomness"),
    ("opening_f_randomness_swapped",
     "            _scale_vector(xs[0], second.response_zg),\n"
     "            _scale_vector(xs[1], first.response_zg),",
     "            _scale_vector(xs[1], second.response_zg),\n"
     "            _scale_vector(xs[0], first.response_zg),",
     "the F opening randomness uses the wrong scalars"),
    ("pair_sum_b_reversed",
     "        _sub_vectors(weighted_first, weighted_second),",
     "        _sub_vectors(weighted_second, weighted_first),",
     "the pair sum-B message is negated"),
    ("pair_opening_g_scalars_swapped",
     "            _scale_vector(x_first, weighted_second),\n"
     "            _scale_vector(x_second, weighted_first),",
     "            _scale_vector(x_second, weighted_second),\n"
     "            _scale_vector(x_first, weighted_first),",
     "the pair G opening uses the wrong scalars"),
    ("pair_opening_f_randomness_wrong",
     "            _scale_vector(x_first, second.response_zg),",
     "            _scale_vector(x_first, first.response_zg),",
     "the pair F opening randomness reads one transcript twice"),
    ("negation_ignores_the_relaxation",
     "        if first.relaxation != negate(reverse.relaxation):",
     "        if False:",
     "a reversed pair with the same relaxation passes"),
    ("negation_ignores_messages",
     "            if left.message != tuple(negate(value) for value in right.message):",
     "            if False:",
     "a reversed pair whose messages are not negated passes"),
    ("negation_ignores_randomness",
     "            if left.randomness != tuple(negate(value) for value in right.randomness):",
     "            if False:",
     "a reversed pair whose randomness is not negated passes"),
    ("negation_skips_f",
     "            (first.opening_f, reverse.opening_f),",
     "            (first.opening_e, reverse.opening_e),",
     "the F opening is never compared"),
    ("consistency_always_true",
     "        return expected == pair",
     "        return True",
     "any pair extraction is consistent"),
    ("third_ignores_g",
     "        if expected_g_message != actual_g_message or expected_g_randomness != actual_g_randomness:",
     "        if False:",
     "a third transcript that contradicts the G opening passes"),
    ("third_ignores_g_randomness",
     "        if expected_g_message != actual_g_message or expected_g_randomness != actual_g_randomness:",
     "        if expected_g_message != actual_g_message:",
     "a third transcript whose z_b contradicts the opening passes"),
    ("third_ignores_e_message",
     "            expected_e_message == actual_e_message\n",
     "            True\n",
     "a third transcript that contradicts the E message passes"),
    ("third_ignores_e_randomness",
     "            and expected_e_randomness == actual_e_randomness",
     "            and True",
     "a third transcript whose z_g contradicts the opening passes"),
    ("b1_randomness_reversed",
     "        _sub_vectors(randomness[0], randomness[1]),",
     "        _sub_vectors(randomness[1], randomness[0]),",
     "the B1 opening pairs its message with negated randomness"),
    ("b0_message_scalars_swapped",
     "            _scale_vector(zeta0, messages[1]),\n"
     "            _scale_vector(zeta1, messages[0]),",
     "            _scale_vector(zeta1, messages[1]),\n"
     "            _scale_vector(zeta0, messages[0]),",
     "the B0 opening uses the wrong zeta on each branch"),
    ("relation_ignores_randomness",
     "        return expected_message == actual_message and expected_randomness == actual_randomness",
     "        return expected_message == actual_message",
     "a first-layer extraction with wrong randomness passes its relation"),
    ("relation_ignores_message",
     "        return expected_message == actual_message and expected_randomness == actual_randomness",
     "        return expected_randomness == actual_randomness",
     "a first-layer extraction with a wrong message passes its relation"),
    ("weighted_g_drops_zeta",
     "        power = power.mul(zeta)\n"
     "    return tuple(total)",
     "        power = power\n"
     "    return tuple(total)",
     "the batched g message is an unweighted sum"),
    ("quadratic_message_drops_the_square",
     "            result.append(value.mul(challenge.sub(value)))",
     "            result.append(value.mul(challenge))",
     "the E/F message is g*x, not g(x - g)"),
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
