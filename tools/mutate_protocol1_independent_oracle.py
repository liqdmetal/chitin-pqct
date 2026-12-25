"""Mutation campaign for `pqct/protocol1_independent_oracle.py` (the structurally independent Protocol 1 equation oracle).

The module builds and checks hand-constructed Protocol 1 transcripts on raw
integer coefficient tuples, without the production key, ring element or
prover types, to expose mirrored-formula bugs. This campaign asks whether
a wrong key check, commitment, response or verifier equation is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_protocol1_independent_oracle.py          # human report, exit 0 = measurable
    python tools/mutate_protocol1_independent_oracle.py --json   # machine report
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

TARGET = "pqct/protocol1_independent_oracle.py"

FALLBACK_SLICE_PROTOCOL1_INDEPENDENT_ORACLE = (
    "tests/test_protocol1_independent_oracle.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_PROTOCOL1_INDEPENDENT_ORACLE


MUTANTS = (
    ("mod_poly_does_not_reduce",
     "    return tuple(int(value) % q for value in values)",
     "    return tuple(int(value) for value in values)",
     "coefficients are never reduced modulo q, so sums and challenges leave [0, q)"),
    ("add_width_check_one_sided",
     "def _add(left: Poly, right: Poly, q: int) -> Poly:\n"
     "    if len(left) != len(right):",
     "def _add(left: Poly, right: Poly, q: int) -> Poly:\n"
     "    if len(left) > len(right):",
     "adding a longer right polynomial truncates it silently instead of refusing it"),
    ("sub_reversed",
     "    return _mod_poly((a - b for a, b in zip(left, right)), q)",
     "    return _mod_poly((b - a for a, b in zip(left, right)), q)",
     "polynomial subtraction computes right minus left"),
    ("mul_squares_left",
     "    return negacyclic_mul(left, right, q)",
     "    return negacyclic_mul(left, left, q)",
     "ring multiplication squares the left factor and ignores the right"),
    ("zero_is_all_ones",
     "    return (0,) * n\n",
     "    return (1,) * n\n",
     "the aggregation accumulator starts at the all-ones polynomial instead of zero"),
    ("one_is_top_monomial",
     "    return (1,) + (0,) * (n - 1)",
     "    return (0,) * (n - 1) + (1,)",
     "the zeroth power of zeta is X^(n-1) instead of 1"),
    ("vector_add_width_check_one_sided",
     "    if len(left) != len(right):\n"
     '        raise IndependentProtocol1Error("vector widths differ")',
     "    if len(left) > len(right):\n"
     '        raise IndependentProtocol1Error("vector widths differ")',
     "adding a longer right vector drops its extra rows instead of refusing it"),
    ("powers_skip_first_power",
     "    for _ in range(1, count):",
     "    for _ in range(2, count):",
     "for two or more rows the power list has one entry too few, so the last row is dropped from every aggregate"),
    ("weighted_ragged_rows_accepted",
     "    if any(len(row) != width for row in rows):\n"
     '        raise IndependentProtocol1Error("row widths differ")',
     "    if False:\n"
     '        raise IndependentProtocol1Error("row widths differ")',
     "aggregating rows of unequal width no longer refuses them"),
    ("weighted_ignores_power",
     "            total[index] = _add(total[index], _mul(power, value, q), q)",
     "            total[index] = _add(total[index], value, q)",
     "the aggregate is an unweighted sum, ignoring the powers of zeta"),
    ("check_vector_admits_short",
     "    if any(len(value) != n for value in result):",
     "    if any(len(value) > n for value in result):",
     "a polynomial shorter than the ring dimension passes the width check"),
    ("key_q_two_accepted",
     "        if self.q <= 2 or not self.G_r",
     "        if self.q < 2 or not self.G_r",
     "a key with q = 2 is accepted"),
    ("key_empty_randomness_row_unchecked",
     "        if self.q <= 2 or not self.G_r or not self.G_r[0] or not self.G_m:",
     "        if self.q <= 2 or not self.G_r or not self.G_m:",
     "a key whose randomness row is empty escapes as an IndexError instead of the invalid-key refusal"),
    ("key_message_polys_unchecked",
     "            for matrix in (self.G_r, self.G_m)",
     "            for matrix in (self.G_r,)",
     "message-matrix polynomials of the wrong width are accepted"),
    ("ring_rows_reads_columns",
     "        return len(self.G_r)\n",
     "        return len(self.G_r[0])\n",
     "ring_rows reports the randomness width instead of the row count"),
    ("message_width_reads_randomness",
     "        return len(self.G_m[0])\n"
     "\n"
     "    def commit",
     "        return len(self.G_r[0])\n"
     "\n"
     "    def commit",
     "message_width reports the randomness width"),
    ("commit_dims_need_both_wrong",
     "        if len(message) != self.message_width or len(randomness) != self.randomness_width:",
     "        if len(message) != self.message_width and len(randomness) != self.randomness_width:",
     "commit refuses an opening only when both its parts have the wrong length"),
    ("commit_swaps_message_and_randomness",
     "        return matrix_commit(self.G_r, self.G_m, randomness, message, self.q)",
     "        return matrix_commit(self.G_r, self.G_m, message, randomness, self.q)",
     "commit multiplies the message by G_r and the randomness by G_m"),
    ("build_key_g_modulus_unchecked",
     " or base_key.q != key_g.q:",
     ":",
     "a G key with a different modulus is accepted"),
    ("build_mask_row_count_unchecked",
     "    if not bits or len(bits) != len(openings) or len(bits) != len(masks_t):",
     "    if not bits or len(bits) != len(openings):",
     "a t-mask list with extra rows is accepted and folded into the G message"),
    ("build_x_width_unchecked",
     "    if len(zeta) != base_key.n or len(x) != base_key.n:",
     "    if len(zeta) != base_key.n:",
     "a challenge x of the wrong width is not refused with the challenge error"),
    ("build_zeta_not_reduced",
     "    zeta = _mod_poly(zeta, base_key.q)",
     "    zeta = tuple(zeta)",
     "the published zeta keeps out-of-range coefficients"),
    ("bit_constant_not_reduced",
     "            if bit[0] % base_key.q not in (0, 1)",
     "            if bit[0] not in (0, 1)",
     "a bit whose constant is q + 1 (congruent to 1) is refused"),
    ("bit_linear_coefficient_unchecked",
     "any(coefficient % base_key.q for coefficient in bit[1:])",
     "any(coefficient % base_key.q for coefficient in bit[2:])",
     "a bit with a nonzero X coefficient is accepted"),
    ("t_mask_label_changed",
     '    mask_rows = tuple(_check_vector(row, base_key.n, "t mask") for row in masks_t)',
     '    mask_rows = tuple(_check_vector(row, base_key.n, "opening") for row in masks_t)',
     "a t-mask polynomial of the wrong width is reported as an opening"),
    ("g_opening_width_unchecked",
     "    if any(len(row) != key_g.randomness_width for row in rt_rows):",
     "    if False:",
     "r_t rows that do not fit the G key are not refused with the G width error"),
    ("ef_message_width_sum_not_product",
     "    if key_e.message_width != count * width",
     "    if key_e.message_width != count + width",
     "the E key message width is checked against count + width instead of count * width"),
    ("e_message_sign_flipped",
     "1 - 2 * (bit_rows[i][j][0] % base_key.q)",
     "2 * (bit_rows[i][j][0] % base_key.q) - 1",
     "the E message is (2b - 1) t instead of (1 - 2b) t"),
    ("f_message_not_negated",
     "        _scale(_mul(mask_rows[i][j], mask_rows[i][j], base_key.q), -1, base_key.q)",
     "        _scale(_mul(mask_rows[i][j], mask_rows[i][j], base_key.q), 1, base_key.q)",
     "the F message is t^2 instead of -t^2"),
    ("g_message_from_bits",
     "    g_message = _weighted(mask_rows, zeta, base_key.q)",
     "    g_message = _weighted(bit_rows, zeta, base_key.q)",
     "the G message aggregates the bits instead of the t masks"),
    ("responses_use_zeta",
     "_add(_mul(x, bit_rows[i][j], base_key.q), mask_rows[i][j], base_key.q)",
     "_add(_mul(zeta, bit_rows[i][j], base_key.q), mask_rows[i][j], base_key.q)",
     "each response is zeta b + t instead of x b + t"),
    ("response_zg_swaps_re_rf",
     "    response_zg = _vector_add(_vector_scale(x, re, base_key.q), rf, base_key.q)",
     "    response_zg = _vector_add(_vector_scale(x, rf, base_key.q), re, base_key.q)",
     "z_g is x r_f + r_e instead of x r_e + r_f"),
    ("response_zb_swaps_opening_rt",
     "        _vector_add(_vector_scale(x, opening_rows[i], base_key.q), rt_rows[i], base_key.q)",
     "        _vector_add(_vector_scale(x, rt_rows[i], base_key.q), opening_rows[i], base_key.q)",
     "each z_b row is x r_t + r instead of x r + r_t"),
    ("proof_swaps_e_and_f",
     "        commitment_e, commitment_f, commitment_g,",
     "        commitment_f, commitment_e, commitment_g,",
     "the proof publishes F in the E slot and E in the F slot"),
    ("transcript_swaps_challenges",
     "    return IndependentProtocol1Transcript(bit_commitments, proof, zeta, x)",
     "    return IndependentProtocol1Transcript(bit_commitments, proof, x, zeta)",
     "the transcript publishes x as zeta and zeta as x"),
    ("verify_response_row_count_unchecked",
     "        if count == 0 or len(proof.responses_g) != count:",
     "        if count == 0:",
     "verify accepts a transcript whose public rows outnumber its response rows"),
    ("verify_public_weighted_by_x",
     "        weighted_public = _weighted(public, transcript.zeta, base_key.q)",
     "        weighted_public = _weighted(public, transcript.x, base_key.q)",
     "verify aggregates the bit commitments by powers of x"),
    ("verify_quadratic_uses_zeta",
     "            _mul(value, _sub(transcript.x, value, base_key.q), base_key.q)",
     "            _mul(value, _sub(transcript.zeta, value, base_key.q), base_key.q)",
     "the quadratic message is g (zeta - g) instead of g (x - g)"),
    ("verify_e_lhs_swaps_e_and_f",
     "            _vector_scale(transcript.x, proof.commitment_e, base_key.q),\n"
     "            proof.commitment_f,",
     "            _vector_scale(transcript.x, proof.commitment_f, base_key.q),\n"
     "            proof.commitment_e,",
     "the E equation computes x F + E instead of x E + F"),
    ("verify_lets_value_error_escape",
     "    except (IndependentProtocol1Error, TypeError, ValueError, IndexError):",
     "    except (IndependentProtocol1Error, TypeError, IndexError):",
     "verify raises on a challenge of the wrong width instead of returning False"),
    ("verify_skips_e_equation",
     "        return lhs_e == key_e.commit(quadratic, proof.response_zg)",
     "        return True",
     "verify accepts once the G equation holds, never checking the E equation"),
    # Since the 2026-12-25 key-contract fix the verifier refuses key_g != base_key,
    # so the old swap of key_g for base_key in the G equation is equivalent. The
    # same behaviour -- a G equation checked under a key the bit commitments were
    # not made with -- now lives in the key gate, and this mutant drops that half.
    ("verify_g_commit_uses_base_key",
     "        if key_e != key_f or base_key != key_g:",
     "        if key_e != key_f:",
     "verify no longer refuses a base_key that differs from key_g, so the G equation is checked under a key the bit commitments were not made with"),
    ("build_rt_row_count_unchecked",
     "    if len(mask_openings_t) != count:",
     "    if False:",
     "an r_t list with an extra row is accepted and folded into the G opening"),
    ("build_openings_row_count_unchecked",
     " or len(bits) != len(openings) or",
     " or",
     "an openings list with an extra row is accepted and the extra row is ignored"),
    ("key_row_dimension_check_dropped",
     "        if len(self.G_r) != len(self.G_m):",
     "        if False:",
     "a key whose G_r and G_m have different row counts is accepted"),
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
