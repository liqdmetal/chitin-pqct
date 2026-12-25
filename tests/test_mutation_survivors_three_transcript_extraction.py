"""Tests that close the survivors of the `pqct/three_transcript_extraction.py`
campaign.

The tests that name the module check extraction against the module's own ring
arithmetic on real Protocol 1 transcripts, and only through booleans: every
honest position must be accepted and each forgery must be refused somewhere.
The relaxed bit is pinned only for the (0, 1) pair and the mask only up to the
product -y*t computed with the same `RingElement.mul`; no witness is ever read
at a pair other than (0, 1), and its `row`, `column`, `pair`, and
`relaxed_*_coeffs` fields are never read. `summary()` is never called. A
refusal counts if any `ThreeTranscriptError` is raised, and only the
distinctness message is read, so the parameter, column, ragged-grid and
empty-input gates can fail by an IndexError or a bare ValueError unseen. The
`accepted` conjunction is only seen on extractions whose flags all agree,
`check_pairwise_bits_agree` is never called on witnesses that do not come from
one triple of transcripts (where it always equals the line test), and the
value-based binary decision is never shown an exact -y or a non-bit
idempotent in the n=4 ring.

Here the response grid is built from a negacyclic product written out in this
file, every witness field and every summary dictionary is compared whole to
values computed independently (a few written by hand), the boolean flags of
`ThreeTranscriptExtraction` are set directly so each conjunct of `accepted`
shows on its own, and every refusal is matched by its exact message.
"""

import unittest
from types import SimpleNamespace

from pqct.ring_commitment import RingElement, ToyParameters
from pqct.three_transcript_extraction import (
    RelaxedWitness,
    ThreeTranscriptError,
    ThreeTranscriptExtraction,
    check_cross_consistency,
    check_pairwise_bits_agree,
    check_relaxed_binary,
    extract_all_rows,
    extract_from_three_transcripts,
    extract_relaxed_witness,
)

P = ToyParameters(n=4, q=17, k=1)
OTHER = ToyParameters(n=4, q=41, k=1)
Q = P.q
N = P.n

X = ((2, 1, 0, 0), (5, 0, 1, 0), (7, 2, 0, 3))
ZERO_C = (0, 0, 0, 0)
ONE_C = (1, 0, 0, 0)
# Square grid, b = [[0, 1], [1, 0]]: the (0, 1) and (1, 0) entries differ in t.
BITS = ((ZERO_C, ONE_C), (ONE_C, ZERO_C))
MASKS = (((1, 1, 0, 0), (2, 0, 16, 0)), ((3, 0, 0, 1), (4, 15, 0, 0)))
PAIRS = [(0, 1), (0, 2), (1, 2)]


def mulc(a, b):
    """Negacyclic product modulo x^n + 1, written out here."""
    out = [0] * N
    for i, u in enumerate(a):
        for j, v in enumerate(b):
            if i + j < N:
                out[i + j] += u * v
            else:
                out[i + j - N] -= u * v
    return tuple(c % Q for c in out)


def addc(a, b):
    return tuple((u + v) % Q for u, v in zip(a, b))


def subc(a, b):
    return tuple((u - v) % Q for u, v in zip(a, b))


def centered(a):
    return tuple(c - Q if c > Q // 2 else c for c in a)


def el(coeffs, params=P):
    return RingElement.from_coeffs(coeffs, params)


def responses(xc, bits, masks):
    """g = x*b + t over a grid, as coefficient tuples."""
    return tuple(
        tuple(addc(mulc(xc, b), t) for b, t in zip(brow, trow))
        for brow, trow in zip(bits, masks)
    )


def stub(grid, params=P):
    return SimpleNamespace(
        responses_g=tuple(tuple(el(g, params) for g in row) for row in grid)
    )


def challenges():
    return tuple(el(x) for x in X)


def grids(bits=BITS, masks=MASKS):
    return [responses(x, bits, masks) for x in X]


def proofs(bits=BITS, masks=MASKS):
    return tuple(stub(g) for g in grids(bits, masks))


def expected_witness(gr, row, column, a, b):
    ya = subc(X[a], X[b])
    bit = subc(gr[a][row][column], gr[b][row][column])
    mask = subc(mulc(X[b], gr[a][row][column]), mulc(X[a], gr[b][row][column]))
    return ya, bit, mask


def summary_dict(row, column, cross, binary, pairwise, accepted):
    return {
        "row": row,
        "column": column,
        "pairs": PAIRS,
        "cross_consistent": cross,
        "binary_ok": binary,
        "pairwise_bits_agree": pairwise,
        "accepted": accepted,
    }


HONEST = lambda r, c: summary_dict(r, c, True, [True, True, True], True, True)


class WitnessValues(unittest.TestCase):
    def test_a_witness_written_by_hand(self):
        # y = x0 - x1 = -3 + x - x^2; t = 2 - x^2 at (0, 1), whose bit is 1.
        # -y*t = 7 - 2x - x^2 + x^3 after x^4 = -1.
        w = extract_relaxed_witness(challenges(), proofs(), 0, 1, 0, 1)
        self.assertEqual(w.relaxation.coeffs, (14, 1, 16, 0))
        self.assertEqual(w.relaxed_bit.coeffs, (14, 1, 16, 0))
        self.assertEqual(w.relaxed_mask.coeffs, (7, 15, 16, 1))
        self.assertEqual(w.relaxed_bit_coeffs, (-3, 1, -1, 0))
        self.assertEqual(w.relaxed_mask_coeffs, (7, -2, -1, 1))
        self.assertEqual((w.row, w.column, w.pair), (0, 1, (0, 1)))

    def test_every_field_at_every_position_and_pair(self):
        gr = grids()
        for row in range(2):
            for column in range(2):
                for a, b in ((0, 1), (0, 2), (1, 2), (2, 0)):
                    with self.subTest(row=row, column=column, pair=(a, b)):
                        w = extract_relaxed_witness(
                            challenges(), proofs(), row, column, a, b)
                        ya, bit, mask = expected_witness(gr, row, column, a, b)
                        self.assertEqual(
                            (w.row, w.column, w.pair), (row, column, (a, b)))
                        self.assertEqual(w.relaxation, el(ya))
                        self.assertEqual(w.relaxed_bit, el(bit))
                        self.assertEqual(w.relaxed_mask, el(mask))
                        self.assertEqual(w.relaxed_bit_coeffs, centered(bit))
                        self.assertEqual(w.relaxed_mask_coeffs, centered(mask))
                        # Closed forms: y*b and -y*t.
                        self.assertEqual(bit, mulc(ya, BITS[row][column]))
                        self.assertEqual(
                            mask, subc(ZERO_C, mulc(ya, MASKS[row][column])))

    def test_a_response_from_another_ring_is_refused_by_message(self):
        grid = grids()
        bad = list(proofs())
        bad[1] = stub(grid[1], OTHER)
        with self.assertRaisesRegex(ThreeTranscriptError,
                                    "^ring parameter mismatch$"):
            extract_relaxed_witness(challenges(), bad, 0, 1, 0, 1)
        xs = list(challenges())
        xs[1] = el(X[1], OTHER)
        with self.assertRaisesRegex(ThreeTranscriptError,
                                    "^ring parameter mismatch$"):
            extract_relaxed_witness(xs, proofs(), 0, 1, 0, 1)


class LineTest(unittest.TestCase):
    def test_honest_responses_pass_at_every_position(self):
        for row in range(2):
            for column in range(2):
                self.assertIs(
                    check_cross_consistency(challenges(), proofs(), row, column),
                    True)

    def test_a_non_affine_third_response_fails(self):
        grid = grids()
        third = [list(r) for r in grid[2]]
        third[0][1] = addc(third[0][1], ONE_C)
        ps = (stub(grid[0]), stub(grid[1]), stub(third))
        self.assertIs(check_cross_consistency(challenges(), ps, 0, 1), False)
        # Position (0, 0) is untouched and still on a line.
        self.assertIs(check_cross_consistency(challenges(), ps, 0, 0), True)


class BinaryDecision(unittest.TestCase):
    def w(self, bit, y=ONE_C, mask=ZERO_C):
        return RelaxedWitness(row=0, column=0, pair=(0, 1), relaxation=el(y),
                              relaxed_bit=el(bit), relaxed_mask=el(mask))

    def test_zero_and_y_are_bits(self):
        y = (3, 1, 0, 5)
        self.assertIs(check_relaxed_binary(self.w(ZERO_C, y, (1, 2, 3, 4))), True)
        self.assertIs(check_relaxed_binary(self.w(y, y, (1, 2, 3, 4))), True)

    def test_a_value_equal_to_the_mask_is_not_a_bit(self):
        y, m = (3, 1, 0, 5), (1, 2, 3, 4)
        self.assertIs(check_relaxed_binary(self.w(m, y, m)), False)

    def test_minus_y_is_not_a_bit(self):
        y = (3, 1, 0, 5)
        self.assertIs(check_relaxed_binary(self.w(subc(ZERO_C, y), y)), False)

    def test_an_idempotent_is_refused(self):
        # x^4 + 1 = (x^2 - 4)(x^2 + 4) mod 17, and e = (x^2 + 4)/8 = 9 + 15x^2
        # is 1 on the first factor and 0 on the second: e*e = e.
        e = (9, 0, 15, 0)
        self.assertEqual(mulc(e, e), e)
        self.assertEqual(mulc(e, subc(ONE_C, e)), ZERO_C)
        self.assertIs(check_relaxed_binary(self.w(e, ONE_C)), False)


class PairwiseAgreement(unittest.TestCase):
    def ws(self, *pairs):
        return [RelaxedWitness(row=0, column=0, pair=(0, 1), relaxation=el(y),
                               relaxed_bit=el(b), relaxed_mask=el(ZERO_C))
                for y, b in pairs]

    def test_agreeing_bits_of_different_scale(self):
        two = (2, 0, 0, 0)
        y = (3, 1, 0, 5)
        self.assertIs(check_pairwise_bits_agree(
            self.ws((ONE_C, ONE_C), (two, two), (y, y))), True)

    def test_only_the_first_and_third_disagree(self):
        self.assertIs(check_pairwise_bits_agree(
            self.ws((ONE_C, ONE_C), (ZERO_C, ZERO_C), (ONE_C, ZERO_C))), False)

    def test_only_the_first_and_second_disagree(self):
        self.assertIs(check_pairwise_bits_agree(
            self.ws((ONE_C, ONE_C), (ONE_C, ZERO_C), (ZERO_C, ZERO_C))), False)


class Flags(unittest.TestCase):
    def make(self, cross, binary, pairwise):
        return ThreeTranscriptExtraction(row=1, column=0, witnesses=(),
                                         cross_consistent=cross,
                                         binary_ok=binary,
                                         pairwise_bits_agree=pairwise)

    def test_each_conjunct_of_accepted(self):
        cases = [
            (True, (True, True, True), True, True),
            (False, (True, True, True), True, False),
            (True, (True, False, True), True, False),
            (True, (True, True, True), False, False),
            (True, (False, True, True), False, False),
        ]
        for cross, binary, pairwise, accepted in cases:
            with self.subTest(cross=cross, binary=binary, pairwise=pairwise):
                ex = self.make(cross, binary, pairwise)
                self.assertIs(ex.accepted, accepted)
                self.assertEqual(ex.summary(), {
                    "row": 1, "column": 0, "pairs": [],
                    "cross_consistent": cross, "binary_ok": list(binary),
                    "pairwise_bits_agree": pairwise, "accepted": accepted,
                })


class Extraction(unittest.TestCase):
    def test_honest_summaries_at_every_position(self):
        for row in range(2):
            for column in range(2):
                ex = extract_from_three_transcripts(
                    challenges(), proofs(), row, column)
                self.assertEqual(ex.summary(), HONEST(row, column))
                self.assertEqual((ex.row, ex.column), (row, column))

    def test_the_witnesses_are_the_three_pairs_at_the_position(self):
        gr = grids()
        ex = extract_from_three_transcripts(challenges(), proofs(), 0, 1)
        self.assertEqual([w.pair for w in ex.witnesses], PAIRS)
        for w, (a, b) in zip(ex.witnesses, PAIRS):
            ya, bit, mask = expected_witness(gr, 0, 1, a, b)
            self.assertEqual((w.row, w.column), (0, 1))
            self.assertEqual(
                (w.relaxation, w.relaxed_bit, w.relaxed_mask),
                (el(ya), el(bit), el(mask)))

    def test_a_non_affine_third_response(self):
        # g2 at (0, 1) moved by 1: B01 = y01 is still a bit, B02 = y02 - 1 and
        # B12 = y12 - 1 are neither 0 nor y, and the line test fails.
        grid = grids()
        third = [list(r) for r in grid[2]]
        third[0][1] = addc(third[0][1], ONE_C)
        ps = (stub(grid[0]), stub(grid[1]), stub(third))
        ex = extract_from_three_transcripts(challenges(), ps, 0, 1)
        self.assertEqual(ex.summary(), summary_dict(
            0, 1, False, [True, False, False], False, False))

    def test_all_rows_of_the_square_grid(self):
        results = extract_all_rows(challenges(), proofs())
        self.assertEqual([r.summary() for r in results],
                         [HONEST(0, 0), HONEST(0, 1), HONEST(1, 0), HONEST(1, 1)])

    def test_all_rows_of_a_ragged_grid(self):
        bits = ((ONE_C,), (ZERO_C, ONE_C))
        masks = (((5, 0, 0, 0),), ((1, 2, 0, 0), (0, 0, 3, 1)))
        results = extract_all_rows(challenges(), proofs(bits, masks))
        self.assertEqual([r.summary() for r in results],
                         [HONEST(0, 0), HONEST(1, 0), HONEST(1, 1)])


class Refusals(unittest.TestCase):
    def test_wrong_counts(self):
        msg = "^exactly three transcripts are required$"
        with self.assertRaisesRegex(ThreeTranscriptError, msg):
            extract_from_three_transcripts(challenges(), proofs()[:2], 0, 0)
        with self.assertRaisesRegex(ThreeTranscriptError, msg):
            extract_from_three_transcripts(challenges()[:2], proofs(), 0, 0)

    def test_challenges_from_two_rings(self):
        xs = challenges()[:2] + (el(X[2], OTHER),)
        with self.assertRaisesRegex(ThreeTranscriptError,
                                    "^challenge parameter mismatch$"):
            extract_from_three_transcripts(xs, proofs(), 0, 1)

    def test_an_equal_challenge_built_separately(self):
        xs = (el(X[0]), el(X[1]), el(X[0]))
        with self.assertRaisesRegex(
            ThreeTranscriptError,
            "^challenges must be distinct: a repeated challenge zeroes the "
            "relaxation and makes every check vacuous$",
        ):
            extract_from_three_transcripts(xs, proofs(), 0, 1)

    def test_positions_just_outside_the_grid(self):
        msg = r"^row/column outside the response grid$"
        for row, column in ((2, 0), (0, 2), (1, 2)):
            with self.subTest(row=row, column=column):
                with self.assertRaisesRegex(ThreeTranscriptError, msg):
                    extract_from_three_transcripts(
                        challenges(), proofs(), row, column)

    def test_a_later_transcript_with_a_narrower_grid(self):
        grid = grids()
        narrow = tuple(row[:1] for row in grid[1])
        ps = (stub(grid[0]), stub(narrow), stub(grid[2]))
        with self.assertRaisesRegex(ThreeTranscriptError,
                                    r"^row/column outside the response grid$"):
            extract_from_three_transcripts(challenges(), ps, 0, 1)

    def test_no_transcripts(self):
        with self.assertRaisesRegex(ThreeTranscriptError,
                                    "^no transcripts supplied$"):
            extract_all_rows(challenges(), ())


if __name__ == "__main__":
    unittest.main()
