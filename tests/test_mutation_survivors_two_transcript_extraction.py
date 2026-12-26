"""Tests that close the survivors of the `pqct/two_transcript_extraction.py`
campaign.

The tests that name the module build real Protocol 1 transcripts on a square
two-by-two grid and check extraction against the module's own ring
arithmetic: the relaxed bit is compared with `relaxation.mul(bit)` and the
mask with `(-relaxation).mul(mask)`, so `relaxation` itself is never pinned
to x0 - x1, and the extraction's `row`, `column` and `relaxed_*_coeffs`
fields are never read. `binary_ok` is only seen True (every honest bit is a
bit), and of `summary()` only the prose `limitation` line is read. A refusal
counts if any `ThreeTranscriptError` is raised, no message is read, and only
the repeated-challenge and wrong-total-count refusals are exercised: the
parameter gate, the grid gate, and a count gate that checks challenges and
proofs separately are never tripped. The consistency function is only asked
at position (0, 0), where extracting at the transposed position gives the
same True; the record is never shown to be frozen or built positionally,
`__all__` is never read, the grids are never ragged, the arguments are always
tuples (never iterators), and of `binary_relation_source()` only `status`,
two prose phrases and the two loss figures are read.

Here the response grid is built from a negacyclic product written out in
this file, and one cell holds the constant 2, which is not a bit, so
`binary_ok` is seen both ways. Every extraction field is compared with closed
forms (y*b and -y*t, with y written by hand), the summary and the
open-question dictionary are compared whole, each refusal is matched by its
exact message, the grid gate is tried on ragged grids and with either proof
the narrower, extraction is fed single-pass iterators, the record's field
order is pinned, and the consistency identity is asked about every grid
position, including responses that were not built from any chosen (b, t).
"""

import dataclasses
import unittest
from types import SimpleNamespace

from pqct import two_transcript_extraction as module
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.three_transcript_extraction import (
    ThreeTranscriptError,
    extract_relaxed_witness,
)
from pqct.two_transcript_extraction import (
    TwoTranscriptExtraction,
    binary_relation_source,
    extract_from_two_transcripts,
    verify_two_transcript_consistency,
)

P = ToyParameters(n=4, q=17, k=1)
OTHER = ToyParameters(n=4, q=41, k=1)
Q = P.q
N = P.n

X0_C = (2, 1, 0, 0)
X1_C = (5, 0, 1, 0)
# y = x0 - x1 = (-3, 1, -1, 0) mod 17, written out by hand.
Y_C = (14, 1, 16, 0)
MINUS_Y_C = (3, 16, 1, 0)

ZERO_C = (0, 0, 0, 0)
ONE_C = (1, 0, 0, 0)
TWO_C = (2, 0, 0, 0)          # a constant non-bit
BITS = ((ZERO_C, ONE_C), (TWO_C, ONE_C))
MASKS = (((1, 1, 0, 0), (2, 0, 16, 0)), ((3, 0, 0, 1), (4, 15, 0, 5)))
IS_BIT = ((True, True), (False, True))

LIMITATION = (
    "the 2x2 system is exactly determined, so ANY response pair "
    "yields some (b,t); non-affine provers are undetectable "
    "without a third transcript"
)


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
    return RingElement(tuple(coeffs), params)


def response(x, row, column):
    return addc(mulc(x, BITS[row][column]), MASKS[row][column])


def grid_for(x):
    return tuple(
        tuple(el(response(x, r, c)) for c in range(2)) for r in range(2)
    )


def stub(grid):
    return SimpleNamespace(responses_g=grid)


CHALLENGES = (el(X0_C), el(X1_C))
PROOFS = (stub(grid_for(X0_C)), stub(grid_for(X1_C)))


class HandWrittenRelaxation(unittest.TestCase):
    def test_the_written_y_is_x0_minus_x1(self):
        self.assertEqual(subc(X0_C, X1_C), Y_C)
        self.assertEqual(subc(ZERO_C, Y_C), MINUS_Y_C)


class ExtractionFields(unittest.TestCase):
    def test_every_field_at_every_position(self):
        for row in range(2):
            for column in range(2):
                with self.subTest(row=row, column=column):
                    ext = extract_from_two_transcripts(
                        CHALLENGES, PROOFS, row, column
                    )
                    bit = mulc(Y_C, BITS[row][column])
                    mask = mulc(MINUS_Y_C, MASKS[row][column])
                    self.assertIsInstance(ext, TwoTranscriptExtraction)
                    self.assertEqual(ext.row, row)
                    self.assertEqual(ext.column, column)
                    self.assertEqual(ext.relaxation.coeffs, Y_C)
                    self.assertEqual(ext.relaxed_bit.coeffs, bit)
                    self.assertEqual(ext.relaxed_mask.coeffs, mask)
                    self.assertEqual(ext.relaxed_bit_coeffs, centered(bit))
                    self.assertEqual(ext.relaxed_mask_coeffs, centered(mask))
                    self.assertIs(ext.binary_ok, IS_BIT[row][column])
                    self.assertIs(ext.affine_check_available, False)

    def test_the_bit_and_mask_also_equal_the_raw_combinations(self):
        g0 = response(X0_C, 1, 0)
        g1 = response(X1_C, 1, 0)
        ext = extract_from_two_transcripts(CHALLENGES, PROOFS, 1, 0)
        self.assertEqual(ext.relaxed_bit.coeffs, subc(g0, g1))
        self.assertEqual(
            ext.relaxed_mask.coeffs, subc(mulc(X1_C, g0), mulc(X0_C, g1))
        )

    def test_the_record_is_frozen(self):
        ext = extract_from_two_transcripts(CHALLENGES, PROOFS, 0, 1)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            ext.row = 5

    def test_summary_is_published_whole(self):
        for row in range(2):
            for column in range(2):
                with self.subTest(row=row, column=column):
                    ext = extract_from_two_transcripts(
                        CHALLENGES, PROOFS, row, column
                    )
                    self.assertEqual(ext.summary(), {
                        "row": row,
                        "column": column,
                        "binary_ok": IS_BIT[row][column],
                        "affine_check_available": False,
                        "limitation": LIMITATION,
                    })

    def test_fields_are_declared_row_then_column(self):
        names = [f.name for f in dataclasses.fields(TwoTranscriptExtraction)]
        self.assertEqual(names, [
            "row", "column", "relaxation", "relaxed_bit", "relaxed_mask",
            "binary_ok",
        ])
        ext = TwoTranscriptExtraction(
            3, 7, el(Y_C), el(ZERO_C), el(ZERO_C), True
        )
        self.assertEqual((ext.row, ext.column), (3, 7))

    def test_single_pass_iterators_are_accepted(self):
        ext = extract_from_two_transcripts(
            iter(CHALLENGES), iter(PROOFS), 1, 0
        )
        self.assertEqual(ext.relaxation.coeffs, Y_C)
        self.assertEqual(ext.relaxed_bit.coeffs, mulc(Y_C, TWO_C))
        self.assertEqual(ext.relaxed_mask.coeffs, mulc(MINUS_Y_C, MASKS[1][0]))

    def test_coefficient_properties_on_a_record_built_directly(self):
        ext = TwoTranscriptExtraction(
            row=0, column=0, relaxation=el(Y_C),
            relaxed_bit=el((16, 9, 8, 0)), relaxed_mask=el((1, 15, 0, 10)),
            binary_ok=False,
        )
        self.assertEqual(ext.relaxed_bit_coeffs, (-1, -8, 8, 0))
        self.assertEqual(ext.relaxed_mask_coeffs, (1, -2, 0, -7))


class Gates(unittest.TestCase):
    COUNT = "^exactly two transcripts are required$"

    def test_count_gate_checks_challenges_and_proofs_separately(self):
        x2 = el((7, 2, 0, 3))
        cases = (
            ((CHALLENGES[0], CHALLENGES[1], x2), PROOFS),
            (CHALLENGES, PROOFS + (PROOFS[0],)),
            (CHALLENGES[:1], PROOFS),
            (CHALLENGES, PROOFS[:1]),
            ((CHALLENGES[0], CHALLENGES[1], x2), PROOFS + (PROOFS[0],)),
        )
        for index, (challenges, proofs) in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaisesRegex(ThreeTranscriptError, self.COUNT):
                    extract_from_two_transcripts(challenges, proofs, 0, 0)

    def test_parameter_gate(self):
        for challenges in ((el(X0_C), el(X1_C, OTHER)),
                           (el(X0_C, OTHER), el(X1_C))):
            with self.subTest(challenges=challenges):
                with self.assertRaisesRegex(
                    ThreeTranscriptError, "^challenge parameter mismatch$"
                ):
                    extract_from_two_transcripts(challenges, PROOFS, 0, 0)

    def test_distinct_gate(self):
        with self.assertRaisesRegex(
            ThreeTranscriptError,
            "^challenges must be distinct: y = 0 makes extraction vacuous$",
        ):
            extract_from_two_transcripts(
                (el(X0_C), el(X0_C)), PROOFS, 0, 0
            )

    def _wide(self, x, width):
        return stub(tuple(
            tuple(el(addc(x, (r, c, 0, 0))) for c in range(width))
            for r in range(2)
        ))

    def test_grid_gate(self):
        wide = (self._wide(X0_C, 3), self._wide(X1_C, 3))
        mixed = (self._wide(X0_C, 3), self._wide(X1_C, 2))
        for proofs, row, column in (
            (wide, 2, 0),       # row one past the grid
            (wide, 0, 3),       # column one past, on a valid row
            (wide, 1, 3),
            (mixed, 0, 2),      # second proof is narrower
            (mixed[::-1], 0, 2),  # first proof is narrower
        ):
            with self.subTest(row=row, column=column):
                with self.assertRaisesRegex(
                    ThreeTranscriptError,
                    "^row/column outside the response grid$",
                ):
                    extract_from_two_transcripts(
                        CHALLENGES, proofs, row, column
                    )

    def _ragged(self, x, widths):
        return stub(tuple(
            tuple(el(addc(x, (r, c, 0, 0))) for c in range(width))
            for r, width in enumerate(widths)
        ))

    def test_column_bound_is_the_length_of_the_requested_row(self):
        short_second = (self._ragged(X0_C, (2, 1)), self._ragged(X1_C, (2, 1)))
        with self.assertRaisesRegex(
            ThreeTranscriptError, "^row/column outside the response grid$"
        ):
            extract_from_two_transcripts(CHALLENGES, short_second, 1, 1)
        long_second = (self._ragged(X0_C, (1, 2)), self._ragged(X1_C, (1, 2)))
        ext = extract_from_two_transcripts(CHALLENGES, long_second, 1, 1)
        self.assertEqual(ext.relaxed_bit.coeffs, Y_C)
        self.assertEqual((ext.row, ext.column), (1, 1))

    def test_last_position_of_a_wide_grid_is_accepted(self):
        wide = (self._wide(X0_C, 3), self._wide(X1_C, 3))
        ext = extract_from_two_transcripts(CHALLENGES, wide, 1, 2)
        self.assertEqual(ext.relaxed_bit.coeffs, Y_C)
        self.assertEqual((ext.row, ext.column), (1, 2))


class ConsistencyIdentity(unittest.TestCase):
    def test_honest_transcripts_pass_at_every_position(self):
        for row in range(2):
            for column in range(2):
                with self.subTest(row=row, column=column):
                    self.assertIs(
                        verify_two_transcript_consistency(
                            CHALLENGES, PROOFS, row, column
                        ),
                        True,
                    )

    def test_arbitrary_responses_pass(self):
        grids = (
            ((el((3, 0, 5, 1)), el((9, 9, 2, 0))),
             (el((0, 4, 0, 16)), el((1, 2, 3, 4)))),
            ((el((11, 7, 0, 2)), el((6, 0, 0, 13))),
             (el((5, 5, 5, 5)), el((16, 0, 8, 1)))),
        )
        proofs = tuple(stub(g) for g in grids)
        for row in range(2):
            for column in range(2):
                with self.subTest(row=row, column=column):
                    self.assertIs(
                        verify_two_transcript_consistency(
                            CHALLENGES, proofs, row, column
                        ),
                        True,
                    )


class OpenQuestion(unittest.TestCase):
    def test_binary_relation_source_is_published_whole(self):
        self.assertEqual(binary_relation_source(), {
            "question": (
                "Is the binary relation b in {0,1} enforced by the "
                "per-transcript E/F commitment equations alone, or does it "
                "require cross-transcript consistency?"
            ),
            "if_per_transcript": (
                "t=2 suffices, forking loss drops from (t-1)*log2(Q)=2*log2(Q) "
                "to log2(Q), recovering 64 bits at Q=2^64."
            ),
            "if_cross_transcript": (
                "t=3 is required and the 64 bits cannot be recovered this way."
            ),
            "status": "UNRESOLVED -- needs a lattice/ZK cryptographer",
            "evidence_available": (
                "The verifier checks x*commitment_e + commitment_f == "
                "Com(g*(x-g); z_g) on EVERY transcript "
                "(pqct/binary_protocol1_ring.py), which is a per-transcript "
                "statement about g*(x-g). Whether that pins b to a bit, or only "
                "pins it up to the relaxation factor, is exactly the open part."
            ),
            "forking_loss_bits_at_2_64": {"t=2": 64.0, "t=3": 128.0},
        })

    def test_the_loss_figures_are_one_and_two_times_64(self):
        losses = binary_relation_source()["forking_loss_bits_at_2_64"]
        self.assertEqual(losses["t=2"], (2 - 1) * 64.0)
        self.assertEqual(losses["t=3"], (3 - 1) * 64.0)


class Exports(unittest.TestCase):
    def test_all_is_exact(self):
        self.assertEqual(module.__all__, [
            "TwoTranscriptExtraction",
            "binary_relation_source",
            "extract_from_two_transcripts",
            "verify_two_transcript_consistency",
        ])


# y = x0 - x1 = 1 + 2X is a zero divisor at n = 4, q = 17: X = 8 is a root of
# both it and x^4 + 1, and A_C = (x^4 + 1)/(X - 8) is written out by synthetic
# division, so (1 + 2X)*A_C = 2*(x^4 + 1) = 0.
ZD_X0_C = (3, 2, 0, 0)
ZD_X1_C = (2, 0, 0, 0)
ZD_Y_C = (1, 2, 0, 0)
A_C = (2, 13, 8, 1)
NON_BIT_C = addc(ONE_C, A_C)       # b = 1 + a, not a bit
ZD_MASK_C = (4, 0, 1, 0)


class ZeroDivisorRelaxation(unittest.TestCase):
    """Only y = 0 used to be refused; a zero-divisor y let a non-bit pass."""

    def _proofs(self, bit):
        return tuple(
            stub(((el(addc(mulc(x, bit), ZD_MASK_C)),),))
            for x in (ZD_X0_C, ZD_X1_C)
        )

    def test_the_written_values_make_y_a_zero_divisor(self):
        self.assertEqual(subc(ZD_X0_C, ZD_X1_C), ZD_Y_C)
        self.assertEqual(mulc(ZD_Y_C, A_C), ZERO_C)
        self.assertNotEqual(A_C, ZERO_C)
        # The non-bit's relaxed value is exactly the honest bit 1's.
        self.assertEqual(mulc(ZD_Y_C, NON_BIT_C), mulc(ZD_Y_C, ONE_C))

    def test_a_zero_divisor_challenge_difference_is_refused(self):
        challenges = (el(ZD_X0_C), el(ZD_X1_C))
        for bit in (NON_BIT_C, ONE_C):
            with self.subTest(bit=bit):
                with self.assertRaisesRegex(
                    ThreeTranscriptError,
                    "^challenge difference y must be a unit: a zero-divisor "
                    "y lets a non-bit open as a bit$",
                ):
                    extract_from_two_transcripts(
                        challenges, self._proofs(bit), 0, 0
                    )
                with self.assertRaisesRegex(
                    ThreeTranscriptError, "^challenge difference y must be"
                ):
                    verify_two_transcript_consistency(
                        challenges, self._proofs(bit), 0, 0
                    )


class NegativePositionsAreOutsideTheGrid(unittest.TestCase):
    """The grid gate used to check only the upper bound."""

    def test_negative_row_or_column_is_refused(self):
        for row, column in ((-1, 0), (0, -1), (-2, -2), (-1, 1)):
            with self.subTest(row=row, column=column):
                with self.assertRaisesRegex(
                    ThreeTranscriptError,
                    "^row/column outside the response grid$",
                ):
                    extract_from_two_transcripts(
                        CHALLENGES, PROOFS, row, column
                    )
                with self.assertRaisesRegex(
                    ThreeTranscriptError,
                    "^row/column outside the response grid$",
                ):
                    verify_two_transcript_consistency(
                        CHALLENGES, PROOFS, row, column
                    )


class MaskIdentityDocstring(unittest.TestCase):
    """`extract_relaxed_witness` computes x_second*g_first - x_first*g_second."""

    def test_the_docstring_writes_the_identity_the_code_computes(self):
        doc = extract_relaxed_witness.__doc__
        self.assertIn("(-y)*t = x_second*g_first - x_first*g_second", doc)
        self.assertNotIn("(-y)*t = x_first*g_second - x_second*g_first", doc)
        witness = extract_relaxed_witness(CHALLENGES, PROOFS, 0, 1, 0, 1)
        g_first = response(X0_C, 0, 1)
        g_second = response(X1_C, 0, 1)
        self.assertEqual(
            witness.relaxed_mask.coeffs,
            subc(mulc(X1_C, g_first), mulc(X0_C, g_second)),
        )
        self.assertEqual(
            witness.relaxed_mask.coeffs, mulc(MINUS_Y_C, MASKS[0][1])
        )


if __name__ == "__main__":
    unittest.main()
