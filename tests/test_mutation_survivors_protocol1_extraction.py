"""Kill the survivors of the `protocol1_extraction` mutation campaign.

`tools/mutate_protocol1_extraction.py` scored 10 killed / 25 survived over the
tests that name the module. Those tests compare the extractor with itself:
they check shapes, relaxations and the validators' answer on honest input, and
almost never ask the one question an extracted opening exists to answer --
does it OPEN the commitment. So a G, E, F or sum-B opening with a reversed
sign or swapped scalars passed. (`test_protocol1_family.py` does open them,
through `extract_checked_second_layer`, but it does not name this module and is
not in the campaign's slice.)

Every opening here is checked against the public commitment it claims to open:
`Com(message; randomness) == relaxation * commitment`. Every validator is
shown a single tampered field and must answer False.
"""

import dataclasses
import unittest

import pqct.protocol1_extraction as X
from pqct.binary_protocol1_ring import (
    RingProtocol1Parameters,
    build_protocol1_ring_transcript,
)
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.ring_commitment import ToyParameters


class Fixture(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        r = self.r = lambda values: bounded_ring_element(
            tuple(values) + (0,) * (8 - len(values)), self.params)
        unit = self.unit = r((1,))
        self.base = HMCKey(G_r=((unit,),), G_m=((unit, r((0, 1))),), params=self.params)
        self.e = HMCKey(G_r=((unit,),), G_m=(tuple(unit for _ in range(4)),), params=self.params)
        bits = ((r(()), unit), (unit, r(())))
        openings = ((r((1,)),), (r((2,)),))
        self.commitments = tuple(self.base.commit(m, o) for m, o in zip(bits, openings))
        masks = ((r((1, 1)), r((2, 0, 1))), (r((2, 0, 1)), r((3, 1, 1))))
        policy = RingProtocol1Parameters(3, 1, 100000, 100000, 100000)
        # zeta is NOT 1, so an unweighted aggregate is a different value.
        self.zeta = r((2,))
        self.xs = (unit, r((2, 1)), r((3, 0, 1)))
        self.proofs = tuple(build_protocol1_ring_transcript(
            b"extract", self.base, self.e, self.e, self.base, self.commitments,
            bits, openings, masks, (unit,), (r((1,)),), ((r((1,)),), (r((2,)),)),
            policy, zeta=self.zeta, challenge_x=x) for x in self.xs)
        self.sum_b = tuple(
            b0.add(self.zeta.mul(b1)) for b0, b1 in zip(*self.commitments))

    def opens(self, key, commitment, opening):
        return key.commit(opening.message, opening.randomness) == tuple(
            opening.relaxation.mul(value) for value in commitment)

    def assert_all_four_open(self, extraction):
        first = self.proofs[0]
        for label, key, commitment, opening in (
            ("sum-B", self.base, self.sum_b, extraction.opening_sum_b),
            ("G", self.base, first.commitment_g, extraction.opening_g),
            ("E", self.e, first.commitment_e, extraction.opening_e),
            ("F", self.e, first.commitment_f, extraction.opening_f),
        ):
            with self.subTest(label):
                self.assertTrue(self.opens(key, commitment, opening),
                                "%s relaxed opening does not open its commitment" % label)

    def bump(self, values):
        return (values[0].add(self.unit),) + tuple(values[1:])


class OpeningsOpen(Fixture):
    def test_the_three_transcript_openings_open_their_commitments(self):
        extraction = X.extract_second_layer(self.xs, self.proofs, self.zeta)
        self.assertEqual(extraction.first_delta, self.xs[0].sub(self.xs[1]))
        self.assertEqual(extraction.second_delta, self.xs[0].sub(self.xs[2]))
        self.assert_all_four_open(extraction)

    def test_every_pair_opens_its_commitments(self):
        for i, j in ((0, 1), (0, 2), (1, 2), (1, 0)):
            with self.subTest(pair=(i, j)):
                pair = X.extract_second_layer_pair(
                    (self.xs[i], self.xs[j]), (self.proofs[i], self.proofs[j]), self.zeta)
                self.assertEqual(pair.relaxation, self.xs[i].sub(self.xs[j]))
                self.assert_all_four_open(pair)


class Gates(Fixture):
    def refuse(self, message, call, *args, **kw):
        with self.assertRaisesRegex(X.ExtractionError, message):
            call(*args, **kw)

    def test_three_transcripts_are_required(self):
        self.refuse("exactly three transcripts", X.extract_second_layer,
                    self.xs, self.proofs[:2], self.zeta)

    def test_zeta_metadata_must_cover_every_transcript(self):
        self.refuse("zeta metadata length differs", X.extract_second_layer,
                    self.xs, self.proofs, self.zeta, transcript_zetas=(self.zeta,) * 2)

    def test_a_pair_is_two_transcripts(self):
        self.refuse("exactly two transcripts", X.extract_second_layer_pair,
                    self.xs, self.proofs, self.zeta)

    def test_a_pair_must_share_its_first_message(self):
        other = dataclasses.replace(self.proofs[1], commitment_e=self.bump(self.proofs[1].commitment_e))
        self.refuse("pair transcripts do not share E/F/G", X.extract_second_layer_pair,
                    self.xs[:2], (self.proofs[0], other), self.zeta)

    def test_a_pair_must_share_the_supplied_zeta(self):
        self.refuse("pair transcripts do not share the supplied zeta", X.extract_second_layer_pair,
                    self.xs[:2], self.proofs[:2], self.zeta,
                    transcript_zetas=(self.zeta, self.unit))

    def test_a_pair_needs_two_different_challenges(self):
        self.refuse("pair x challenges must be distinct", X.extract_second_layer_pair,
                    (self.xs[0], self.xs[0]), self.proofs[:2], self.zeta)

    def test_ragged_g_responses_are_refused(self):
        rows = self.proofs[0].responses_g
        ragged = (rows[0], rows[1] + rows[1][:1])
        self.refuse("g response widths differ", X._weighted_g, ragged, self.zeta)

    def test_aggregate_openings_must_have_one_width(self):
        one, two = (self.unit,), (self.unit, self.unit)
        self.refuse("aggregate message widths differ", X.extract_first_layer_s2,
                    (self.unit, self.zeta), (two, one), (one, one))
        self.refuse("aggregate message widths differ", X.extract_first_layer_s2,
                    (self.unit, self.zeta), ((), ()), (one, one))


class Validators(Fixture):
    def setUp(self):
        super().setUp()
        self.pair = X.extract_second_layer_pair(self.xs[:2], self.proofs[:2], self.zeta)
        self.reverse = X.extract_second_layer_pair(
            (self.xs[1], self.xs[0]), (self.proofs[1], self.proofs[0]), self.zeta)
        self.extraction = X.extract_second_layer(self.xs, self.proofs, self.zeta)

    def moved(self, extraction, name, field):
        opening = getattr(extraction, name)
        return dataclasses.replace(extraction, **{
            name: dataclasses.replace(opening, **{field: self.bump(getattr(opening, field))})})

    def test_negation_holds_for_an_honest_reversal(self):
        self.assertTrue(X.validate_pairwise_negation(self.pair, self.reverse))

    def test_negation_compares_the_relaxation(self):
        same = dataclasses.replace(self.reverse, relaxation=self.pair.relaxation)
        self.assertFalse(X.validate_pairwise_negation(self.pair, same))

    def test_negation_compares_every_field_of_every_opening(self):
        for name in ("opening_sum_b", "opening_g", "opening_e", "opening_f"):
            for field in ("message", "randomness"):
                with self.subTest(opening=name, field=field):
                    self.assertFalse(X.validate_pairwise_negation(
                        self.pair, self.moved(self.reverse, name, field)))

    def test_consistency_refuses_a_pair_that_was_not_extracted(self):
        args = (self.proofs[0], self.proofs[1], self.xs[0], self.xs[1], self.zeta)
        self.assertTrue(X.validate_pairwise_consistency(self.pair, *args))
        self.assertFalse(X.validate_pairwise_consistency(
            self.moved(self.pair, "opening_f", "randomness"), *args))

    def third(self, extraction=None, proof=None):
        return X.validate_third_x_transcript(
            extraction or self.extraction, self.xs[2], proof or self.proofs[2], self.zeta)

    def test_the_third_transcript_agrees_when_honest(self):
        self.assertTrue(self.third())

    def test_the_third_transcript_check_reads_z_b(self):
        proof = dataclasses.replace(self.proofs[2], response_zb=self.bump(self.proofs[2].response_zb))
        self.assertFalse(self.third(proof=proof))

    def test_the_third_transcript_check_reads_the_g_message(self):
        self.assertFalse(self.third(self.moved(self.extraction, "opening_g", "message")))

    def test_the_third_transcript_check_reads_the_e_message(self):
        self.assertFalse(self.third(self.moved(self.extraction, "opening_e", "message")))

    def test_the_third_transcript_check_reads_z_g(self):
        proof = dataclasses.replace(self.proofs[2], response_zg=self.bump(self.proofs[2].response_zg))
        self.assertFalse(self.third(proof=proof))


class FirstLayer(Fixture):
    def setUp(self):
        super().setUp()
        r = self.r
        self.b0, self.b1 = (r((1, 2)), r((0, 3))), (r((4,)), r((1, 1)))
        self.r0, self.r1 = (r((5,)),), (r((0, 7)),)
        self.zetas = (r((3,)), r((1, 1)))
        agg = lambda zeta, a, b: tuple(x.add(zeta.mul(y)) for x, y in zip(a, b))
        self.messages = tuple(agg(z, self.b0, self.b1) for z in self.zetas)
        self.randomness = tuple(agg(z, self.r0, self.r1) for z in self.zetas)
        self.first = X.extract_first_layer_s2(self.zetas, self.messages, self.randomness)

    def test_the_openings_are_the_relaxed_branch_values(self):
        y = self.zetas[0].sub(self.zetas[1])
        scale = lambda values: tuple(y.mul(v) for v in values)
        self.assertEqual(self.first.relaxation, y)
        self.assertEqual(self.first.opening_b0.message, scale(self.b0))
        self.assertEqual(self.first.opening_b0.randomness, scale(self.r0))
        self.assertEqual(self.first.opening_b1.message, scale(self.b1))
        self.assertEqual(self.first.opening_b1.randomness, scale(self.r1))

    def test_the_relation_reads_message_and_randomness(self):
        for zeta, message, randomness in zip(self.zetas, self.messages, self.randomness):
            self.assertTrue(X.validate_first_layer_relation(self.first, zeta, message, randomness))
            self.assertFalse(X.validate_first_layer_relation(
                self.first, zeta, message, self.bump(randomness)))
            self.assertFalse(X.validate_first_layer_relation(
                self.first, zeta, self.bump(message), randomness))


if __name__ == "__main__":
    unittest.main()
