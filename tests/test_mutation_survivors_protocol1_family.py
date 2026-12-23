"""Kill the survivors of the `protocol1_family` mutation campaign.

`tools/mutate_protocol1_family.py` scored 4 killed / 24 survived. Each
self-check in the family harness guards against a broken extractor or a
silently wrapped coefficient, and an honest family passes all of them, so the
honest tests in `test_protocol1_family.py` could not show any check was there.

One of those honest tests looked like a defence and was not:
`test_wraparound_boundary_is_reported` builds a family with ONE public
commitment, so it is refused at the "exactly two public commitments" gate before
the audit runs. It passes whether or not the wraparound audit exists.
`WraparoundEndToEnd` below is that test with two commitments, so the refusal
has to come from the audit.

Checks that no honest input can reach (a verifier that refuses a transcript the
prover just built, an extractor that disagrees with itself) are reached by
replacing the collaborator in this module's namespace, and every such test
asserts the module's OWN message, so a refusal raised somewhere else does not
count.
"""

import dataclasses
import unittest
from decimal import Decimal
from unittest import mock

import pqct.protocol1_family as P
from pqct.binary_protocol1_ring import (
    RingProtocol1Parameters,
    build_protocol1_ring_transcript,
)
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.ring_commitment import ToyParameters


def _ring(params):
    return lambda values: bounded_ring_element(tuple(values) + (0,) * (params.n - len(values)), params)


class Fixture(unittest.TestCase):
    """The honest S=2 instance of `test_protocol1_family.py`."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        r = self.r = _ring(self.params)
        unit = r((1,))
        self.base = HMCKey(G_r=((unit,),), G_m=((unit, r((0, 1))),), params=self.params)
        self.e = HMCKey(G_r=((unit,),), G_m=(tuple(unit for _ in range(4)),), params=self.params)
        self.bits = ((r(()), unit), (unit, r(())))
        self.openings = ((r((1,)),), (r((2,)),))
        self.commitments = tuple(self.base.commit(m, o) for m, o in zip(self.bits, self.openings))
        x1, x2, x3 = r((1, 1)), r((2, 0, 1)), r((3, 1, 1))
        self.masks = ((x1, x2), (x2, x3))
        self.re, self.rf = (unit,), (r((1,)),)
        self.rt = ((r((1,)),), (r((2,)),))
        self.policy = RingProtocol1Parameters(3, 1, 100000, 100000, 100000)
        self.zetas = (unit, r((2,)))
        self.xs = (unit, r((2, 1)), r((3, 0, 1)))

    def family(self, *, zeta=None, xs=None, policy=None, **kw):
        return P.build_second_layer_family(
            b"family", self.base, self.e, self.e, self.base, self.commitments,
            self.bits, self.openings, self.masks, self.re, self.rf, self.rt,
            self.zetas[0] if zeta is None else zeta, self.xs if xs is None else xs,
            self.policy if policy is None else policy, **kw)

    def tree(self, *, zetas=None):
        return P.build_two_layer_extraction_tree(
            b"tree", self.base, self.e, self.e, self.base, self.commitments,
            self.bits, self.openings, self.masks, self.re, self.rf, self.rt,
            self.zetas if zetas is None else zetas, self.xs, self.policy)

    def proof(self, x, policy=None):
        return build_protocol1_ring_transcript(
            b"family", self.base, self.e, self.e, self.base, self.commitments,
            self.bits, self.openings, self.masks, self.re, self.rf, self.rt,
            policy or self.policy, zeta=self.zetas[0], challenge_x=x)

    def audit(self, proof, x, policy=None):
        return P.audit_response(
            proof, x, self.zetas[0], self.base, self.e, self.e, self.base,
            self.commitments, self.bits, self.openings, self.masks, self.re,
            self.rf, self.rt, policy or self.policy)


class IntegerArithmetic(unittest.TestCase):
    def test_the_reference_product_is_negacyclic(self):
        # X * X^(n-1) = X^n = -1 in Z[X]/(X^n + 1); a cyclic product gives +1.
        n = 8
        x = (0, 1) + (0,) * (n - 2)
        top = (0,) * (n - 1) + (1,)
        self.assertEqual(P._mul_int(x, top), (-1,) + (0,) * (n - 1))


class WraparoundChecker(unittest.TestCase):
    def test_exactly_half_the_modulus_is_flagged(self):
        # 2 * 8 >= 16: a coefficient of q/2 has no unique centred sign.
        checker = P._WraparoundChecker(16)
        checker.observe("v", (8,))
        self.assertFalse(checker.safe)
        below = P._WraparoundChecker(16)
        below.observe("v", (7,))
        self.assertTrue(below.safe)

    def test_a_large_coefficient_is_flagged(self):
        checker = P._WraparoundChecker(17)
        checker.observe("v", (100,))
        self.assertEqual(len(checker.report().violations), 1)
        self.assertIn("not below q/2", checker.report().violations[0])

    def test_a_reduction_mismatch_is_flagged(self):
        params = ToyParameters(n=8, q=17, k=1)
        checker = P._WraparoundChecker(17)
        checker.compare("v", (1,) + (0,) * 7, _ring(params)((2,)))
        self.assertEqual(len(checker.violations), 1)
        self.assertIn("differs after canonical reduction", checker.violations[0])

    def test_compare_also_sizes_the_integer_value(self):
        params = ToyParameters(n=8, q=17, k=1)
        checker = P._WraparoundChecker(17)
        checker.compare("v", (2,) + (0,) * 7, _ring(params)((2,)))
        self.assertTrue(checker.safe)
        self.assertEqual(checker.report().checked_values, 8,
                         "compare must count the values it sized")
        self.assertEqual(checker.report().max_abs, 2)

    def test_a_modulus_of_two_is_refused(self):
        with self.assertRaisesRegex(P.FamilyError, "greater than two"):
            P._WraparoundChecker(2)


class AuditVerdict(unittest.TestCase):
    def report(self, safe):
        return P.WraparoundReport(safe, 17, 0, 0, () if safe else ("v",))

    def test_ok_needs_the_norms(self):
        audit = P.ResponseAudit(self.report(True), False, Decimal(0), Decimal(0), Decimal(0), ("n",))
        self.assertFalse(audit.ok)

    def test_ok_needs_the_wraparound_audit(self):
        audit = P.ResponseAudit(self.report(False), True, Decimal(0), Decimal(0), Decimal(0), ())
        self.assertFalse(audit.ok)


class AuditResponse(Fixture):
    def test_each_norm_cap_is_reported_on_its_own(self):
        x = self.xs[1]
        proof = self.proof(x)
        for index, label in ((2, "g coordinate"), (3, "z_g"), (4, "z_b")):
            bounds = [3, 1, 100000, 100000, 100000]
            bounds[index] = Decimal("0.5")
            with self.subTest(label):
                audit = self.audit(proof, x, RingProtocol1Parameters(*bounds))
                self.assertFalse(audit.norm_ok)
                self.assertEqual(len(audit.norm_violations), 1)
                self.assertTrue(audit.norm_violations[0].startswith(label),
                                audit.norm_violations)

    def test_the_honest_audit_is_clean(self):
        x = self.xs[1]
        audit = self.audit(self.proof(x), x)
        self.assertTrue(audit.ok)

    def test_the_bit_identity_is_compared_not_only_sized(self):
        # Shift one g response by one: g(x - g) no longer matches h's integer value.
        x = self.xs[1]
        proof = self.proof(x)
        row = proof.responses_g[0]
        moved = (row[0].add(self.r((1,))),) + row[1:]
        bad = dataclasses.replace(proof, responses_g=(moved,) + proof.responses_g[1:])
        audit = self.audit(bad, x)
        self.assertTrue(any(v.startswith("h[0][0] differs") for v in audit.wraparound.violations),
                        audit.wraparound.violations)


class WraparoundEndToEnd(unittest.TestCase):
    """`test_wraparound_boundary_is_reported` with the S=2 shape it lacked."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=17, k=1)
        r = self.r = _ring(self.params)
        one = r((1,))
        self.base = HMCKey(((one,),), ((one, r((0, 1))),), self.params)
        self.e = HMCKey(((one,),), (tuple(one for _ in range(4)),), self.params)
        self.bits = ((one, r(())), (r(()), one))
        self.openings = ((one,), (one,))
        self.commitments = tuple(self.base.commit(m, o) for m, o in zip(self.bits, self.openings))
        self.masks = ((r((8,)), r(())), (r(()), r(())))
        self.policy = RingProtocol1Parameters(1, 1, 100000, 100000, 100000)
        self.xs = (one, r((2, 1)), r((3, 0, 1)))

    def build(self, **kw):
        one = self.r((1,))
        return P.build_second_layer_family(
            b"wrap", self.base, self.e, self.e, self.base, self.commitments,
            self.bits, self.openings, self.masks, (one,), (one,), ((one,), (one,)),
            one, self.xs, self.policy, **kw)

    def test_a_wrapped_family_is_refused_by_the_audit(self):
        with self.assertRaisesRegex(P.FamilyError, "response audit failed"):
            self.build()

    def test_without_rejection_the_audit_still_records_it(self):
        family = self.build(reject_unsafe=False)
        self.assertFalse(all(audit.ok for audit in family.audits))
        self.assertTrue(any(
            "not below q/2" in v for a in family.audits for v in a.wraparound.violations))


class FamilyGates(Fixture):
    def test_the_family_is_restricted_to_s2(self):
        with self.assertRaisesRegex(P.FamilyError, "S=2 path"):
            self.family(policy=RingProtocol1Parameters(3, 1, 100000, 100000, 100000, max_vectors=1))

    def test_a_transcript_the_verifier_refuses_is_not_a_family_member(self):
        with mock.patch.object(P, "verify_protocol1_ring", return_value=False):
            with self.assertRaisesRegex(P.FamilyError, "failed explicit verifier"):
                self.family()

    def test_an_unsafe_audit_refuses_the_family(self):
        honest = P.audit_response

        def failing(*args):
            audit = honest(*args)
            return dataclasses.replace(audit, norm_ok=False, norm_violations=("forced",))

        with mock.patch.object(P, "audit_response", failing):
            with self.assertRaisesRegex(P.FamilyError, "response audit failed"):
                self.family()
            family = self.family(reject_unsafe=False)
        self.assertFalse(any(audit.ok for audit in family.audits))

    def test_transcripts_must_share_their_first_message(self):
        family = self.family()
        other = dataclasses.replace(family.proofs[2], commitment_e=family.proofs[0].commitment_f[:1] + family.proofs[2].commitment_e[1:])
        self.assertNotEqual(other.commitment_e, family.proofs[0].commitment_e)
        with self.assertRaisesRegex(P.FamilyError, "do not share E/F/G"):
            P._same_stage_commitments(family.proofs[:2] + (other,))

    def test_each_extractor_self_check_is_enforced(self):
        for name, message in (
            ("validate_pairwise_consistency", "pairwise second-layer extraction is inconsistent"),
            ("validate_pairwise_negation", "failed negation check"),
            ("validate_third_x_transcript", "third x transcript is inconsistent"),
        ):
            with self.subTest(name), mock.patch.object(P, name, return_value=False):
                with self.assertRaisesRegex(P.FamilyError, message):
                    self.family()


class RelaxedOpenings(Fixture):
    def test_a_wrong_opening_does_not_verify(self):
        family = self.family()
        extraction = family.extract()
        opening = extraction.opening_g
        self.assertTrue(P._check_relaxed_opening(
            self.base, family.proofs[0].commitment_g, opening.relaxation,
            opening.message, opening.randomness))
        moved = (opening.message[0].add(self.r((1,))),) + opening.message[1:]
        self.assertFalse(P._check_relaxed_opening(
            self.base, family.proofs[0].commitment_g, opening.relaxation,
            moved, opening.randomness))

    def test_a_family_checked_against_other_commitments_is_refused(self):
        family = self.family()
        # zeta is 1 on this branch, so sum-B is B0 + B1 and a swap is invisible;
        # B0 + B0 is a different aggregate.
        swapped = (self.commitments[0], self.commitments[0])
        with self.assertRaisesRegex(P.FamilyError, "sum-B relaxed opening does not verify"):
            P.extract_checked_second_layer(family, self.base, self.e, self.e, self.base, swapped)


class TreeGates(Fixture):
    def test_the_two_zetas_must_differ(self):
        with self.assertRaisesRegex(P.FamilyError, "two distinct zeta"):
            self.tree(zetas=(self.zetas[0], self.zetas[0]))

    def test_branches_with_different_relaxations_are_not_combined(self):
        honest = P.extract_checked_second_layer
        calls = []

        def second_differs(*args):
            item = honest(*args)
            calls.append(item)
            if len(calls) == 2:
                opening = dataclasses.replace(
                    item.opening_sum_b, relaxation=item.opening_sum_b.relaxation.add(self.r((1,))))
                item = dataclasses.replace(item, opening_sum_b=opening)
            return item

        with mock.patch.object(P, "extract_checked_second_layer", second_differs):
            with self.assertRaisesRegex(P.FamilyError, "different relaxations"):
                self.tree()

    def test_a_failed_first_layer_relation_is_not_returned(self):
        with mock.patch.object(P, "validate_first_layer_relation", return_value=False):
            with self.assertRaisesRegex(P.FamilyError, "first-layer extracted relation failed"):
                self.tree()

    def test_a_first_layer_opening_that_does_not_verify_is_not_returned(self):
        honest = P.extract_first_layer_s2

        def moved_b0(*args):
            first = honest(*args)
            message = (first.opening_b0.message[0].add(self.r((1,))),) + first.opening_b0.message[1:]
            return dataclasses.replace(
                first, opening_b0=dataclasses.replace(first.opening_b0, message=message))

        with mock.patch.object(P, "extract_first_layer_s2", moved_b0), \
                mock.patch.object(P, "validate_first_layer_relation", return_value=True):
            with self.assertRaisesRegex(P.FamilyError, r"first-layer B\[0\] relaxed opening failed"):
                self.tree()


if __name__ == "__main__":
    unittest.main()
