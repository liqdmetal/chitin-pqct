import unittest

from pqct.hmc import HMCKey, bounded_ring_element
from pqct.protocol1_rejection_audit import RejectionAuditError, build_rejection_tuple_audit
from pqct.ring_commitment import ToyParameters


class Protocol1RejectionAuditTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=4, q=12289, k=1)
        r = lambda values: bounded_ring_element(values, self.params)
        self.r = r
        self.zero = r((0, 0, 0, 0))
        self.one = r((1, 0, 0, 0))
        self.challenge = r((2, 1, 0, 0))
        self.bits = ((0, 1), (1, 0))
        self.t = ((r((1, 0, 0, 0)), r((0, 1, 0, 0))),
                  (r((2, 0, 0, 0)), r((0, 0, 1, 0))))
        self.r_e = (r((1, 0, 0, 0)),)
        self.r_f = (r((2, 0, 0, 0)),)
        self.openings = ((r((3, 0, 0, 0)),), (r((4, 0, 0, 0)),))
        self.r_t = ((r((1, 0, 0, 0)),), (r((2, 0, 0, 0)),))
        self.responses_g = self.t
        self.response_zg = (r((3, 1, 0, 0)),)
        self.response_zb_by_index = ((r((4, 0, 0, 0)),), (r((5, 0, 0, 0)),))

    def _audit(self):
        return build_rejection_tuple_audit(
            challenge=self.challenge, bits=self.bits, t=self.t,
            r_e=self.r_e, r_f=self.r_f, openings=self.openings,
            r_t=self.r_t, responses_g=self.responses_g,
            response_zg=self.response_zg,
            response_zb_by_index=self.response_zb_by_index,
        )

    def test_second_shift_uses_ring_products_and_per_index_zb(self):
        audit = self._audit()
        self.assertEqual(audit.first_dimension, 16)
        self.assertEqual(audit.second_dimension, 12)
        expected = tuple(value for element in (
            self.challenge.mul(self.r_e[0]),
            self.challenge.mul(self.openings[0][0]),
            self.challenge.mul(self.openings[1][0]),
        ) for value in element.coeffs)
        self.assertEqual(audit.second_shift, expected)

    def test_aggregate_zb_cannot_replace_per_index_tuple(self):
        audit = self._audit()
        self.assertEqual(audit.second_dimension, 12)
        self.assertNotEqual(audit.second_response, tuple(
            value for element in (self.response_zg[0], self.response_zb_by_index[0][0].add(self.response_zb_by_index[1][0]))
            for value in element.coeffs
        ))

    def test_malformed_width_rejected(self):
        with self.assertRaises(RejectionAuditError):
            build_rejection_tuple_audit(
                challenge=self.challenge, bits=self.bits, t=self.t,
                r_e=self.r_e, r_f=self.r_f, openings=self.openings,
                r_t=self.r_t, responses_g=self.responses_g,
                response_zg=self.response_zg,
                response_zb_by_index=((self.response_zb_by_index[0][0],),),
            )


class RejectionAuditFindingsTests(unittest.TestCase):
    """Pins for the ROADMAP code findings on this module, closed 2026-12-25."""

    def setUp(self):
        self.base = Protocol1RejectionAuditTests("_audit")
        self.base.setUp()

    def test_bits_other_than_zero_or_one_are_refused(self):
        # Before the fix bits of 2, -1 and 5 were accepted and read as set.
        for bad in (2, -1, 5):
            with self.subTest(bit=bad):
                self.base.bits = ((0, bad), (1, 0))
                with self.assertRaisesRegex(RejectionAuditError,
                                            "^bits must be 0 or 1$"):
                    self.base._audit()

    def test_zero_and_one_bits_still_accepted(self):
        self.base.bits = ((0, 0), (1, 1))
        self.assertEqual(self.base._audit().first_dimension, 16)

    def test_t_r_f_r_t_are_shape_checked_only_and_the_docstring_says_so(self):
        before = self.base._audit()
        r = self.base.r
        self.base.t = ((r((5, 0, 0, 0)), r((0, 6, 0, 0))),
                       (r((7, 0, 0, 0)), r((0, 0, 8, 0))))
        self.base.r_f = (r((9, 9, 0, 0)),)
        self.base.r_t = ((r((0, 0, 3, 0)),), (r((0, 0, 0, 4)),))
        self.assertEqual(self.base._audit(), before)
        doc = " ".join(build_rejection_tuple_audit.__doc__.split())
        self.assertIn("``t``, ``r_f`` and ``r_t`` are checked only for shape "
                      "and ring parameters", doc)

    def test_dead_code_is_gone(self):
        import inspect

        import pqct.protocol1_rejection_audit as module
        source = inspect.getsource(module)
        self.assertFalse(hasattr(module, "_flatten"))
        self.assertNotIn("first tuple dimensions differ", source)
        self.assertNotIn("second tuple dimensions differ", source)
        self.assertEqual(source.count("second_shift = "), 1)


if __name__ == "__main__":
    unittest.main()
