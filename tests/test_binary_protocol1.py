import dataclasses
import unittest

from pqct.binary_protocol1 import (
    Protocol1Error,
    Protocol1Parameters,
    _check_binary_commitments,
    prove_protocol1,
    verify_protocol1,
)
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters


class Protocol1BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=4, q=12289, k=1)
        r = lambda values: bounded_ring_element(values, self.params)
        self.r = r
        self.key = HMCKey(
            G_r=((r((1, 0, 0, 0)),),),
            G_m=((r((1, 0, 0, 0)),),),
            params=self.params,
        )
        self.opening = (r((2, 0, 0, 0)),)

    def test_constant_binary_polynomial_is_accepted(self):
        message = (self.r((1, 0, 0, 0)),)
        public = (self.key.commit(message, self.opening),)
        _check_binary_commitments(self.key, public, (message,), (self.opening,))

    def test_nonconstant_binary_polynomial_is_rejected(self):
        message = (self.r((1, 1, 0, 0)),)
        public = (self.key.commit(message, self.opening),)
        with self.assertRaises(Protocol1Error):
            _check_binary_commitments(self.key, public, (message,), (self.opening,))


class Protocol1RoundTripTests(unittest.TestCase):
    """An honest `prove_protocol1` transcript verifies; a tampered one does not.

    Up to fcb83c1 `verify_protocol1` returned False on every honest transcript
    (builtin `sum` over ring elements, weight 0 on vector 0, G opened with the
    last z_b alone). Fixed 2026-12-25.
    """

    def setUp(self):
        self.params = ToyParameters(n=4, q=12289, k=1)
        p = self.params
        self.base = generate_hmc_key(b"rt|base", p, 2, 2, ring_rows=2)
        self.key_e = generate_hmc_key(b"rt|e", p, 2, 4, ring_rows=2)
        r = lambda values: bounded_ring_element(values, p)
        self.r = r
        self.bits = ((r((1, 0, 0, 0)), r((0, 0, 0, 0))), (r((1, 0, 0, 0)), r((1, 0, 0, 0))))
        self.openings = ((r((2, -1, 0, 1)), r((0, 3, -2, 0))), (r((-1, 0, 4, 2)), r((1, 1, 1, -3))))
        self.masks = (
            ((r((3, 1, -2, 0)),), (r((-1, 4, 0, 2)),)),
            ((r((0, -3, 1, 1)),), (r((5, 0, -1, -4)),)),
        )
        self.commitments = tuple(self.base.commit(b, o) for b, o in zip(self.bits, self.openings))
        self.rho_e = (r((1, 0, -1, 2)), r((0, 2, 0, -1)))
        self.rho_f = (r((-2, 1, 0, 0)), r((3, 0, 1, 1)))
        self.rho_g = (r((4, -1, 2, 0)), r((0, 0, -3, 1)))
        self.protocol = Protocol1Parameters(10 ** 6, 10 ** 6, 251)

    def prove(self):
        return prove_protocol1(
            b"round-trip", self.base, self.key_e, self.key_e, self.base,
            self.commitments, self.bits, self.openings, self.masks,
            self.rho_e, self.rho_f, self.rho_g, self.protocol,
        )

    def verify(self, proof, statement=b"round-trip"):
        return verify_protocol1(statement, self.base, self.key_e, self.key_e, self.base,
                                self.commitments, proof, self.protocol)

    def test_honest_transcript_verifies(self):
        self.assertIs(self.verify(self.prove()), True)

    def test_wrong_statement_is_rejected(self):
        self.assertIs(self.verify(self.prove(), statement=b"other"), False)

    def test_each_tampered_field_is_rejected(self):
        proof = self.prove()
        one = self.r((1, 0, 0, 0))
        flat = ("commitment_e", "commitment_f", "commitment_g", "response_zg")
        for name in flat + ("responses_g", "response_zb"):
            value = getattr(proof, name)
            if name in flat:
                tampered = (value[0].add(one),) + value[1:]
            else:
                tampered = ((value[-1][0].add(one),) + value[-1][1:],)
                tampered = value[:-1] + tampered
            with self.subTest(field=name):
                bad = dataclasses.replace(proof, **{name: tampered})
                self.assertIs(self.verify(bad), False)


if __name__ == "__main__":
    unittest.main()
