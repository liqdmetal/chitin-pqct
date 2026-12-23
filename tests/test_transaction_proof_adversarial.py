"""Adversarial tests for the composed transaction proof.

The point of verify_transaction is that it is WITNESS-FREE: a dishonest
prover supplies only public data, so every attack below must be caught by
recomputation rather than trusted flags. Each test states the attack and
the expected rejection.
"""

import unittest
from dataclasses import replace
from decimal import Decimal

from pqct.balance_composition import SignedAmount
from pqct.balance_composition import build_balance_columns, decompose_unsigned
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.hmc import bounded_ring_element
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampled import prove_protocol1_ring_sampled
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol1_sampling import XofByteSource, sample_box_ring_vector
from pqct.protocol5 import Protocol5Parameters, Protocol5Proof
from pqct.protocol5 import derive_protocol5_challenge
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import PublicTransactionProof, prove_transaction
from pqct.transaction_proof import verify_public_transaction, verify_transaction


class TransactionAdversarialTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.seed = b"tx-adv"
        self.k, self.m = 5, 1
        self.key = generate_hmc_key(self.seed + b"|key", self.params, self.m, self.k)
        self.distribution = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
        self.p1_params = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=self.k, m=self.m, d=8, phi1=2, phi2=8,
        )
        self.amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
        self.signs = tuple(a.sign for a in self.amounts)
        self.p5 = protocol5_params_for_lambdas(
            self.signs, p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        self.proof = prove_transaction(
            seed=self.seed, statement=b"tx-adv-statement", key=self.key,
            amounts=self.amounts, bit_width=self.k, distribution=self.distribution,
            p1_params=self.p1_params, p5=self.p5,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )

    def _verify(self, **overrides):
        args = dict(
            statement=b"tx-adv-statement", key=self.key,
            bit_commitments=self.proof.bit_commitments,
            binary_proofs=self.proof.binary_proofs,
            conservation=self.proof.conservation,
            signs=self.signs, bit_width=self.k,
            p1_params=self.p1_params, p5=self.p5,
        )
        args.update(overrides)
        return verify_transaction(**args)

    def test_honest_transaction_is_accepted(self):
        v = self._verify()
        self.assertTrue(v.dimensions_ok)
        self.assertTrue(v.signs_consistent)
        self.assertTrue(v.binary_ok)
        self.assertTrue(v.conservation_ok)
        self.assertTrue(v.accepted)
        self.assertEqual(v.binary_count, 3)
        self.assertTrue(all(v.conservation_gates))

    def test_tampered_protocol1_proof_is_rejected(self):
        """Replace one binary proof with another amount's proof: it must not
        verify against the commitment it did not prove."""
        proofs = list(self.proof.binary_proofs)
        proofs[1] = proofs[0]
        v = self._verify(binary_proofs=tuple(proofs))
        self.assertFalse(v.binary_ok)
        self.assertIn(1, v.binary_failures)
        self.assertFalse(v.accepted)

    def test_swapped_commitments_are_rejected(self):
        """Swap two public commitments; each proof now binds to the wrong one."""
        commits = list(self.proof.bit_commitments)
        commits[0], commits[1] = commits[1], commits[0]
        v = self._verify(bit_commitments=tuple(commits))
        self.assertFalse(v.binary_ok)
        self.assertFalse(v.accepted)

    def test_forged_flags_cannot_be_passed_in(self):
        """A malicious prover claiming accepted=True has no effect: the
        verifier recomputes everything from public data."""
        forged = replace(self.proof, shared_commitments_ok=True, binary_ok=True, conservation_ok=True)
        commits = list(forged.bit_commitments)
        commits[0], commits[1] = commits[1], commits[0]
        v = self._verify(bit_commitments=tuple(commits), binary_proofs=forged.binary_proofs)
        self.assertFalse(v.accepted)

    def test_sign_mismatch_is_rejected(self):
        """Flipping a sign breaks conservation; verifier must catch it."""
        bad_signs = (1, 1, 1)
        v = self._verify(signs=bad_signs)
        self.assertFalse(v.signs_consistent)
        self.assertFalse(v.accepted)

    def test_mismatched_commitment_set_breaks_shared_identity(self):
        """Conservation proof bound to DIFFERENT commitments than the binary
        proofs must be rejected -- the two halves must share one set."""
        unit = bounded_ring_element((1,) + (0,) * (self.params.n - 1), self.params)
        bogus_commits = tuple(
            tuple(value.add(unit) for value in row)
            for row in self.proof.bit_commitments
        )
        v = self._verify(bit_commitments=bogus_commits)
        self.assertFalse(v.conservation_ok)
        self.assertFalse(v.accepted)

    def test_dropped_proof_fails_dimensions(self):
        v = self._verify(binary_proofs=self.proof.binary_proofs[:2])
        self.assertFalse(v.dimensions_ok)
        self.assertFalse(v.accepted)

    def test_wrong_bit_width_rejected(self):
        v = self._verify(bit_width=self.k - 1)
        self.assertFalse(v.dimensions_ok)
        self.assertFalse(v.accepted)

    def test_truncated_commitment_row_rejected(self):
        commits = list(self.proof.bit_commitments)
        commits[0] = commits[0][:-1] if len(commits[0]) > 1 else ()
        v = self._verify(bit_commitments=tuple(commits))
        self.assertFalse(v.dimensions_ok)
        self.assertFalse(v.accepted)

    def test_empty_commitments_rejected(self):
        v = self._verify(bit_commitments=(), binary_proofs=(), signs=())
        self.assertFalse(v.dimensions_ok)
        self.assertFalse(v.accepted)


class TransactionSameModulusDiscriminationTests(unittest.TestCase):
    """Witness-free verifier catches a mod-q cheat at the accepting modulus."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.k, self.m = 14, 1
        self.statement = b"tx-same-mod-statement"
        self.key = generate_hmc_key(
            b"tx-same-mod|key", self.params, self.m, self.k,
        )
        self.distribution = Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=Decimal("1"), phi2=Decimal("2"),
        )
        self.p1_params = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=4, challenge_coefficient_bound=2,
            B=1, p=2, k=self.k, m=self.m, d=8,
            phi1=Decimal("2"), phi2=Decimal("8"),
        )

    def _p5_for(self, amounts):
        return protocol5_params_for_lambdas(
            tuple(amount.sign for amount in amounts),
            p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )

    def test_honest_transaction_accepted_at_q12289_k14(self):
        amounts = (SignedAmount(5, 1), SignedAmount(7, 1), SignedAmount(12, -1))
        proof = prove_transaction(
            seed=b"tx-same-mod", statement=self.statement, key=self.key,
            amounts=amounts, bit_width=self.k, distribution=self.distribution,
            p1_params=self.p1_params, p5=self._p5_for(amounts),
            phi2=Decimal("4"), phi3=Decimal("4"),
        )
        self.assertTrue(proof.accepted)
        verification = verify_transaction(
            statement=self.statement, key=self.key,
            bit_commitments=proof.bit_commitments,
            binary_proofs=proof.binary_proofs,
            conservation=proof.conservation,
            signs=tuple(amount.sign for amount in amounts),
            bit_width=self.k, p1_params=self.p1_params,
            p5=self._p5_for(amounts),
        )
        self.assertTrue(verification.accepted)
        self.assertTrue(all(verification.conservation_gates))

    def test_mod_q_cheat_rejected_by_f0_gate_with_binary_half_valid(self):
        """The cheat's Protocol 1 proofs verify; only the f0 gate refuses."""
        amounts = (
            SignedAmount(8192, 1), SignedAmount(8192, 1), SignedAmount(4095, -1),
        )
        signs = tuple(amount.sign for amount in amounts)
        p5 = self._p5_for(amounts)
        columns = build_balance_columns(amounts, self.k)
        self.assertEqual(columns.weighted_sum, self.params.q)
        seed = b"tx-same-mod-cheat"
        openings = []
        bits_rows = []
        commitments = []
        for index, amount in enumerate(amounts):
            opening = sample_box_ring_vector(
                XofByteSource(seed + b"|rb|" + index.to_bytes(4, "big")),
                self.params, self.m, p5.B,
            )
            bits = tuple(
                RingElement.from_coeffs(
                    (bit,) + (0,) * (self.params.n - 1), self.params,
                )
                for bit in decompose_unsigned(amount.value, self.k)
            )
            openings.append(opening)
            bits_rows.append(bits)
            commitments.append(self.key.commit(bits, opening))
        binary_proofs = []
        for index in range(len(amounts)):
            result = prove_protocol1_ring_sampled(
                seed + b"|p1|" + index.to_bytes(4, "big"),
                self.statement + b"|amount|" + index.to_bytes(4, "big"),
                self.key, self.key, self.key, self.key,
                (commitments[index],), (bits_rows[index],), (openings[index],),
                p5.p, p5.w, self.distribution, self.p1_params,
            )
            binary_proofs.append(result.proof)
        r_c = tuple(RingElement.zero(self.params) for _ in range(self.m))
        for lam, opening in zip(signs, openings):
            r_c = tuple(
                total.add(value.scalar_mul(lam))
                for total, value in zip(r_c, opening)
            )
        zero_m = tuple(RingElement.zero(self.params) for _ in range(self.m))
        zero_message = tuple(RingElement.zero(self.params) for _ in range(self.k))
        commitment_d = self.key.commit(zero_message, zero_m)
        conservation_statement = self.statement + b"|conservation"
        x = derive_protocol5_challenge(
            conservation_statement, self.params, p5,
            tuple(commitments), commitment_d,
        )
        c_elements = tuple(
            RingElement.from_coeffs(
                (value,) + (0,) * (self.params.n - 1), self.params,
            )
            for value in columns.columns
        )
        f_tail = tuple(x.mul(c_element) for c_element in c_elements[1:])
        z = tuple(x.mul(rc) for rc in r_c)
        public = PublicTransactionProof(
            self.k, tuple(commitments), tuple(binary_proofs),
            Protocol5Proof(commitment_d, f_tail, z), signs,
        )
        verification = verify_public_transaction(
            statement=self.statement, key=self.key, proof=public,
            p1_params=self.p1_params, p5=p5,
        )
        self.assertTrue(verification.dimensions_ok)
        self.assertTrue(verification.signs_consistent)
        self.assertTrue(verification.binary_ok)
        self.assertFalse(verification.conservation_ok)
        self.assertEqual(
            verification.conservation_gates, (False, True, True, False),
        )
        self.assertFalse(verification.accepted)


if __name__ == "__main__":
    unittest.main()
