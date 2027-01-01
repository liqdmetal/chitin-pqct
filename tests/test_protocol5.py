import unittest
from decimal import Decimal

from pqct.balance_composition import SignedAmount
from pqct.balance_composition import build_balance_columns, decompose_unsigned
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import XofByteSource, sample_box_ring_vector
from pqct.protocol5 import Protocol5Error, Protocol5Parameters, Protocol5Proof
from pqct.protocol5 import compute_sign_max, compute_t3
from pqct.protocol5 import derive_protocol5_challenge
from pqct.protocol5 import derive_ring_cycle_mask
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.protocol5 import prove_linear_equation, ring_cycle_mask_weighted_sum_is_zero
from pqct.protocol5 import verify_linear_equation
from pqct.ring_commitment import RingElement, ToyParameters


class RingCycleMaskTests(unittest.TestCase):
    def setUp(self):
        from pqct.hmc import bounded_ring_element
        self.bounded_ring_element = bounded_ring_element
        self.params = ToyParameters(n=8, q=17, k=1)
        self.r = lambda values: bounded_ring_element(values, self.params)

    def test_telescoping_mask_has_zero_weighted_sum(self):
        tail = (
            self.r((3, 1, -2, 0, 0, 0, 0, 0)),
            self.r((-1, 2, 0, 0, 0, 0, 0, 0)),
        )
        mask = derive_ring_cycle_mask(tail, self.params)
        self.assertEqual(len(mask), 3)
        self.assertTrue(ring_cycle_mask_weighted_sum_is_zero(mask))

    def test_empty_tail_rejected(self):
        with self.assertRaises(Protocol5Error):
            derive_ring_cycle_mask((), self.params)

    def test_mask_matches_paper_steps4_5_exactly(self):
        """Gao Protocol 2 steps 4-5 (D_3 convention):
           step 4: d~_0 = d~_k = 0, sample d~_j ~ D_{3,T3} for j in [1,k)
           step 5: committed mask d_j = d~_j - 2*d~_{j+1} for j in [0,k)
        Pin the boundary consequences: d_0 = -2*d~_1 and d_{k-1} = d~_{k-1}.
        """
        t1 = self.r((3, 1, -2, 0, 0, 0, 0, 0))
        t2 = self.r((-1, 2, 0, 0, 0, 0, 0, 0))
        mask = derive_ring_cycle_mask((t1, t2), self.params)
        expected_d0 = tuple(-2 * c for c in (3, 1, -2, 0, 0, 0, 0, 0))
        expected_d2 = (-1, 2, 0, 0, 0, 0, 0, 0)
        self.assertEqual(mask[0].coeffs, tuple(c % self.params.q for c in expected_d0))
        self.assertEqual(mask[-1].coeffs, tuple(c % self.params.q for c in expected_d2))

    def test_committed_mask_entries_expand_by_at_most_3(self):
        """The factor 3 in the verifier bound comes from step 5.

        Each committed d_j = d~_j - 2*d~_{j+1} with |d~| <= T3 entrywise, so
        |d_j| <= T3 + 2*T3 = 3*T3, and the bound is TIGHT: choosing
        consecutive rows of OPPOSITE sign attains it exactly
        (T3 - 2*(-T3) = 3*T3). Same-sign rows cancel instead, so this test
        must alternate to reach the worst case.

        Step 17's full bound 6*phi_3*T_3*sqrt(d) is then consistent as
        2 * 3 * phi_3 * T_3 * sqrt(d): the 3 is DERIVED here, sqrt(d) is the
        L-inf -> L2 conversion over d coefficients, and the remaining factor
        of 2 is the Gaussian rejection slack at sigma = phi_3*T3 (which this
        test does NOT prove -- it only pins the mask-transform factor).
        """
        T3_bound = 4
        # q must exceed 2*3*T3_bound = 24 or the tight value WRAPS and the
        # test would measure modular wraparound instead of the mask bound.
        # setUp's q=17 is too small; use a ring that can represent +-3*T3.
        big = ToyParameters(n=8, q=12289, k=1)
        rb = lambda values: self.bounded_ring_element(values, big)
        # Alternating signs between consecutive rows attains the 3*T3 bound.
        rows = ((T3_bound,) * big.n, (-T3_bound,) * big.n, (T3_bound,) * big.n)
        tail = tuple(rb(row) for row in rows)
        mask = derive_ring_cycle_mask(tail, big)
        for element in mask:
            for coeff in element.coeffs:
                centered = coeff if coeff <= big.q // 2 else coeff - big.q
                self.assertLessEqual(abs(centered), 3 * T3_bound)
        worst = max(
            abs(c if c <= big.q // 2 else c - big.q)
            for element in mask for c in element.coeffs
        )
        self.assertEqual(worst, 3 * T3_bound)

    def test_sign_max(self):
        self.assertEqual(compute_sign_max((1, 1, -1)), 2)
        self.assertEqual(compute_sign_max((-1, -1, -1, 1)), 3)
        self.assertEqual(compute_t3((1, 1, -1), 2, 4, 5), Decimal(2 * 2) * Decimal(20).sqrt())


class Protocol5PaperBoundTests(unittest.TestCase):
    """Pin verifier bounds + gamma_LE to Gao's published formulas."""

    def test_verifier_bounds_match_paper_step17_formulas(self):
        """Gao Protocol 2 step 17 (500-dpi transcription):
            ||f_j|| <= 6*phi_3*T_3*sqrt(d)   for all j in [0,k)
            ||z||   <= 2*phi_2*T_2*sqrt(m*d)
        with T_3 = max(sign sums)*p*sqrt(w*k),
        T_2 = B*w*p*sqrt(m*d*(||omega||_1^2+S+1)) (Appendix C eq.48).
        """
        p, w, k, B, m, d = 2, 4, 5, 1, 1, 8
        phi2, phi3 = Decimal("4"), Decimal("4")
        omega_l1, S, sign_max = 3, 3, 2
        p5 = Protocol5Parameters.from_research_bounds(
            p=p, w=w, k=k, B=B, m=m, d=d, phi2=phi2, phi3=phi3,
            sign_max=sign_max, omega_l1=omega_l1, account_count=S,
        )
        t3 = Decimal(sign_max * p) * Decimal(w * k).sqrt()
        t2 = Decimal(B * w * p) * Decimal(m * d * (omega_l1 * omega_l1 + S + 1)).sqrt()
        self.assertEqual(p5.f_bound, Decimal(6) * phi3 * t3 * Decimal(d).sqrt())
        self.assertEqual(p5.z_bound, Decimal(2) * phi2 * t2 * Decimal(m * d).sqrt())

    def test_gamma_le_matches_paper_bounds_formula(self):
        from pqct.paper_bounds import gamma_le
        p5 = Protocol5Parameters.from_research_bounds(
            p=2, w=4, k=5, B=1, m=1, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"), sign_max=2,
            omega_l1=3, account_count=3,
        )
        self.assertEqual(p5.gamma_le_required, gamma_le(Decimal("4"), 1, 8, 1, 4, 2, 3, 3))


class Protocol5EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.seed = b"p5-e2e"
        self.k, self.m = 5, 1
        self.key = generate_hmc_key(self.seed + b"|key", self.params, self.m, self.k)
        self.p5 = Protocol5Parameters.from_research_bounds(
            p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"), sign_max=2,
            omega_l1=3, account_count=3,
        )

    def _p5_for(self, amounts):
        """Protocol 5 params consistent with the amounts' lambda vector."""
        lambdas = tuple(amount.sign for amount in amounts)
        return protocol5_params_for_lambdas(
            lambdas, p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )

    def _prove(self, amounts, seed=b"p5-e2e", statement=b"e2e-statement", max_attempts=512):
        return prove_linear_equation(
            seed=seed, statement=statement, key=self.key,
            amounts=amounts, bit_width=self.k, p5=self._p5_for(amounts),
            phi2=Decimal("4"), phi3=Decimal("4"), max_attempts=max_attempts,
        )

    def test_conserved_transaction_proves_and_verifies(self):
        amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
        result = self._prove(amounts)
        self.assertTrue(result.conserved)
        self.assertEqual(result.weighted_sum, 0)
        verification = verify_linear_equation(
            statement=b"e2e-statement", key_c=self.key,
            bit_commitments=result.bit_commitments, lambdas=result.lambdas,
            proof=result.proof, p5=self._p5_for(amounts), challenge_x=result.challenge_x,
        )
        self.assertTrue(verification.accepted)
        self.assertTrue(all((
            verification.f0_in_range, verification.f_norms_ok,
            verification.z_norm_ok, verification.commitment_equation_ok,
        )))

    def test_proof_is_reproducible(self):
        amounts = (SignedAmount(3, 1), SignedAmount(5, 1), SignedAmount(8, -1))
        first = self._prove(amounts, seed=b"repro-seed")
        second = self._prove(amounts, seed=b"repro-seed")
        self.assertEqual(first, second)

    def test_verifier_without_challenge_uses_fiat_shamir(self):
        amounts = (SignedAmount(7, 1), SignedAmount(7, -1))
        result = self._prove(amounts)
        verification = verify_linear_equation(
            statement=b"e2e-statement", key_c=self.key,
            bit_commitments=result.bit_commitments, lambdas=result.lambdas,
            proof=result.proof, p5=self._p5_for(amounts),
        )
        self.assertTrue(verification.accepted)
        self.assertEqual(verification.commitment_equation_ok, True)

    def test_tampered_response_tail_rejected(self):
        amounts = (SignedAmount(10, 1), SignedAmount(10, -1))
        result = self._prove(amounts)
        first = result.proof.response_tail[0]
        bumped_coeffs = tuple(
            (value + 1) % first.params.q for value in first.coeffs
        )
        tampered_first = type(first).from_coeffs(bumped_coeffs, first.params)
        tampered_tail = (tampered_first, *result.proof.response_tail[1:])
        from pqct.protocol5 import Protocol5Proof
        bad_proof = Protocol5Proof(
            result.proof.commitment_d, tampered_tail, result.proof.response_z,
        )
        verification = verify_linear_equation(
            statement=b"e2e-statement", key_c=self.key,
            bit_commitments=result.bit_commitments, lambdas=result.lambdas,
            proof=bad_proof, p5=self._p5_for(amounts), challenge_x=result.challenge_x,
        )
        self.assertFalse(verification.accepted)


class Protocol5CheatTests(unittest.TestCase):
    """The overflow-cheat discrimination at a small modulus where it bites."""

    def setUp(self):
        # q=17, k=5: +16 +16 -15 = 17 == 0 (mod 17) but != 0 over Z.
        # With q=12289 this cheat is unreachable (columns too small);
        # small q is deliberate so the f0 range gate is exercisable.
        self.params = ToyParameters(n=8, q=17, k=1)
        self.seed = b"p5-cheat"
        self.k, self.m = 5, 1
        self.key = generate_hmc_key(self.seed + b"|key", self.params, self.m, self.k)
        self.p5 = Protocol5Parameters.from_research_bounds(
            p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"), sign_max=2,
            omega_l1=3, account_count=3,
        )

    def test_mod_q_cheat_cannot_produce_accepted_proof(self):
        with self.assertRaises(Protocol5Error):
            prove_linear_equation(
                seed=self.seed, statement=b"cheat-statement", key=self.key,
                amounts=(
                    SignedAmount(16, 1), SignedAmount(16, 1), SignedAmount(15, -1),
                ),
                bit_width=self.k, p5=self.p5,
                phi2=Decimal("4"), phi3=Decimal("4"), max_attempts=8,
            )

    def test_cheat_columns_are_zero_mod_q_but_not_over_integers(self):
        from pqct.balance_composition import build_balance_columns
        cols = build_balance_columns(
            (SignedAmount(16, 1), SignedAmount(16, 1), SignedAmount(15, -1)), self.k,
        )
        self.assertEqual(cols.weighted_sum, self.params.q)
        self.assertFalse(cols.conserved)


class Protocol5SameModulusDiscriminationTests(unittest.TestCase):
    """Honest accept and mod-q cheat refusal at ONE modulus, q=12289."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.k, self.m = 14, 1
        self.seed = b"p5-e2e-k14"
        self.key = generate_hmc_key(self.seed + b"|key", self.params, self.m, self.k)
        self.honest = (
            SignedAmount(5, 1), SignedAmount(7, 1), SignedAmount(12, -1),
        )
        # 8192 + 8192 - 4095 = 12289 == q: zero mod q, nonzero over Z, and
        # both 8192 and 4095 fit k=14 bits so the cheat is not out of range.
        self.cheat = (
            SignedAmount(8192, 1), SignedAmount(8192, 1), SignedAmount(4095, -1),
        )
        # 16383 + 16383 - 8188 = 24578 == 2q. The full bound
        # omega_l1 * (2^k - 1) < q does not hold at k=14 (3 * 16383 > q), and
        # is deliberately not enforced: the f_0 range gate is what refuses a
        # weighted sum that is a nonzero multiple of q, and this is its second
        # multiple.
        self.cheat_2q = (
            SignedAmount(16383, 1), SignedAmount(16383, 1), SignedAmount(8188, -1),
        )

    def _p5_for(self, amounts):
        return protocol5_params_for_lambdas(
            tuple(amount.sign for amount in amounts),
            p=2, w=4, k=self.k, B=1, m=self.m, d=8,
            phi2=Decimal("4"), phi3=Decimal("4"),
        )

    def _prove(self, amounts, max_attempts=32):
        return prove_linear_equation(
            seed=self.seed, statement=b"e2e-statement", key=self.key,
            amounts=amounts, bit_width=self.k, p5=self._p5_for(amounts),
            phi2=Decimal("4"), phi3=Decimal("4"), max_attempts=max_attempts,
        )

    def test_same_modulus_accepts_honest_and_refuses_the_cheat(self):
        """Both outcomes at q=12289, k=14: this is end-to-end discrimination."""
        honest = self._prove(self.honest)
        self.assertTrue(honest.conserved)
        verification = verify_linear_equation(
            statement=b"e2e-statement", key_c=self.key,
            bit_commitments=honest.bit_commitments, lambdas=honest.lambdas,
            proof=honest.proof, p5=self._p5_for(self.honest),
        )
        self.assertTrue(verification.accepted)
        self.assertTrue(all((
            verification.f0_in_range, verification.f_norms_ok,
            verification.z_norm_ok, verification.commitment_equation_ok,
        )))
        cols = build_balance_columns(self.cheat, self.k)
        self.assertEqual(cols.weighted_sum, self.params.q)
        self.assertFalse(cols.conserved)
        with self.assertRaises(Protocol5Error):
            self._prove(self.cheat, max_attempts=32)

    def test_cheat_transcript_is_refused_by_the_f0_range_gate(self):
        """A cheat transcript for the same modulus fails f_0's range gate.

        Built with the zero mask and zero D randomness so the transcript is
        deterministic: every other verifier gate that can be read without the
        witness still passes, and f0_in_range is the one that refuses.
        """
        self._assert_only_the_f0_gate_refuses(self.cheat, self.params.q)

    def test_a_weighted_sum_of_twice_q_is_refused_by_the_same_gate(self):
        """The second multiple of q, at amounts the full bound would exclude.

        The verifier does not enforce omega_l1 * (2^k - 1) < q; this pins that
        the f_0 gate still refuses W = 2q, and that the prover gives up.
        """
        self._assert_only_the_f0_gate_refuses(self.cheat_2q, 2 * self.params.q)
        with self.assertRaises(Protocol5Error):
            self._prove(self.cheat_2q, max_attempts=32)

    def _assert_only_the_f0_gate_refuses(self, amounts, weighted_sum):
        cols = build_balance_columns(amounts, self.k)
        self.assertEqual(cols.weighted_sum, weighted_sum)
        self.assertFalse(cols.conserved)
        lambdas = tuple(amount.sign for amount in amounts)
        p5 = self._p5_for(amounts)
        openings = []
        commitments = []
        for index, amount in enumerate(amounts):
            opening = sample_box_ring_vector(
                XofByteSource(self.seed + b"|cheat-rb|" + index.to_bytes(4, "big")),
                self.params, self.m, p5.B,
            )
            bits = tuple(
                RingElement.from_coeffs(
                    (bit,) + (0,) * (self.params.n - 1), self.params,
                )
                for bit in decompose_unsigned(amount.value, self.k)
            )
            openings.append(opening)
            commitments.append(self.key.commit(bits, opening))
        r_c = tuple(RingElement.zero(self.params) for _ in range(self.m))
        for lam, opening in zip(lambdas, openings):
            r_c = tuple(
                total.add(value.scalar_mul(lam))
                for total, value in zip(r_c, opening)
            )
        zeros = tuple(RingElement.zero(self.params) for _ in range(self.m))
        zero_message = tuple(
            RingElement.zero(self.params) for _ in range(self.k)
        )
        commitment_d = self.key.commit(zero_message, zeros)
        x = derive_protocol5_challenge(
            b"e2e-statement", self.params, p5, tuple(commitments), commitment_d,
        )
        c_elements = tuple(
            RingElement.from_coeffs(
                (value,) + (0,) * (self.params.n - 1), self.params,
            )
            for value in cols.columns
        )
        f_tail = tuple(x.mul(c_element) for c_element in c_elements[1:])
        z = tuple(x.mul(rc) for rc in r_c)
        proof = Protocol5Proof(commitment_d, f_tail, z)
        verification = verify_linear_equation(
            statement=b"e2e-statement", key_c=self.key,
            bit_commitments=tuple(commitments), lambdas=lambdas,
            proof=proof, p5=p5, challenge_x=x,
        )
        self.assertFalse(verification.accepted)
        self.assertFalse(verification.f0_in_range)
        self.assertTrue(verification.f_norms_ok)
        self.assertTrue(verification.z_norm_ok)


if __name__ == "__main__":
    unittest.main()
