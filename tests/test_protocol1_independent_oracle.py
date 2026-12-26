import unittest

from pqct.protocol1_independent_oracle import (
    RawHMCKey,
    build_independent_transcript,
    verify_independent_transcript,
)


class IndependentProtocol1OracleTests(unittest.TestCase):
    def setUp(self):
        q = 12289
        n = 8
        zero = (0,) * n
        one = (1,) + (0,) * (n - 1)
        x1 = (1, 1, 0, 0, 0, 0, 0, 0)
        x2 = (2, 0, 1, 0, 0, 0, 0, 0)
        x3 = (3, 1, 1, 0, 0, 0, 0, 0)
        self.zero, self.one = zero, one
        self.base = RawHMCKey(
            G_r=(((one,),)),
            G_m=(((one, (0, 1, 0, 0, 0, 0, 0, 0))),),
            q=q,
        )
        self.e = RawHMCKey(
            G_r=(((one,),)),
            G_m=((one, one, one, one),),
            q=q,
        )
        self.f = self.e
        self.g = self.base
        self.bits = ((zero, one), (one, zero))
        self.openings = ((one,), ((2, 0, 0, 0, 0, 0, 0, 0),))
        self.masks = ((x1, x2), (x2, x3))
        self.re = (one,)
        self.rf = (one,)
        self.rt = ((one,), ((2, 0, 0, 0, 0, 0, 0, 0),))
        self.zeta = one
        self.x = (2, 1, 0, 0, 0, 0, 0, 0)

    def _transcript(self):
        return build_independent_transcript(
            self.base, self.e, self.f, self.g,
            self.bits, self.openings, self.masks,
            self.re, self.rf, self.rt, self.zeta, self.x,
        )

    def test_independent_oracle_accepts_hand_constructed_transcript(self):
        transcript = self._transcript()
        self.assertTrue(verify_independent_transcript(
            self.base, self.e, self.f, self.g, transcript,
        ))

    def test_response_mutation_is_rejected(self):
        transcript = self._transcript()
        proof = transcript.proof
        mutated = type(proof)(
            proof.commitment_e,
            proof.commitment_f,
            proof.commitment_g,
            proof.responses_g,
            (tuple((value + 1) % self.base.q for value in proof.response_zg[0]),),
            proof.response_zb,
        )
        changed = type(transcript)(
            transcript.bit_commitments, mutated, transcript.zeta, transcript.x,
        )
        self.assertFalse(verify_independent_transcript(
            self.base, self.e, self.f, self.g, changed,
        ))

    def test_challenge_mutation_is_rejected(self):
        transcript = self._transcript()
        changed = type(transcript)(
            transcript.bit_commitments, transcript.proof, transcript.zeta,
            (3, 1, 0, 0, 0, 0, 0, 0),
        )
        self.assertFalse(verify_independent_transcript(
            self.base, self.e, self.f, self.g, changed,
        ))

    def _other_key(self, key):
        """Same shape and modulus as `key`, different message matrix."""
        bumped = tuple(
            tuple(tuple((c + 1) % key.q for c in value) for value in row)
            for row in key.G_m
        )
        return RawHMCKey(G_r=key.G_r, G_m=bumped, q=key.q)

    def test_key_f_swapped_for_a_different_key_is_rejected(self):
        # Fixed 2026-12-25: the verifier used to ignore key_f entirely.
        transcript = self._transcript()
        self.assertFalse(verify_independent_transcript(
            self.base, self.e, self._other_key(self.e), self.g, transcript,
        ))

    def test_base_key_swapped_for_an_unrelated_key_is_rejected(self):
        # Fixed 2026-12-25: the verifier used to read base_key only for q.
        transcript = self._transcript()
        self.assertFalse(verify_independent_transcript(
            self._other_key(self.base), self.e, self.f, self.g, transcript,
        ))

    def test_builder_refuses_keys_that_do_not_coincide(self):
        from pqct.protocol1_independent_oracle import IndependentProtocol1Error
        self.f = self._other_key(self.e)
        with self.assertRaisesRegex(IndependentProtocol1Error, "F key must equal E key"):
            self._transcript()
        self.f = self.e
        self.g = self._other_key(self.base)
        with self.assertRaisesRegex(IndependentProtocol1Error, "G key must equal base key"):
            self._transcript()

    def test_short_t_mask_row_is_refused_not_index_error(self):
        from pqct.protocol1_independent_oracle import IndependentProtocol1Error
        self.masks = ((self.masks[0][0],), self.masks[1])
        with self.assertRaisesRegex(IndependentProtocol1Error, "t mask row width differs"):
            self._transcript()

    def test_matrix_key_is_not_local_hmc_key(self):
        self.assertFalse(hasattr(RawHMCKey, "commit") and RawHMCKey.commit.__module__ == "pqct.hmc")


class ZeroWidthKeyAndDeadCode(unittest.TestCase):
    """Fixed 2026-12-25: zero-width key polynomials and dead code."""

    def test_zero_width_key_polynomials_refused_with_module_error(self):
        # Before the fix this key was accepted and its commit escaped from
        # matrix_commit as a bare ValueError.
        from pqct.protocol1_independent_oracle import IndependentProtocol1Error
        with self.assertRaisesRegex(IndependentProtocol1Error,
                                    "^raw key polynomial width is zero$"):
            RawHMCKey(G_r=(((),),), G_m=(((),),), q=17)

    def test_module_has_no_dead_flatten_helper(self):
        from pqct import protocol1_independent_oracle as module
        self.assertFalse(hasattr(module, "_flatten"))

    def test_every_assigned_local_is_read(self):
        import ast
        import inspect
        from pqct import protocol1_independent_oracle as module
        tree = ast.parse(inspect.getsource(module))
        unused = []
        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef):
                continue
            stored, loaded = set(), set()
            for node in ast.walk(function):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            stored.add(target.id)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                    loaded.add(node.id)
            unused.extend(f"{function.name}.{name}" for name in sorted(stored - loaded))
        self.assertEqual(unused, [])


if __name__ == "__main__":
    unittest.main()
