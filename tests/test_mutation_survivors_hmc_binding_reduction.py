"""Tests that close the survivors of the `pqct/hmc_binding_reduction.py` campaign.

The existing tests of the module (one other test file only lists
`MSISInstance` by name) derive one collision, on a 1x1 key, and then compare
the published beta with `infinity_norm` of the module's own z: the derived z
itself, the split between its message and randomness parts and the relaxation
carried through are never read, and which part of z the norm covers cannot
show when the comparison is with the module's own output. A reversed
difference is noticed only because it breaks G.z=0 on that key, and a z whose
message and randomness parts are exchanged is not noticed. Both refusals they
provoke are caught as any `BindingReductionError`, so which gate fired is
never read; the width and parameter gates, and a pair sharing only one of its
message or randomness, are never tried, and beta is never checked against a
norm worked out independently (centred, without the relaxation). Equation (2)
is read only through `passes` at two points far from the boundary, so the
lattice bound itself, its cap at q, the strict comparison and every published
field other than `passes` can carry any value; of the argument gates only a
delta below 1 is tried, never a boundary, and beta = 1 is never accepted.

Here z is compared with a z written out in this file and checked against a
second implementation of the negacyclic product, on a seeded key whose
coefficients are pinned, and on stand-in keys (objects exposing only `params`
and `commit`) where the norm of one part dominates or the norm is 1. A z of
norm 0, reachable with equal openings whose elements compare by identity, is
refused by the zero-norm gate; the same openings passed as a list and as a
tuple are refused as no collision (fixed 2026-12-25, the gate compared
containers). Every refusal is read by its message, including
openings whose messages, or whose randomness, all carry one foreign parameter
set, and Equation (2) is compared with a closed form computed with natural
logarithms, at a capped and an uncapped point and at its boundary.
"""

import dataclasses
import math
import unittest

from pqct.hmc_binding_reduction import (
    BindingParameterCheck,
    BindingReductionError,
    MSISInstance,
    check_binding_parameters,
    derive_msis_solution,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

N, Q = 4, 17
P = ToyParameters(n=N, q=Q, k=1)
P_OTHER = ToyParameters(n=N, q=Q, k=2)

# generate_hmc_key(b"hbr|key", P, 1, 2, ring_rows=1), pinned.
KEY = generate_hmc_key(b"hbr|key", P, 1, 2, ring_rows=1)
GM = ((7, 14, 16, 13), (6, 6, 1, 15))
GR = (15, 16, 3, 1)


def el(coeffs, params=P):
    return RingElement.from_coeffs(coeffs, params)


def ref_mul(a, b):
    out = [0] * N
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < N:
                out[i + j] += x * y
            else:
                out[i + j - N] -= x * y
    return tuple(v % Q for v in out)


def ref_add(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b))


def ref_norm(vectors):
    return max(abs(v - Q if v > Q // 2 else v) for vec in vectors for v in vec)


class StandInKey:
    """One-row key exposing only what the reduction reads: params and commit."""

    def __init__(self, g_r, g_m):
        self.params = P
        self.g_r = g_r
        self.g_m = g_m

    def commit(self, message, randomness):
        assert len(message) == len(self.g_m) and len(randomness) == len(self.g_r)
        acc = (0,) * N
        for g, v in zip((*self.g_r, *self.g_m), (*randomness, *message)):
            acc = ref_add(acc, ref_mul(g, v.coeffs))
        return (el(acc),)


# A collision on KEY: z = ((G_r, 0), (-G_m[0],)) solves G.z = 0 in the
# commutative ring. Its randomness part has norm 7, its message part norm 3.
Z_M = ((15, 16, 3, 1), (0, 0, 0, 0))
Z_R = ((10, 3, 1, 4),)
M0 = ((1, 2, 0, 5), (3, 0, 0, 1))
R0 = ((2, 2, 2, 2),)
M1 = tuple(ref_add(a, b) for a, b in zip(M0, Z_M))
R1 = tuple(ref_add(a, b) for a, b in zip(R0, Z_R))
RELAX = el((0, 1, 0, 0))
# A relaxation whose centred norm (8) exceeds every z norm used here.
RELAX_BIG = el((0, 8, 0, 0))


class IdentityElement(RingElement):
    """A ring element that equals only itself, whatever its coefficients."""

    __eq__ = object.__eq__
    __hash__ = object.__hash__


def vec(rows, params=P):
    return tuple(el(r, params) for r in rows)


class FixtureTests(unittest.TestCase):
    def test_key_is_pinned_and_z_is_in_the_kernel(self):
        self.assertEqual(tuple(e.coeffs for e in KEY.G_m[0]), GM)
        self.assertEqual(KEY.G_r[0][0].coeffs, GR)
        acc = ref_add(ref_mul(GR, Z_R[0]),
                      ref_add(ref_mul(GM[0], Z_M[0]), ref_mul(GM[1], Z_M[1])))
        self.assertEqual(acc, (0,) * N)
        self.assertEqual(ref_norm(Z_M), 3)
        self.assertEqual(ref_norm(Z_R), 7)


class DeriveTests(unittest.TestCase):
    def test_collision_on_seeded_key(self):
        inst = derive_msis_solution(KEY, RELAX, vec(M0), vec(R0), vec(M1), vec(R1))
        self.assertIsInstance(inst, MSISInstance)
        self.assertEqual(inst, MSISInstance(
            z_message=vec(Z_M), z_randomness=vec(Z_R), beta=7, relaxation=RELAX))
        self.assertEqual(KEY.commit(vec(M0), vec(R0)), KEY.commit(vec(M1), vec(R1)))

    def test_reversed_collision_negates_z(self):
        inst = derive_msis_solution(KEY, RELAX, vec(M1), vec(R1), vec(M0), vec(R0))
        neg = lambda rows: tuple(tuple((-v) % Q for v in r) for r in rows)
        self.assertEqual(inst.z_message, vec(neg(Z_M)))
        self.assertEqual(inst.z_randomness, vec(neg(Z_R)))
        self.assertEqual(inst.beta, 7)

    def test_message_part_dominates_norm(self):
        key = StandInKey(((2, 0, 0, 0),), ((1, 0, 0, 0), (1, 0, 0, 0)))
        m0 = ((0, 0, 0, 0), (0, 0, 0, 0))
        r0 = ((5, 0, 0, 0),)
        m1 = ((2, 0, 0, 0), (0, 0, 0, 0))
        r1 = ((4, 0, 0, 0),)
        inst = derive_msis_solution(key, RELAX, vec(m0), vec(r0), vec(m1), vec(r1))
        self.assertEqual(inst.beta, 2)
        self.assertEqual(inst.z_message, vec(m1))
        self.assertEqual(inst.z_randomness, vec(((16, 0, 0, 0),)))

    def test_norm_one_collision_is_accepted(self):
        key = StandInKey(((1, 0, 0, 0),), ((1, 0, 0, 0), (1, 0, 0, 0)))
        m0 = ((0, 0, 0, 0), (0, 0, 0, 0))
        m1 = ((1, 0, 0, 0), (0, 0, 0, 0))
        r0 = ((1, 0, 0, 0),)
        r1 = ((0, 0, 0, 0),)
        inst = derive_msis_solution(key, RELAX_BIG, vec(m0), vec(r0), vec(m1), vec(r1))
        self.assertEqual(inst.beta, 1)
        self.assertEqual(inst.z_randomness, vec(((16, 0, 0, 0),)))
        self.assertIs(inst.relaxation, RELAX_BIG)

    def test_instance_is_frozen(self):
        inst = derive_msis_solution(KEY, RELAX, vec(M0), vec(R0), vec(M1), vec(R1))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            inst.beta = 0

    def test_error_is_a_value_error(self):
        self.assertTrue(issubclass(BindingReductionError, ValueError))


class DeriveGateTests(unittest.TestCase):
    def refuse(self, pattern, m0, r0, m1, r1):
        with self.assertRaisesRegex(BindingReductionError, pattern):
            derive_msis_solution(KEY, RELAX, m0, r0, m1, r1)

    def test_identical_openings(self):
        self.refuse(r"not a collision", vec(M0), vec(R0), vec(M0), vec(R0))

    def test_same_message_other_randomness_is_checked_not_refused(self):
        self.refuse(r"does not satisfy G\.z=0", vec(M0), vec(R0), vec(M0), vec(R1))

    def test_same_randomness_other_message_is_checked_not_refused(self):
        self.refuse(r"does not satisfy G\.z=0", vec(M0), vec(R0), vec(M1), vec(R0))

    def test_same_openings_as_list_and_tuple_are_not_a_collision(self):
        # FIXED 2026-12-25: the collision gate compared containers, so a list
        # and a tuple holding the same openings passed it as a collision and
        # only the zero-norm gate stopped them. They are now compared as tuples.
        self.refuse(r"^inputs are not a collision \(m0,r0\)=\(m1,r1\)$",
                    list(vec(M0)), vec(R0), vec(M0), vec(R0))
        self.refuse(r"^inputs are not a collision \(m0,r0\)=\(m1,r1\)$",
                    vec(M0), list(vec(R0)), vec(M0), tuple(vec(R0)))

    def test_zero_norm_z_is_refused(self):
        # Elements compared by identity are unequal even when their
        # coefficients agree, so the collision gate lets equal openings
        # through and z = 0; the norm gate (0 < ||z||) still stops them.
        ident = lambda rows: tuple(IdentityElement(tuple(r), P) for r in rows)
        self.refuse(r"^derived z has zero norm; not a valid M-SIS solution$",
                    ident(M0), ident(R0), ident(M0), ident(R0))

    def test_message_width_both_directions(self):
        short = vec(M0[:1])
        self.refuse(r"^message width mismatch$", short, vec(R0), vec(M1), vec(R1))
        self.refuse(r"^message width mismatch$", vec(M0), vec(R0), short, vec(R1))

    def test_randomness_width_both_directions(self):
        wide = vec(R0 + R0)
        self.refuse(r"^randomness width mismatch$", vec(M0), wide, vec(M1), vec(R1))
        self.refuse(r"^randomness width mismatch$", vec(M0), vec(R0), vec(M1), wide)

    def test_message_parameters_each_side(self):
        foreign = vec(M0, P_OTHER)
        self.refuse(r"^message parameter mismatch$", foreign, vec(R0), vec(M1), vec(R1))
        self.refuse(r"^message parameter mismatch$", vec(M0), vec(R0), foreign, vec(R1))

    def test_foreign_parameters_on_both_sides(self):
        self.refuse(r"^message parameter mismatch$",
                    vec(M0, P_OTHER), vec(R0), vec(M1, P_OTHER), vec(R1))
        self.refuse(r"^randomness parameter mismatch$",
                    vec(M0), vec(R0, P_OTHER), vec(M1), vec(R1, P_OTHER))

    def test_randomness_parameters_each_side(self):
        foreign = vec(R0, P_OTHER)
        self.refuse(r"^randomness parameter mismatch$", vec(M0), foreign, vec(M1), vec(R1))
        self.refuse(r"^randomness parameter mismatch$", vec(M0), vec(R0), vec(M1), foreign)


def closed_form(n, d, q, delta):
    log2 = lambda x: math.log(x) / math.log(2)
    return min(float(q), math.exp(math.log(2) * 2 * math.sqrt(n * d * log2(q) * log2(delta))))


class EquationTwoTests(unittest.TestCase):
    def check_fields(self, got, n, d, q, delta, beta, bound, passes):
        self.assertIsInstance(got, BindingParameterCheck)
        self.assertEqual((got.n, got.d, got.q, got.delta, got.beta, got.passes),
                         (n, d, q, delta, beta, passes))
        self.assertAlmostEqual(got.lattice_bound, bound, places=9)

    def test_uncapped_point(self):
        bound = closed_form(3, 5, 257, 1.01)
        self.assertAlmostEqual(bound, 6.172720805, places=8)
        self.check_fields(check_binding_parameters(3, 5, 257, 1.01, 5),
                          3, 5, 257, 1.01, 5, bound, True)
        self.check_fields(check_binding_parameters(3, 5, 257, 1.01, 100),
                          3, 5, 257, 1.01, 100, bound, False)

    def test_capped_point_and_boundary(self):
        # 2^(2*sqrt(log2 3)) is about 5.7, so the bound is q = 3 exactly.
        self.check_fields(check_binding_parameters(1, 1, 3, 2.0, 2),
                          1, 1, 3, 2.0, 2, 3.0, True)
        self.check_fields(check_binding_parameters(1, 1, 3, 2.0, 3),
                          1, 1, 3, 2.0, 3, 3.0, False)

    def test_realistic_delta_is_accepted(self):
        got = check_binding_parameters(32, 32, 12289, 1.0045, 100)
        self.check_fields(got, 32, 32, 12289, 1.0045, 100,
                          closed_form(32, 32, 12289, 1.0045), True)

    def test_beta_one_is_accepted(self):
        # 2^(2*sqrt(log2 17 * log2 1.01)) is about 1.40, uncapped and above 1.
        bound = closed_form(1, 1, 17, 1.01)
        self.assertAlmostEqual(bound, 1.399, places=3)
        self.check_fields(check_binding_parameters(1, 1, 17, 1.01, 1),
                          1, 1, 17, 1.01, 1, bound, True)
        self.check_fields(check_binding_parameters(1, 1, 17, 1.01, 2),
                          1, 1, 17, 1.01, 2, bound, False)

    def test_check_is_frozen(self):
        got = check_binding_parameters(1, 1, 3, 2.0, 2)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            got.passes = False

    def test_argument_gates_at_their_boundaries(self):
        dims = r"^n, d, q must be positive with q>2$"
        for args in ((0, 1, 17, 1.01, 1), (1, 0, 17, 1.01, 1), (1, 1, 2, 1.01, 1)):
            with self.assertRaisesRegex(BindingReductionError, dims):
                check_binding_parameters(*args)
        with self.assertRaisesRegex(BindingReductionError, r"^root Hermite factor delta must exceed 1\.0$"):
            check_binding_parameters(1, 1, 17, 1.0, 1)
        with self.assertRaisesRegex(BindingReductionError, r"^beta must be positive$"):
            check_binding_parameters(1, 1, 17, 1.01, 0)


class ReviewFindingsTests(unittest.TestCase):
    """Findings of the 2026-12-25 review, closed the same day."""

    def test_docstring_does_not_claim_an_external_bound_is_checked(self):
        # The published beta is the norm of z itself, so 0 < ||z|| <= beta
        # holds by construction; the docstring said both conditions were checked.
        doc = " ".join(derive_msis_solution.__doc__.split())
        self.assertNotIn("checks both conditions", doc)
        self.assertIn("beta is the infinity norm of z itself", doc)
        self.assertIn("does not compare z with any external M-SIS bound", doc)

    def test_a_large_z_is_returned_and_the_caller_must_check_its_bound(self):
        inst = derive_msis_solution(KEY, RELAX, vec(M0), vec(R0), vec(M1), vec(R1))
        self.assertEqual(inst.beta, 7)
        self.assertFalse(check_binding_parameters(1, 1, 17, 1.01, inst.beta).passes)

    def test_non_finite_delta_is_refused(self):
        msg = r"^root Hermite factor delta must be a finite number$"
        for delta in (math.nan, math.inf, -math.inf):
            with self.assertRaisesRegex(BindingReductionError, msg):
                check_binding_parameters(2, 8, 12289, delta, 100)

    def test_non_integer_dimensions_and_beta_are_refused(self):
        msg = r"^n, d, q and beta must be integers$"
        for args in ((2, 8, 12289.5, 1.01, 100), (2, 8, 12289, 1.01, 100.5),
                     (2.5, 8, 12289, 1.01, 100), (2, 8.0, 12289, 1.01, 100),
                     (2, 8, 12289, 1.01, True)):
            with self.assertRaisesRegex(BindingReductionError, msg):
                check_binding_parameters(*args)


if __name__ == "__main__":
    unittest.main()
