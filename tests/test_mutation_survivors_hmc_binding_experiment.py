"""Tests that close the survivors of a mutation campaign on `hmc_binding_experiment`.

The tests that name the module run two searches, both with one-row keys of
width one on each side and equal message and randomness bounds, and both with
max_collisions=1. They read binding_holds_in_box, the number of collisions
and that checked is positive. They never look at what a collision records,
at the exact checked count, at the published bound, or at the order of the
search. With equal widths and equal bounds, a mix-up between the message side
and the opening side cannot show; with one ring row, "every row vanishes" and
"some row vanishes" are the same test; and with the relaxation either zero or
a unit, the multiplication by it is never what decides a collision. The cap
is only ever 1, so the default is not seen. No refusal is ever asked for:
a gate that fired on every legal call would show, but none of the three
boundaries, the comparison joining the two bounds, or any refusal message is
read. The helpers `_elements` and `_vectors` are not called directly, so the
order of the enumeration and the helper's own refusal of a negative bound,
which the public function never reaches, are not seen either. Nothing checks
that the two record classes are frozen or what the module exports.

Here a two-row key with different widths is searched in an asymmetric box
with a relaxation that is a zero divisor in Z_17[x]/(x^2+1) (namely x - 4,
since (x - 4)(x + 4) = x^2 + 1 mod 17), and every search of that key is compared whole
against a second implementation written in this file. Hand-worked cases
on a key with C = m + r, and on a key that the zero divisor x - 4 sends
whole to zero (both generators x + 4), fix the zero-message skip, the counts
and the default cap; a zero relaxation is refused;
every gate is tripped and its message read; the helpers are called directly;
and the frozen records and the export list are checked.
"""

import dataclasses
import itertools
import unittest

from pqct import hmc_binding_experiment as M
from pqct.hmc_binding_experiment import (
    BindingCollision,
    BindingExperimentError,
    BindingSearchResult,
    search_relaxed_collisions,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=2, q=17, k=1)
P_OTHER = ToyParameters(n=2, q=13, k=1)
Q = P.q


def el(*coeffs):
    return RingElement.from_coeffs(coeffs, P)


ZERO = el(0, 0)
ONE = el(1, 0)
# x - 4: a zero divisor, because (x - 4)(x + 4) = x^2 - 16 = x^2 + 1 (mod 17).
Y = el(-4, 1)

# Two ring rows, opening width 1, message width 2.
KEY = generate_hmc_key(b"hbe|a", P, 1, 2, ring_rows=2)
# One row, both widths one, both generators equal to 1, so C = m + r.
UNIT_KEY = dataclasses.replace(generate_hmc_key(b"hbe|unit", P, 1, 1, ring_rows=1),
                               G_r=((ONE,),), G_m=((ONE,),))
# x + 4, so Y * F = 0. With both generators F, C = F(m + r) and Y sends every
# difference to zero: the role a zero relaxation played before it was refused.
F = el(4, 1)
ALL_KEY = dataclasses.replace(generate_hmc_key(b"hbe|all", P, 1, 1, ring_rows=1),
                              G_r=((F,),), G_m=((F,),))


def negamul(a, b):
    """Product of two coefficient tuples modulo x^n + 1 and q, written out here."""
    n = len(a)
    out = [0] * n
    for i in range(n):
        for j in range(n):
            if i + j < n:
                out[i + j] += a[i] * b[j]
            else:
                out[i + j - n] -= a[i] * b[j]
    return tuple(v % Q for v in out)


def vadd(a, b):
    return tuple((x + y) % Q for x, y in zip(a, b))


def reference(key, y, message_bound, randomness_bound, cap):
    """Second implementation of the search, over plain coefficient tuples."""
    n = P.n
    g_r = [[e.coeffs for e in row] for row in key.G_r]
    g_m = [[e.coeffs for e in row] for row in key.G_m]
    mw, rw = len(g_m[0]), len(g_r[0])

    def box(bound, width):
        elems = [tuple(v % Q for v in c)
                 for c in itertools.product(range(-bound, bound + 1), repeat=n)]
        return list(itertools.product(elems, repeat=width))

    zero = (0,) * n
    found, checked = [], 0
    for m in box(message_bound, mw):
        if all(e == zero for e in m):
            continue
        for r in box(randomness_bound, rw):
            checked += 1
            diff = []
            for i in range(len(g_r)):
                acc = zero
                for j in range(rw):
                    acc = vadd(acc, negamul(g_r[i][j], r[j]))
                for j in range(mw):
                    acc = vadd(acc, negamul(g_m[i][j], m[j]))
                diff.append(acc)
            if all(negamul(y.coeffs, d) == zero for d in diff):
                found.append((m, r, tuple(diff)))
                if len(found) >= cap:
                    return checked, found
    return checked, found


def as_result(y, message_bound, randomness_bound, checked, found):
    def els(cs):
        return tuple(RingElement.from_coeffs(c, P) for c in cs)
    return BindingSearchResult(
        y, message_bound, randomness_bound, checked,
        tuple(BindingCollision(els(m), els(r), els(d), y) for m, r, d in found))


class SecondImplementation(unittest.TestCase):
    def test_reference_matches_hand_facts(self):
        self.assertEqual(negamul(Y.coeffs, (4, 1)), (0, 0))
        checked, found = reference(KEY, Y, 1, 2, 10 ** 9)
        # Every difference whose message part is zero is skipped, not only the
        # all-zero one: 9 * 9 - 1 nonzero message differences times 25 openings.
        self.assertEqual(checked, (9 * 9 - 1) * 25)
        # The box must hold a collision whose commitment difference is not
        # zero, so that the multiplication by Y is what decides it.
        self.assertTrue(any(any(d != (0, 0) for d in diff) for _, _, diff in found))

    def test_full_search_matches_whole(self):
        checked, found = reference(KEY, Y, 1, 2, 10 ** 9)
        got = search_relaxed_collisions(KEY, Y, 1, 2, max_collisions=1000)
        self.assertEqual(got, as_result(Y, 1, 2, checked, found))
        self.assertFalse(got.binding_holds_in_box)

    def test_box_with_larger_message_bound(self):
        checked, found = reference(KEY, Y, 2, 1, 10 ** 9)
        self.assertEqual(checked, (25 * 25 - 1) * 9)
        got = search_relaxed_collisions(KEY, Y, 2, 1, max_collisions=1000)
        self.assertEqual(got, as_result(Y, 2, 1, checked, found))

    def test_capped_search_is_the_prefix(self):
        for cap in (1, 3, 5):
            checked, found = reference(KEY, Y, 1, 2, cap)
            self.assertEqual(len(found), cap)
            self.assertGreater(checked, cap)
            got = search_relaxed_collisions(KEY, Y, 1, 2, max_collisions=cap)
            self.assertEqual(got, as_result(Y, 1, 2, checked, found))

    def test_capped_search_with_larger_message_bound(self):
        checked, found = reference(KEY, Y, 2, 1, 2)
        got = search_relaxed_collisions(KEY, Y, 2, 1, max_collisions=2)
        self.assertEqual(got, as_result(Y, 2, 1, checked, found))

    def test_unit_relaxation_on_unit_key_finds_m_plus_r_zero(self):
        # C = m + r, so the exact collisions are the eight pairs r = -m, and
        # 8 nonzero messages times 9 openings are checked.
        got = search_relaxed_collisions(UNIT_KEY, ONE, 1, 1)
        box = [(a, b) for a in (-1, 0, 1) for b in (-1, 0, 1) if (a, b) != (0, 0)]
        expected = tuple(BindingCollision((el(a, b),), (el(-a, -b),), (ZERO,), ONE)
                         for a, b in box)
        self.assertEqual(got, BindingSearchResult(ONE, 1, 1, 72, expected))

    def test_swapped_bounds_are_told_apart(self):
        a = search_relaxed_collisions(UNIT_KEY, ONE, 1, 2)
        b = search_relaxed_collisions(UNIT_KEY, ONE, 2, 1)
        self.assertEqual((a.message_bound, a.randomness_bound), (1, 2))
        self.assertEqual((b.message_bound, b.randomness_bound), (2, 1))


class HandWorked(unittest.TestCase):
    def test_hand_products(self):
        # (x + 4)(-1 - x) = -3 - 5x, (x + 4)(-1) = -4 - x, (x + 4)(-2 - 2x) = -6 - 10x.
        self.assertEqual(negamul(F.coeffs, el(-1, -1).coeffs), el(-3, -5).coeffs)
        self.assertEqual(negamul(F.coeffs, el(-1, 0).coeffs), el(-4, -1).coeffs)
        self.assertEqual(negamul(F.coeffs, el(-2, -2).coeffs), el(-6, -10).coeffs)

    def test_zero_message_box_checks_nothing(self):
        # Y annihilates every difference, yet with the message box {0} no two
        # messages differ, so nothing is checked and nothing is reported.
        got = search_relaxed_collisions(ALL_KEY, Y, 0, 1)
        self.assertEqual(got, BindingSearchResult(Y, 0, 1, 0, ()))
        self.assertTrue(got.binding_holds_in_box)

    def test_opening_box_empty(self):
        got = search_relaxed_collisions(ALL_KEY, Y, 1, 0, max_collisions=2)
        expected = (
            BindingCollision((el(-1, -1),), (ZERO,), (el(-3, -5),), Y),
            BindingCollision((el(-1, 0),), (ZERO,), (el(-4, -1),), Y),
        )
        self.assertEqual(got, BindingSearchResult(Y, 1, 0, 2, expected))

    def test_default_cap_is_32(self):
        got = search_relaxed_collisions(ALL_KEY, Y, 1, 1)
        self.assertEqual(len(got.collisions), 32)
        self.assertEqual(got.checked, 32)
        full = search_relaxed_collisions(ALL_KEY, Y, 1, 1, max_collisions=81)
        self.assertEqual(len(full.collisions), 72)
        self.assertEqual(full.checked, 72)
        self.assertEqual(full.collisions[:32], got.collisions)

    def test_one_point_box_checks_nothing(self):
        got = search_relaxed_collisions(ALL_KEY, Y, 0, 0)
        self.assertEqual(got, BindingSearchResult(Y, 0, 0, 0, ()))

    def test_binding_holds_property(self):
        c = BindingCollision((ONE,), (ONE,), (ONE,), ONE)
        self.assertTrue(BindingSearchResult(ONE, 1, 1, 1, ()).binding_holds_in_box)
        self.assertFalse(BindingSearchResult(ONE, 1, 1, 1, (c,)).binding_holds_in_box)
        self.assertFalse(BindingSearchResult(ONE, 1, 1, 2, (c, c)).binding_holds_in_box)

    def test_records_are_frozen(self):
        c = BindingCollision((ONE,), (ONE,), (ONE,), ONE)
        r = BindingSearchResult(ONE, 1, 1, 1, (c,))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            c.relaxation = ZERO
        with self.assertRaises(dataclasses.FrozenInstanceError):
            r.checked = 0
        self.assertEqual(hash(r), hash(BindingSearchResult(ONE, 1, 1, 1, (c,))))

    def test_public_names(self):
        self.assertEqual(M.__all__, [
            "BindingCollision",
            "BindingExperimentError",
            "BindingSearchResult",
            "search_relaxed_collisions",
        ])


class Gates(unittest.TestCase):
    def test_parameter_mismatch(self):
        other = RingElement.from_coeffs((1, 0), P_OTHER)
        with self.assertRaisesRegex(BindingExperimentError, r"^parameter mismatch$"):
            search_relaxed_collisions(UNIT_KEY, other, 0, 0)

    def test_zero_relaxation(self):
        with self.assertRaisesRegex(BindingExperimentError, r"^relaxation must be nonzero$"):
            search_relaxed_collisions(UNIT_KEY, ZERO, 1, 1)

    def test_negative_bounds(self):
        for mb, rb in ((-1, 0), (0, -1), (-1, -1), (-2, 1), (1, -2)):
            with self.assertRaisesRegex(BindingExperimentError,
                                        r"^bounds must be nonnegative$"):
                search_relaxed_collisions(UNIT_KEY, ONE, mb, rb)

    def test_nonpositive_cap(self):
        for cap in (0, -1):
            with self.assertRaisesRegex(BindingExperimentError,
                                        r"^max_collisions must be positive$"):
                search_relaxed_collisions(ALL_KEY, Y, 1, 1, max_collisions=cap)

    def test_cap_one_accepted(self):
        got = search_relaxed_collisions(ALL_KEY, Y, 1, 1, max_collisions=1)
        self.assertEqual(got, BindingSearchResult(
            Y, 1, 1, 1, (BindingCollision((el(-1, -1),), (el(-1, -1),), (el(-6, -10),), Y),)))

    def test_elements_helper(self):
        with self.assertRaisesRegex(BindingExperimentError, r"^bound must be nonnegative$"):
            list(M._elements(P, -1))
        self.assertEqual([e.coeffs for e in M._elements(P, 0)], [(0, 0)])
        self.assertEqual([e.coeffs for e in M._elements(P, 1)],
                         [(16, 16), (16, 0), (16, 1), (0, 16), (0, 0), (0, 1),
                          (1, 16), (1, 0), (1, 1)])

    def test_vectors_helper(self):
        got = [tuple(e.coeffs for e in v) for v in M._vectors(P, 2, 0)]
        self.assertEqual(got, [((0, 0), (0, 0))])
        got = list(M._vectors(P, 2, 1))
        self.assertEqual(len(got), 81)
        self.assertEqual(tuple(e.coeffs for e in got[1]), ((16, 16), (16, 0)))


if __name__ == "__main__":
    unittest.main()
