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
on a key with C = m + r fix the zero-skip, the counts and the default cap;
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
        for r in box(randomness_bound, rw):
            if all(e == zero for e in m) and all(e == zero for e in r):
                continue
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


def as_result(y, bound, checked, found):
    def els(cs):
        return tuple(RingElement.from_coeffs(c, P) for c in cs)
    return BindingSearchResult(
        y, bound, checked,
        tuple(BindingCollision(els(m), els(r), els(d), y) for m, r, d in found))


class SecondImplementation(unittest.TestCase):
    def test_reference_matches_hand_facts(self):
        self.assertEqual(negamul(Y.coeffs, (4, 1)), (0, 0))
        checked, found = reference(KEY, Y, 1, 2, 10 ** 9)
        self.assertEqual(checked, 9 * 9 * 25 - 1)
        # The box must hold a collision whose commitment difference is not
        # zero, so that the multiplication by Y is what decides it.
        self.assertTrue(any(any(d != (0, 0) for d in diff) for _, _, diff in found))

    def test_full_search_matches_whole(self):
        checked, found = reference(KEY, Y, 1, 2, 10 ** 9)
        got = search_relaxed_collisions(KEY, Y, 1, 2, max_collisions=1000)
        self.assertEqual(got, as_result(Y, 2, checked, found))
        self.assertFalse(got.binding_holds_in_box)

    def test_box_with_larger_message_bound(self):
        checked, found = reference(KEY, Y, 2, 1, 10 ** 9)
        self.assertEqual(checked, 25 * 25 * 9 - 1)
        got = search_relaxed_collisions(KEY, Y, 2, 1, max_collisions=1000)
        self.assertEqual(got, as_result(Y, 2, checked, found))

    def test_capped_search_is_the_prefix(self):
        for cap in (1, 3, 5):
            checked, found = reference(KEY, Y, 1, 2, cap)
            self.assertEqual(len(found), cap)
            self.assertGreater(checked, cap)
            got = search_relaxed_collisions(KEY, Y, 1, 2, max_collisions=cap)
            self.assertEqual(got, as_result(Y, 2, checked, found))

    def test_capped_search_with_larger_message_bound(self):
        checked, found = reference(KEY, Y, 2, 1, 2)
        got = search_relaxed_collisions(KEY, Y, 2, 1, max_collisions=2)
        self.assertEqual(got, as_result(Y, 2, checked, found))

    def test_unit_relaxation_on_unit_key_finds_m_plus_r_zero(self):
        # C = m + r, so the exact collisions are the eight pairs r = -m.
        got = search_relaxed_collisions(UNIT_KEY, ONE, 1, 1)
        box = [(a, b) for a in (-1, 0, 1) for b in (-1, 0, 1) if (a, b) != (0, 0)]
        expected = tuple(BindingCollision((el(a, b),), (el(-a, -b),), (ZERO,), ONE)
                         for a, b in box)
        self.assertEqual(got, BindingSearchResult(ONE, 1, 80, expected))


class HandWorked(unittest.TestCase):
    def test_zero_relaxation_message_box_empty(self):
        got = search_relaxed_collisions(UNIT_KEY, ZERO, 0, 1)
        openings = [(-1, -1), (-1, 0), (-1, 1), (0, -1), (0, 1), (1, -1), (1, 0), (1, 1)]
        expected = tuple(
            BindingCollision((ZERO,), (el(*o),), (el(*o),), ZERO) for o in openings)
        self.assertEqual(got, BindingSearchResult(ZERO, 1, 8, expected))

    def test_zero_relaxation_opening_box_empty(self):
        got = search_relaxed_collisions(UNIT_KEY, ZERO, 1, 0, max_collisions=2)
        expected = (
            BindingCollision((el(-1, -1),), (ZERO,), (el(-1, -1),), ZERO),
            BindingCollision((el(-1, 0),), (ZERO,), (el(-1, 0),), ZERO),
        )
        self.assertEqual(got, BindingSearchResult(ZERO, 1, 2, expected))

    def test_default_cap_is_32(self):
        got = search_relaxed_collisions(UNIT_KEY, ZERO, 1, 1)
        self.assertEqual(len(got.collisions), 32)
        self.assertEqual(got.checked, 32)
        full = search_relaxed_collisions(UNIT_KEY, ZERO, 1, 1, max_collisions=81)
        self.assertEqual(len(full.collisions), 80)
        self.assertEqual(full.collisions[:32], got.collisions)

    def test_one_point_box_checks_nothing(self):
        got = search_relaxed_collisions(UNIT_KEY, ZERO, 0, 0)
        self.assertEqual(got, BindingSearchResult(ZERO, 0, 0, ()))

    def test_binding_holds_property(self):
        c = BindingCollision((ONE,), (ONE,), (ONE,), ONE)
        self.assertTrue(BindingSearchResult(ONE, 1, 1, ()).binding_holds_in_box)
        self.assertFalse(BindingSearchResult(ONE, 1, 1, (c,)).binding_holds_in_box)
        self.assertFalse(BindingSearchResult(ONE, 1, 2, (c, c)).binding_holds_in_box)

    def test_records_are_frozen(self):
        c = BindingCollision((ONE,), (ONE,), (ONE,), ONE)
        r = BindingSearchResult(ONE, 1, 1, (c,))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            c.relaxation = ZERO
        with self.assertRaises(dataclasses.FrozenInstanceError):
            r.checked = 0
        self.assertEqual(hash(r), hash(BindingSearchResult(ONE, 1, 1, (c,))))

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

    def test_negative_bounds(self):
        for mb, rb in ((-1, 0), (0, -1), (-1, -1), (-2, 1), (1, -2)):
            with self.assertRaisesRegex(BindingExperimentError,
                                        r"^bounds must be nonnegative$"):
                search_relaxed_collisions(UNIT_KEY, ONE, mb, rb)

    def test_nonpositive_cap(self):
        for cap in (0, -1):
            with self.assertRaisesRegex(BindingExperimentError,
                                        r"^max_collisions must be positive$"):
                search_relaxed_collisions(UNIT_KEY, ZERO, 1, 1, max_collisions=cap)

    def test_cap_one_accepted(self):
        got = search_relaxed_collisions(UNIT_KEY, ZERO, 1, 1, max_collisions=1)
        self.assertEqual(got, BindingSearchResult(
            ZERO, 1, 1, (BindingCollision((el(-1, -1),), (el(-1, -1),), (el(-2, -2),), ZERO),)))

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
