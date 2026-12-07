"""`ring_units` assumed a PRIME modulus and nothing pinned it.

MEASURED 2026-11-28. `pqct/ring_units.py` was added the same day so the
relaxed-binary equivalence could be decided by value instead of by the degree
of the ring. Its arithmetic rests on two claims that are true only over a prime
field, and neither was checked:

  1. `pow(value, q - 2, q)` is Fermat's little theorem. It inverts only a PRIME
     modulus. Measured: q=9, value=3 -> `pow(3, 7, 9)` = 0, and 3*0 = 0 mod 9,
     not 1. q=9, value=4 -> 4, and 4*4 = 7 mod 9. q=33, value=3 -> 3, and
     3*3 = 9 mod 33.
  2. "b is a unit iff gcd(b, x^n+1) is a nonzero constant" is a statement about
     a field. Over Z_m[x] for composite m the gcd criterion and Bezout both
     need the leading coefficients to be invertible.

`ToyParameters.__post_init__` pins only `q % (2*n) == 1`, which is a SPLITTING
condition, not a primality condition. Measured: of the 24 values of q below 200
that it accepts for n=4, **16 are composite** (9, 25, 33, 49, 57, 65, 81, 105,
121, 129, 145, 153, 161, 169, 177, 185). So the composite case is not exotic; it
is two thirds of the parameter space the class accepts.

CONSEQUENCE, and it is the worst shape a failure can take: on a composite q the
wrong `lead_inverse` fails to cancel the leading coefficient, `_divmod` cannot
reduce the degree of its remainder, and its `while len(a) >= len(b)` loop never
ends. `is_unit` on `(3, 3, 0, 0)` at q=9 ran past a 90 s timeout and was killed;
so did q=25 and q=33. It does not raise, it does not return a wrong answer, it
HANGS -- so any caller, and any test suite, is stuck rather than red.

THE FIX refuses the input instead: `_require_prime` raises `EncodingError`
before any algebra runs, and `_mod_inverse` replaces the Fermat exponential with
an extended integer gcd, which both gives a true inverse and raises when none
exists, so the division loop is guaranteed to make progress.

NC, measured in a detached worktree at `914b8be`: the ONE guard fails, 16
sub-arms, every one of them by TIMEOUT ("q=9 did not terminate" ... "q=185"), and
all four controls pass. The guard runs its subject in a SUBPROCESS WITH A
TIMEOUT because the pre-fix failure mode is non-termination: in-process it would
hang the whole suite instead of failing, which is this defect reproducing itself
inside its own pin. A timeout is read as FAIL, never as a pass.

Deliberate: no control or guard imports a private name the fix introduces. Two
earlier versions of these controls did (`_mod_inverse`) and failed on the old
tree by ImportError -- a test that fails by NAME bounds nothing about behaviour.
Every arm here goes through `is_unit`/`inverse`, which exist on both trees.
"""

import subprocess
import sys
import textwrap
import unittest

from pqct.ring_commitment import EncodingError, RingElement, ToyParameters
from pqct.ring_units import inverse, is_unit

# Values of q that `ToyParameters` ACCEPTS at n=4 (q % 8 == 1) and that are not
# prime. Measured by enumeration, not assumed.
COMPOSITE_Q_ACCEPTED = (9, 25, 33, 49, 57, 65, 81, 105, 121, 129, 145, 153,
                        161, 169, 177, 185)

# A leading coefficient that is a zero divisor mod q, for each composite q
# below. 3 divides 9, 33, 57, 81, 105, 129, 153, 177; 5 divides 25, 65, 105,
# 145, 185; 7 divides 49, 105, 161; 11 divides 121, 33, 77; 13 divides 65, 169.
_ZERO_DIVISOR = {9: 3, 25: 5, 33: 3, 49: 7, 57: 3, 65: 5, 81: 3, 105: 3,
                 121: 11, 129: 3, 145: 5, 153: 3, 161: 7, 169: 13, 177: 3,
                 185: 5}

_SUBPROCESS_TIMEOUT = 20

_CASE = textwrap.dedent('''
    import sys
    sys.path.insert(0, sys.argv[1])
    from pqct.ring_commitment import RingElement, ToyParameters
    from pqct.ring_units import inverse, is_unit
    n, q, lead = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    params = ToyParameters(n=n, q=q, k=2)
    element = RingElement((lead,) + (0,) * (n - 1), params)
    for name, call in (("is_unit", is_unit), ("inverse", inverse)):
        try:
            call(element)
        except Exception as error:            # EncodingError is the contract
            print("%s refused: %s" % (name, type(error).__name__))
        else:
            print("%s ACCEPTED" % name)
''')


def _is_prime(value):
    """Independent of the module under test, so a shared bug cannot hide."""
    if value < 2:
        return False
    divisor = 2
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 1
    return True


class CompositeModulusIsRefusedTests(unittest.TestCase):
    def test_the_accepted_parameter_space_is_mostly_composite(self):
        """CONTROL for the premise: the guard below is not about one odd q."""
        accepted = [q for q in range(9, 200) if q % (2 * 4) == 1
                    and self._accepts(q)]
        composite = [q for q in accepted if not _is_prime(q)]
        self.assertEqual(tuple(composite), COMPOSITE_Q_ACCEPTED)
        self.assertGreater(len(composite) * 2, len(accepted),
                           "a majority of the accepted q must be composite, "
                           "or this is not the defect being claimed")

    @staticmethod
    def _accepts(q):
        try:
            ToyParameters(n=4, q=q, k=2)
        except Exception:
            return False
        return True

    def test_is_unit_and_inverse_refuse_a_composite_modulus(self):
        """GUARD. Pre-fix this HANGS, so it is measured out of process.

        A timeout is reported as FAIL: the property is "answers", and a hang
        does not answer. In-process this guard would stall the suite, which is
        the defect reproducing itself inside its own pin.
        """
        for q in COMPOSITE_Q_ACCEPTED:
            with self.subTest(q=q):
                outcome = self._run_case(q, _ZERO_DIVISOR[q])
                self.assertNotEqual(
                    outcome, "timeout",
                    "q=%d did not terminate: `pow(b[-1], q-2, q)` is Fermat "
                    "and inverts only a prime modulus, so the division loop "
                    "cannot reduce its degree" % q)
                self.assertIn("is_unit refused", outcome)
                self.assertIn("inverse refused", outcome)


    def _run_case(self, q, lead):
        try:
            done = subprocess.run(
                [sys.executable, "-c", _CASE, self._root(), "4", str(q),
                 str(lead)],
                capture_output=True, text=True,
                timeout=_SUBPROCESS_TIMEOUT)
        except subprocess.TimeoutExpired:
            return "timeout"
        return done.stdout + done.stderr

    @staticmethod
    def _root():
        import os
        return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PrimeModulusStillWorksTests(unittest.TestCase):
    """CONTROLS. These pass on BOTH trees: the fix must not refuse real rings."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        self.one = RingElement.from_coeffs(
            (1,) + (0,) * (self.params.n - 1), self.params)

    def test_x_is_still_a_unit_and_its_inverse_still_multiplies_to_one(self):
        x = RingElement.from_coeffs((0, 1) + (0,) * (self.params.n - 2),
                                    self.params)
        self.assertTrue(is_unit(x))
        self.assertEqual(inverse(x).mul(x), self.one)

    def test_zero_is_still_not_a_unit(self):
        """CONTROL-side: the predicate must say NO, not merely fail to say yes."""
        self.assertFalse(is_unit(RingElement.zero(self.params)))
        with self.assertRaises(EncodingError):
            inverse(RingElement.zero(self.params))

    def test_every_unit_in_a_prime_field_inverts_to_one(self):
        """CONTROL, and it is the one that would catch a wrong inverse.

        `inverse` is only correct if `inverse(e) * e == 1`, so every element of
        a small prime field is checked by that product rather than by reading
        the inverse. A Fermat exponent on a prime q satisfies it, and so must
        any replacement -- which is the point: this control PASSES ON BOTH
        TREES, so the guard above cannot pass by refusing everything.

        Deliberately not written against a private helper: a control that names
        a name the fix introduced fails on the old tree by ImportError and
        bounds nothing.
        """
        params = ToyParameters(n=4, q=17, k=1)
        one = RingElement.from_coeffs((1,) + (0,) * (params.n - 1), params)
        for value in range(params.q):
            element = RingElement.from_coeffs(
                (value,) + (0,) * (params.n - 1), params)
            with self.subTest(value=value):
                if value == 0:
                    self.assertFalse(is_unit(element))
                    with self.assertRaises(EncodingError):
                        inverse(element)
                else:
                    self.assertTrue(is_unit(element))
                    self.assertEqual(inverse(element).mul(element), one)

    def test_the_predicate_says_no_to_a_non_unit_on_both_trees(self):
        """CONTROL-side: NO, not merely a failure to say yes.

        Own error, pinned: the first draft asserted `x + 1` is not a unit
        "because it shares the factor x = -1 with the modulus". It does not.
        At n=8 the modulus is x^8 + 1, and (-1)^8 + 1 = 2, not 0, so x + 1 is
        a UNIT and the control failed. The root of x^n + 1 has to be COMPUTED,
        which is why this test derives one: a primitive 2n-th root of unity g
        exists because q % (2n) == 1, and its odd powers are exactly the roots
        of x^n + 1, so `x - g` is a genuine zero divisor dividing the modulus.
        """
        params = ToyParameters(n=8, q=12289, k=1)
        root = self._root_of(params)
        factor = RingElement.from_coeffs(
            (-root % params.q, 1) + (0,) * (params.n - 2), params)
        self.assertFalse(is_unit(factor),
                         "x - r for a root r of x^n+1 must not be a unit")
        with self.assertRaises(EncodingError):
            inverse(factor)

    @staticmethod
    def _root_of(params):
        """One root r of x^n + 1 in Z_q, computed and then verified."""
        n, q = params.n, params.q

        def power(value, exponent):
            result, base = 1, value % q
            while exponent:
                if exponent & 1:
                    result = result * base % q
                base = base * base % q
                exponent >>= 1
            return result

        for candidate in range(2, q):
            # order exactly 2n: g^n == -1 and g^(2n) == 1 is enough here.
            if power(candidate, 2 * n) == 1 and power(candidate, n) == q - 1:
                root = power(candidate, 1)  # g itself is a root of x^n+1? no
                # x^n + 1 vanishes at the ODD powers of g, and g itself is odd
                # only for n = 1; take g^1 raised to the odd power 1 fails the
                # check below, so verify rather than assume.
                for exponent in range(1, 2 * n, 2):
                    root = power(candidate, exponent)
                    if power(root, n) == q - 1:
                        return root
        raise AssertionError("no root of x^n+1 found in Z_%d" % q)


if __name__ == "__main__":
    unittest.main()
