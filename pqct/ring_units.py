"""Unit test and inversion in the toy negacyclic ring R_q = Z_q[x]/(x^n+1).

WHY THIS EXISTS
---------------
`three_transcript_extraction` states that inversion is unavailable and does all
its algebra inversion-free. That is correct about a CHALLENGE DIFFERENCE in
general: the ring has zero divisors, so an arbitrary y has no inverse and a
protocol that inverted one would be unsound. It is NOT correct about a specific
element: many elements of this ring are units, and deciding which is a two-line
polynomial gcd against the modulus.

The distinction matters because the paper's relaxed-binary identity

    B * (y - B) == 0        (B = y*b)

is an `iff` for "b is a bit" only when the ring is an integral domain. This
module supplies the exact test that does not depend on that, and refuses to
guess where the ring cannot decide.

MEASURED 2026-11-28 on ToyParameters(n=8, q=12289), which forces q = 1 mod 2n
so that x^8+1 SPLITS into 8 linear factors and R_q is a product of 8 FIELDS:
the accepted set of B*(y-B)=0 for a unit y has **256** members (2^n), of which
exactly **2** are y*b for a coefficient-bit b. The other 254 are idempotent
zero-divisor solutions -- genuine ring elements, not bits. Only when x^n+1 is
irreducible mod q is the ring a field, and then the identity has exactly 2.
q = 3 mod 8 does NOT give that for n >= 4: x^n+1 then splits into two factors
of degree n/2. Brute force at q = 3 counts exactly 2 only at n = 2, and
4 for n = 4 and n = 8 (2^k solutions for k irreducible factors).

This module is reference scaffolding like the rest of the toy model: no
security claim, no constant-time claim. Primality of `q` is checked, not
assumed: ToyParameters only pins q = 1 mod 2n, so `_require_prime` refuses a
composite q with `EncodingError` before any algebra runs.
"""

from __future__ import annotations

from .ring_commitment import EncodingError, RingElement


def _trim(poly, q):
    out = [value % q for value in poly]
    while out and out[-1] == 0:
        out.pop()
    return out


def _modulus(params):
    """x^n + 1, the ring's modulus, low coefficient first."""
    poly = [0] * (params.n + 1)
    poly[0] = 1
    poly[params.n] = 1
    return poly


def _is_prime(value):
    """Exact trial division. `q` here is toy-sized, so this is not a bottleneck."""
    if value < 2:
        return False
    if value % 2 == 0:
        return value == 2
    divisor = 3
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 2
    return True


def _require_prime(params):
    """Refuse a composite modulus BEFORE any algebra runs.

    `ToyParameters.__post_init__` only pins `q % (2*n) == 1`, which 16 of the 24
    values it accepts below 200 are NOT prime for (9, 25, 33, 49, 57, 65, 81,
    105, 121, 129, 145, 153, 161, 169, 177, 185). Everything below -- the gcd
    criterion for "is a unit", Bezout, and polynomial division -- is proved over
    the prime field and is not proved there. Measured 2026-11-28: on q=9 the
    old Fermat inverse `pow(b[-1], q-2, q)` returned 0 for a leading 3
    (3*0 = 0 mod 9, not 1), so `_divmod` could not reduce the degree and its
    `while len(a) >= len(b)` loop never terminated -- `is_unit` on (3,3,0,0)
    ran past a 90 s timeout. An unbounded loop is the worst failure shape: it
    is not an answer, it is not an exception, and the caller hangs.
    """
    if not _is_prime(params.q):
        raise EncodingError(
            "q=%d is not prime: unit-ness is decided here by gcd, which is "
            "proved only over a prime field, and polynomial division over a "
            "composite q can fail to reduce -- refusing instead of looping"
            % params.q)


def _mod_inverse(value, q):
    """True inverse of `value` mod `q`, by extended integer gcd.

    NOT `pow(value, q - 2, q)`, which is Fermat's little theorem and inverts
    only a PRIME modulus. On a composite q it silently returns a wrong number
    (or zero), and a division built on it either answers nonsense or fails to
    reduce its remainder for ever. Raises when the inverse does not exist,
    which is the honest answer and also guarantees termination.
    """
    value %= q
    old_r, r = value, q
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise EncodingError(
            "no inverse of %d mod %d: gcd is %d" % (value, q, old_r))
    return old_s % q


def _sub(a, b, q):
    width = max(len(a), len(b))
    return _trim([(a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)
                  for i in range(width)], q)


def _mul(a, b, q):
    if not a or not b:
        return []
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % q
    return _trim(out, q)


def _divmod(a, b, q):
    """(quotient, remainder) of `a` by `b` over Z_q, lists low-first."""
    a = _trim(a, q)
    b = _trim(b, q)
    if not b:
        raise EncodingError("polynomial division by zero")
    lead_inverse = _mod_inverse(b[-1], q)
    quotient = [0] * max(len(a) - len(b) + 1, 0)
    while len(a) >= len(b) and a:
        shift = len(a) - len(b)
        factor = a[-1] * lead_inverse % q
        quotient[shift] = factor
        for i, value in enumerate(b):
            a[i + shift] = (a[i + shift] - factor * value) % q
        a = _trim(a, q)
    return _trim(quotient, q), a


def _extended_gcd(a, b, q):
    """(gcd, s, t) with s*a + t*b == gcd, gcd monic."""
    old_r, r = _trim(a, q), _trim(b, q)
    old_s, s = [1], []
    old_t, t = [], [1]
    while r:
        quotient, remainder = _divmod(old_r, r, q)
        old_r, r = r, remainder
        old_s, s = s, _sub(old_s, _mul(quotient, s, q), q)
        old_t, t = t, _sub(old_t, _mul(quotient, t, q), q)
    if not old_r:
        return [], old_s, old_t
    lead_inverse = _mod_inverse(old_r[-1], q)
    return (_trim([value * lead_inverse % q for value in old_r], q),
            _trim([value * lead_inverse % q for value in old_s], q),
            _trim([value * lead_inverse % q for value in old_t], q))


def is_unit(element: RingElement) -> bool:
    """True iff `element` has a multiplicative inverse in R_q.

    An element of R_q is a unit exactly when gcd(its coefficients, x^n+1) is a
    nonzero constant. Returns a bool for a well-formed element over a prime
    q; the answer is exact, not a heuristic. For a composite q it raises
    `EncodingError` (the primality gate) instead of answering.
    """
    _require_prime(element.params)
    gcd, _s, _t = _extended_gcd(list(element.coeffs), _modulus(element.params),
                                element.params.q)
    return gcd == [1]


def inverse(element: RingElement) -> RingElement:
    """The multiplicative inverse of `element`, or raise if it has none."""
    params = element.params
    _require_prime(params)
    gcd, s, _t = _extended_gcd(list(element.coeffs), _modulus(params),
                               params.q)
    if gcd != [1]:
        raise EncodingError(
            "element is not a unit: gcd with x^n+1 has degree %d"
            % (len(gcd) - 1)
        )
    _quotient, remainder = _divmod(s, _modulus(params), params.q)
    # A reduced inverse can have degree < n-1, so its coefficient list is
    # SHORTER than n. RingElement demands exactly n, and from_coeffs does not
    # pad, so zero-pad here rather than hand it a short vector.
    padded = list(remainder) + [0] * (params.n - len(remainder))
    return RingElement(tuple(padded), params)


__all__ = ["inverse", "is_unit"]
