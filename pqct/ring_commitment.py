"""Small, auditable ring/module commitment model.

This is a correctness scaffold only. The parameters are deliberately toy-sized
and provide no security claim. Do not use for money, keys, or consensus.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from itertools import islice
from sys import maxsize
from typing import Iterable, Sequence


class EncodingError(ValueError):
    """Raised when a ring object is malformed or non-canonical."""


@dataclass(frozen=True)
class ToyParameters:
    """Toy ring parameters for reference tests."""

    n: int = 8
    q: int = 12289
    k: int = 2

    def __post_init__(self) -> None:
        # n, q and k must be integers. A float q used to be accepted, since
        # `q % (2 * n) == 1` holds for 12289.0 too, and the result compares
        # EQUAL to the int-q parameters, so every `element.params != params`
        # check let one key mix the two. `from_coeffs` then reduced with a
        # float modulus, which rounds above 2**53: the key's commit stopped
        # being linear and only the balance transcript's eq.(11) comparison
        # noticed. Bool is refused as well: True is not a ring degree.
        for name in ("n", "q", "k"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(
                    f"{name} must be an integer, got {type(value).__name__} {value!r}"
                )
        if self.n <= 0 or self.n & (self.n - 1):
            raise ValueError("n must be a positive power of two")
        if self.q <= 2 or self.q % (2 * self.n) != 1:
            raise ValueError("q must satisfy q = 1 mod 2n")
        if self.k <= 0:
            raise ValueError("k must be positive")


def _carries_ring_parameters(params) -> bool:
    """True for an object that states n, q and k.

    Checked by what it carries and not by class, because a second copy of this
    module must take the parameters of the first. The class ToyParameters
    itself also carries the three defaults, and is not a ring.
    """
    return not isinstance(params, type) and (
        hasattr(params, "n") and hasattr(params, "q") and hasattr(params, "k"))


@dataclass(frozen=True)
class RingElement:
    """Polynomial in Z_q[x]/(x^n+1), in canonical coefficient form."""

    coeffs: tuple[int, ...]
    params: ToyParameters

    def __post_init__(self) -> None:
        # None used to leave as an AttributeError.
        if not _carries_ring_parameters(self.params):
            raise EncodingError("params must be ring parameters")
        # The coefficients must be a TUPLE of integers. The checks below only
        # take len() and compare, so other containers got through: a dict
        # iterated its KEYS for the range check and for the arithmetic, while
        # encode() indexed its VALUES. RingElement({0: 5, 1.0: 7}, ring) then
        # encoded as (5, 7) but multiplied by the float 1.0, which rounds
        # above 2**53, so a key holding it was not linear and only the balance
        # transcript's eq.(11) comparison noticed. A list could also be edited
        # after this check ran. `from_coeffs` builds a tuple of ints already.
        if not isinstance(self.coeffs, tuple):
            raise EncodingError(
                f"coefficients must be a tuple, got {type(self.coeffs).__name__}"
            )
        if any(not isinstance(c, int) or isinstance(c, bool) for c in self.coeffs):
            raise EncodingError("coefficients must be integers")
        if len(self.coeffs) != self.params.n:
            raise EncodingError("wrong coefficient count")
        if any(c < 0 or c >= self.params.q for c in self.coeffs):
            raise EncodingError("coefficients are not canonical")

    @classmethod
    def zero(cls, params: ToyParameters) -> "RingElement":
        if not _carries_ring_parameters(params):
            raise EncodingError("params must be ring parameters")
        return cls((0,) * params.n, params)

    @classmethod
    def from_coeffs(
        cls, coeffs: Iterable[int], params: ToyParameters
    ) -> "RingElement":
        # Only integers enter the ring. int() truncated a float, parsed a
        # digit string and read bytes as numbers, so 1.9 became 1 with no
        # refusal. The input is also read no further than n + 1 items: the
        # whole of it used to be built before its length was compared.
        if not _carries_ring_parameters(params):
            raise EncodingError("params must be ring parameters")
        if isinstance(coeffs, (str, bytes, bytearray, memoryview)):
            raise EncodingError("coefficients must be integers")
        try:
            source = iter(coeffs)
        except TypeError:
            raise EncodingError("coefficients must be an iterable of integers") from None
        # islice takes no stop above maxsize; a ring may have such a degree.
        coeffs = tuple(islice(source, min(params.n + 1, maxsize)))
        if any(not isinstance(c, int) or isinstance(c, bool) for c in coeffs):
            raise EncodingError("coefficients must be integers")
        values = tuple(int(c) % params.q for c in coeffs)
        return cls(values, params)

    def add(self, other: "RingElement") -> "RingElement":
        self._same_params(other)
        return RingElement.from_coeffs(
            (a + b for a, b in zip(self.coeffs, other.coeffs)), self.params
        )

    def sub(self, other: "RingElement") -> "RingElement":
        self._same_params(other)
        return RingElement.from_coeffs(
            (a - b for a, b in zip(self.coeffs, other.coeffs)), self.params
        )

    def scalar_mul(self, scalar: int) -> "RingElement":
        # '2' * 3 is the string '222', and int() then read it as a number.
        if not isinstance(scalar, int) or isinstance(scalar, bool):
            raise EncodingError("scalar must be an integer")
        return RingElement.from_coeffs(
            (scalar * a for a in self.coeffs), self.params
        )

    def mul(self, other: "RingElement") -> "RingElement":
        """Negacyclic polynomial multiplication modulo x^n+1."""
        self._same_params(other)
        out = [0] * self.params.n
        for i, a in enumerate(self.coeffs):
            for j, b in enumerate(other.coeffs):
                index = i + j
                if index >= self.params.n:
                    out[index - self.params.n] -= a * b
                else:
                    out[index] += a * b
        return RingElement.from_coeffs(out, self.params)

    def encode(self) -> bytes:
        width = (self.params.q.bit_length() + 7) // 8
        from .encoding import ring_parameters
        header = b"PQCT-RING-V2" + ring_parameters(
            self.params.n, self.params.q, self.params.k
        )
        return header + b"".join(c.to_bytes(width, "big") for c in self.coeffs)

    def _same_params(self, other: "RingElement") -> None:
        if self.params != other.params:
            raise ValueError("parameter mismatch")


@dataclass(frozen=True)
class Vector:
    """Fixed-length vector of ring elements."""

    elements: tuple[RingElement, ...]
    params: ToyParameters

    def __post_init__(self) -> None:
        # A tuple of ring elements, as declared. A list compared unequal to
        # the same content held in a tuple and could grow after this check.
        if not _carries_ring_parameters(self.params):
            raise EncodingError("params must be ring parameters")
        if not isinstance(self.elements, tuple):
            raise EncodingError(
                f"vector elements must be a tuple, got {type(self.elements).__name__}"
            )
        if len(self.elements) != self.params.k:
            raise EncodingError("wrong vector length")
        if any(not isinstance(element, RingElement) for element in self.elements):
            raise EncodingError("vector elements must be ring elements")
        if any(element.params != self.params for element in self.elements):
            raise EncodingError("vector parameter mismatch")

    @classmethod
    def from_rows(
        cls, rows: Sequence[Iterable[int]], params: ToyParameters
    ) -> "Vector":
        if not _carries_ring_parameters(params):
            raise EncodingError("params must be ring parameters")
        if not hasattr(rows, "__len__"):
            raise EncodingError("rows must be a sequence of coefficient rows")
        if len(rows) != params.k:
            raise EncodingError("wrong vector length")
        return cls(
            tuple(RingElement.from_coeffs(row, params) for row in rows), params
        )

    @classmethod
    def zero(cls, params: ToyParameters) -> "Vector":
        return cls((RingElement.zero(params),) * params.k, params)

    def add(self, other: "Vector") -> "Vector":
        self._same_params(other)
        return Vector(tuple(a.add(b) for a, b in zip(self.elements, other.elements)), self.params)

    def encode(self) -> bytes:
        return b"".join(element.encode() for element in self.elements)

    def _same_params(self, other: "Vector") -> None:
        if self.params != other.params:
            raise ValueError("parameter mismatch")


@dataclass(frozen=True)
class Matrix:
    """Fixed k-by-k matrix over the toy ring."""

    rows: tuple[tuple[RingElement, ...], ...]
    params: ToyParameters

    def __post_init__(self) -> None:
        if not _carries_ring_parameters(self.params):
            raise EncodingError("params must be ring parameters")
        if not isinstance(self.rows, tuple) or any(
            not isinstance(row, tuple) for row in self.rows
        ):
            raise EncodingError("matrix rows must be a tuple of tuples")
        if len(self.rows) != self.params.k or any(
            len(row) != self.params.k for row in self.rows
        ):
            raise EncodingError("wrong matrix dimensions")
        if any(not isinstance(element, RingElement) for row in self.rows for element in row):
            raise EncodingError("matrix entries must be ring elements")
        if any(element.params != self.params for row in self.rows for element in row):
            raise EncodingError("matrix parameter mismatch")

    def mul_vector(self, vector: Vector) -> Vector:
        if vector.params != self.params:
            raise ValueError("parameter mismatch")
        result = []
        for row in self.rows:
            acc = RingElement.zero(self.params)
            for coefficient, value in zip(row, vector.elements):
                acc = acc.add(coefficient.mul(value))
            result.append(acc)
        return Vector(tuple(result), self.params)

    def encode(self) -> bytes:
        return b"".join(element.encode() for row in self.rows for element in row)


@dataclass(frozen=True)
class Opening:
    """Opening for C = A*r + g*m."""

    randomness: Vector
    message: RingElement


def commit(
    matrix: Matrix,
    randomness: Vector,
    message: RingElement,
    generator: Vector,
) -> Vector:
    """Compute the toy additive commitment C = A*r + g*m."""
    if not (
        isinstance(matrix, Matrix)
        and isinstance(randomness, Vector)
        and isinstance(message, RingElement)
        and isinstance(generator, Vector)
    ):
        raise EncodingError("commit expects a matrix, a vector, a ring element and a vector")
    if randomness.params != matrix.params or message.params != matrix.params:
        raise ValueError("parameter mismatch")
    if generator.params != matrix.params:
        raise ValueError("parameter mismatch")
    return matrix.mul_vector(randomness).add(
        Vector(tuple(g.scalar_mul(1).mul(message) for g in generator.elements), matrix.params)
    )


def open_commitment(
    matrix: Matrix, randomness: Vector, message: RingElement, generator: Vector
) -> tuple[Vector, Opening]:
    """Return a commitment and its opening for reference tests."""
    return commit(matrix, randomness, message, generator), Opening(randomness, message)


def verify_opening(
    commitment: Vector,
    opening: Opening,
    matrix: Matrix,
    generator: Vector,
) -> bool:
    """Verify an opening using exact canonical objects."""
    try:
        expected = commit(matrix, opening.randomness, opening.message, generator)
    except (EncodingError, ValueError):
        return False
    except (TypeError, AttributeError):
        # A wrong-typed opening, matrix or generator is not an opening.
        return False
    return expected == commitment


def hash_transcript(domain: bytes, *parts: bytes) -> bytes:
    """Hash a length-delimited, domain-separated transcript."""
    if not domain or len(domain) > 255:
        raise ValueError("domain must contain 1..255 bytes")
    digest = sha256()
    digest.update(b"PQCT-TRANSCRIPT-V1")
    digest.update(bytes((len(domain),)))
    digest.update(domain)
    for part in parts:
        if len(part) > 2**32 - 1:
            raise ValueError("transcript part too large")
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()
