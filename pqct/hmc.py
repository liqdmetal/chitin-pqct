"""Reference HMC commitment from Gao et al. Section 2.2.

The construction is implemented over the lab's toy negacyclic ring so its
shape and algebra can be tested independently of the proof transcript. It is
not parameterized for security and must not be used for money, keys, or
consensus.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import islice
from sys import maxsize
from typing import Iterable, Sequence

from .ring_commitment import EncodingError, RingElement, ToyParameters
from .encoding import (MAX_MODULUS_BITS, MAX_RING_DEGREE,
                        MAX_RING_ROWS, ring_parameters, uint)


class HMCError(ValueError):
    """Raised when an HMC key, message, or opening is malformed."""


def _matrix_shape(matrix: Sequence[Sequence[RingElement]]) -> tuple[int, int]:
    rows = tuple(tuple(row) for row in matrix)
    if not rows or not rows[0]:
        raise HMCError("matrix must be nonempty")
    width = len(rows[0])
    if any(len(row) != width for row in rows):
        raise HMCError("matrix rows must have equal width")
    return len(rows), width


def _check_matrix(
    matrix: Sequence[Sequence[RingElement]],
    params: ToyParameters,
) -> tuple[tuple[RingElement, ...], ...]:
    # Read the matrix once, and name a matrix that is not rows of ring
    # elements: it used to leave as a TypeError or an AttributeError.
    try:
        matrix = tuple(tuple(row) for row in matrix)
    except TypeError:
        raise HMCError("matrix must be a sequence of rows") from None
    rows = tuple(tuple(row) for row in matrix)
    _matrix_shape(rows)
    if any(not isinstance(element, RingElement) for row in rows for element in row):
        raise HMCError("matrix entries must be ring elements")
    if any(element.params != params for row in rows for element in row):
        raise HMCError("matrix parameter mismatch")
    return rows


def _mat_vec(
    matrix: Sequence[Sequence[RingElement]],
    vector: Sequence[RingElement],
) -> tuple[RingElement, ...]:
    if any(len(row) != len(vector) for row in matrix):
        raise HMCError("matrix/vector dimensions differ")
    params = vector[0].params if vector else None
    result: list[RingElement] = []
    for row in matrix:
        acc = RingElement.zero(params)  # type: ignore[arg-type]
        for coefficient, value in zip(row, vector):
            acc = acc.add(coefficient.mul(value))
        result.append(acc)
    return tuple(result)


def _add_vectors(
    left: Sequence[RingElement], right: Sequence[RingElement]
) -> tuple[RingElement, ...]:
    if len(left) != len(right):
        raise HMCError("vector dimensions differ")
    return tuple(a.add(b) for a, b in zip(left, right))


def centered_coefficients(element: RingElement) -> tuple[int, ...]:
    """Return coefficients in the paper's centered representative range."""
    q = element.params.q
    half = q // 2
    return tuple(value if value <= half else value - q for value in element.coeffs)


def infinity_norm(elements: Iterable[RingElement]) -> int:
    values = [abs(coefficient) for element in elements for coefficient in centered_coefficients(element)]
    return max(values, default=0)


@dataclass(frozen=True)
class HMCKey:
    """HMC public key ck = (G_r, G_m) with G_r in R_q^(n x m)."""

    G_r: tuple[tuple[RingElement, ...], ...]
    G_m: tuple[tuple[RingElement, ...], ...]
    params: ToyParameters

    def __post_init__(self) -> None:
        gr = _check_matrix(self.G_r, self.params)
        gm = _check_matrix(self.G_m, self.params)
        if len(gr) != len(gm):
            raise HMCError("G_r and G_m must have equal row count")
        object.__setattr__(self, "G_r", gr)
        object.__setattr__(self, "G_m", gm)

    @property
    def ring_rows(self) -> int:
        return len(self.G_r)

    @property
    def randomness_width(self) -> int:
        return len(self.G_r[0])

    @property
    def message_width(self) -> int:
        return len(self.G_m[0])

    def commit(
        self,
        message: Sequence[RingElement],
        randomness: Sequence[RingElement],
    ) -> tuple[RingElement, ...]:
        if not isinstance(message, (tuple, list)) or not isinstance(randomness, (tuple, list)):
            raise HMCError("message and randomness must be sequences of ring elements")
        if len(message) != self.message_width:
            raise HMCError("message width mismatch")
        if len(randomness) != self.randomness_width:
            raise HMCError("randomness width mismatch")
        if any(not isinstance(value, RingElement) for value in (*message, *randomness)):
            raise HMCError("message and randomness must be sequences of ring elements")
        if any(value.params != self.params for value in (*message, *randomness)):
            raise HMCError("opening parameter mismatch")
        return _add_vectors(_mat_vec(self.G_r, randomness), _mat_vec(self.G_m, message))

    def encode(self) -> bytes:
        # decode_header refuses every dimension above MAX_RING_ROWS, so bytes
        # written past it could never be read back.
        for name in ("ring_rows", "randomness_width", "message_width"):
            value = getattr(self, name)
            if not 1 <= value <= MAX_RING_ROWS:
                raise HMCError(
                    f"{name}={value} exceeds the wire ceiling of {MAX_RING_ROWS}")
        width = (self.params.q.bit_length() + 7) // 8
        header = (
            b"PQCT-HMC-V2"
            + ring_parameters(self.params.n, self.params.q, self.params.k)
            + uint(self.ring_rows, 4)
            + uint(self.randomness_width, 4)
            + uint(self.message_width, 4)
        )
        return header + b"".join(
            element.coeffs[index].to_bytes(width, "big")
            for matrix in (self.G_r, self.G_m)
            for row in matrix
            for element in row
            for index in range(self.params.n)
        )


HMC_HEADER_MAGIC = b"PQCT-HMC-V2"

#: The six numbers encode() publishes, in order, after the magic. Two of them --
#: ``k`` and ``ring_rows`` -- describe the same object and are not derived from
#: each other; see decode_header.
HMC_HEADER_FIELDS = ("n", "q", "k", "ring_rows", "randomness_width",
                     "message_width")


def decode_header(data):
    """Read back the header encode() writes, and REPORT a self-contradiction.

    ``encode`` publishes six numbers. Two describe the same object and nothing
    in the shipped constructors makes them agree: a generator with
    ``ring_rows=None`` defaults the row count to ``params.n``, so the production
    key states ``k=2`` beside ``ring_rows=8``. This decoder does not silently
    prefer one -- it returns both and sets ``consistent`` from their equality,
    so a peer reading these bytes sees the disagreement instead of building the
    wrong shape from whichever field it happened to trust.

    Refuses rather than guesses, in the ways the rest of the codec does: a wrong
    magic, a truncated header, a body whose length does not match the dimensions
    the header states, trailing bytes, or a noncanonical modulus.

    Reads the header and checks the body LENGTH only. It does not rebuild the
    matrices and makes no claim that a consistent header describes a sound key.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise HMCError("decode_header expects bytes")
    data = bytes(data)
    if not data.startswith(HMC_HEADER_MAGIC):
        raise HMCError("not an HMC header: bad magic")
    pos = len(HMC_HEADER_MAGIC)

    def take(count):
        nonlocal pos
        end = pos + count
        if count < 0 or end > len(data):
            raise HMCError("truncated HMC header")
        chunk = data[pos:end]
        pos = end
        return chunk

    def read_uint(width):
        return int.from_bytes(take(width), "big")

    n = read_uint(4)
    length = read_uint(1)
    if length == 0:
        raise HMCError("HMC header states a zero-length modulus")
    if length > MAX_MODULUS_BITS // 8:
        raise HMCError("HMC header modulus exceeds the bounded encoding")
    raw_modulus = take(length)
    if raw_modulus[0] == 0:
        raise HMCError("noncanonical HMC modulus: leading zero")
    q = int.from_bytes(raw_modulus, "big")
    k = read_uint(4)
    ring_rows = read_uint(4)
    randomness_width = read_uint(4)
    message_width = read_uint(4)

    if not 1 <= n <= MAX_RING_DEGREE:
        raise HMCError("HMC header ring degree outside the bounded encoding")
    if not 1 <= k <= MAX_RING_ROWS:
        raise HMCError("HMC header k outside the bounded encoding")
    for name, value in (("ring_rows", ring_rows),
                        ("randomness_width", randomness_width),
                        ("message_width", message_width)):
        if not 1 <= value <= MAX_RING_ROWS:
            raise HMCError("HMC header %s outside the bounded encoding" % name)

    # The writer of this field refuses a degree that is not a power of two
    # and a modulus that is not 1 mod 2n. No encoder can write such bytes,
    # so the reader does not describe them either.
    try:
        ring_parameters(n, q, k)
    except ValueError as error:
        raise HMCError(
            "HMC header ring parameters are not ones encode() can write: %s"
            % error) from error

    coeff_width = (q.bit_length() + 7) // 8
    elements = ring_rows * randomness_width + ring_rows * message_width
    body = elements * n * coeff_width
    expected = pos + body
    if len(data) < expected:
        raise HMCError("truncated HMC body: %d bytes where the header's "
                       "dimensions need %d" % (len(data), expected))
    if len(data) > expected:
        raise HMCError("trailing data: %d unconsumed bytes after the body"
                       % (len(data) - expected))

    return {
        "n": n,
        "q": q,
        "k": k,
        "ring_rows": ring_rows,
        "randomness_width": randomness_width,
        "message_width": message_width,
        "body_bytes": body,
        "consistent": k == ring_rows,
        "ambiguity": None if k == ring_rows else (
            "header states k=%d but describes a %d-row matrix: k is the "
            "ring-parameter quantity, ring_rows is the shape, and nothing in "
            "the shipped constructors makes them equal"
            % (k, ring_rows)),
    }


def verify_opening(
    key: HMCKey,
    commitment: Sequence[RingElement],
    message: Sequence[RingElement],
    randomness: Sequence[RingElement],
) -> bool:
    """Verify C = G_r r + G_m m."""
    try:
        # An ordered sequence, not a set or an iterator: a set of the right
        # rows was accepted in whatever order it iterated.
        if not isinstance(commitment, (tuple, list)):
            return False
        if len(commitment) != key.ring_rows:
            return False
        if any(element.params != key.params for element in commitment):
            return False
        return key.commit(message, randomness) == tuple(commitment)
    except (HMCError, EncodingError, TypeError, ValueError, AttributeError, KeyError):
        return False


def verify_relaxed_opening(
    key: HMCKey,
    commitment: Sequence[RingElement],
    relaxation: RingElement,
    message: Sequence[RingElement],
    randomness: Sequence[RingElement],
) -> bool:
    """Verify y*C = Com(m; r), the paper's relaxed opening boundary."""
    try:
        if not isinstance(commitment, (tuple, list)):
            return False
        if relaxation.params != key.params or len(commitment) != key.ring_rows:
            return False
        # y = 0 turns the equation into 0 = Com(m; r), which the zero opening
        # satisfies for EVERY commitment. The callers that consume a relaxed
        # opening already refuse it by name; this is the same rule at the gate.
        if relaxation == RingElement.zero(key.params):
            return False
        scaled = tuple(relaxation.mul(element) for element in commitment)
        return key.commit(message, randomness) == scaled
    except (HMCError, EncodingError, TypeError, ValueError, AttributeError, KeyError):
        return False


def bounded_ring_element(values: Iterable[int], params: ToyParameters) -> RingElement:
    """Create a ring element from a small centered coefficient vector."""
    # Integers only, and no more of the input than n + 1 items is read.
    if not isinstance(params, ToyParameters):
        raise HMCError("params must be ToyParameters")
    if isinstance(values, (str, bytes, bytearray, memoryview)):
        raise HMCError("coefficients must be integers")
    try:
        source = iter(values)
    except TypeError:
        raise HMCError("coefficients must be an iterable of integers") from None
    values = tuple(islice(source, min(params.n + 1, maxsize)))
    if any(not isinstance(value, int) or isinstance(value, bool) for value in values):
        raise HMCError("coefficients must be integers")
    values = tuple(int(value) for value in values)
    if len(values) != params.n:
        raise HMCError("coefficient width mismatch")
    return RingElement.from_coeffs(values, params)
