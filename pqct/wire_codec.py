"""Canonical wire encoding for PQ-CT transactions (Chitin).

A network needs a BYTE FORMAT before it needs a node. This module is that
format, and it is written to be hostile to malleability: every decode
re-derives structure from an explicit header and REJECTS anything it did not
itself produce. Round-trip equality is not sufficient -- a codec that accepts
two distinct byte strings for one transaction hands an attacker a way to
mutate a txid without changing the proof.

Design rules
------------
1. CANONICAL: coefficients are stored reduced into [0, q) with a fixed width
   derived from q. A coefficient byte-group whose value is >= q is REJECTED
   rather than silently reduced -- otherwise c and c+q encode "the same"
   element and the txid becomes malleable.
2. EXPLICIT: every variable-length run is length-prefixed. No trailing-data
   tolerance: leftover bytes are an error.
3. SELF-DESCRIBING PARAMS: n and q ride in the header at full width. The
   bounded, minimal integer encoding is shared with the V2 ring and HMC
   transcripts, including moduli wider than 32 bits.
4. NOT FRAMED BY THIS MODULE: `MAGIC` below is a RESERVED TAG, not a header
   this module writes. No encoder here emits it, and no decoder here looks for
   it; the versioned, domain-separated frame around a transaction belongs to
   `pqct.public_transaction` (`CHITIN-PUBLIC-TX-EXPERIMENTAL-V2`). Keeping the
   constant here is what makes the transaction layer's tag findable from the
   format module, and it is deliberately NOT re-exported at the package root --
   a caller who framed bytes with the name this module defines would produce
   something the transaction decoder refuses.

What this module deliberately does NOT do: claim the encoded proof is sound.
It is a faithful byte representation of a research construction.
"""

from __future__ import annotations

from dataclasses import dataclass

from .hmc import HMCError
from .ring_commitment import RingElement, ToyParameters
from .encoding import bigint, ring_parameters, uint, MAX_MODULUS_BITS

# A RESERVED TAG, NOT A HEADER: measured 2026-12-22 at ed3c6955, no function in
# this module binds `MAGIC` at all (zero Name nodes inside every FunctionDef),
# so no byte any encoder here returns starts with it. The on-wire frame is
# `pqct.public_transaction.MAGIC` == b"CHITIN-PUBLIC-TX-EXPERIMENTAL-V2", and
# the two are different constants: 25 bytes vs 32, sharing a 7-character
# prefix. A caller who imported the package-level name and framed a payload
# with it got `CodecError: unsupported transaction format` from the real
# decoder, which is the correct refusal for the wrong reason.
MAGIC = b"CHITIN-TX-EXPERIMENTAL-V1"


class CodecError(ValueError):
    """Raised when bytes are not a canonical encoding."""


def _coeff_width(q: int) -> int:
    return (q.bit_length() + 7) // 8


def _put_uint(value: int, width: int) -> bytes:
    try:
        return uint(value, width)
    except ValueError as error:
        raise CodecError(str(error)) from error


def _put_bigint(value: int) -> bytes:
    """Length-prefixed big-endian integer (no 4-byte q limit)."""
    try:
        return bigint(value)
    except ValueError as error:
        raise CodecError(str(error)) from error


class _Reader:
    """Strict cursor: every read is bounds-checked, no silent truncation."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, count: int) -> bytes:
        if count < 0:
            raise CodecError("negative read length")
        end = self.pos + count
        if end > len(self.data):
            raise CodecError("truncated encoding")
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def uint(self, width: int) -> int:
        """A fixed-width big-endian unsigned integer, or CodecError.

        THE READER HALF OF A RULE THE WRITER ALREADY KEPT, AND IT KEPT NONE OF
        IT. `pqct.encoding.uint` refuses a width that is not a positive `int`,
        with a named reason, because "a field of width 0 encodes to no bytes and
        is indistinguishable from an absent field". This method accepted the
        same arguments and did not check one of them.

        MEASURED 2026-12-06 on DESKTOP-V52NF2O, driving both halves with the
        same widths over a 6-byte buffer:

            width   encoding.uint (writer)   _Reader.uint (reader)
            0       ValueError, named       0, and pos UNCHANGED (no bytes read)
            -1      ValueError, named       CodecError "negative read length"
            True    ValueError, named       0 read from 1 byte (bool is an int)
            1.0     ValueError, named       *** TypeError from a slice index
            '1'     ValueError, named       *** TypeError from '<'

        So two widths the writer calls REFUSED-NOT-A-FIELD were accepted by the
        reader: width 0 consumed nothing and returned zero, which is exactly the
        absent-as-zero shape the writer's guard exists to prevent, one function
        over. And two foreign types escaped as raw `TypeError` out of a codec
        whose every other refusal is `CodecError`.

        WHY THE TYPE HALF MATTERS HERE AND IS NOT PEDANTRY: this repository
        already records the same defect one module over.
        `encoding.ring_parameters` let a non-int parameter escape as a
        `TypeError` because the chained comparison raised first, and the fix was
        to type-check BEFORE comparing, so a caller catching `ValueError` (and,
        in `wire_codec`, re-raising `CodecError`) sees a codec refusal instead
        of an unhandled traceback. The reader is the other end of that same
        boundary and had none of it.

        REACHABILITY IS NOT CLAIMED. Every shipped call site passes a literal
        1/2/4/8 or `_coeff_width(params.q)`, and `_coeff_width` is at least 1 for
        every legal `ToyParameters` (the smallest legal q for n=8 is 17, so
        width 1; q > 2 is enforced in `__post_init__`). So no current caller can
        reach these arguments. What the absence guarantees is that a future
        caller which computes a width -- the natural way, from
        `value.bit_length()` or from a decoded length -- gets a silent zero
        instead of a refusal.
        """
        if type(width) is not int or width < 1:
            raise CodecError(
                f"uint width must be a positive integer, got {width!r}; a field "
                f"of width 0 reads no bytes and returns 0, which is "
                f"indistinguishable from a field that was never written")
        return int.from_bytes(self.take(width), "big")

    def bigint(self) -> int:
        length = self.uint(1)
        if length == 0:
            return 0
        if length > MAX_MODULUS_BITS // 8:
            raise CodecError("bigint exceeds bounded encoding")
        raw = self.take(length)
        if raw[0] == 0:
            raise CodecError("noncanonical bigint leading zero")
        return int.from_bytes(raw, "big")

    def finish(self) -> None:
        if self.pos != len(self.data):
            raise CodecError(
                f"trailing data: {len(self.data) - self.pos} unconsumed bytes"
            )


def encode_params(params: ToyParameters) -> bytes:
    try:
        return ring_parameters(params.n, params.q, params.k)
    except ValueError as error:
        raise CodecError(str(error)) from error


def decode_params(reader: _Reader) -> ToyParameters:
    n = reader.uint(4)
    q = reader.bigint()
    k = reader.uint(4)
    if n <= 0 or q <= 1 or k <= 0:
        raise CodecError("invalid ring parameters")
    try:
        ring_parameters(n, q, k)
        return ToyParameters(n=n, q=q, k=k)
    except ValueError as error:
        raise CodecError(str(error)) from error


def encode_element(element: RingElement) -> bytes:
    """Coefficients only; params ride once in the transaction header."""
    width = _coeff_width(element.params.q)
    q = element.params.q
    out = bytearray()
    for coefficient in element.coeffs:
        value = int(coefficient)
        if not 0 <= value < q:
            raise CodecError(
                f"non-canonical coefficient {value} outside [0,{q}) -- refusing "
                "to encode a malleable representation"
            )
        out += _put_uint(value, width)
    return bytes(out)


def decode_element(reader: _Reader, params: ToyParameters) -> RingElement:
    width = _coeff_width(params.q)
    coeffs = []
    for _ in range(params.n):
        value = reader.uint(width)
        if value >= params.q:
            raise CodecError(
                f"non-canonical coefficient {value} >= q={params.q}; "
                "c and c+q must not both decode"
            )
        coeffs.append(value)
    return RingElement(coeffs=tuple(coeffs), params=params)


def encode_vector(elements) -> bytes:
    items = tuple(elements)
    out = _put_uint(len(items), 4)
    for element in items:
        out += encode_element(element)
    return out


def decode_vector(reader: _Reader, params: ToyParameters) -> tuple[RingElement, ...]:
    count = reader.uint(4)
    if count > 1_000_000:
        raise CodecError("implausible vector length")
    return tuple(decode_element(reader, params) for _ in range(count))


def encode_matrix(rows) -> bytes:
    items = tuple(tuple(row) for row in rows)
    out = _put_uint(len(items), 4)
    for row in items:
        out += encode_vector(row)
    return out


def decode_matrix(reader: _Reader, params: ToyParameters):
    count = reader.uint(4)
    if count > 1_000_000:
        raise CodecError("implausible matrix row count")
    return tuple(decode_vector(reader, params) for _ in range(count))


__all__ = [
    "MAGIC",
    "CodecError",
    "decode_element",
    "decode_matrix",
    "decode_params",
    "decode_vector",
    "encode_element",
    "encode_matrix",
    "encode_params",
    "encode_vector",
]
