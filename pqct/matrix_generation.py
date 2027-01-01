"""Seeded public HMC matrix generation for reproducible experiments.

This is a deterministic public-matrix generator, not a security parameter
instantiation. It uses SHAKE256 with domain-separated coordinates and maps
bytes to uniform coefficients in R_q via rejection sampling.
"""

from __future__ import annotations

from hashlib import shake_256
from typing import Sequence

from .hmc import HMCError, HMCKey
from .encoding import MAX_RING_ROWS
from .ring_commitment import RingElement, ToyParameters


def _sample_coefficients(seed: bytes, label: bytes, count: int, q: int) -> list[int]:
    if not seed or not label or count <= 0 or q <= 1:
        raise ValueError("invalid matrix sampler input")
    width = (q.bit_length() + 7) // 8
    limit = (1 << (8 * width)) - ((1 << (8 * width)) % q)
    stream = bytearray()
    counter = 0
    values: list[int] = []
    while len(values) < count:
        stream.extend(shake_256(seed + label + counter.to_bytes(8, "big")).digest(width * 64))
        counter += 1
        for offset in range(0, len(stream) - width + 1, width):
            candidate = int.from_bytes(stream[offset : offset + width], "big")
            if candidate < limit:
                values.append(candidate % q)
                if len(values) == count:
                    break
        stream = stream[(len(stream) // width) * width :]
    return values


def generate_hmc_key(
    seed: bytes,
    params: ToyParameters,
    randomness_width: int,
    message_width: int,
    ring_rows: int | None = None,
) -> HMCKey:
    """Generate a reproducible public HMC key for experiment vectors."""
    # Wrong-typed settings used to leave as AttributeError or TypeError,
    # and True was taken as a width of one.
    if not isinstance(seed, (bytes, bytearray)):
        raise HMCError("seed must be bytes")
    if not isinstance(params, ToyParameters):
        raise HMCError("params must be ToyParameters")
    for setting, number in (("randomness_width", randomness_width),
                            ("message_width", message_width),
                            ("ring_rows", ring_rows)):
        if setting == "ring_rows" and number is None:
            continue
        if not isinstance(number, int) or isinstance(number, bool):
            raise HMCError("%s must be an integer" % setting)
    if not seed or randomness_width <= 0 or message_width <= 0:
        raise HMCError("invalid seeded HMC dimensions")
    rows = ring_rows if ring_rows is not None else params.n
    if rows <= 0:
        raise HMCError("ring row count must be positive")
    # THE GENERATOR COULD EMIT A KEY ITS OWN DECODER REFUSES.
    #
    # `HMCKey.encode()` length-prefixes these three numbers as 4-byte uints, so
    # any value up to 2**32-1 encodes; `decode_header` bounds all three to
    # 1..MAX_RING_ROWS. `ring_rows` also DEFAULTS to `params.n`, and nothing
    # bounds `params.n`, so the default path could cross the ceiling without
    # the caller doing anything.
    #
    # MEASURED 2026-12-08 on DESKTOP-V52NF2O at blob 8a683033, driving the real
    # generator and the real decoder:
    #
    #   ToyParameters(n=64,  q=257, k=2)  default rows=64   encode=40994 B
    #                                     -> decode_header OK (rows=64)
    #   ToyParameters(n=128, q=257, k=2)  default rows=128  encode=163874 B
    #                                     -> HMCError "HMC header ring_rows
    #                                        outside the bounded encoding"
    #   ring_rows=65                      encode=813 B
    #                                     -> same refusal
    #   randomness_width=65               encode OK
    #                                     -> "... randomness_width outside ..."
    #
    # Both profiles are LEGAL `ToyParameters` (n=128 is a power of two and
    # 257 = 1 mod 256), so this was reachable with no malformed input at all:
    # the tree published a key it could not read back. That is the same shape
    # as every other defect in this repository -- an encoder whose output the
    # only reader rejects is a wire format two implementations cannot agree on,
    # and the agreement is the whole point of a wire format.
    #
    # Refused HERE rather than repaired in `decode_header`, because the decoder
    # is right: a 128-row matrix is outside the format's stated bounds and a
    # reader that accepted it would be ignoring its own header contract. The
    # generator is what must not build it. Nothing legal is lost: every shape
    # at or under the ceiling round-trips, which the pin asserts.
    for label, value in (("ring_rows", rows),
                         ("randomness_width", randomness_width),
                         ("message_width", message_width)):
        if value > MAX_RING_ROWS:
            raise HMCError(
                "%s=%d exceeds the wire ceiling %d: HMCKey.encode() would "
                "emit a header decode_header() refuses, so the key could be "
                "written but never read back"
                % (label, value, MAX_RING_ROWS))
    # The matrix label frames n in 4 bytes; a larger degree used to leave
    # as a bare OverflowError from int.to_bytes.
    if params.n.bit_length() > 32:
        raise HMCError("ring degree n must fit in 32 bits")
    def matrix(width: int, matrix_label: bytes) -> tuple[tuple[RingElement, ...], ...]:
        domain = (
            b"PQCT-HMC-MATRIX-V1|" + matrix_label
            + params.n.to_bytes(4, "big")
            + params.q.to_bytes((params.q.bit_length() + 7) // 8, "big")
            + rows.to_bytes(4, "big")
            + width.to_bytes(4, "big")
        )
        values = _sample_coefficients(seed, domain, rows * width * params.n, params.q)
        cursor = 0
        result = []
        for row in range(rows):
            row_values = []
            for column in range(width):
                coeffs = values[cursor : cursor + params.n]
                cursor += params.n
                row_values.append(RingElement.from_coeffs(coeffs, params))
            result.append(tuple(row_values))
        return tuple(result)

    return HMCKey(
        G_r=matrix(randomness_width, b"R"),
        G_m=matrix(message_width, b"M"),
        params=params,
    )
