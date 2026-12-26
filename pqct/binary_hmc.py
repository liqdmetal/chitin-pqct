"""Research-only Protocol-1-shaped binary transcript scaffold.

This module intentionally does *not* claim to implement Gao et al.'s complete
proof. It preserves the algebraic E/F/G transcript shape while enforcing the
public bit-commitment relation at the API boundary. Exact D1/D2/SB sampling,
rejection sampling, ring-valued Fiat-Shamir, and the security reduction remain
separate unfinished work. Each bit commitment has its own G equation (see
`verify_binary`).
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Sequence

from .hmc import HMCError, HMCKey, infinity_norm
from .ring_commitment import EncodingError, RingElement


class BinaryTranscriptError(ValueError):
    """Raised for malformed or unsatisfiable binary-proof inputs."""


def _scalar_ring(params, value: int) -> RingElement:
    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)


def _frame(*parts: bytes) -> bytes:
    result = bytearray(b"PQCT-BINARY-HMC-V1")
    for part in parts:
        result.extend(len(part).to_bytes(4, "big"))
        result.extend(part)
    return bytes(result)


def _encode_vector(values: Sequence[RingElement]) -> bytes:
    return _frame(*(value.encode() for value in values))


def _encode_commitments(values: Sequence[Sequence[RingElement]]) -> bytes:
    return _frame(*(_encode_vector(row) for row in values))


def _add(left: Sequence[RingElement], right: Sequence[RingElement]) -> tuple[RingElement, ...]:
    if len(left) != len(right):
        raise BinaryTranscriptError("vector dimensions differ")
    return tuple(a.add(b) for a, b in zip(left, right))


def _scale(scalar: int, values: Sequence[RingElement]) -> tuple[RingElement, ...]:
    return tuple(value.scalar_mul(scalar) for value in values)


def _flatten(vectors: Sequence[Sequence[RingElement]]) -> tuple[RingElement, ...]:
    return tuple(element for vector in vectors for element in vector)


def _check_vector(values: Sequence[RingElement], key: HMCKey, width: int) -> tuple[RingElement, ...]:
    result = tuple(values)
    if len(result) != width:
        raise BinaryTranscriptError("vector width mismatch")
    if any(value.params != key.params for value in result):
        raise BinaryTranscriptError("ring parameter mismatch")
    return result


def _check_opening(values: Sequence[RingElement], key: HMCKey) -> tuple[RingElement, ...]:
    result = tuple(values)
    if len(result) != key.randomness_width:
        raise BinaryTranscriptError("opening width mismatch")
    if any(value.params != key.params for value in result):
        raise BinaryTranscriptError("opening parameter mismatch")
    return result


@dataclass(frozen=True)
class BinaryProofParameters:
    """Toy norm bounds; not paper security parameters."""

    response_bound: int
    opening_bound: int

    def __post_init__(self) -> None:
        if self.response_bound < 0 or self.opening_bound < 0:
            raise ValueError("bounds must be nonnegative")


@dataclass(frozen=True)
class BinaryProof:
    commitment_e: tuple[RingElement, ...]
    commitment_f: tuple[RingElement, ...]
    commitment_g: tuple[tuple[RingElement, ...], ...]  # G_i, one per bit vector
    responses_g: tuple[tuple[RingElement, ...], ...]
    response_zg: tuple[RingElement, ...]
    response_zb: tuple[tuple[RingElement, ...], ...]  # z_b,i, one per bit vector


def derive_binary_challenge(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    commitment_e: Sequence[RingElement],
    commitment_f: Sequence[RingElement],
    commitment_g: Sequence[Sequence[RingElement]],
) -> int:
    """Derive the bounded scalar challenge used only by this toy harness.

    `commitment_g` is the tuple of per-vector G_i, hashed as rows.
    """
    if not statement:
        raise BinaryTranscriptError("statement cannot be empty")
    transcript = _frame(
        b"challenge", statement, base_key.encode(), key_e.encode(), key_f.encode(), key_g.encode(),
        _encode_commitments(bit_commitments),
        _encode_vector(commitment_e), _encode_vector(commitment_f), _encode_commitments(commitment_g),
    )
    return 1 + (int.from_bytes(sha256(transcript).digest(), "big") % min(31, base_key.params.q - 1))


def _check_public_bit_commitments(
    base_key: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    bits: Sequence[Sequence[int]],
    openings: Sequence[Sequence[RingElement]],
) -> None:
    """Enforce B_i = Com_ck(b_i; r_b,i) for every public bit commitment.

    This is a witness-side consistency check in the research harness. A real
    zero-knowledge proof must establish this relation without exposing bits or
    openings; Protocol 1's complete transcript is still not implemented here.
    """
    for public, vector, opening in zip(bit_commitments, bits, openings):
        message = tuple(_scalar_ring(base_key.params, bit) for bit in vector)
        expected = base_key.commit(message, opening)
        if tuple(public) != expected:
            raise BinaryTranscriptError("public bit commitment does not match witness")


def prove_binary(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    bits: Sequence[Sequence[int]],
    bit_openings: Sequence[Sequence[RingElement]],
    masks: Sequence[Sequence[Sequence[RingElement]]],
    mask_opening_e: Sequence[RingElement],
    mask_opening_f: Sequence[RingElement],
    mask_openings_g: Sequence[Sequence[RingElement]],
    params: BinaryProofParameters,
) -> BinaryProof:
    """Create the algebraic scaffold after checking every public opening.

    `mask_openings_g[i]` is rho_i, the opening of G_i = Com_G(t_i; rho_i), one
    per bit vector.
    """
    try:
        count = len(bits)
        if count == 0 or count > 2:
            raise BinaryTranscriptError("toy Protocol 1 requires one or two bit vectors")
        width = base_key.message_width
        if len(bit_commitments) != count or len(bit_openings) != count or len(masks) != count:
            raise BinaryTranscriptError("binary proof dimensions differ")
        checked_bits = []
        checked_openings = []
        checked_masks = []
        for index in range(count):
            vector = tuple(bits[index])
            if len(vector) != width or any(bit not in (0, 1) for bit in vector):
                raise BinaryTranscriptError("bits must be binary and match key width")
            checked_bits.append(vector)
            checked_openings.append(_check_opening(bit_openings[index], base_key))
            if len(masks[index]) != width:
                raise BinaryTranscriptError("mask column count differs")
            checked_masks.append(tuple(_check_vector(column, base_key, 1) for column in masks[index]))
            if len(bit_commitments[index]) != base_key.ring_rows:
                raise BinaryTranscriptError("public commitment row count differs")
        _check_public_bit_commitments(base_key, bit_commitments, checked_bits, checked_openings)
        t = tuple(tuple(column[0] for column in columns) for columns in checked_masks)
        if key_e != key_f:
            raise BinaryTranscriptError("toy scaffold requires compatible E/F commitment keys")
        if key_g != base_key:
            raise BinaryTranscriptError("toy scaffold requires G and B commitments to share a key")
        if key_e.message_width != count * width or key_g.message_width != width:
            raise BinaryTranscriptError("E/F/G HMC message widths do not match")
        if len(mask_opening_e) != key_e.randomness_width or len(mask_opening_f) != key_f.randomness_width:
            raise BinaryTranscriptError("mask opening dimensions differ")
        if len(mask_openings_g) != count or any(len(opening) != key_g.randomness_width for opening in mask_openings_g):
            raise BinaryTranscriptError("G mask openings must be one per bit vector")
        e_message = _flatten(tuple(tuple(t[i][j].scalar_mul(1 - 2 * checked_bits[i][j]) for j in range(width)) for i in range(count)))
        f_message = _flatten(tuple(tuple(t[i][j].mul(t[i][j]).scalar_mul(-1) for j in range(width)) for i in range(count)))
        commitment_e = key_e.commit(e_message, mask_opening_e)
        commitment_f = key_f.commit(f_message, mask_opening_f)
        commitment_g = tuple(key_g.commit(t[i], tuple(mask_openings_g[i])) for i in range(count))
        challenge = derive_binary_challenge(statement, base_key, key_e, key_f, key_g, bit_commitments, commitment_e, commitment_f, commitment_g)
        responses = tuple(tuple(t[i][j].add(_scalar_ring(t[i][j].params, challenge * checked_bits[i][j])) for j in range(width)) for i in range(count))
        response_zg = _add(_scale(challenge, mask_opening_e), mask_opening_f)
        response_zb = tuple(_add(_scale(challenge, checked_openings[i]), mask_openings_g[i]) for i in range(count))
        if infinity_norm((*_flatten(responses), *response_zg, *_flatten(response_zb))) > params.response_bound:
            raise BinaryTranscriptError("binary response exceeds configured bound")
        if infinity_norm((*mask_opening_e, *mask_opening_f, *_flatten(mask_openings_g))) > params.opening_bound:
            raise BinaryTranscriptError("binary opening exceeds configured bound")
        return BinaryProof(commitment_e, commitment_f, commitment_g, responses, response_zg, response_zb)
    except (HMCError, EncodingError, TypeError, ValueError) as error:
        if isinstance(error, BinaryTranscriptError):
            raise
        raise BinaryTranscriptError(str(error)) from error


def verify_binary(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    proof: BinaryProof,
    params: BinaryProofParameters,
) -> bool:
    """Verify the scaffold's public equations; no soundness/security claim.

    ONE G EQUATION PER BIT VECTOR. The proof carries G_i = Com_G(t_i; rho_i) and
    z_b,i = c * r_i + rho_i for every vector i, and the verifier checks

        c * B_i + G_i == Com_G(f_i; z_b,i)        for every i,
        c * E + F    == Com_E(f o (c - f); z_g),

    with f_i = t_i + c * b_i. Up to 2026-12-25 there was one G and one z_b, and
    the G check weighted B_i by its index i: B_0 entered with weight 0, so with
    one vector no bit commitment was checked at all, and with two vectors B_0
    could commit (2, 2). The verifier also refuses key_f != key_e and
    key_g != base_key, as the prover does; up to 2026-12-25 it accepted a
    transcript hashed with an F key that the prover refuses.

    No soundness or zero-knowledge claim: the toy keys are not binding at the
    bounds used in tests, the scalar challenge is guessable with probability
    about 1/31, and no rejection sampling is applied.
    """
    try:
        count = len(bit_commitments)
        width = base_key.message_width
        if count == 0 or count > 2 or len(proof.responses_g) != count:
            return False
        if len(proof.commitment_g) != count or len(proof.response_zb) != count:
            return False
        if any(len(response) != width for response in proof.responses_g):
            return False
        if key_e != key_f:
            return False
        if key_g != base_key:
            return False
        if infinity_norm((*_flatten(proof.responses_g), *proof.response_zg, *_flatten(proof.response_zb))) > params.response_bound:
            return False
        challenge = derive_binary_challenge(statement, base_key, key_e, key_f, key_g, bit_commitments, proof.commitment_e, proof.commitment_f, proof.commitment_g)
        quadratic_message = _flatten(tuple(tuple(response.scalar_mul(challenge).sub(response.mul(response)) for response in vector) for vector in proof.responses_g))
        expected_e = key_e.commit(quadratic_message, proof.response_zg)
        lhs_e = _add(_scale(challenge, proof.commitment_e), proof.commitment_f)
        if lhs_e != expected_e:
            return False
        for i in range(count):
            lhs_g = _add(_scale(challenge, bit_commitments[i]), proof.commitment_g[i])
            expected_g = key_g.commit(proof.responses_g[i], proof.response_zb[i])
            if lhs_g != expected_g:
                return False
        return True
    except (HMCError, BinaryTranscriptError, EncodingError, TypeError, ValueError, OverflowError):
        return False
