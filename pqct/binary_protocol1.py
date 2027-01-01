"""Literal Protocol-1-shaped binary proof reference for S <= 2.

This module is a research oracle. It implements the equations from Gao et al.
Protocol 1 with separate per-index z_b responses and a verifier that consumes
only public commitments plus proof responses. It deliberately leaves the
paper's exact D1/D2 distributions and rejection sampler behind explicit
interfaces.

PER-INDEX G, NOT THE PAPER'S AGGREGATE. The paper sends one G and one z_b and
aggregates vector i with zeta**i for a zeta drawn after the bit commitments
(`binary_protocol1_ring` implements that). This scalar reference instead sends
one mask commitment G_i and one response z_b,i per vector and checks

    c * B_i + G_i == Com_G(f_i; z_b,i)        for every i,
    c * E + F    == Com_E(f o (c - f); z_g),

with G_i = Com_G(t_i; rho_i), f_i = t_i + c * b_i and z_b,i = c * r_i + rho_i,
where rho_i is a per-vector G mask opening separate from the mask t_i. Up to
2026-12-25 the G check was one equation with the fixed public weights 1 and 2,
which bound the bit commitments only through B_0 + 2 * B_1: commitments to the
non-binary bits (2, 0) verified with a transcript made for the bits (0, 1).

WHAT THE VERIFIER ESTABLISHES, AND ON WHAT IT RESTS. Three accepting transcripts
with the same E, F, G_i and pairwise different challenges give, per vector,
(c - c') * B_i = Com_G(f_i - f'_i; z_b,i - z'_b,i), and the E equation, linear
in c on the left and quadratic in c on the right, forces b o (1 - b) = 0 for
b = (f - f') / (c - c'). That argument needs the commitment to be binding for
openings well beyond the response bound (the E-equation step multiplies
through by challenge differences, so roughly challenge_bound**2 times it), and
key_g to be the base key (the verifier refuses otherwise, so the G equation is
about the B_i it was given; the prover does not check this, so a proof made
under another G key is refused by the verifier rather than by the prover).
The toy parameters used in the tests are NOT binding: with a response bound
near q every message opens every commitment. b o (1 - b) = 0 is a ring identity;
R_q for q = 12289, n = 4 splits, so it has idempotents other than 0 and 1, and
only the norm bounds (not the algebra) exclude them. The challenge is a scalar
in 1..challenge_bound, so a cheater who guesses c before hashing passes with
probability about 1 / challenge_bound per hash query, and one correct guess
forges a proof for ANY bit commitments, binary or not, at honest-size norms
and with no witness. challenge_bound is not capped below q, and the challenge
space can never exceed q, so at q = 12289 it is at most about 2**13.6.

NOT ZERO KNOWLEDGE. No rejection sampling is applied, so f_i = t_i + c * b_i
leaks b_i through the distribution of t_i. Up to 2026-12-25 z_b,i also reused
t_i as its opening mask (f_i - z_b,i was c * (b_i - r_i), mask-free); z_b,i now
uses rho_i. The responses are not hashed into the challenge: z_b,i is unique
for a given commitment only where the randomness matrix has no kernel, so a
short kernel vector of G_r (an MSIS solution) or a response bound near q makes
a transcript malleable.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Sequence

from .hmc import HMCError, HMCKey, centered_coefficients, infinity_norm
from .ring_commitment import EncodingError, RingElement


class Protocol1Error(ValueError):
    """Malformed or unsatisfiable Protocol 1 reference input."""


def _frame(*parts: bytes) -> bytes:
    out = bytearray(b"PQCT-PBIN-V1")
    for part in parts:
        out.extend(len(part).to_bytes(4, "big"))
        out.extend(part)
    return bytes(out)


def _encode_vec(values: Sequence[RingElement]) -> bytes:
    return _frame(*(value.encode() for value in values))


def _encode_rows(values: Sequence[Sequence[RingElement]]) -> bytes:
    return _frame(*(_encode_vec(row) for row in values))


def _add(left: Sequence[RingElement], right: Sequence[RingElement]) -> tuple[RingElement, ...]:
    if len(left) != len(right):
        raise Protocol1Error("vector dimensions differ")
    return tuple(a.add(b) for a, b in zip(left, right))


def _scale(scalar: int, values: Sequence[RingElement]) -> tuple[RingElement, ...]:
    return tuple(value.scalar_mul(scalar) for value in values)


def _flatten(rows: Sequence[Sequence[RingElement]]) -> tuple[RingElement, ...]:
    return tuple(element for row in rows for element in row)


def _scalar(params, value: int) -> RingElement:
    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)


def _canonical_rows(rows: Sequence[Sequence[RingElement]], count: int, width: int, params) -> tuple[tuple[RingElement, ...], ...]:
    result = tuple(tuple(row) for row in rows)
    if len(result) != count or any(len(row) != width for row in result):
        raise Protocol1Error("row dimensions differ")
    if any(value.params != params for row in result for value in row):
        raise Protocol1Error("row parameter mismatch")
    return result


def _holds_ring_elements(values) -> bool:
    """True for a tuple or list whose every entry is a RingElement."""
    return isinstance(values, (tuple, list)) and all(isinstance(entry, RingElement) for entry in values)


def _holds_ring_rows(rows) -> bool:
    """True for a tuple or list of rows that each hold only RingElements."""
    return isinstance(rows, (tuple, list)) and all(_holds_ring_elements(row) for row in rows)


def derive_protocol1_challenge(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    commitment_e: Sequence[RingElement],
    commitment_f: Sequence[RingElement],
    commitment_g: Sequence[Sequence[RingElement]],
    challenge_bound: int,
) -> int:
    """Derive a bounded scalar only for this reference oracle.

    The paper's challenge is ring-valued and sparse. This scalar path is kept
    separate and labeled so it cannot be mistaken for the final transform.
    """
    if not isinstance(challenge_bound, int) or isinstance(challenge_bound, bool):
        raise Protocol1Error("invalid challenge inputs")
    if not statement or challenge_bound <= 0:
        raise Protocol1Error("invalid challenge inputs")
    if not isinstance(statement, (bytes, bytearray)):
        raise Protocol1Error("statement must be bytes")
    transcript = _frame(
        b"challenge-scalar-reference",
        statement,
        base_key.encode(), key_e.encode(), key_f.encode(), key_g.encode(),
        _encode_rows(bit_commitments),
        _encode_vec(commitment_e), _encode_vec(commitment_f), _encode_rows(commitment_g),
    )
    return 1 + int.from_bytes(sha256(transcript).digest(), "big") % challenge_bound


@dataclass(frozen=True)
class Protocol1Parameters:
    response_bound: int
    opening_bound: int
    challenge_bound: int
    max_vectors: int = 2

    def __post_init__(self) -> None:
        for name in ("response_bound", "opening_bound", "challenge_bound", "max_vectors"):
            setting = getattr(self, name)
            if not isinstance(setting, int) or isinstance(setting, bool):
                raise Protocol1Error(f"{name} must be an integer")
        if min(self.response_bound, self.opening_bound, self.challenge_bound) <= 0:
            raise Protocol1Error("Protocol 1 bounds must be positive")
        if not 1 <= self.max_vectors <= 2:
            raise Protocol1Error("reference implementation supports S <= 2")


@dataclass(frozen=True)
class Protocol1Proof:
    commitment_e: tuple[RingElement, ...]
    commitment_f: tuple[RingElement, ...]
    commitment_g: tuple[tuple[RingElement, ...], ...]  # G_i, one per vector
    responses_g: tuple[tuple[RingElement, ...], ...]
    response_zg: tuple[RingElement, ...]
    response_zb: tuple[tuple[RingElement, ...], ...]


def _check_binary_commitments(
    key: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    bits: Sequence[Sequence[RingElement]],
    openings: Sequence[Sequence[RingElement]],
) -> None:
    if len(bit_commitments) != len(bits) or len(bits) != len(openings):
        raise Protocol1Error("binary commitment dimensions differ")
    for public, message, opening in zip(bit_commitments, bits, openings):
        if not message:
            raise Protocol1Error("empty bit vector")
        if tuple(public) != key.commit(message, opening):
            raise Protocol1Error("public bit commitment does not match witness")
        for element in message:
            coefficients = centered_coefficients(element)
            if any(value not in (0, 1) for value in coefficients):
                raise Protocol1Error("reference bit encoding must be scalar 0/1")
            if any(value != 0 for value in coefficients[1:]):
                raise Protocol1Error("reference bit encoding must be constant polynomials")


def prove_protocol1(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    bits: Sequence[Sequence[RingElement]],
    openings: Sequence[Sequence[RingElement]],
    masks: Sequence[Sequence[Sequence[RingElement]]],
    mask_opening_e: Sequence[RingElement],
    mask_opening_f: Sequence[RingElement],
    mask_openings_g: Sequence[Sequence[RingElement]],
    params: Protocol1Parameters,
) -> Protocol1Proof:
    """Create a literal per-index Protocol 1 algebra transcript.

    The caller supplies masks and openings so every equation is deterministic.
    `mask_openings_g[i]` is rho_i, the opening of G_i = Com_G(t_i; rho_i); it
    must be independent of the mask t_i, or z_b,i = c * r_i + rho_i leaks.
    No rejection sampling is silently skipped: this reference function applies
    only explicit norm bounds and is not a complete zero-knowledge proof.
    """
    count = len(bits)
    if count == 0 or count > params.max_vectors:
        raise Protocol1Error("unsupported vector count")
    width = len(bits[0])
    if width == 0 or any(len(vector) != width for vector in bits):
        raise Protocol1Error("bit widths differ")
    if len(masks) != count or any(len(row) != width for row in masks):
        raise Protocol1Error("mask dimensions differ")
    if len(mask_openings_g) != count:
        raise Protocol1Error("G mask openings must be one per vector")
    _check_binary_commitments(base_key, bit_commitments, bits, openings)
    if key_e.message_width != count * width:
        raise Protocol1Error("E message width must match flattened t_i(1-2b_i)")
    if key_f.message_width != key_e.message_width:
        raise Protocol1Error("F message width must match E")
    if key_g.message_width != width:
        raise Protocol1Error("G message width must match t_i")
    params_ring = base_key.params
    t = tuple(tuple(tuple(row) for row in vector) for vector in masks)
    e_message = tuple(
        t[i][j][0].scalar_mul(1 - 2 * centered_coefficients(bits[i][j])[0])
        for i in range(count) for j in range(width)
    )
    f_message = tuple(
        t[i][j][0].mul(t[i][j][0]).scalar_mul(-1)
        for i in range(count) for j in range(width)
    )
    commitment_e = key_e.commit(e_message, mask_opening_e)
    commitment_f = key_f.commit(f_message, mask_opening_f)
    commitment_g = tuple(
        key_g.commit(tuple(t[i][j][0] for j in range(width)), mask_openings_g[i])
        for i in range(count)
    )
    challenge = derive_protocol1_challenge(
        statement, base_key, key_e, key_f, key_g, bit_commitments,
        commitment_e, commitment_f, commitment_g, params.challenge_bound,
    )
    responses_g = tuple(
        tuple(t[i][j][0].add(_scalar(params_ring, challenge * centered_coefficients(bits[i][j])[0])) for j in range(width))
        for i in range(count)
    )
    response_zg = _add(_scale(challenge, mask_opening_e), mask_opening_f)
    response_zb = tuple(
        _add(_scale(challenge, openings[i]), mask_openings_g[i])
        for i in range(count)
    )
    all_responses = _flatten(responses_g) + response_zg + _flatten(response_zb)
    if infinity_norm(all_responses) > params.response_bound:
        raise Protocol1Error("response norm exceeds bound")
    if infinity_norm((*mask_opening_e, *mask_opening_f, *_flatten(mask_openings_g))) > params.opening_bound:
        raise Protocol1Error("opening norm exceeds bound")
    return Protocol1Proof(commitment_e, commitment_f, commitment_g, responses_g, response_zg, response_zb)


def verify_protocol1(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    proof: Protocol1Proof,
    params: Protocol1Parameters,
) -> bool:
    """Verify only public Protocol 1 equations and explicit norm bounds.

    G equations, one per vector: c * B_i + G_i == Com_G(f_i; z_b,i).
    E equation: c * C_E + C_F == Com_E(f o (c - f); z_g).
    key_g must equal base_key (else False), so each G equation is about the
    B_i given; an honest transcript also needs key_f to have key_e's matrices.
    See the module docstring for what an accepting transcript does and does not
    establish.
    """
    try:
        if not isinstance(proof, Protocol1Proof) or not isinstance(params, Protocol1Parameters):
            return False
        if not all(_holds_ring_rows(rows) for rows in (bit_commitments, proof.commitment_g, proof.responses_g, proof.response_zb)):
            return False
        if not all(_holds_ring_elements(values) for values in (proof.commitment_e, proof.commitment_f, proof.response_zg)):
            return False
        count = len(bit_commitments)
        if count == 0 or count > params.max_vectors:
            return False
        width = len(proof.responses_g[0]) if proof.responses_g else 0
        if width == 0 or len(proof.responses_g) != count:
            return False
        if any(len(row) != width for row in proof.responses_g):
            return False
        if len(proof.response_zb) != count or len(proof.commitment_g) != count or any(len(row) != base_key.randomness_width for row in proof.response_zb):
            return False
        if infinity_norm((*_flatten(proof.responses_g), *proof.response_zg, *_flatten(proof.response_zb))) > params.response_bound:
            return False
        if key_g != base_key:
            return False
        challenge = derive_protocol1_challenge(
            statement, base_key, key_e, key_f, key_g, bit_commitments,
            proof.commitment_e, proof.commitment_f, proof.commitment_g, params.challenge_bound,
        )
        for i in range(count):
            lhs_g = _add(_scale(challenge, bit_commitments[i]), proof.commitment_g[i])
            if lhs_g != key_g.commit(proof.responses_g[i], proof.response_zb[i]):
                return False
        e_message = tuple(
            proof.responses_g[i][j].mul(_scalar(base_key.params, challenge).sub(proof.responses_g[i][j]))
            for i in range(count) for j in range(width)
        )
        lhs_e = _add(_scale(challenge, proof.commitment_e), proof.commitment_f)
        rhs_e = key_e.commit(e_message, proof.response_zg)
        return lhs_e == rhs_e
    except (HMCError, Protocol1Error, EncodingError, TypeError, ValueError, OverflowError):
        return False
    except (AttributeError, LookupError):
        return False
