"""Arithmetic boundary for the partially amortized binary proof.

This file implements the exact bit/mask identities and the batched linear
opening equation from Gao et al.'s Protocol 1 using the lab's toy scalar
commitment. It is not the complete lattice proof: no lattice commitment,
Gaussian sampler, rejection transcript, or security reduction is provided.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .reduced_transcript import ToyVectorCommitmentKey, TranscriptError


@dataclass(frozen=True)
class BinaryIdentity:
    bits: tuple[int, ...]
    mask: tuple[int, ...]
    challenge: int
    response: tuple[int, ...]
    quadratic_mask: tuple[int, ...]
    linear_mask: tuple[int, ...]

    def __post_init__(self) -> None:
        widths = {len(self.bits), len(self.mask), len(self.response), len(self.quadratic_mask), len(self.linear_mask)}
        if len(widths) != 1 or not self.bits:
            raise ValueError("binary identity vectors must have equal nonzero width")
        if any(not isinstance(bit, int) or isinstance(bit, bool) or bit not in (0, 1) for bit in self.bits):
            raise ValueError("bits must be binary")


def _checked_vector(values: Sequence[int]) -> tuple[int, ...]:
    result = tuple(values)
    if not result:
        raise ValueError("vector cannot be empty")
    if any(not isinstance(value, int) or isinstance(value, bool) for value in result):
        raise TypeError("vector coordinates must be integers")
    return result


def build_binary_identity(bits: Sequence[int], mask: Sequence[int], challenge: int) -> BinaryIdentity:
    """Build g=x*b+t and the two commitments' message vectors."""
    b = _checked_vector(bits)
    t = _checked_vector(mask)
    if len(b) != len(t):
        raise ValueError("bits and mask dimensions differ")
    if any(bit not in (0, 1) for bit in b):
        raise ValueError("bits must be binary")
    if not isinstance(challenge, int) or isinstance(challenge, bool):
        raise TypeError("challenge must be an integer")
    response = tuple(challenge * bit + value for bit, value in zip(b, t))
    quadratic_mask = tuple(value * (1 - 2 * bit) for bit, value in zip(b, t))
    linear_mask = tuple(-value * value for value in t)
    return BinaryIdentity(b, t, challenge, response, quadratic_mask, linear_mask)


def verify_binary_identity(identity: BinaryIdentity) -> bool:
    """Check g*(x-g) = x*t*(1-2b) - t² coordinate-wise."""
    return all(
        g * (identity.challenge - g) == identity.challenge * e + f
        for g, e, f in zip(identity.response, identity.quadratic_mask, identity.linear_mask)
    )


def batch_linear_opening(
    key: ToyVectorCommitmentKey,
    bit_commitments: Sequence[int],
    bits: Sequence[Sequence[int]],
    masks: Sequence[Sequence[int]],
    bit_openings: Sequence[int],
    mask_openings: Sequence[int],
    weights: Sequence[int],
    challenge: int,
    *,
    mask_commitments: Sequence[int],
) -> bool:
    """Check the partial-amortization opening equation exactly modulo q.

    The equation is x * sum(w_i C_b,i) + sum(w_i C_t,i) = Com(sum(w_i g_i),
    sum(w_i (x r_b,i + r_t,i))) with g_i = x b_i + t_i. Both the bit
    commitments C_b and the mask commitments C_t are public inputs, supplied
    separately from the private openings. That separation is essential:
    recomputing a commitment from the supplied opening makes that term cancel,
    so a tampered opening, or any mask at all, would be self-consistent.

    The challenge and every weight must be nonzero modulo q: a zero challenge
    removes the bit commitments from the equation, and a zero weight removes
    that member. Nonzero weights chosen by the caller can still let errors in
    two members cancel; this is a deterministic check of the stated equation,
    not a randomized batch-soundness argument. The per-identity equation is
    not re-checked here, because every identity is built by
    `build_binary_identity`, for which it holds by algebra.
    """
    count = len(bits)
    if not (count and len(bit_commitments) == len(masks) == len(bit_openings) == len(mask_openings) == len(weights) == count == len(mask_commitments)):
        raise ValueError("batched input dimensions differ")
    if any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < key.modulus for value in bit_commitments):
        raise ValueError("bit commitments must be canonical scalars")
    if any(not isinstance(c, int) or isinstance(c, bool) or not 0 <= c < key.modulus for c in mask_commitments):
        raise ValueError("mask commitments must be canonical scalars")
    if any(len(vector) != key.width for vector in (*bits, *masks)):
        raise ValueError("batched vector width differs from commitment key")
    if not isinstance(challenge, int) or isinstance(challenge, bool):
        raise TypeError("challenge must be an integer")
    if challenge % key.modulus == 0:
        raise ValueError("challenge must be nonzero modulo q")
    if any(not isinstance(weight, int) or isinstance(weight, bool) for weight in weights):
        raise TypeError("weights must be integers")
    if any(weight % key.modulus == 0 for weight in weights):
        raise ValueError("weights must be nonzero modulo q")
    identities = [build_binary_identity(b, t, challenge) for b, t in zip(bits, masks)]
    aggregate_bits = tuple(sum(weight * identity.response[j] for weight, identity in zip(weights, identities)) for j in range(key.width))
    aggregate_opening = sum(weight * (challenge * rb + rt) for weight, rb, rt in zip(weights, bit_openings, mask_openings))
    batched_mask_commitment = sum(weight * c for weight, c in zip(weights, mask_commitments))
    left = (challenge * sum(weight * commitment for weight, commitment in zip(weights, bit_commitments)) + batched_mask_commitment) % key.modulus
    right = key.commit(aggregate_bits, aggregate_opening)
    return left == right
