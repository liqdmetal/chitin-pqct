"""Reference cycle-masking arithmetic from Gao et al. Protocol 2.

This module implements only the exact integer masking identity. It is not a
zero-knowledge proof and does not implement Gao's partially amortized binary
proof, commitment scheme, rejection sampling, or security parameters.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class CycleMask:
    """A mask d_j = d'_j - 2 d'_(j+1) derived from sampled values d'.

    The gates require the sampled endpoints to be zero and every d_j to be
    derived from d'. The weighted sum Σ 2^j d_j then telescopes to
    d'_0 - 2^k d'_k = 0, so it needs no gate of its own. Both fields are
    stored as tuples, so a mask built from lists is hashable and cannot be
    changed through the lists afterwards.
    """

    values: tuple[int, ...]
    sampled_values: tuple[int, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", tuple(self.values))
        object.__setattr__(self, "sampled_values", tuple(self.sampled_values))
        if len(self.values) < 2:
            raise ValueError("cycle mask needs at least two coordinates")
        if len(self.sampled_values) != len(self.values) + 1:
            raise ValueError("sampled mask must have one endpoint beyond derived mask")
        if self.sampled_values[0] != 0 or self.sampled_values[-1] != 0:
            raise ValueError("cycle endpoints must be zero")
        expected = tuple(
            self.sampled_values[index] - 2 * self.sampled_values[index + 1]
            for index in range(len(self.values))
        )
        if self.values != expected:
            raise ValueError("cycle mask values are not derived from its sampled values")

    def weighted_sum(self) -> int:
        return sum((1 << index) * value for index, value in enumerate(self.values))

    def max_abs(self) -> int:
        return max(abs(value) for value in self.values)


def derive_cycle_mask(sampled_values: Sequence[int]) -> CycleMask:
    """Derive d_j = d'_j - 2*d'_(j+1), with d'_0=d'_k=0.

    The returned vector has k coordinates and satisfies exactly:

        Σ_{j=0}^{k-1} 2^j d_j = 0.

    k is at least two, so at least three sampled coordinates are needed.
    Sampling distribution and rejection sampling are intentionally the caller's
    responsibility; this function performs no cryptographic randomness.
    """
    sampled = tuple(int(value) for value in sampled_values)
    if len(sampled) < 3:
        raise ValueError("at least three sampled coordinates are required")
    if sampled[0] != 0 or sampled[-1] != 0:
        raise ValueError("sampled endpoints must be zero")
    derived = tuple(
        sampled[index] - 2 * sampled[index + 1]
        for index in range(len(sampled) - 1)
    )
    return CycleMask(derived, sampled)


def mask_relation(columns: Sequence[int], challenge: int, mask: CycleMask) -> tuple[int, ...]:
    """Return f_j = challenge*c_j + d_j for an exact relation transcript."""
    if len(columns) != len(mask.values):
        raise ValueError("relation and mask dimensions differ")
    if not isinstance(challenge, int) or isinstance(challenge, bool):
        raise TypeError("challenge must be an integer")
    return tuple(challenge * column + value for column, value in zip(columns, mask.values))


def reconstruct_first_response(response_tail: Sequence[int]) -> int:
    """Recover omitted f_0 over the integers, not modulo q."""
    tail = tuple(int(value) for value in response_tail)
    if not tail:
        raise ValueError("response tail cannot be empty")
    return -sum((1 << (index + 1)) * value for index, value in enumerate(tail))


def relation_response_is_exactly_zero(response: Sequence[int]) -> bool:
    """Check the cycle relation before any ring reduction.

    A coordinate that is not an integer value (0.5, say) is refused with
    ValueError rather than truncated by int(); strings are parsed by int().
    """
    raw = tuple(response)
    values = tuple(int(value) for value in raw)
    if any(not isinstance(given, str) and given != value for given, value in zip(raw, values)):
        raise ValueError("response coordinates must be integers")
    if not values:
        return False
    return sum((1 << index) * value for index, value in enumerate(values)) == 0
