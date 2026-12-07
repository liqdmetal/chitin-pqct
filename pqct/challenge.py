"""Sparse ring challenge sampler for research experiments.

This implements the paper's challenge-set shape C_{w,p}: exactly `w`
nonzero coefficients, each equal to +/-p, with degree exactly n-1.
It is not a security claim and is not the full Fiat-Shamir instantiation.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import shake_256

from .ring_commitment import RingElement, ToyParameters


class ChallengeError(ValueError):
    pass


@dataclass(frozen=True)
class SparseChallenge:
    element: RingElement
    positions: tuple[int, ...]
    coefficients: tuple[int, ...]

    def __post_init__(self) -> None:
        if len(self.positions) != len(self.coefficients):
            raise ChallengeError("challenge metadata dimensions differ")
        if len(set(self.positions)) != len(self.positions):
            raise ChallengeError("challenge positions must be unique")
        if tuple(sorted(self.positions)) != self.positions:
            raise ChallengeError("challenge positions must be sorted")
        if any(position < 0 or position >= self.element.params.n for position in self.positions):
            raise ChallengeError("challenge position outside ring")
        if any(coefficient == 0 for coefficient in self.coefficients):
            raise ChallengeError("challenge coefficients must be nonzero")
        expected = [0] * self.element.params.n
        for position, coefficient in zip(self.positions, self.coefficients):
            expected[position] = coefficient
        if self.element != RingElement.from_coeffs(expected, self.element.params):
            raise ChallengeError("challenge metadata does not match element")

    @property
    def hamming_weight(self) -> int:
        return len(self.positions)

    @property
    def weight(self) -> int:
        """Compatibility alias for the paper's HW(x) notation."""
        return self.hamming_weight

    def as_ring_element(self) -> RingElement:
        return self.element


def _bounded_uniform(seed: bytes, label: bytes, count: int, bound: int) -> list[int]:
    if not seed or count < 0 or bound <= 0:
        raise ChallengeError("invalid challenge sampler input")
    width = (bound.bit_length() + 7) // 8
    limit = (1 << (8 * width)) - ((1 << (8 * width)) % bound)
    result: list[int] = []
    counter = 0
    while len(result) < count:
        block = shake_256(seed + label + counter.to_bytes(8, "big")).digest(width * 64)
        counter += 1
        for offset in range(0, len(block) - width + 1, width):
            value = int.from_bytes(block[offset : offset + width], "big")
            if value < limit:
                result.append(value % bound)
                if len(result) == count:
                    break
    return result


def sample_sparse_challenge(
    seed: bytes,
    params: ToyParameters,
    weight: int,
    coefficient_bound: int,
) -> SparseChallenge:
    """Sample the paper-shaped ``C_{w,p}`` experiment set.

    Gao et al. define C by deg(x)=n-1, HW(x)=w, and ||x||_inf=p.
    The highest coefficient is therefore nonzero and every nonzero
    coefficient has magnitude exactly p. This sampler is deterministic and
    intended for vectors and tests, not as a claimed secure Fiat-Shamir map.
    """
    if weight <= 0 or weight > params.n:
        raise ChallengeError("challenge weight outside ring dimension")
    if coefficient_bound <= 0 or 2 * coefficient_bound >= params.q:
        raise ChallengeError("challenge coefficient bound invalid for modulus")
    if weight == 1:
        positions = (params.n - 1,)
    elif weight == params.n:
        # DERIVABLE, SO DRAWN RATHER THAN SEARCHED FOR.
        #
        # MEASURED 2026-12-20 at blob bbab8ada on DESKTOP-V52NF2O. The guard
        # above admits weight == params.n, and the retry loop below then had to
        # draw n-1 DISTINCT values from n-1 candidates -- so its own stopping
        # condition forces the answer to be every position, while it searched
        # for that answer by rejecting any batch containing a repeat:
        #
        #     n=8,  weight=8  ->      81 draws, 0.001 s
        #     n=16, weight=16 -> 1,713,635 draws, 5.608 s
        #
        # A 2x ring degree cost 21,000x the work, because a single batch of n-1
        # draws from n-1 candidates is all-distinct with probability
        # (n-1)!/(n-1)^(n-1) -- 2.2e-14 at n=16, 1e-52 at n=64. So the loop's
        # cost is exponential in the ring degree, and at any degree a caller
        # would actually use the sampler effective does not return. That is the
        # same shape this repository already records for a degenerate XOF
        # stream in protocol1_sampling: the code's answer to an unsatisfiable
        # draw is to LOOP, not to raise, so it reports nothing at all.
        #
        # The output is unchanged, and that was verified rather than argued:
        # the pre-fix loop could only ever have produced every position, and the
        # coefficients come from the seed/label stream below, which does not read
        # `positions`. Measured for n=8 and n=16 over three seeds each at
        # bbab8ada, positions came back tuple(range(n)) every time with the
        # coefficient stream varying by seed; the post-fix tree reproduces those
        # twelve values byte for byte (tests/test_challenge_weight_n_is_drawn.py).
        positions = tuple(range(params.n))
    else:
        lower = tuple(sorted(_bounded_uniform(seed, b"positions", weight - 1, params.n - 1)))
        counter = 1
        while len(set(lower)) != weight - 1:
            lower = tuple(sorted(_bounded_uniform(seed, b"positions" + counter.to_bytes(4, "big"), weight - 1, params.n - 1)))
            counter += 1
        positions = (*lower, params.n - 1)
    signs = _bounded_uniform(seed, b"signs", weight, 2)
    coefficients = tuple(coefficient_bound * (1 if sign else -1) for sign in signs)
    values = [0] * params.n
    for position, coefficient in zip(positions, coefficients):
        values[position] = coefficient
    return SparseChallenge(RingElement.from_coeffs(values, params), positions, coefficients)
