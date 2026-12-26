"""Parameter candidates and conservative checks for the PQ-CT experiment.

These are research candidates, not security parameters. The module refuses to
label them secure (any label but the unassessed one is refused); it only
derives dimensions, rough norm budgets, and emits a machine-readable record.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from typing import Any


@dataclass(frozen=True)
class ParameterCandidate:
    name: str
    n: int
    q: int
    m: int
    d: int
    w: int
    precision_bits: int
    amount_bits: int
    max_inputs: int
    max_outputs: int
    sigma_mask: float
    sigma_opening: float
    challenge_bound: int
    response_bound: int
    opening_bound: int
    security_label: str = "UNASSESSED_RESEARCH_CANDIDATE"

    def __post_init__(self) -> None:
        if self.n <= 0 or self.q <= 2 or self.m <= 0 or self.d <= 0 or self.w <= 0:
            raise ValueError("ring and matrix dimensions must be positive")
        if self.q % (2 * self.n) != 1:
            raise ValueError("q must be 1 mod 2n for the negacyclic NTT candidate")
        if self.q >= _MR_EXACT_BELOW:
            raise ValueError("q is beyond the range where primality is checked exactly")
        if not _is_prime(self.q):
            raise ValueError("q must be prime for the negacyclic NTT candidate")
        if self.security_label != UNASSESSED:
            raise ValueError(f"security_label must be {UNASSESSED}; no candidate here is reviewed")
        if min(self.precision_bits, self.amount_bits, self.max_inputs, self.max_outputs) <= 0:
            raise ValueError("bit widths and transaction limits must be positive")
        if self.max_inputs > self.w or self.max_outputs > self.w:
            raise ValueError("transaction limits exceed declared weight budget")
        if not (math.isfinite(self.sigma_mask) and math.isfinite(self.sigma_opening)):
            raise ValueError("sampling widths must be finite")
        if self.sigma_mask <= 0 or self.sigma_opening <= 0:
            raise ValueError("sampling widths must be positive")
        if min(self.challenge_bound, self.response_bound, self.opening_bound) <= 0:
            raise ValueError("challenge and response bounds must be positive")
        if self.challenge_bound >= self.q // 4:
            raise ValueError("toy challenge must stay far below q until ring-valued FS is implemented")
        if self.rough_response_budget > self.response_bound:
            raise ValueError("rough response budget exceeds the declared response bound")

    @property
    def modulus_bits(self) -> int:
        return self.q.bit_length()

    @property
    def message_columns(self) -> int:
        """Commitment message columns: one message column per amount bit.

        The amount is committed bit by bit, so this equals `amount_bits` by
        construction; it is published under its own name for the reader who
        sizes the commitment matrix, not as an independent figure.
        """
        return self.amount_bits

    @property
    def ring_commitment_elements(self) -> int:
        return self.d * self.m

    @property
    def public_matrix_coefficients(self) -> int:
        return self.d * (self.m + self.w)

    @property
    def rough_response_budget(self) -> float:
        # Conservative pre-estimator budget for the toy harness only; a
        # candidate whose budget exceeds response_bound is refused.
        return self.challenge_bound + 2 * self.sigma_mask * self.amount_bits

    def review_record(self) -> dict[str, Any]:
        data = asdict(self)
        data.update(
            modulus_bits=self.modulus_bits,
            message_columns=self.message_columns,
            ring_commitment_elements=self.ring_commitment_elements,
            public_matrix_coefficients=self.public_matrix_coefficients,
            rough_response_budget=self.rough_response_budget,
            warnings=[
                "Not a security estimate.",
                "No Module-SIS/LWE estimator has been run.",
                "No exact D1/D2/D3 sampler or ring-valued Fiat-Shamir challenge is implemented.",
                "Do not use for money, keys, or consensus.",
            ],
        )
        return data



#: The only label a candidate may carry: no parameter set here is reviewed.
UNASSESSED = "UNASSESSED_RESEARCH_CANDIDATE"

#: Miller-Rabin with these bases is exact below this bound (Sorenson and
#: Webster, 2015); a larger q is refused rather than guessed prime.
_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
_MR_EXACT_BELOW = 3317044064679887385961981


def _is_prime(value: int) -> bool:
    """Exact primality for value < _MR_EXACT_BELOW (deterministic Miller-Rabin)."""
    if value < 2:
        return False
    for p in _MR_BASES:
        if value % p == 0:
            return value == p
    d, s = value - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in _MR_BASES:
        x = pow(a, d, value)
        if x in (1, value - 1):
            continue
        for _ in range(s - 1):
            x = x * x % value
            if x == value - 1:
                break
        else:
            return False
    return True


def candidate_set() -> tuple[ParameterCandidate, ...]:
    """Return deliberately conservative experiment candidates."""
    return (
        ParameterCandidate(
            name="toy-ntt-32",
            n=32,
            q=12289,
            m=8,
            d=32,
            w=16,
            precision_bits=8,
            amount_bits=8,
            max_inputs=2,
            max_outputs=2,
            sigma_mask=3.2,
            sigma_opening=2.4,
            challenge_bound=15,
            response_bound=256,
            opening_bound=256,
        ),
        ParameterCandidate(
            name="toy-ntt-64",
            n=64,
            q=786433,
            m=16,
            d=64,
            w=32,
            precision_bits=16,
            amount_bits=16,
            max_inputs=4,
            max_outputs=4,
            sigma_mask=4.0,
            sigma_opening=3.0,
            challenge_bound=31,
            response_bound=1024,
            opening_bound=1024,
        ),
    )


def render_report(candidates: tuple[ParameterCandidate, ...] | None = None) -> str:
    selected = candidate_set() if candidates is None else candidates
    return json.dumps(
        {
            "status": "research-only",
            "candidates": [candidate.review_record() for candidate in selected],
        },
        indent=2,
        sort_keys=True,
    )
