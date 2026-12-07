"""Reference discrete-Gaussian sampling and calibration helpers.

The paper uses normal/discrete-Gaussian-shaped distributions D_s. This module
uses a finite-support, high-precision reference sampler with injected random
bytes. It is suitable for experiments and empirical calibration only; it is
not constant-time and is not a production cryptographic sampler.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, getcontext
from hashlib import shake_256
from math import exp, sqrt
from typing import Callable, Sequence

getcontext().prec = 80


class GaussianError(ValueError):
    pass


@dataclass(frozen=True)
class GaussianProfile:
    sigma: Decimal
    tail: int

    def __post_init__(self) -> None:
        """Refuse a profile the sampler cannot actually sample from.

        THE GUARD WAS ONE ORDERING COMPARISON, SO A NON-FINITE SIGMA WALKED
        THROUGH IT AND THE SAMPLER SILENTLY BECAME UNIFORM. MEASURED
        2026-12-05 on DESKTOP-V52NF2O against the pre-fix module (blob
        9a11ce49), sigma with tail 3, 700 draws:

            Decimal("3.0")       4 distinct weights, histogram
                                  (-3..3) = 77,98,130,124,107,93,71
            Decimal("Infinity")   1 distinct weight ('1'), every draw
                                  EQUAL PROBABILITY: 105,102,105,110,96,86,96

        and the reason is arithmetic, not luck: `denominator` is
        `2*inf*inf` = Infinity, so every exponent `-(x*x)/inf` is zero and
        `.exp()` of zero is exactly 1. A `Decimal("Infinity")` sigma is
        therefore the UNIFORM distribution over the support while still
        answering to the name D_sigma -- the sampler returns a well-formed
        int for every draw, nothing raises, and the parameter that says how
        wide the Gaussian is has silently stopped meaning anything.

        That is not a hypothesis about a caller's typo. `sigma` is a
        published parameter: `truncation_distance.profile_distance` reads
        `float(profile.sigma)` and `shvzk_bound` reads it too, so an
        infinite profile produces statistical-distance figures that look
        like measurements.

        FINITENESS IS CHECKED BEFORE THE ORDERING, and the order is load
        bearing rather than stylistic: `Decimal("NaN") <= 0` raises
        `InvalidOperation` -- a decimal exception escaping from a
        constructor that documents `GaussianError` -- so testing the
        comparison first means the NaN case never reaches a verdict.
        `Decimal("sNaN")` is refused the same way, and `is_finite()` is the
        probe that answers both without raising (measured: False for NaN,
        sNaN and Infinity; True for Decimal("3.0")).

        THE FOREIGN TYPE THAT ESCAPED AS TypeError. A plain `float` sigma
        or float tail passed this guard and then died dozens of frames
        later inside `weights` -- measured `unsupported operand type(s) for
        *: 'decimal.Decimal' and 'float'` on sigma 2.5, and `'float' object
        cannot be interpreted as an integer` on tail 3.0. The parameter is
        what is wrong, so the parameter is what the message must name. An
        `int` sigma stays accepted because it already worked (`Decimal *
        int` is exact) and refusing it would break a working caller.

        A BOOLEAN TAIL WAS ACCEPTED AS 1. `True` is an `int`, so
        `GaussianProfile(Decimal("2.5"), True)` built a profile over
        (-1, 0, 1) -- a caller passing a flag where a tail belongs got a
        three-point sampler instead of an error. `type(tail) is not int`
        refuses it without refusing the real 1.
        """
        sigma = self.sigma
        if type(sigma) is bool or not isinstance(sigma, (int, Decimal)):
            raise GaussianError(
                f"sigma must be a Decimal or int, got {type(sigma).__name__}"
                f"; a float reaches weights() and raises TypeError there")
        if isinstance(sigma, Decimal) and not sigma.is_finite():
            # NaN first: a comparison against NaN is False, and on Decimal it
            # raises InvalidOperation, so ordering cannot screen for it.
            if sigma.is_nan():
                raise GaussianError(
                    "sigma is NaN; a NaN sigma has no width at all and no "
                    "comparison can see it")
            raise GaussianError(
                "sigma is infinite; an infinite sigma collapses every weight "
                "to 1, so the sampler returns the UNIFORM distribution over "
                "the support while still being named D_sigma")
        if sigma <= 0:
            raise GaussianError(
                f"sigma must be positive, got {sigma}")
        if type(self.tail) is not int:
            raise GaussianError(
                f"tail must be an int, got {type(self.tail).__name__}"
                f"; a bool tail is an int and would be read as its own "
                f"small integer")
        if self.tail < 0:
            raise GaussianError(
                f"tail must be nonnegative, got {self.tail}")

    @property
    def support(self) -> tuple[int, ...]:
        return tuple(range(-self.tail, self.tail + 1))

    @property
    def weights(self) -> tuple[Decimal, ...]:
        denominator = Decimal(2) * self.sigma * self.sigma
        return tuple((-(Decimal(x * x) / denominator)).exp() for x in self.support)

    @property
    def total_weight(self) -> Decimal:
        return sum(self.weights, Decimal(0))

    @property
    def omitted_two_sided_tail_bound(self) -> Decimal:
        # Continuous Gaussian bound; conservative indicator for the finite
        # support approximation, not a proof of statistical distance.
        z = Decimal(self.tail) / self.sigma
        return Decimal(2) * (Decimal("0.5") * (-(z * z) / Decimal(2)).exp())


def _uniform_256(source: Callable[[int], bytes]) -> Decimal:
    raw = source(32)
    if len(raw) != 32:
        raise GaussianError("random source returned wrong length")
    return Decimal(int.from_bytes(raw, "big")) / Decimal(1 << 256)


def sample_truncated(profile: GaussianProfile, source: Callable[[int], bytes]) -> int:
    """Sample from the explicitly normalized finite support by inverse CDF."""
    weights = profile.weights
    total = profile.total_weight
    target = _uniform_256(source) * total
    running = Decimal(0)
    for value, weight in zip(profile.support, weights):
        running += weight
        if target < running:
            return value
    return profile.support[-1]


def shake_source(seed: bytes) -> Callable[[int], bytes]:
    if not seed:
        raise GaussianError("seed cannot be empty")
    counter = 0

    def source(count: int) -> bytes:
        nonlocal counter
        result = shake_256(seed + counter.to_bytes(8, "big")).digest(count)
        counter += 1
        return result

    return source


def empirical_histogram(profile: GaussianProfile, seed: bytes, samples: int) -> dict[int, int]:
    if samples <= 0:
        raise GaussianError("sample count must be positive")
    source = shake_source(seed)
    histogram = {value: 0 for value in profile.support}
    for _ in range(samples):
        histogram[sample_truncated(profile, source)] += 1
    return histogram


def rejection_acceptance(
    response: Sequence[int],
    shift: Sequence[int],
    sigma: float,
    majorant: float,
) -> float:
    """Return the Lyubashevsky-style point acceptance probability."""
    if len(response) != len(shift) or not response:
        raise GaussianError("response and shift dimensions must match")
    if sigma <= 0 or majorant < 1:
        raise GaussianError("invalid rejection parameters")
    residual = sum((a - b) ** 2 for a, b in zip(response, shift))
    observed = sum(a * a for a in response)
    return min(1.0, exp((residual - observed) / (2 * sigma * sigma)) / majorant)
