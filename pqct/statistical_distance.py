"""Conservative statistical-distance bounds for finite Gaussian experiments.

This module proves only distributional facts about the finite-support reference
samplers used by the research harness. It does not assert that the harness
implements Gao's exact D_1/D_2/D_3 conventions, and it does not prove SHVZK,
soundness, or Fiat--Shamir security.

All bounds use total variation distance. A bound returned by this module is an
upper bound under ideal real-arithmetic sampling; the Decimal inverse-CDF
implementation needs a separate numerical-rounding audit.

Every public function computes in its own Decimal context (80 digits and the
widest exponent range), so its digits do not depend on the caller's context or
thread. Non-finite inputs are refused by name.
"""

from __future__ import annotations

import functools
from decimal import MAX_EMAX, MIN_EMIN, Context, Decimal, localcontext
from typing import Iterable

_DECIMAL_PRECISION = 80


class StatisticalDistanceError(ValueError):
    """Invalid statistical-distance input."""


def _at_module_precision(function):
    """Run ``function`` in this module's own Decimal context, not the caller's."""

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        with localcontext(Context(prec=_DECIMAL_PRECISION, Emax=MAX_EMAX, Emin=MIN_EMIN)):
            return function(*args, **kwargs)

    return wrapper


def _is_finite(value) -> bool:
    return Decimal(value).is_finite()


def _validate_profile(sigma: Decimal, tail: int) -> None:
    if not _is_finite(sigma):
        raise StatisticalDistanceError("sigma must be finite")
    if sigma <= 0:
        raise StatisticalDistanceError("sigma must be positive")
    if tail < 0:
        raise StatisticalDistanceError("tail must be nonnegative")


def _weight(sigma: Decimal, value: int) -> Decimal:
    return (-(Decimal(value * value) / (Decimal(2) * sigma * sigma))).exp()


def _one_minus_ratio(log_ratio: Decimal) -> Decimal:
    """Return ``1 - exp(log_ratio)`` for ``log_ratio < 0`` without cancellation.

    For ``x = -log_ratio < 1`` it sums ``x - x^2/2! + x^3/3! - ...``, whose
    terms alternate and fall in magnitude, so the result keeps its digits where
    the subtraction ``1 - exp(-x)`` rounds to 0 for a large sigma.
    """
    x = -log_ratio
    if x >= 1:
        return Decimal(1) - log_ratio.exp()
    total = Decimal(0)
    term = x
    k = 1
    while total + term != total:
        total += term
        k += 1
        term = -term * x / k
    return total


@_at_module_precision
def finite_normalizer(sigma: Decimal, tail: int) -> Decimal:
    """Return the unnormalised mass on ``[-tail, tail]``."""
    _validate_profile(sigma, tail)
    return sum((_weight(sigma, value) for value in range(-tail, tail + 1)), Decimal(0))


@_at_module_precision
def omitted_unnormalized_mass_upper_bound(sigma: Decimal, tail: int) -> Decimal:
    """Upper-bound the two-sided unnormalised mass outside finite support.

    For ``t = tail + 1``, the positive tail is bounded by

        exp(-t^2/(2*sigma^2)) / (1 - exp(-(2*t+1)/(2*sigma^2))).

    This is a discrete geometric bound, not a continuous Gaussian
    approximation. It is conservative and uses no floating-point ``erfc``.
    The denominator is summed as a series when its exponent is below 1, so a
    large sigma gives a finite bound instead of a division by zero.
    """
    _validate_profile(sigma, tail)
    first = tail + 1
    first_weight = _weight(sigma, first)
    log_ratio = -(Decimal(2 * first + 1) / (Decimal(2) * sigma * sigma))
    return (Decimal(2) * first_weight) / _one_minus_ratio(log_ratio)


@_at_module_precision
def truncation_tv_upper_bound(sigma: Decimal, tail: int) -> Decimal:
    """Bound TV between infinite and renormalized finite discrete Gaussians.

    The exact TV distance for truncation is the omitted infinite-support mass.
    If ``U`` bounds the omitted unnormalised mass and ``Z_T`` is the retained
    unnormalised mass, then TV is at most ``U/(Z_T+U)``. No cap at 1 is
    needed: ``Z_T >= 1`` and ``U >= 0``, so the ratio is below 1 and its
    correctly rounded quotient is at most 1.
    """
    retained = finite_normalizer(sigma, tail)
    omitted = omitted_unnormalized_mass_upper_bound(sigma, tail)
    return omitted / (retained + omitted)


@_at_module_precision
def product_tv_union_bound(component_bounds: Iterable[Decimal]) -> Decimal:
    """Use the coupling/union bound for independent component distributions."""
    total = Decimal(0)
    for value in component_bounds:
        if not _is_finite(value):
            raise StatisticalDistanceError("component TV bounds must be in [0, 1]")
        if value < 0 or value > 1:
            raise StatisticalDistanceError("component TV bounds must be in [0, 1]")
        total += value
    return min(Decimal(1), total)


@_at_module_precision
def gaussian_product_tv_upper_bound(
    sigma: Decimal,
    tail: int,
    coordinate_count: int,
) -> Decimal:
    """Bound TV for ``coordinate_count`` independent truncated coordinates.

    The profile is checked even when ``coordinate_count`` is 0.
    """
    if coordinate_count < 0:
        raise StatisticalDistanceError("coordinate count must be nonnegative")
    per_coordinate = truncation_tv_upper_bound(sigma, tail)
    return product_tv_union_bound(
        per_coordinate for _ in range(coordinate_count)
    )


@_at_module_precision
def inverse_cdf_grid_tv_upper_bound(support_size: int, uniform_bits: int = 256) -> Decimal:
    """Bound ideal inverse-CDF grid quantization error.

    Convention: the sampler draws one integer ``U`` uniformly from
    ``{0,...,M-1}``, with ``M=2**uniform_bits``, uses ``u=U/M``, and returns the
    first support point whose exact cumulative mass is strictly greater than
    ``u``. Under this fixed floor-grid convention, replacing continuous
    ``u~Uniform[0,1)`` by the grid changes each CDF-bin probability by at most
    one grid cell; ``support_size/M`` is a conservative union bound. This does
    not include Decimal exponent, summation, or comparison rounding, seed/XOF
    modelling, or rejection conditioning.
    """
    if support_size <= 0 or uniform_bits <= 0:
        raise StatisticalDistanceError("support size and uniform bits must be positive")
    return min(Decimal(1), Decimal(support_size) / Decimal(1 << uniform_bits))


@_at_module_precision
def conditioned_tv_upper_bound(base_tv: Decimal, acceptance_lower_bound: Decimal) -> Decimal:
    """Bound TV after conditioning both laws on an event.

    If the unconditioned laws have TV at most ``base_tv`` and both acceptance
    probabilities are at least ``acceptance_lower_bound``, the conditioned TV
    is at most ``2*base_tv/acceptance_lower_bound``. This intentionally loose
    bound is safe for rejection experiments; it says nothing if the acceptance
    lower bound is absent or if the two samplers use different events.
    """
    if not _is_finite(base_tv):
        raise StatisticalDistanceError("base TV must be in [0, 1]")
    if base_tv < 0 or base_tv > 1:
        raise StatisticalDistanceError("base TV must be in [0, 1]")
    if not _is_finite(acceptance_lower_bound):
        raise StatisticalDistanceError("acceptance lower bound must be in (0, 1]")
    if acceptance_lower_bound <= 0 or acceptance_lower_bound > 1:
        raise StatisticalDistanceError("acceptance lower bound must be in (0, 1]")
    return min(Decimal(1), (Decimal(2) * base_tv) / acceptance_lower_bound)


__all__ = [
    "StatisticalDistanceError",
    "conditioned_tv_upper_bound",
    "finite_normalizer",
    "gaussian_product_tv_upper_bound",
    "inverse_cdf_grid_tv_upper_bound",
    "omitted_unnormalized_mass_upper_bound",
    "product_tv_union_bound",
    "truncation_tv_upper_bound",
]
