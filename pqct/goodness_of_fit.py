"""Pure-stdlib chi-square goodness-of-fit test (no scipy/numpy dependency).

Tests whether an empirical sample matches a CLAIMED discrete distribution --
e.g. whether honest/simulator marginal coefficients actually follow the
paper's stated D_sigma law, not just whether they match each other (which
the marginal TV comparison in shvzk_empirical_stats.py already checks).

The regularized incomplete gamma function is implemented from a standard
series/continued-fraction algorithm (Numerical Recipes 6.2), plus a series
for shapes below 1/2 that never forms Q as 1 - P. It is checked against
closed forms written in tests/test_mutation_survivors_goodness_of_fit.py
(Q(1, x) = e^-x, Q(1/2, x) = erfc(sqrt x), the recurrence, and
Q(a, x) ~ a E1(x) for a tiny shape) and against four hard-coded reference
values in tests/test_goodness_of_fit.py. Neither file imports scipy, and
pqct itself declares zero dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from math import exp, expm1, inf, lgamma, log, log1p
from typing import Mapping, Sequence


class GoodnessOfFitError(ValueError):
    """Invalid goodness-of-fit input."""


# Iteration budget for both incomplete-gamma expansions. Sized from measurement, not
# taste: the series needs 501 iterations at a=4339 (df=8678) and 7,094 at a=1e6
# (df=2e6); the continued fraction needs 1,850 at a=1e7. 500 silently truncated
# every evaluation from df=8678 on, so the published p-value was a partial sum.
_ITMAX = 100000
_EPS = 1e-14
_TINY = 1e-290


def _gammainc_series(a: float, x: float) -> float:
    """Regularized lower incomplete gamma P(a,x) via power series (x<a+1)."""
    if x < 0:
        raise GoodnessOfFitError("x must be nonnegative")
    if x == 0:
        return 0.0
    log_prefactor = -x + a * log(x) - lgamma(a)
    term = 1.0 / a
    total = term
    n = a
    for _ in range(_ITMAX):
        n += 1.0
        term *= x / n
        total += term
        if abs(term) < abs(total) * _EPS:
            break
    else:
        # A partial sum is not a p-value. Before this, the loop fell out of its
        # budget and returned whatever the last term happened to be: at df=2e6
        # the chi-square mean (true p=0.500) was published as 0.808, a 62%
        # error, with nothing anywhere saying the expansion had not converged.
        raise GoodnessOfFitError(
            "gamma series did not converge in %d iterations "
            "(a=%r, x=%r): refusing to publish a partial sum"
            % (_ITMAX, a, x))
    result = total * exp(log_prefactor)
    return min(1.0, max(0.0, result))


def _gammaincc_cf(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a,x) via continued fraction (x>=a+1)."""
    if x < 0:
        raise GoodnessOfFitError("x must be nonnegative")
    log_prefactor = -x + a * log(x) - lgamma(a)
    b = x + 1.0 - a
    c = 1.0 / _TINY
    d = 1.0 / b
    h = d
    for i in range(1, _ITMAX + 1):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < _TINY:
            d = _TINY
        c = b + an / c
        if abs(c) < _TINY:
            c = _TINY
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _EPS:
            break
    else:
        # Same rule as the series: an unconverged fraction is a limit, not a
        # result. Named separately because the two branches fail at different
        # rates and a shared message would not say which one ran out.
        raise GoodnessOfFitError(
            "gamma continued fraction did not converge in %d iterations "
            "(a=%r, x=%r): refusing to publish a partial result"
            % (_ITMAX, a, x))
    result = exp(log_prefactor) * h
    return min(1.0, max(0.0, result))


_EULER_GAMMA = 0.5772156649015329


def _zeta_minus_one(k: int) -> float:
    """zeta(k) - 1 for k >= 2: a direct sum to n = 39, then the Euler-Maclaurin tail."""
    n0 = 40
    head = sum(float(n) ** -k for n in range(n0 - 1, 1, -1))
    tail = (n0 ** (1 - k) / (k - 1) + n0 ** -k / 2.0
            + k * n0 ** (-k - 1) / 12.0
            - k * (k + 1) * (k + 2) * n0 ** (-k - 3) / 720.0
            + k * (k + 1) * (k + 2) * (k + 3) * (k + 4) * n0 ** (-k - 5) / 30240.0)
    return head + tail


_ZETA_MINUS_ONE = tuple(_zeta_minus_one(k) for k in range(2, 60))


def _lgamma1p(a: float) -> float:
    """log Gamma(1 + a) for 0 < a < 1/2, to full relative precision as a -> 0.

    math.lgamma(1.0 + a) rounds 1 + a first, which costs a relative error of
    about 1e-16 / a. Abramowitz & Stegun 6.1.33 instead:
    log Gamma(1 + a) = -log(1 + a) + a (1 - gamma) + sum (-a)^k (zeta(k) - 1) / k.
    """
    total = 0.0
    power = -a
    for k, z in enumerate(_ZETA_MINUS_ONE, start=2):
        power *= -a
        total += z * power / k
    return -log1p(a) + a * (1.0 - _EULER_GAMMA) + total


def _gammaincc_small_shape(a: float, x: float) -> float:
    """Q(a,x) for 0 < a < 1/2 and 0 < x < a+1, without forming 1 - P.

    P(a,x) = x^a / Gamma(a) * sum_{n>=0} (-x)^n / (n! (a+n)); the n = 0 term is
    x^a / Gamma(1+a), so Q = -expm1(a log x - log Gamma(1+a)) minus the rest.
    For a tiny shape Q is about a E1(x) while P is about 1, and 1 - P kept
    only the digits left after that cancellation: Q(1e-12, 0.5) was 0.7% off.
    """
    log_x = log(x)
    head = -expm1(a * log_x - _lgamma1p(a))
    total = 0.0
    factor = 1.0
    for n in range(1, 60):  # x < 1.5, so x^n / n! is below 1e-60 by n = 60
        factor *= -x / n
        total += factor / (a + n)
    result = head - exp(a * log_x - lgamma(a)) * total
    return min(1.0, max(0.0, result))


def regularized_gamma_q(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a,x) = 1 - P(a,x)."""
    if a <= 0:
        raise GoodnessOfFitError("a must be positive")
    if x < 0:
        raise GoodnessOfFitError("x must be nonnegative")
    if x == 0:
        return 1.0
    if x < a + 1.0:
        if a < 0.5:
            return _gammaincc_small_shape(a, x)
        return 1.0 - _gammainc_series(a, x)
    return _gammaincc_cf(a, x)


def chi_square_p_value(statistic: float, degrees_of_freedom: int) -> float:
    """P(X >= statistic) for X ~ chi-square(degrees_of_freedom).

    This is Q(k/2, statistic/2), the regularized upper incomplete gamma
    function -- the standard closed form for the chi-square survival
    function (see e.g. Abramowitz & Stegun 26.4.19, or Numerical Recipes
    section 6.2). Checked against closed forms for small degrees of
    freedom in tests/test_mutation_survivors_goodness_of_fit.py.
    """
    if degrees_of_freedom <= 0:
        raise GoodnessOfFitError("degrees_of_freedom must be positive")
    if statistic < 0:
        raise GoodnessOfFitError("statistic must be nonnegative")
    return regularized_gamma_q(degrees_of_freedom / 2.0, statistic / 2.0)


@dataclass(frozen=True)
class ChiSquareResult:
    statistic: float
    degrees_of_freedom: int
    p_value: float
    bins_used: int
    total_samples: int
    merged_low_expected_bins: int


def chi_square_goodness_of_fit(
    observed_counts: Mapping[int, int],
    expected_probabilities: Mapping[int, Decimal],
    *,
    min_expected: float = 5.0,
) -> ChiSquareResult:
    """Test whether observed_counts follows expected_probabilities.

    Bins with expected count below min_expected are merged into adjacent
    bins (standard chi-square practice; Cochran's rule of thumb) so the
    asymptotic chi-square approximation stays valid. Any support value in
    observed_counts missing from expected_probabilities is an error --
    the caller's claimed distribution must cover the full observed
    support, or the test is not well-posed. An observation on a value the
    claimed law gives probability 0 refutes the law outright: the result
    then carries statistic inf and p_value 0.0, whatever the other bins say,
    provided at least two merged bins remain; with fewer, the "fewer than 2
    usable bins" refusal is raised instead.
    merged_low_expected_bins is the number of support values absorbed into a
    neighbour (or, with zero expectation and no observation, dropped), so it
    always equals the support size minus bins_used.
    """
    if min_expected <= 0:
        raise GoodnessOfFitError("min_expected must be positive")
    total = sum(observed_counts.values())
    if total <= 0:
        raise GoodnessOfFitError("observed_counts must have positive total")
    prob_total = sum(expected_probabilities.values())
    if abs(prob_total - 1) > Decimal("1e-9"):
        raise GoodnessOfFitError(
            f"expected_probabilities must sum to 1, got {prob_total}"
        )
    missing = set(observed_counts) - set(expected_probabilities)
    if missing:
        raise GoodnessOfFitError(
            f"expected_probabilities missing support values: {sorted(missing)}"
        )
    support = sorted(expected_probabilities)
    # Before this, such a sample was merged into a neighbour or, trailing,
    # left out of every bin: 50, 50 and one impossible value gave p = 0.92.
    impossible = [value for value in support
                  if expected_probabilities[value] == 0
                  and observed_counts.get(value, 0) > 0]
    observed = [observed_counts.get(value, 0) for value in support]
    expected = [float(expected_probabilities[value]) * total for value in support]

    merged_observed: list[float] = []
    merged_expected: list[float] = []
    merged_count = 0
    pending_observed = 0.0
    pending_expected = 0.0
    for obs, exp_count in zip(observed, expected):
        pending_observed += obs
        pending_expected += exp_count
        if pending_expected >= min_expected:
            merged_observed.append(pending_observed)
            merged_expected.append(pending_expected)
            pending_observed = 0.0
            pending_expected = 0.0
        else:
            merged_count += 1
    if pending_expected > 0:
        # Each value in the remainder was already counted when it fell short;
        # counting the merge again made a trailing merge report one bin more
        # than a leading one (4 bins to 2 reported 3).
        if merged_expected:
            merged_observed[-1] += pending_observed
            merged_expected[-1] += pending_expected
        else:
            merged_observed.append(pending_observed)
            merged_expected.append(pending_expected)
    if len(merged_expected) < 2:
        raise GoodnessOfFitError(
            "fewer than 2 usable bins after merging low-expected-count "
            "bins; increase sample size or widen expected support"
        )
    statistic = sum(
        (obs - exp_count) ** 2 / exp_count
        for obs, exp_count in zip(merged_observed, merged_expected)
    )
    degrees_of_freedom = len(merged_expected) - 1
    p_value = chi_square_p_value(statistic, degrees_of_freedom)
    if impossible:
        statistic, p_value = inf, 0.0
    return ChiSquareResult(
        statistic=statistic,
        degrees_of_freedom=degrees_of_freedom,
        p_value=p_value,
        bins_used=len(merged_expected),
        total_samples=total,
        merged_low_expected_bins=merged_count,
    )


__all__ = [
    "ChiSquareResult",
    "GoodnessOfFitError",
    "chi_square_goodness_of_fit",
    "chi_square_p_value",
    "regularized_gamma_q",
]
