"""The seven mutants the `gaussian` campaign left alive, each now killed by value.

`tools/mutate_gaussian.py` measured 2026-12-23: 16 mutants, 9 killed, 7
survived. Three survivors dropped an input check, two changed a published figure
(the omitted-tail bound and the uniform denominator), and two changed the
rejection acceptance probability. Expected values here are computed from the
stated formulas with `fractions`/`math`, not by calling the module again.
"""
from __future__ import annotations

import math
from decimal import Decimal
from fractions import Fraction

import pytest

from pqct.gaussian import (
    GaussianError,
    GaussianProfile,
    _uniform_256,
    empirical_histogram,
    rejection_acceptance,
)


@pytest.mark.parametrize("flag", [True, False])
def test_a_boolean_sigma_is_refused_by_type(flag: bool) -> None:
    # False would also be refused by the ordering check, so the message matters.
    with pytest.raises(GaussianError, match="sigma must be a Decimal or int"):
        GaussianProfile(flag, 3)


@pytest.mark.parametrize("sigma, tail", [(2, 2), (3, 6), (2, 10)])
def test_the_omitted_tail_bound_counts_both_sides(sigma: int, tail: int) -> None:
    """Two sides of (1/2) exp(-z^2/2) is exp(-z^2/2), with z = tail/sigma."""
    bound = GaussianProfile(Decimal(sigma), tail).omitted_two_sided_tail_bound
    assert math.isclose(float(bound), math.exp(-(tail / sigma) ** 2 / 2),
                        rel_tol=1e-12)


def test_the_uniform_draw_divides_by_two_to_the_256() -> None:
    top = _uniform_256(lambda count: b"\xff" * count)
    assert top < 1
    # Within 80-digit rounding of 1 - 2^-256; dividing by 2^256 - 1 gives 1.
    assert abs(Fraction(top) - (1 - Fraction(1, 1 << 256))) < Fraction(1, 10 ** 79)
    assert _uniform_256(lambda count: b"\x80" + b"\x00" * 31) == Decimal("0.5")


@pytest.mark.parametrize("length", [0, 31, 33, 64])
def test_a_source_of_the_wrong_length_is_refused(length: int) -> None:
    with pytest.raises(GaussianError, match="wrong length"):
        _uniform_256(lambda count: b"\x01" * length)


@pytest.mark.parametrize("samples", [0, -1])
def test_an_empty_histogram_request_is_refused(samples: int) -> None:
    with pytest.raises(GaussianError, match="sample count must be positive"):
        empirical_histogram(GaussianProfile(Decimal(2), 3), b"seed", samples)


@pytest.mark.parametrize("response, shift, sigma, majorant", [
    ((0, 0), (1, 1), 2.0, 1.0),     # residual > observed: exponent positive, capped
    ((3, 1), (1, 0), 4.0, 1.5),     # observed > residual: genuinely below 1
    ((5, -2), (2, -1), 3.0, 2.0),
    ((0, 1), (0, 0), 2.0, 4.0),     # zero shift leaves exactly 1/majorant
])
def test_acceptance_follows_the_formula(response, shift, sigma, majorant) -> None:
    inner = sum(r * s for r, s in zip(response, shift))
    norm = sum(s * s for s in shift)
    expected = min(1.0, math.exp((norm - 2 * inner) / (2 * sigma ** 2)) / majorant)
    assert math.isclose(rejection_acceptance(response, shift, sigma, majorant),
                        expected, rel_tol=1e-12)


def test_acceptance_cases_are_not_all_capped() -> None:
    """The cap hides the exponent, so some case above must fall below it."""
    assert rejection_acceptance((3, 1), (1, 0), 4.0, 1.5) < 1 / 1.5
    assert rejection_acceptance((0, 1), (0, 0), 2.0, 4.0) == 0.25
