"""Behavioural pins for the ring_commitment campaign survivors
`from_rows_length_not_checked` and `matrix_vector_param_mismatch_accepted`.

Each arm calls the real `pqct.ring_commitment` module (no copy built from
file text) and was shown to fail with the mutant served at import
(2026-12-26), while passing on the pristine module.

* `from_rows_length_not_checked`: the row-count refusal in `Vector.from_rows`
  runs BEFORE any row is turned into a ring element. Without it, a wrong row
  count is reported as whatever the first bad row trips on (a coefficient
  count error, or a conversion error from `int`), or a row iterator is
  consumed before the constructor's own count check refuses. The pins check
  the exception class and message that the caller sees.

* `matrix_vector_param_mismatch_accepted`: for a Vector that satisfies its
  own constructor invariant the later `RingElement._same_params` refusal
  yields the same ValueError, so the guard only decides on a vector whose
  stated `params` disagree with its elements' params. Such a vector is still
  an instance of `Vector` (a subclass that relaxes `__post_init__`); the pin
  requires `mul_vector` to refuse it on the vector's stated ring rather than
  silently multiplying its elements.
"""

from __future__ import annotations

import pytest

import pqct.ring_commitment as R

BIG = R.ToyParameters(n=8, q=12289, k=2)
SMALL = R.ToyParameters(n=8, q=17, k=2)


def _matrix(params):
    rows = tuple(
        tuple(R.RingElement.from_coeffs(range(i + j, i + j + params.n), params)
              for j in range(params.k))
        for i in range(params.k)
    )
    return R.Matrix(rows, params)


# ------------------------------------------------ from_rows_length_not_checked


def test_from_rows_reports_the_row_count_before_a_short_row():
    # one row (k == 2) and that row has 7 coefficients (n == 8)
    with pytest.raises(R.EncodingError) as info:
        R.Vector.from_rows(((1,) * 7,), BIG)
    assert str(info.value) == "wrong vector length"


def test_from_rows_reports_the_row_count_before_a_non_numeric_row():
    with pytest.raises(R.EncodingError) as info:
        R.Vector.from_rows((("x",) * 8,), BIG)
    assert str(info.value) == "wrong vector length"


def test_from_rows_does_not_consume_rows_when_the_count_is_wrong():
    consumed = []

    def row():
        for c in range(8):
            consumed.append(c)
            yield c

    with pytest.raises(R.EncodingError, match="wrong vector length"):
        R.Vector.from_rows((row(), row(), row()), BIG)
    assert consumed == []


# --------------------------------------- matrix_vector_param_mismatch_accepted


class _LaxVector(R.Vector):
    """A Vector subclass that skips the constructor's consistency checks."""

    def __post_init__(self) -> None:  # noqa: D401 - deliberately lax
        return None


def test_mul_vector_refuses_a_vector_stated_in_another_ring():
    matrix = _matrix(BIG)
    elements = tuple(R.RingElement.from_coeffs((1,) * 8, BIG) for _ in range(2))
    vector = _LaxVector(elements, SMALL)

    with pytest.raises(ValueError) as info:
        matrix.mul_vector(vector)
    assert type(info.value) is ValueError
    assert str(info.value) == "parameter mismatch"


def test_mul_vector_still_multiplies_a_consistent_vector():
    # control: the same elements under the matrix's own ring multiply fine
    matrix = _matrix(BIG)
    elements = tuple(R.RingElement.from_coeffs((1,) * 8, BIG) for _ in range(2))
    product = matrix.mul_vector(_LaxVector(elements, BIG))
    assert product.params == BIG
    assert len(product.elements) == BIG.k
