"""The six mutants the `matrix_generation` campaign left alive, now killed.

`tools/mutate_matrix_generation.py` measured 2026-12-23: 14 mutants, 8 killed, 6
survived. Two of them survived because `generate_hmc_key` repeats the check, and
`from_coeffs` reduces mod q again, so the helper's own contract was never read:
it is asserted here directly. The sampling arms compare against a reference
written from the definition, over streams where the boundary candidate occurs.
"""
from __future__ import annotations

from hashlib import shake_256

import pytest

from pqct.hmc import HMCError
from pqct.matrix_generation import _sample_coefficients, generate_hmc_key
from pqct.ring_commitment import ToyParameters


def _reference(seed: bytes, label: bytes, count: int, q: int):
    """(values, number of candidates exactly equal to the rejection bound)."""
    width = 1
    while 256 ** width <= q:
        width += 1
    bound = 256 ** width // q * q
    out, at_bound, block = [], 0, 0
    while len(out) < count:
        data = shake_256(seed + label + block.to_bytes(8, "big")).digest(64 * width)
        block += 1
        for start in range(0, len(data), width):
            if len(out) == count:
                break
            candidate = int.from_bytes(data[start:start + width], "big")
            at_bound += candidate == bound
            if candidate < bound:
                out.append(candidate % q)
    return out, at_bound


@pytest.mark.parametrize("seed, label, count, q", [
    (b"", b"label", 4, 17),
    (b"seed", b"", 4, 17),
    (b"seed", b"label", 0, 17),
    (b"seed", b"label", -1, 17),
    (b"seed", b"label", 4, 1),
])
def test_the_sampler_refuses_invalid_input_itself(seed, label, count, q) -> None:
    with pytest.raises(ValueError, match="invalid matrix sampler input"):
        _sample_coefficients(seed, label, count, q)


# 17 and 97: one byte. 193 and 251: bit length exactly 8, where an extra byte
# would creep in. 12289: two bytes.
@pytest.mark.parametrize("q", [17, 97, 193, 251, 12289])
def test_the_sampler_matches_the_definition(q: int) -> None:
    for index in range(4):
        seed = b"matrix-%d" % index
        expected, _ = _reference(seed, b"L", 512, q)
        values = _sample_coefficients(seed, b"L", 512, q)
        assert values == expected
        assert all(0 <= value < q for value in values)


def test_a_candidate_equal_to_the_bound_is_rejected() -> None:
    """q=17 has bound 255, a byte that occurs once in 256 draws."""
    expected, at_bound = _reference(b"boundary", b"L", 4096, 17)
    assert at_bound > 0, "the boundary byte never occurred, so nothing was tested"
    assert _sample_coefficients(b"boundary", b"L", 4096, 17) == expected


def test_zero_ring_rows_is_refused_by_the_row_guard() -> None:
    params = ToyParameters(n=8, q=17, k=1)
    for rows in (0, -1):
        with pytest.raises(HMCError, match="ring row count must be positive"):
            generate_hmc_key(b"seed", params, 1, 1, ring_rows=rows)
