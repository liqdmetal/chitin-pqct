"""The six mutants the `challenge` campaign left alive, each now killed by value.

`tools/mutate_challenge.py` measured 2026-12-23: 12 mutants, 6 killed, 6
survived. Five survivors deleted a constructor check of `SparseChallenge`; the
sixth accepted biased candidates in `_bounded_uniform`. Each arm below feeds the
constructor an input that ONLY the deleted check refuses (every later check
passes), so another guard cannot take the credit. The message is asserted for the
same reason. The sampler arms compare against a reference written here from the
definition, over seeds where the rejected byte really occurs.
"""
from __future__ import annotations

from hashlib import shake_256

import pytest

from pqct.challenge import (
    ChallengeError,
    SparseChallenge,
    _bounded_uniform,
    sample_sparse_challenge,
)
from pqct.ring_commitment import RingElement, ToyParameters

PARAMS = ToyParameters(n=8, q=12289, k=1)


def _element(**coefficients: int) -> RingElement:
    values = [0] * PARAMS.n
    for name, value in coefficients.items():
        values[int(name[1:])] = value
    return RingElement.from_coeffs(values, PARAMS)


def test_control_a_member_of_the_set_is_accepted() -> None:
    challenge = SparseChallenge(_element(c0=5, c7=-5), (0, 7), (5, -5))
    assert challenge.hamming_weight == 2


@pytest.mark.parametrize("positions, coefficients, element, message", [
    # zip() truncates, so without the length check both of these match.
    ((0, 7), (5, 5, 5), _element(c0=5, c7=5), "dimensions differ"),
    ((0, 7), (5,), _element(c0=5), "dimensions differ"),
    # Sorted, top coefficient present, one magnitude, element matches.
    ((7, 7), (5, 5), _element(c7=5), "must be unique"),
    ((7, 0), (5, 5), _element(c0=5, c7=5), "must be sorted"),
    # All-zero coefficients share the single magnitude 0.
    ((0, 7), (0, 0), _element(), "must be nonzero"),
    # Metadata is a valid member; the element is a different one.
    ((0, 7), (5, 5), _element(c0=5, c7=-5), "does not match element"),
    ((0, 7), (5, 5), _element(c0=5, c3=5, c7=5), "does not match element"),
])
def test_each_constructor_check_refuses_its_own_defect(
        positions, coefficients, element, message) -> None:
    with pytest.raises(ChallengeError, match=message):
        SparseChallenge(element, positions, coefficients)


def _reference(seed: bytes, label: bytes, count: int, bound: int):
    """(accepted values, rejected count) for a one-byte bound."""
    assert bound < 256
    largest_multiple = 256 // bound * bound
    out, rejected, block = [], 0, 0
    while len(out) < count:
        data = shake_256(seed + label + block.to_bytes(8, "big")).digest(64)
        block += 1
        for byte in data:
            if len(out) == count:
                break
            if byte < largest_multiple:
                out.append(byte % bound)
            else:
                rejected += 1
    return out, rejected


@pytest.mark.parametrize("bound", [3, 7, 100, 200])
def test_the_bounded_draw_rejects_the_biased_tail(bound: int) -> None:
    rejected_total = 0
    for index in range(8):
        seed = b"bias-%d" % index
        expected, rejected = _reference(seed, b"positions", 256, bound)
        rejected_total += rejected
        assert _bounded_uniform(seed, b"positions", 256, bound) == expected
    assert rejected_total > 0, "no biased byte occurred, so nothing was tested"


def test_sampled_challenges_still_construct() -> None:
    for weight in range(1, PARAMS.n + 1):
        assert sample_sparse_challenge(b"s", PARAMS, weight, 2).weight == weight
