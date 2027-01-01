"""Pins for the hmc campaign survivors `commitment_row_count_not_checked` and
`commitment_params_not_checked` (`tools/mutate_hmc.py`, target `pqct/hmc.py`).

Both guards in `verify_opening` return False BEFORE `key.commit(message,
randomness)` runs. The earlier record called them redundant because a commitment
of the wrong length or ring never equals the recomputed one. That is true when
`key.commit` succeeds, but `key.commit` reads `.params` from every opening value
and an AttributeError is not in the verifier's caught set. So with an opening
whose values are not ring elements, the shipped verifier answers False on a
malformed commitment while either mutant lets the AttributeError escape. The
return value differs, so neither guard is equivalent.

Each arm below was shown to pass on the pristine module and to fail with the
mutant served at import (2026-12-26, `tools/audit_behavioural_kills.py hmc`).

SINCE 2026-12-31 the verifier catches AttributeError itself and takes only a
tuple or list as the commitment, so an opening that is not ring elements gives
False with or without either guard. The arms below still hold, but they no
longer separate the mutants: a wrong-length or foreign-ring commitment never
equals the recomputed one, which makes both guards redundant again, and both
mutants are recorded as equivalent in `docs/BEHAVIOURAL_AUDIT_20261226.md`.
"""
from __future__ import annotations

from pqct.hmc import HMCError, verify_opening
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_commitment import RingElement, ToyParameters

P = ToyParameters(n=4, q=17, k=2)
OTHER = ToyParameters(n=4, q=97, k=2)
KEY = generate_hmc_key(b"hmc-guard-pins", P, randomness_width=2, message_width=3)


class _NotARingElement:
    """An opening value with no `.params`: `key.commit` refuses it (HMCError)."""


def _good_opening() -> tuple[tuple[RingElement, ...], tuple[RingElement, ...]]:
    message = tuple(RingElement.from_coeffs((i, 1, 0, 2), P) for i in range(3))
    randomness = tuple(RingElement.from_coeffs((0, i, 1, 1), P) for i in range(2))
    return message, randomness


def _bad_opening() -> tuple[tuple[object, ...], tuple[object, ...]]:
    return ((_NotARingElement(),) * KEY.message_width,
            (_NotARingElement(),) * KEY.randomness_width)


def test_the_fixture_opens_and_the_bad_opening_really_reaches_commit() -> None:
    message, randomness = _good_opening()
    good = KEY.commit(message, randomness)
    assert len(good) == KEY.ring_rows
    assert verify_opening(KEY, good, message, randomness) is True
    bad_message, bad_randomness = _bad_opening()
    try:
        KEY.commit(bad_message, bad_randomness)
    except HMCError:
        pass
    else:  # pragma: no cover - the premise of both pins
        raise AssertionError("commit accepted opening values without .params")


def test_a_wrong_length_commitment_is_refused_before_the_opening_is_read() -> None:
    """`commitment_row_count_not_checked`: the mutant raises AttributeError."""
    message, randomness = _good_opening()
    good = KEY.commit(message, randomness)
    bad_message, bad_randomness = _bad_opening()
    for wrong in ((), good[:-1], good + good[:1]):
        assert verify_opening(KEY, wrong, bad_message, bad_randomness) is False


def test_a_foreign_ring_commitment_is_refused_before_the_opening_is_read() -> None:
    """`commitment_params_not_checked`: the mutant raises AttributeError."""
    message, randomness = _good_opening()
    good = KEY.commit(message, randomness)
    foreign = tuple(RingElement(e.coeffs, OTHER) for e in good)
    bad_message, bad_randomness = _bad_opening()
    for wrong in (foreign, (*good[:-1], foreign[-1])):
        assert len(wrong) == KEY.ring_rows
        assert verify_opening(KEY, wrong, bad_message, bad_randomness) is False
