"""Hostile-input pins for the challenge samplers and the opening verifiers.

Each arm is an input found by an adversarial hunt on 2026-12-30 that the code
accepted and answered wrongly, or let escape as an AttributeError. The
controls show the honest path is unchanged.
"""

from __future__ import annotations

import pytest

from pqct import hmc
from pqct.challenge import ChallengeError, SparseChallenge, sample_sparse_challenge
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_challenge import (
    RingChallengeError,
    RingChallengeParameters,
    derive_ring_challenge,
)
from pqct.ring_commitment import RingElement, ToyParameters, verify_opening

P = ToyParameters(n=8, q=12289, k=2)
ZERO = RingElement.zero(P)


def el(*coeffs):
    return RingElement.from_coeffs(coeffs + (0,) * (8 - len(coeffs)), P)


# ---- a fractional bound gave the zero challenge ---------------------------

@pytest.mark.parametrize("bound", (0.5, 0.999, 2.5, True))
def test_ring_challenge_parameters_refuse_a_non_integer_bound(bound) -> None:
    with pytest.raises(RingChallengeError) as caught:
        RingChallengeParameters(weight=3, coefficient_bound=bound)
    assert str(caught.value) == "coefficient_bound must be an integer"


def test_ring_challenge_parameters_refuse_a_non_integer_weight() -> None:
    with pytest.raises(RingChallengeError) as caught:
        RingChallengeParameters(weight=3.0, coefficient_bound=1)
    assert str(caught.value) == "weight must be an integer"


def test_ring_challenge_parameters_refuse_a_domain_that_is_not_bytes() -> None:
    with pytest.raises(RingChallengeError) as caught:
        RingChallengeParameters(3, 1, "domain")
    assert str(caught.value) == "domain must be bytes"


@pytest.mark.parametrize(
    ("weight", "bound", "message"),
    (
        (8, 0.5, "challenge coefficient bound must be an integer"),
        (3, 2.5, "challenge coefficient bound must be an integer"),
        (3.0, 1, "challenge weight must be an integer"),
        (True, 1, "challenge weight must be an integer"),
    ),
)
def test_the_sampler_refuses_a_non_integer_setting(weight, bound, message) -> None:
    with pytest.raises(ChallengeError) as caught:
        sample_sparse_challenge(b"seed", P, weight, bound)
    assert str(caught.value) == message


def test_control_an_integer_bound_still_gives_a_challenge_of_that_weight() -> None:
    challenge = derive_ring_challenge(b"statement", P, RingChallengeParameters(3, 2), ())
    assert challenge.hamming_weight == 3
    assert sum(1 for c in challenge.element.coeffs if c) == 3
    assert {abs(c) for c in challenge.coefficients} == {2}


# ---- a coefficient that is zero in the ring passed as a member ------------

@pytest.mark.parametrize("coefficient", (P.q, -P.q, 2 * P.q))
def test_a_challenge_coefficient_that_is_zero_mod_q_is_refused(coefficient) -> None:
    with pytest.raises(ChallengeError) as caught:
        SparseChallenge(ZERO, (7,), (coefficient,))
    assert str(caught.value) == "challenge coefficients must be centred: 2 * |c| < q"


@pytest.mark.parametrize("coefficient", (P.q - 1, -1 - P.q))
def test_a_non_centred_spelling_of_a_coefficient_is_refused(coefficient) -> None:
    minus_one = el(0, 0, 0, 0, 0, 0, 0, -1)
    assert SparseChallenge(minus_one, (7,), (-1,)).coefficients == (-1,)  # control
    with pytest.raises(ChallengeError) as caught:
        SparseChallenge(minus_one, (7,), (coefficient,))
    assert str(caught.value) == "challenge coefficients must be centred: 2 * |c| < q"


def test_challenge_metadata_must_be_integers() -> None:
    one = el(0, 0, 0, 0, 0, 0, 0, 1)
    with pytest.raises(ChallengeError) as caught:
        SparseChallenge(one, (7,), (True,))
    assert str(caught.value) == "challenge metadata must be integers"


# ---- iterators dropped the commitments from the transcript ----------------

def test_commitments_given_as_iterators_derive_the_same_challenge_as_tuples() -> None:
    settings = RingChallengeParameters(3, 1)
    a = (el(1, 2), el(3))
    b = (el(9, 9, 9), el(4))

    def derive(commitments):
        return derive_ring_challenge(b"st", P, settings, commitments).element

    assert derive((a,)) != derive((b,)) != derive(())  # control: they differ
    assert derive(row for row in (a,)) == derive((a,))
    assert derive(row for row in (b,)) == derive((b,))
    assert derive((iter(a),)) == derive((a,))
    assert derive((iter(b),)) == derive((b,))


def test_a_commitment_that_is_not_a_ring_element_is_refused_by_name() -> None:
    with pytest.raises(RingChallengeError) as caught:
        derive_ring_challenge(b"st", P, RingChallengeParameters(3, 1), ((el(1), None),))
    assert str(caught.value) == "commitments must be ring elements"


# ---- a zero relaxation opened every commitment ----------------------------

KEY = generate_hmc_key(b"hostile-core", P, 3, 2, 2)


def test_a_zero_relaxation_does_not_open_an_arbitrary_commitment() -> None:
    for commitment in ((el(1, 2, 3), el(4, 5)), (el(12288), el(7, 7, 7, 7))):
        assert hmc.verify_relaxed_opening(
            KEY, commitment, ZERO, (ZERO,) * 2, (ZERO,) * 3) is False


def test_control_an_honest_relaxed_opening_is_still_accepted() -> None:
    message, randomness = (el(1), el(0, 1)), (el(1), el(2), el(3))
    commitment = KEY.commit(message, randomness)
    y = el(2)
    assert hmc.verify_opening(KEY, commitment, message, randomness) is True
    assert hmc.verify_relaxed_opening(
        KEY, commitment, y,
        tuple(y.mul(m) for m in message), tuple(y.mul(r) for r in randomness)) is True


# ---- wrong-typed parts escaped as AttributeError --------------------------

@pytest.mark.parametrize("bad", (None, 5, "x", (None, None)))
def test_hmc_verifiers_return_false_for_a_wrong_typed_part(bad) -> None:
    message, randomness = (el(1), el(0, 1)), (el(1), el(2), el(3))
    commitment = KEY.commit(message, randomness)
    assert hmc.verify_opening(KEY, bad, message, randomness) is False
    assert hmc.verify_opening(KEY, commitment, bad, randomness) is False
    assert hmc.verify_opening(KEY, commitment, message, bad) is False
    assert hmc.verify_relaxed_opening(KEY, commitment, bad, message, randomness) is False
    assert hmc.verify_relaxed_opening(KEY, commitment, el(1), bad, randomness) is False


@pytest.mark.parametrize("bad", (None, 5, "x"))
def test_ring_commitment_verify_opening_returns_false_for_a_wrong_typed_part(bad) -> None:
    assert verify_opening(bad, bad, bad, bad) is False


def test_a_commitment_that_is_not_an_ordered_sequence_is_not_an_opening() -> None:
    message, randomness = (el(1), el(0, 1)), (el(1), el(2), el(3))
    commitment = KEY.commit(message, randomness)
    assert hmc.verify_opening(KEY, list(commitment), message, randomness) is True  # control
    for unordered in (set(commitment), frozenset(commitment), iter(commitment),
                      dict.fromkeys(commitment)):
        assert hmc.verify_opening(KEY, unordered, message, randomness) is False
    one = el(1)
    assert hmc.verify_relaxed_opening(KEY, set(commitment), one, message, randomness) is False
    assert hmc.verify_relaxed_opening(KEY, commitment, one, message, randomness) is True


def test_a_dict_message_or_randomness_is_not_an_opening() -> None:
    message, randomness = (el(1), el(0, 1)), (el(1), el(2), el(3))
    commitment = KEY.commit(message, randomness)
    assert hmc.verify_opening(KEY, commitment, {5: message[0], 6: message[1]}, randomness) is False
    assert hmc.verify_opening(KEY, commitment, message, {7: 1, 8: 2, 9: 3}) is False
