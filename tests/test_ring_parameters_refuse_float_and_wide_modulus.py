"""Ring parameters and coefficients must be integers; a modulus past the transcript's width is named.

(a) A FLOAT MODULUS. `ToyParameters(n=2, q=float(q), k=1)` used to be accepted:
`q % (2 * n) == 1` holds for a float too, and the result compares EQUAL to the
int-q parameters, so every `element.params != params` check let a key mix
float-q and int-q elements. `RingElement.from_coeffs` then reduced with a float
modulus, which rounds above 2**53, so the key's commit stopped being linear.
Found by the adversarial re-measurement of `combination_check_not_compared`
(2026-12-26): with honest int signs and q = 2**31 - 3 the balance transcript
gave (combination_opening_ok, conservation_exact, all_ok) == (False, True,
False), and only eq.(11) caught it. `ToyParameters` now refuses a non-int n, q
or k, bool included, so neither the float ring nor the mixed key can be built.

(a2) A COEFFICIENT CONTAINER THAT IS NOT A TUPLE. Found by the second
adversarial re-measurement, on the tree with (a) fixed: `RingElement` checked
its coefficients with len() and comparisons only, so a dict got through. Its
KEYS fed the range check and the arithmetic, its VALUES fed encode(), so
`RingElement({0: 5, 1.0: 7}, ring)` encoded as (5, 7) but multiplied by the
float 1.0. In a key's G_m on q = 2**53 + 2**20 + 1 that gave the balance
transcript (False, True, False) and the mutant (True, True, True). Coefficients
must now be a tuple of ints (bool refused); a list is refused too, since it
could be edited after the check.

(b) A MODULUS OF 2**64 OR MORE. The Fiat-Shamir framing in `ring_challenge`
writes q in 8 bytes (n and k in 4). A wider ring escaped as a bare
`OverflowError` from `int.to_bytes`, which `build_balance_transcript` does not
catch as a transcript error. It is now a `RingChallengeError`, which the
transcript reports as a `BalanceTranscriptError`.
"""
from __future__ import annotations

from decimal import Decimal
from fractions import Fraction

import pytest

from pqct.balance_composition import SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_challenge import (
    RingChallengeError,
    RingChallengeParameters,
    derive_ring_challenge,
)
from pqct.ring_commitment import EncodingError, RingElement, ToyParameters

DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
CHALLENGE = RingChallengeParameters(2, 1)
NOT_INTEGERS = (12289.0, True, Fraction(12289), Decimal(12289), "12289", None)


def build_on(ring, width=2):
    key = generate_hmc_key(b"ring-parameters-wide", ring, 1, width, ring_rows=1)
    params = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=2, challenge_coefficient_bound=1,
        B=1, p=1, k=width, m=1, d=ring.n, phi1=2, phi2=8)
    return build_balance_transcript(
        seed=b"s", statement=b"t", base_key=key, key_e=key, key_f=key, key_g=key,
        amounts=(SignedAmount(1, 1), SignedAmount(1, -1)), bit_width=width,
        p=1, w=2, distribution=DIST, params=params, max_attempts=512)


@pytest.mark.parametrize("q", NOT_INTEGERS, ids=repr)
def test_a_modulus_that_is_not_an_integer_is_refused(q) -> None:
    with pytest.raises(ValueError) as caught:
        ToyParameters(n=8, q=q, k=1)
    assert str(caught.value).startswith("q must be an integer, got ")


@pytest.mark.parametrize("field", ("n", "k"))
@pytest.mark.parametrize("value", (8.0, True, Fraction(8)), ids=repr)
def test_a_degree_or_rank_that_is_not_an_integer_is_refused(field, value) -> None:
    fields = {"n": 8, "q": 12289, "k": 1, field: value}
    with pytest.raises(ValueError) as caught:
        ToyParameters(**fields)
    assert str(caught.value).startswith(f"{field} must be an integer, got ")


def test_the_float_modulus_error_names_the_type_and_the_value() -> None:
    with pytest.raises(ValueError) as caught:
        ToyParameters(n=2, q=float(2**31 - 3), k=1)
    assert str(caught.value) == "q must be an integer, got float 2147483645.0"


def test_a_key_mixing_float_and_int_moduli_cannot_be_built() -> None:
    """The route that kept combination_check_not_compared live: its first step now raises."""
    ints = ToyParameters(n=2, q=2**31 - 3, k=1)
    honest = generate_hmc_key(b"k", ints, 1, 2, ring_rows=1)
    with pytest.raises(ValueError, match="q must be an integer"):
        RingElement(honest.G_r[0][0].coeffs, ToyParameters(n=2, q=float(ints.q), k=1))


def test_a_modulus_of_two_to_the_64_is_a_transcript_error_not_an_overflow() -> None:
    ring = ToyParameters(n=8, q=2**64 + 1, k=1)
    with pytest.raises(BalanceTranscriptError) as caught:
        build_on(ring)
    # PIN MOVED 2026-12-30: the transcript now checks its proof parameters
    # against the ring before any amount is proved, so the wide modulus is
    # named there instead of by the challenge hash inside the first proof
    # ("amount proof failed: modulus q must be below 2**64, got 65 bits").
    assert str(caught.value) == "ring modulus must be below 2**64 to derive a challenge"


def test_the_challenge_names_a_wide_modulus() -> None:
    with pytest.raises(RingChallengeError) as caught:
        derive_ring_challenge(b"t", ToyParameters(n=8, q=2**64 + 1, k=1), CHALLENGE, ())
    assert str(caught.value) == "modulus q must be below 2**64, got 65 bits"


def test_the_challenge_names_a_degree_past_32_bits() -> None:
    ring = ToyParameters(n=2**32, q=2**33 + 1, k=1)
    with pytest.raises(RingChallengeError) as caught:
        derive_ring_challenge(b"t", ring, CHALLENGE, ())
    assert str(caught.value) == "ring degree n and rank k must fit in 32 bits"


def test_control_the_largest_eight_byte_modulus_still_derives_a_challenge() -> None:
    ring = ToyParameters(n=8, q=2**64 - 15, k=1)
    challenge = derive_ring_challenge(b"t", ring, CHALLENGE, ())
    assert challenge is not None


def test_control_an_int_ring_still_builds_a_conserving_transcript() -> None:
    transcript = build_on(ToyParameters(n=2, q=2**31 - 3, k=1))
    assert (transcript.combination_opening_ok, transcript.conservation_exact,
            transcript.all_ok) == (True, True, True)


def test_control_an_int_subclass_modulus_is_still_accepted() -> None:
    class Modulus(int):
        pass

    assert ToyParameters(n=8, q=Modulus(12289), k=1) == ToyParameters(n=8, q=12289, k=1)


@pytest.mark.parametrize(
    "coeffs",
    ({0: 5, 1.0: 7}, {0: 5, 1: 7}, [5, 7], range(2)),
    ids=("dict-with-float-key", "dict", "list", "range"),
)
def test_a_coefficient_container_that_is_not_a_tuple_is_refused(coeffs) -> None:
    with pytest.raises(EncodingError) as caught:
        RingElement(coeffs, ToyParameters(n=2, q=2**53 + 2**20 + 1, k=1))
    assert str(caught.value).startswith("coefficients must be a tuple, got ")


@pytest.mark.parametrize("bad", (1.0, True, Fraction(1), Decimal(1)), ids=repr)
def test_a_coefficient_that_is_not_an_integer_is_refused(bad) -> None:
    with pytest.raises(EncodingError) as caught:
        RingElement((5, bad), ToyParameters(n=2, q=12289, k=1))
    assert str(caught.value) == "coefficients must be integers"


def test_control_from_coeffs_still_converts_any_iterable() -> None:
    ring = ToyParameters(n=2, q=12289, k=1)
    assert RingElement.from_coeffs([5, -1], ring) == RingElement((5, 12288), ring)


def test_control_an_int_subclass_coefficient_is_still_accepted() -> None:
    class Coefficient(int):
        pass

    ring = ToyParameters(n=2, q=12289, k=1)
    assert RingElement((Coefficient(5), 7), ring) == RingElement((5, 7), ring)
