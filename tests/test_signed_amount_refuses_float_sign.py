"""A SignedAmount sign must be an integer: a float sign is refused, not rounded.

The defect (found by the adversarial review of `combination_check_not_compared`,
2026-12-26): `SignedAmount(5, 1.0)` was accepted, and the column builder let it
through because `1.0 in (-1, 1)` is True. On a ring with q above 2**53 the float
then rounds inside `scalar_mul`, so the combined commitment came out wrong while
the bit columns stayed exact. The transcript gave (combination_opening_ok,
conservation_exact, all_ok) == (False, True, False): only the eq.(11)
comparison stood between that input and an all_ok transcript.

The fix refuses a non-integer sign twice: in `SignedAmount.__post_init__`, so
the call that made the amount gets the error, and again in
`build_balance_columns`, which every builder passes through, for an amount whose
frozen field was edited after construction. The +1/-1 range check is unchanged
and stays the builder's.
"""
from __future__ import annotations

from decimal import Decimal
from fractions import Fraction

import pytest

from pqct.balance_composition import (
    BalanceCompositionError,
    SignedAmount,
    build_balance_columns,
)
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import ToyParameters

#: A modulus above 2**53, where the float sign used to corrupt the commitment.
WIDE_RING = ToyParameters(n=8, q=2**60 + 1, k=1)
WIDE_KEY = generate_hmc_key(b"signed-amount-float-sign", WIDE_RING, 1, 4, ring_rows=1)
WIDE_P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=4, m=1, d=8, phi1=2, phi2=8)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)

NOT_INTEGER_SIGNS = (1.0, -1.0, True, False, Fraction(1), Decimal(-1), "1", None)


def build_wide(amounts):
    return build_balance_transcript(
        seed=b"s", statement=b"t", base_key=WIDE_KEY, key_e=WIDE_KEY, key_f=WIDE_KEY,
        key_g=WIDE_KEY, amounts=amounts, bit_width=4, p=2, w=4,
        distribution=DIST, params=WIDE_P1)


def _edited(value, sign):
    """An honest amount whose frozen sign was set afterwards (a validation bypass)."""
    amount = SignedAmount(value, 1)
    object.__setattr__(amount, "sign", sign)
    return amount


@pytest.mark.parametrize("sign", NOT_INTEGER_SIGNS, ids=repr)
def test_the_constructor_refuses_a_sign_that_is_not_an_integer(sign) -> None:
    with pytest.raises(BalanceCompositionError) as caught:
        SignedAmount(5, sign)
    assert "sign must be an integer" in str(caught.value)


def test_the_float_sign_error_names_the_type_and_the_value() -> None:
    with pytest.raises(BalanceCompositionError) as caught:
        SignedAmount(5, 1.0)
    assert str(caught.value) == "amount sign must be an integer +1 or -1, got float 1.0"


@pytest.mark.parametrize("sign", (1.0, -1.0, True), ids=repr)
def test_the_column_builder_refuses_an_edited_float_sign(sign) -> None:
    with pytest.raises(BalanceCompositionError) as caught:
        build_balance_columns((_edited(5, sign), SignedAmount(5, -1)), 4)
    assert str(caught.value) == "amount sign must be +1 or -1"


def test_the_wide_ring_transcript_refuses_an_edited_float_sign() -> None:
    """The input that gave (False, True, False) is now refused before any commitment."""
    with pytest.raises(BalanceTranscriptError) as caught:
        build_wide((_edited(5, 1.0), _edited(5, -1.0)))
    assert str(caught.value) == "amount sign must be +1 or -1"


def test_control_integer_signs_still_build_on_the_wide_ring() -> None:
    exact = build_wide((SignedAmount(5, 1), SignedAmount(5, -1)))
    assert (exact.combination_opening_ok, exact.conservation_exact, exact.all_ok) == (
        True, True, True)


def test_control_an_integer_out_of_range_is_still_constructed_and_refused_by_the_builder() -> None:
    """The type test is new; the +1/-1 range check is unchanged and stays the builder's."""
    for sign in (0, 2, -2):
        amount = SignedAmount(5, sign)
        assert amount.sign == sign
        with pytest.raises(BalanceCompositionError) as caught:
            build_balance_columns((amount,), 4)
        assert str(caught.value) == "amount sign must be +1 or -1"


def test_control_an_int_subclass_sign_is_still_accepted() -> None:
    class Sign(int):
        pass

    columns = build_balance_columns((SignedAmount(5, Sign(1)), SignedAmount(5, Sign(-1))), 4)
    assert columns.conserved
