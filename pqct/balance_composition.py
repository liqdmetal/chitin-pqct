"""Balance-conservation composition oracle (Gao Section 4).

Wires amount decomposition + Protocol 1 bit commitments + cycle masking
into an executable conservation check. Reference oracle only, not a
complete lattice balance proof (no rejection/soundness proof)."""

from __future__ import annotations

from dataclasses import dataclass

from .cycle_masking import CycleMask, derive_cycle_mask, relation_response_is_exactly_zero
from .range_policy import MAX_BIT_WIDTH, MIN_BIT_WIDTH
from .relations import decompose_unsigned


class BalanceCompositionError(ValueError):
    """Malformed balance-composition input."""


def _is_integer_sign(sign: object) -> bool:
    """True for a Python int (or int subclass) that is not a bool."""
    return isinstance(sign, int) and not isinstance(sign, bool)


@dataclass(frozen=True)
class SignedAmount:
    """One amount with its conservation sign (+1 credit, -1 debit).

    The sign must be an INTEGER. A float sign used to be accepted, because
    `1.0 == 1` passes the column builder's `sign in (-1, 1)` test. On a ring
    with q above 2**53 the float then rounds inside the commitment arithmetic:
    the combined commitment came out wrong, and only the eq.(11) comparison
    noticed. Refusing it here gives a clear error at the call that made it.
    Bool is refused for the same reason `decompose_unsigned` refuses a bool
    value: True is not a sign. Whether the integer is +1 or -1 stays the
    builder's check, so a sign of 0 or 2 is still refused there.
    """

    value: int
    sign: int

    def __post_init__(self) -> None:
        if not _is_integer_sign(self.sign):
            raise BalanceCompositionError(
                f"amount sign must be an integer +1 or -1, got "
                f"{type(self.sign).__name__} {self.sign!r}"
            )


@dataclass(frozen=True)
class BalanceColumns:
    """Per-column weighted sums c_j = sum(sign_i * bit(amount_i, j))."""

    amounts: tuple[SignedAmount, ...]
    bit_width: int
    columns: tuple[int, ...]
    weighted_sum: int
    conserved: bool


def build_balance_columns(
    amounts: tuple[SignedAmount, ...],
    bit_width: int,
) -> BalanceColumns:
    """Decompose signed amounts and compute the per-column conservation.

    Matches Gao eq.(14): c_j = sum_i lambda_i * b_{i,j} where lambda_i is
    the amount sign and b_{i,j} is bit j of amount i. Conservation holds
    iff sum_j 2^j * c_j == 0 (the exact integer relation, not mod q).
    """
    if bit_width <= 0:
        raise BalanceCompositionError("bit width must be positive")
    # The width ceiling lives in ONE place. `range_policy` states k in 1..64 as
    # the policy's own authority and refuses anything else; this function used
    # to accept any positive width, so the same question ("is k = 65 legal?")
    # got two answers depending on which layer was asked. Two implementations
    # reading this module cannot both be right about that, and a decomposition
    # the policy calls impossible is not one to compute: k = 100,000 costs
    # 244 ms and 2.5 MB of columns per call, which is an unbounded amount of
    # work reachable from a public exported argument.
    #
    # Every production caller already pins the width against the profile key
    # before getting here (balance_transcript.py:116, protocol5.py:433,
    # transaction_proof.py:242), so this refuses nothing real -- it stops the
    # API from promising a width the policy does not define.
    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:
        raise BalanceCompositionError(
            f"bit width must be within {MIN_BIT_WIDTH}..{MAX_BIT_WIDTH}"
        )
    if not amounts:
        raise BalanceCompositionError("amount set cannot be empty")
    for amount in amounts:
        # Exactly a SignedAmount, not a subclass or a look-alike: an object
        # whose `sign` answered +1 on one read and -1 on the next passed every
        # check below and then weighted its commitment with a different sign
        # than its column, which only the eq.(11) comparison noticed.
        if type(amount) is not SignedAmount:
            raise BalanceCompositionError(
                f"amount must be a SignedAmount, got {type(amount).__name__}"
            )
        # The type test is repeated here: a frozen SignedAmount can still be
        # edited with object.__setattr__, and this is the gate every builder
        # (balance_transcript, protocol5, transaction_proof) passes through.
        if not _is_integer_sign(amount.sign):
            raise BalanceCompositionError("amount sign must be +1 or -1")
        if amount.sign not in (-1, 1):
            raise BalanceCompositionError("amount sign must be +1 or -1")
        try:
            decompose_unsigned(amount.value, bit_width)  # range check
        except ValueError as error:
            raise BalanceCompositionError(
                f"amount {amount.value} outside {bit_width}-bit range"
            ) from error
    values = tuple(amount.value for amount in amounts)
    signs = tuple(amount.sign for amount in amounts)
    # c_j = sum_i sign_i * bit(value_i, j), one sum per bit column j.
    # This must NOT zip signs (per-amount) against columns (per-bit) --
    # that silently truncates to min(len) and gives a wrong relation.
    bits = tuple(decompose_unsigned(value, bit_width) for value in values)
    cols = tuple(
        sum(sign * bits[i][j] for i, sign in enumerate(signs))
        for j in range(bit_width)
    )
    weighted = sum((1 << index) * col for index, col in enumerate(cols))
    return BalanceColumns(
        amounts=amounts,
        bit_width=bit_width,
        columns=cols,
        weighted_sum=weighted,
        conserved=weighted == 0,
    )


@dataclass(frozen=True)
class MaskedBalanceResponse:
    """Masked response f = x*c + d for a balance column, exact-integer."""

    challenge: int
    columns: tuple[int, ...]
    mask: CycleMask
    response: tuple[int, ...]
    weighted_response: int
    response_relation_exact: bool


def build_masked_balance_response(
    columns: tuple[int, ...],
    challenge: int,
    sampled_mask: tuple[int, ...],
) -> MaskedBalanceResponse:
    """Mask the balance columns so the weighted response is exactly zero.

    Uses the cycle-masking identity (Gao eq.15 / Protocol 2): d is chosen
    with sum_j 2^j d_j = 0, so sum_j 2^j (x*c_j + d_j) stays zero over the
    INTEGERS even when individual terms overflow q -- avoiding the
    small-q soundness error the paper highlights in eq.(15) discussion.
    """
    if challenge <= 0:
        raise BalanceCompositionError("challenge must be positive")
    mask = derive_cycle_mask(sampled_mask)
    if len(columns) != len(mask.values):
        raise BalanceCompositionError("column/mask dimension mismatch")
    response = tuple(
        challenge * column + value
        for column, value in zip(columns, mask.values)
    )
    weighted = sum((1 << index) * value for index, value in enumerate(response))
    return MaskedBalanceResponse(
        challenge=challenge,
        columns=columns,
        mask=mask,
        response=response,
        weighted_response=weighted,
        response_relation_exact=weighted == 0,
    )


__all__ = [
    "BalanceColumns",
    "BalanceCompositionError",
    "MaskedBalanceResponse",
    "SignedAmount",
    "build_balance_columns",
    "build_masked_balance_response",
]

