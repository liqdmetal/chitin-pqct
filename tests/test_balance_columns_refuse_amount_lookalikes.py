"""The column builder takes exactly `SignedAmount`, nothing that imitates one.

Before this check a subclass or a duck-typed object whose `sign` changed
between reads passed the sign test, was decomposed under one sign and
committed under the other. `build_balance_columns` is the gate every builder
passes through, so the refusal lives there.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pqct.balance_composition import (
    BalanceCompositionError,
    SignedAmount,
    build_balance_columns,
)


class _Subclass(SignedAmount):
    pass


class _SignFlips(SignedAmount):
    def __getattribute__(self, name):
        if name == "sign":
            reads = object.__getattribute__(self, "__dict__").setdefault("_reads", [0])
            reads[0] += 1
            return 1 if reads[0] % 2 else -1
        return object.__getattribute__(self, name)


@pytest.mark.parametrize(
    ("amount", "name"),
    (
        (_Subclass(3, 1), "_Subclass"),
        (_SignFlips(3, 1), "_SignFlips"),
        (SimpleNamespace(value=3, sign=1), "SimpleNamespace"),
        ((3, 1), "tuple"),
    ),
    ids=("subclass", "sign-flips", "duck-typed", "tuple"),
)
def test_an_amount_lookalike_is_refused_by_name(amount, name) -> None:
    with pytest.raises(BalanceCompositionError) as caught:
        build_balance_columns((amount, SignedAmount(3, -1)), 4)
    assert str(caught.value) == f"amount must be a SignedAmount, got {name}"


def test_control_plain_signed_amounts_still_build_columns() -> None:
    columns = build_balance_columns((SignedAmount(3, 1), SignedAmount(3, -1)), 4)
    assert columns.conserved is True
    assert columns.columns == (0, 0, 0, 0)
