"""The one mutant the `encoding` campaign left alive, now killed by value.

`tools/mutate_encoding.py` measured 2026-12-23: 16 mutants, 15 killed, 1
survived. `uint_bool_value_accepted` swaps the exact type check for an
`isinstance` check, and `bool` is a subclass of `int`, so `uint(True, 1)`
encoded as the same byte as `uint(1, 1)`.
"""
from __future__ import annotations

import pytest

from pqct.encoding import uint


@pytest.mark.parametrize("flag", [True, False])
@pytest.mark.parametrize("width", [1, 4])
def test_a_boolean_is_not_an_integer_field(flag: bool, width: int) -> None:
    with pytest.raises(ValueError):
        uint(flag, width)


@pytest.mark.parametrize("value", [1, 0])
def test_the_equal_integer_is_still_accepted(value: int) -> None:
    # Without this, a `uint` that refused everything would pass the test above.
    assert uint(value, 1) == bytes([value])
