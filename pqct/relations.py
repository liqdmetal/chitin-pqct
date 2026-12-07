"""Small, exact integer relation helpers for the PQ-CT research lab.

These helpers are deliberately not cryptographic proofs. They provide a
reference oracle for the amount-bit relation before a lattice transcript is
implemented.
"""

from __future__ import annotations

# The bit-width ceiling lives in ONE place. `range_policy` owns it (it is the
# module that STATES the per-amount bound `0 <= v < 2^k` with k in 1..64), so
# this primitive imports the number rather than keeping a second copy of it.
# No cycle: `range_policy` imports nothing from this module.
from .range_policy import MAX_BIT_WIDTH


def decompose_unsigned(value: int, width: int) -> tuple[int, ...]:
    """Return the canonical little-endian bit vector for an unsigned value.

    THE WIDTH CEILING IS ENFORCED HERE, because this is the site the
    specification names. `docs/ROADMAP.md` states the per-amount bound as
    `0 <= v < 2^k`, k in 1..64, "enforced by `relations.decompose_unsigned`",
    and MEASURED 2026-12-02 on the tree before this change that sentence was
    false at exactly this function:

        decompose_unsigned(1, 64)      ACCEPTED   64 bits
        decompose_unsigned(1, 65)      ACCEPTED   65 bits
        decompose_unsigned(1, 4096)    ACCEPTED   4096 bits   0.71 ms  0.04 MB
        decompose_unsigned(1, 100000)  ACCEPTED  100000 bits  19.15 ms  0.93 MB

    while the policy layer refused the same question:

        range_policy.amount_upper_bound(65)
        RangePolicyError: bit width must be within 1..64

    Two layers, one question, two answers -- so a conforming implementation of
    the policy and this module accept different sets of legal inputs. Commit
    dcb008d closed this for `balance_composition.build_balance_columns`; the
    function the ROADMAP names as the enforcement site was left open, which is
    the worse half because a specification that names a guard is read as
    evidence the guard exists.

    Honest scope: this is a specification-consistency gap, NOT a live consensus
    defect. Every production caller pins the width against the profile key
    before reaching here (`balance_transcript.py:77`, `protocol5.py:477`,
    `transaction_proof.py:277`, `tools/run_testnet.py:53`), and `VerifierConfig`
    bounds `p5.k` to 1..64, so no reachable path passes a width above 64. What
    it does stop is the exported primitive promising a width the policy does
    not define, and buying work from a public argument: at k = 100000 the call
    built 100,000 bits in 19.15 ms and 0.93 MB, dispatched from one integer.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("value must be an integer")
    if width <= 0:
        raise ValueError("width must be positive")
    if width > MAX_BIT_WIDTH:
        raise ValueError(
            f"width must be within 1..{MAX_BIT_WIDTH}, got {width}")
    if value < 0 or value >= (1 << width):
        raise ValueError("value outside unsigned bit width")
    return tuple((value >> index) & 1 for index in range(width))


def weighted_relation(
    values: tuple[int, ...] | list[int],
    weights: tuple[int, ...] | list[int],
    width: int,
) -> int:
    """Evaluate Σ weight_i * value_i with range-checked unsigned values."""
    if len(values) != len(weights) or not values:
        raise ValueError("values and weights must have the same nonzero length")
    for value in values:
        decompose_unsigned(value, width)
    return sum(weight * value for value, weight in zip(values, weights))


def bit_columns(
    values: tuple[int, ...] | list[int],
    weights: tuple[int, ...] | list[int],
    width: int,
) -> tuple[int, ...]:
    """Return c_j = Σ_i weight_i * bit(value_i, j)."""
    if len(values) != len(weights) or not values:
        raise ValueError("values and weights must have the same nonzero length")
    bits = [decompose_unsigned(value, width) for value in values]
    return tuple(
        sum(weight * row[index] for weight, row in zip(weights, bits))
        for index in range(width)
    )


def packed_bit_relation(
    values: tuple[int, ...] | list[int],
    weights: tuple[int, ...] | list[int],
    width: int,
) -> int:
    """Pack the bit-column relation back into an exact integer."""
    return sum((1 << index) * column for index, column in enumerate(bit_columns(values, weights, width)))


def account_conservation(
    old_balance: int,
    credits: int,
    new_balance: int,
    debits: int,
    fee: int,
    width: int,
) -> bool:
    """Check the unsigned account conservation relation exactly."""
    values = (old_balance, credits, new_balance, debits, fee)
    weights = (1, 1, -1, -1, -1)
    return weighted_relation(values, weights, width) == 0
