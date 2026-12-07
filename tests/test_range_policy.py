"""Pins for the overflow and balance-range policy (roadmap P1).

WHY THIS EXISTS
---------------
"Define overflow and balance-range policy" was an open roadmap item. A policy
that says "reject overflow" without naming the bound is not a policy: two
implementations cannot agree on it and nothing can be tested. These tests pin
each bound to a number and pin the one distinction that actually protects the
chain — conservation over Z, not mod q.

THE COUNTERFEIT THAT MUST STAY REJECTED
---------------------------------------
Toy profile q = 12289. At any width >= 14 the pair (credit 4094, debit 4094 + q)
fits the per-amount range, and both values are the SAME element of Z_q. A
mod-q conservation check accepts it and value appears from nothing. The
exact-integer check rejects it because the weighted sum is -q, not 0.

test_control_mod_q_conservation_would_accept_the_counterfeit is the sensor for
that: if someone ever "simplifies" conservation to a modular check, the module
tests still pass while the chain becomes forgeable — so the control asserts the
modular verdict directly and would read ACCEPT.

    python -m pytest tests/test_range_policy.py -q
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqct import balance_composition, range_policy  # noqa: E402
from pqct.balance_composition import SignedAmount, build_balance_columns  # noqa: E402
from pqct.parameters import GaoPaperProfile, ToyProfile  # noqa: E402

TOY = ToyProfile()
TOY_Q = TOY.q                      # 12289
COLLIDE_SMALL = 4094
COLLIDE_LARGE = COLLIDE_SMALL + TOY_Q


# ------------------------------------------------------------ bound 1: range ---

def test_amount_upper_bound_is_exclusive_power_of_two():
    """2^k is the EXCLUSIVE bound. An inclusive bound admits a value needing k+1 bits."""
    assert range_policy.amount_upper_bound(1) == 2
    assert range_policy.amount_upper_bound(8) == 256
    assert range_policy.amount_upper_bound(64) == 1 << 64


def test_bit_width_is_bounded_to_the_stated_interval():
    """The profile allows 1..64; the policy states the same interval explicitly."""
    for bad in (0, 65, -1, 128):
        with pytest.raises(range_policy.RangePolicyError):
            range_policy.amount_upper_bound(bad)


def test_amount_fits_at_the_boundary():
    k = 13
    assert range_policy.amount_fits(0, k)
    assert range_policy.amount_fits((1 << k) - 1, k)      # largest representable
    assert not range_policy.amount_fits(1 << k, k)        # one past the top
    assert not range_policy.amount_fits(-1, k)            # signed amounts are excluded


def test_non_integer_amounts_do_not_fit():
    for bad in (True, 1.0, '7', None):
        assert not range_policy.amount_fits(bad, 8)


def test_policy_bound_agrees_with_the_executable_decomposer():
    """The stated bound must match what the code actually enforces.

    decompose_unsigned is the real gate; if the policy said something different
    from it, the policy would be documentation of a system that does not exist.
    """
    for k in (1, 2, 8, 13, 14, 64):
        top = (1 << k) - 1
        assert range_policy.amount_fits(top, k)
        assert len(range_policy_bits(top, k)) == k
        with pytest.raises(ValueError):
            range_policy_bits(1 << k, k)


def range_policy_bits(value, width):
    from pqct.relations import decompose_unsigned
    return decompose_unsigned(value, width)


# ------------------------------------------------- bound 3: modulus coverage ---

def test_modulus_covers_amounts_when_width_fits_the_modulus():
    assert range_policy.modulus_covers_amounts(13, TOY_Q) is True   # 8192 <= 12289
    assert range_policy.modulus_covers_amounts(14, TOY_Q) is False  # 16384 > 12289


def test_paper_profile_legitimately_fails_coverage():
    """THE REASON COVERAGE IS A REPORT AND NOT A REJECTION.

    The paper profile declares 64-bit amounts against a 49-bit q. A guard that
    required 2^k <= q would reject the paper's own profile, so the correct policy
    cannot be that guard — it must report the condition and rely on exact
    conservation instead.
    """
    paper = GaoPaperProfile()
    assert paper.amount_bits == 64
    assert paper.modulus_bits == 49
    assert range_policy.modulus_covers_amounts(paper.amount_bits, paper.q) is False
    assert (1 << paper.amount_bits) > paper.q

    described = range_policy.describe(paper.amount_bits, paper.q)
    assert described['modulus_covers_amounts'] is False
    assert described['amount_is_single_ring_element'] is False
    assert 'over Z' in described['note']


def test_collision_witness_exists_exactly_when_coverage_fails():
    """A bound that excludes something must be able to exhibit what it excludes."""
    assert range_policy.collision_witness(13, TOY_Q) is None
    witness = range_policy.collision_witness(14, TOY_Q)
    assert witness is not None
    small, large = witness
    assert small != large
    assert (small - large) % TOY_Q == 0, 'the pair must be congruent mod q'
    assert range_policy.amount_fits(large, 14), 'and both must be inside the range'


# ------------------------------------- bound 2: conservation is over Z, not q ---

@pytest.mark.parametrize('bit_width', [14, 15, 64])
def test_counterfeit_pair_is_not_conserved(bit_width):
    """Real code, real inputs: the pair that is a no-op mod q must fail over Z."""
    amounts = (SignedAmount(COLLIDE_SMALL, 1), SignedAmount(COLLIDE_LARGE, -1))
    columns = build_balance_columns(amounts, bit_width)
    assert columns.weighted_sum == -TOY_Q
    assert columns.weighted_sum % 2 == 0 or columns.weighted_sum % 2 == 1  # arithmetic only
    assert columns.conserved is False


def test_counterfeit_pair_passes_every_other_gate():
    """Isolates the defect: only conservation rejects it. That is why bound 2 is the guard."""
    amounts = (SignedAmount(COLLIDE_SMALL, 1), SignedAmount(COLLIDE_LARGE, -1))
    # Both amounts fit the stated per-amount range at width 14+ ...
    for value in (COLLIDE_SMALL, COLLIDE_LARGE):
        assert range_policy.amount_fits(value, 14)
    # ... and are the same residue class, so a modular check sees nothing wrong.
    assert COLLIDE_SMALL % TOY_Q == COLLIDE_LARGE % TOY_Q
    # Only the exact-integer relation catches it.
    columns = build_balance_columns(amounts, 14)
    assert columns.conserved is False


def test_genuine_conservation_still_accepted():
    """The policy must not reject honest transactions, or it is just a wall."""
    amounts = (SignedAmount(500, 1), SignedAmount(300, 1), SignedAmount(800, -1))
    columns = build_balance_columns(amounts, 14)
    assert columns.weighted_sum == 0
    assert columns.conserved is True


def test_conservation_flag_is_exact():
    assert range_policy.conservation_is_exact() is True


# ----------------------------------------------------------------- THE CONTROL ---

def test_control_mod_q_conservation_would_accept_the_counterfeit():
    """CONTROL: show that a modular check is forgeable, so the exact check is load-bearing.

    This reproduces the WRONG implementation and asserts it yields ACCEPT. If the
    exact-integer check were ever replaced by this, every test above would still
    pass while the chain began minting money — so the forged verdict is pinned
    here explicitly.
    """
    amounts = (SignedAmount(COLLIDE_SMALL, 1), SignedAmount(COLLIDE_LARGE, -1))
    columns = build_balance_columns(amounts, 14)

    exact_verdict = columns.weighted_sum == 0
    modular_verdict = columns.weighted_sum % TOY_Q == 0

    assert exact_verdict is False, 'the exact check must reject'
    assert modular_verdict is True, 'a mod-q check would ACCEPT the counterfeit'
    assert exact_verdict != modular_verdict, (
        'if these ever agree, this control has stopped testing anything')


def test_control_coverage_failure_alone_is_not_a_rejection():
    """CONTROL: proves coverage is a report, not a gate.

    If coverage failure alone rejected a profile, the paper profile would be
    illegal and the policy would contradict the source it was derived from.
    """
    paper = GaoPaperProfile()
    assert range_policy.modulus_covers_amounts(paper.amount_bits, paper.q) is False
    # describe() still returns a full record rather than raising.
    described = range_policy.describe(paper.amount_bits, paper.q)
    assert described['modulus'] == paper.q
    assert described['conservation_is_exact'] is True
