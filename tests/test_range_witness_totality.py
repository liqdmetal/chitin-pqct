"""The collision witness must exist EXACTLY when the modulus fails to cover.

`range_policy.collision_witness` exists so a stated bound can exhibit the thing
it excludes. Its contract is one sentence: return a pair when two distinct
amounts collide mod q, and None when no such pair exists. That is an
iff-statement, so it is the kind of claim a second implementation has to be able
to reproduce exactly -- which is what makes a counterexample here a specification
defect and not a style problem.

THE DEFECT, measured at the pre-fix tree: the search started at 1 and returned
None whenever (1, 1+q) fell outside [0, 2^k). That is exactly the family
q = 2^k - 1, where 1+q == 2^k. It is not a corner case -- it is every width from
2 through 11 in the sweep below -- and in each of those profiles a collision
provably exists: coverage fails means q < 2^k, so (0, q) is distinct as
integers, equal mod q, and inside the range.

So None meant two different things, "the modulus covers the width" and "the
first pair I tried was out of range". Measured across k = 2..16 and every q from
3 upward, 15 profiles reported coverage-failing WITH no witness, and their
moduli were exclusively of the shape q = 2^k - 1.

Everything below asserts on what a caller OBSERVES -- the returned pair, and the
consistency of the describe() record -- never on a key this change introduces,
so a guard fails on the pre-fix tree because the answer is wrong and not because
a name is missing.
"""
import sys
import os

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pqct import range_policy

TOY_Q = 12289


def _brute_force_collision(bit_width, q):
    """Independent oracle: is there a genuine collision inside [0, 2^k)?"""
    seen = {}
    for value in range(1 << bit_width):
        residue = value % q
        if residue in seen:
            return seen[residue], value
        seen[residue] = value
    return None


# ---------------------------------------------------------------- guards ----
# These fail on the pre-fix tree: the witness answers None where a collision
# demonstrably exists.

def test_witness_exists_when_modulus_is_one_below_the_range():
    """q = 2^k - 1 is uncovered AND colliding; None is the wrong answer.

    The 1+q pair does not fit here, which is precisely the case the old code
    treated as "no witness exists".
    """
    for bit_width in (4, 8, 11):
        q = (1 << bit_width) - 1
        assert range_policy.modulus_covers_amounts(bit_width, q) is False
        witness = range_policy.collision_witness(bit_width, q)
        assert witness is not None, (
            'width %d, q %d: coverage fails so a collision exists, but the '
            'witness answered None' % (bit_width, q))


def test_no_collision_ever_goes_unwitnessed_across_the_sweep():
    """The iff, checked against an independent brute-force oracle.

    This is the guard that would catch a future refactor reintroducing a
    special case: it does not name q = 2^k - 1 anywhere, it just requires the
    witness to agree with reality on every profile.
    """
    mismatches = []
    for bit_width in range(2, 13):
        for q in range(3, (1 << bit_width) + 2):
            covers = range_policy.modulus_covers_amounts(bit_width, q)
            witness = range_policy.collision_witness(bit_width, q)
            truth = _brute_force_collision(bit_width, q)
            if (witness is None) != (truth is None):
                mismatches.append((bit_width, q, covers, witness, truth))
    assert mismatches == [], (
        '%d profiles where the witness disagrees with brute force, first five: %r'
        % (len(mismatches), mismatches[:5]))


def test_witness_answered_none_implies_the_modulus_covers():
    """One question, one answer: None is reserved for coverage.

    Stated as an implication rather than a new field so it holds against any
    tree, and reads the describe() record a caller actually consumes.
    """
    contradictions = []
    for bit_width in range(2, 13):
        for q in range(3, (1 << bit_width) + 2):
            described = range_policy.describe(bit_width, q)
            if described['collision_witness'] is None and not \
                    described['modulus_covers_amounts']:
                contradictions.append((bit_width, q))
    assert contradictions == [], (
        'coverage reported as failed while offering no witness, first five: %r'
        % (contradictions[:5],))


def test_the_fallback_witness_is_still_a_real_collision():
    """A fallback that quietly returns a non-witness would be worse than None."""
    for bit_width in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11):
        q = (1 << bit_width) - 1
        small, large = range_policy.collision_witness(bit_width, q)
        assert small != large
        assert (small - large) % q == 0, 'the pair must be congruent mod q'
        assert range_policy.amount_fits(small, bit_width)
        assert range_policy.amount_fits(large, bit_width)


# -------------------------------------------------------------- controls ----
# These pass on BOTH trees. A control that cannot pass before the fix bounds
# nothing about the fix.

def test_covered_width_still_returns_no_witness():
    """The half of the contract that was already correct."""
    assert range_policy.collision_witness(13, TOY_Q) is None      # 8192 <= 12289
    assert range_policy.collision_witness(8, 65537) is None
    assert range_policy.collision_witness(4, 1009) is None


def test_the_original_toy_counterfeit_pair_is_unaffected():
    """(1, 1+q) is still preferred whenever it fits -- 14 bits, q = 12289."""
    assert range_policy.collision_witness(14, TOY_Q) == (1, TOY_Q + 1)


def test_paper_profile_witness_is_unchanged():
    """The profile that motivated the whole bound keeps its nonzero witness."""
    from pqct.parameters import GaoPaperProfile
    paper = GaoPaperProfile()
    small, large = range_policy.collision_witness(paper.amount_bits, paper.q)
    assert small == 1
    assert large == 1 + paper.q
    assert range_policy.amount_fits(large, paper.amount_bits)


def test_describe_still_reports_bounds_for_a_covered_profile():
    """describe() keeps answering for the ordinary case rather than raising."""
    described = range_policy.describe(13, TOY_Q)
    assert described['modulus_covers_amounts'] is True
    assert described['amount_is_single_ring_element'] is True
    assert described['collision_witness'] is None
    assert described['amount_upper_bound'] == 1 << 13
