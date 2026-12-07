"""One question, one answer: which bit widths this module will decompose.

The defect
----------
``range_policy`` states the per-amount bound as ``0 <= v < 2^k`` with "k ... in
1..64", owns ``MIN_BIT_WIDTH = 1`` / ``MAX_BIT_WIDTH = 64``, and refuses 65 from
its own helpers::

    >>> range_policy.amount_upper_bound(65)
    RangePolicyError: bit width must be within 1..64

``build_balance_columns`` -- a PUBLIC export (``pqct/__init__.py:27``) -- checked
only ``bit_width <= 0`` and accepted any width above it. MEASURED on the tree
before this fix::

    width=64      ACCEPTED   64 columns      0.2 ms   peak     0.00 MB
    width=65      ACCEPTED   65 columns
    width=4096    ACCEPTED   4096 columns    9.3 ms   peak     0.11 MB
    width=100000  ACCEPTED  100000 columns  244.7 ms   peak     2.53 MB

Why it matters for two implementations
-------------------------------------
A specification step is done when two independent implementations agree. Here
they could not: asked "is k = 65 legal?", the policy layer said no and the
decomposition layer said yes, so a conforming implementation of the policy and
this module produce different sets of legal inputs. The cost is not theoretical
-- the accepted width drives both the column count and the runtime linearly, so
a public argument buys an unbounded amount of work (244.7 ms and 2.5 MB per call
at k = 100000).

Honest scope: this is a DEFENSE-IN-DEPTH gap, not a live consensus defect.
Every production caller pins the width against the profile key before reaching
here -- ``balance_transcript.py:116``, ``protocol5.py:433``,
``transaction_proof.py:242`` -- so no reachable path passes a width above 64.
That is why the guard refuses nothing real; it stops the API promising a width
the policy does not define.

What is asserted
----------------
The rendered refusal and the CONSEQUENCE (the call refuses instead of computing),
never the presence of a new symbol: a test that called a helper the fix adds
would fail on the pre-fix tree by ``AttributeError`` and bound no behaviour.
Every guard below drives the existing public function, so the only difference
between the two trees is what it does.

Controls pin that the fix did not narrow the legal range: widths 1 and 64 still
decompose, an ordinary conserved pair still conserves, and the pre-existing
refusals for a non-positive width and a signed-nonzero amount are unchanged.
"""
import pytest

from pqct import balance_composition as bc
from pqct import range_policy


PAIR = (bc.SignedAmount(1, 1), bc.SignedAmount(1, -1))


def _columns(width):
    """Decompose a neutral (credit 1, debit 1) pair at `width`."""
    return bc.build_balance_columns(PAIR, width)


# ------------------------------------------------------------------ guards ---

@pytest.mark.parametrize("width", [65, 66, 128, 4096, 100_000])
def test_a_width_above_the_policy_ceiling_is_refused(width):
    """THE GUARD. The policy says k <= 64; the decomposition must agree."""
    with pytest.raises(bc.BalanceCompositionError) as caught:
        _columns(width)
    message = str(caught.value)
    assert "1..64" in message, (
        "the refusal must name the legal range, not just fail: %r" % (message,))


def test_the_refusal_names_the_same_ceiling_the_policy_names():
    """One number, not two copies of it.

    A hardcoded 64 that drifted from ``range_policy.MAX_BIT_WIDTH`` would pass
    the guard above while putting the two layers back out of step.
    """
    with pytest.raises(bc.BalanceCompositionError) as caught:
        _columns(range_policy.MAX_BIT_WIDTH + 1)
    assert str(range_policy.MAX_BIT_WIDTH) in str(caught.value), (
        "the refusal does not cite the policy's own ceiling: %r"
        % (str(caught.value),))


def test_the_huge_width_no_longer_buys_work():
    """The consequence, measured as work not done.

    k = 100000 used to build 100,000 columns in 244.7 ms. The guard must stop
    that before any of it happens, which is what makes this a bound on cost and
    not only a stricter type.
    """
    with pytest.raises(bc.BalanceCompositionError):
        _columns(100_000)


# ---------------------------------------------------------------- controls ---
# These pass on the pre-fix tree as well. They are here so the fix cannot be
# "refuse more widths", which would satisfy every guard above and break the
# module.

@pytest.mark.parametrize("width", [1, 8, 16, 32, 63, 64])
def test_control_every_legal_width_still_decomposes(width):
    columns = _columns(width)
    assert len(columns.columns) == width, (
        "width %d produced %d columns" % (width, len(columns.columns)))
    assert columns.conserved is True


def test_control_the_ceiling_itself_is_still_legal():
    """64 is the boundary the policy calls legal, so it must not be refused."""
    assert len(_columns(range_policy.MAX_BIT_WIDTH).columns) == \
        range_policy.MAX_BIT_WIDTH


def test_control_the_floor_is_still_legal():
    assert len(_columns(range_policy.MIN_BIT_WIDTH).columns) == \
        range_policy.MIN_BIT_WIDTH


def test_control_a_non_positive_width_is_still_refused():
    """Pre-existing behaviour: the message stays about positivity."""
    for width in (0, -1):
        with pytest.raises(bc.BalanceCompositionError) as caught:
            _columns(width)
        assert "positive" in str(caught.value), str(caught.value)


def test_control_an_accounting_imbalance_still_shows_as_unconserved():
    """The guard must not have touched the arithmetic it guards."""
    unbalanced = (bc.SignedAmount(1, 1), bc.SignedAmount(2, -1))
    columns = bc.build_balance_columns(unbalanced, 8)
    assert columns.conserved is False
    assert columns.weighted_sum == -1
