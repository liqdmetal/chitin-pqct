"""The specification named a guard that did not exist at the site it named.

`docs/ROADMAP.md` states the per-amount bound as `0 <= v < 2^k`, k in 1..64, and
says it is

    enforced by `relations.decompose_unsigned`

MEASURED 2026-12-02 on the tree before this change, that sentence was false at
exactly that function:

    decompose_unsigned(1, 64)      ACCEPTED   64 bits
    decompose_unsigned(1, 65)      ACCEPTED   65 bits
    decompose_unsigned(1, 4096)    ACCEPTED   4096 bits   0.71 ms  0.04 MB
    decompose_unsigned(1, 100000)  ACCEPTED  100000 bits  19.15 ms  0.93 MB

while the policy layer refused the same question:

    range_policy.amount_upper_bound(65)
    RangePolicyError: bit width must be within 1..64

Two layers, one question, two answers. A specification step is done when two
independent implementations would agree; here a conforming implementation of
the policy and this module accept different sets of legal inputs.

WHY THIS IS THE WORSE HALF OF A PARTIAL FIX. Commit `dcb008d` closed the ceiling
for `balance_composition.build_balance_columns` and left this function open. The
roadmap names *this* function as the enforcement site, so the document cited a
guard that did not exist and the citation read as evidence it did -- the
standing rule that a test (or a doc line) which NAMES a property it does not
check is worse than no test, because the name gets quoted as coverage.

Honest scope: a specification-consistency gap, NOT a live consensus defect.
Every production caller pins the width against the profile key before reaching
here (`balance_transcript.py:77`, `protocol5.py:477`, `transaction_proof.py:277`,
`tools/run_testnet.py:53`) and `VerifierConfig` bounds `p5.k` to 1..64, so no
reachable path passes a width above 64. What the guard stops is the exported
primitive promising a width the policy does not define, and buying work from a
public integer argument.

Controls pin that the fix did not narrow the legal range: widths 1 and 64 still
decompose to exactly that many bits, the pre-existing positivity and value-range
refusals keep their own messages, and the ceiling cites the policy's own
constant rather than a second copy of the number.
"""
import inspect
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from pqct import range_policy  # noqa: E402
from pqct.relations import decompose_unsigned  # noqa: E402


# ------------------------------------------------------------------ guards ---
# Each fails on the pre-fix tree BY BEHAVIOUR: it calls the existing public
# function and reads what it does.


@pytest.mark.parametrize("width", [65, 66, 128, 4096, 100_000])
def test_a_width_above_the_policy_ceiling_is_refused(width):
    """THE GUARD. The policy says k <= 64; the decomposer must agree."""
    with pytest.raises(ValueError) as caught:
        decompose_unsigned(1, width)
    message = str(caught.value)
    assert "1..64" in message, (
        "the refusal must name the legal range, not just fail: %r" % (message,))


def test_the_huge_width_no_longer_buys_work():
    """The consequence, measured as work not done.

    At k = 100000 the pre-fix call built 100,000 bits in 19.15 ms and 0.93 MB,
    dispatched from one integer argument to an exported primitive.
    """
    with pytest.raises(ValueError):
        decompose_unsigned(1, 100_000)


def test_the_ceiling_is_the_policys_own_number_not_a_second_copy():
    """One number, not two.

    A hardcoded 64 that drifted from `range_policy.MAX_BIT_WIDTH` would pass
    the guard above while putting the two layers back out of step -- which is
    the defect this file exists for, one level down.
    """
    with pytest.raises(ValueError) as caught:
        decompose_unsigned(1, range_policy.MAX_BIT_WIDTH + 1)
    assert str(range_policy.MAX_BIT_WIDTH) in str(caught.value), (
        "the refusal does not cite the policy's own ceiling: %r"
        % (str(caught.value),))
    source = inspect.getsource(sys.modules['pqct.relations'])
    assert 'MAX_BIT_WIDTH' in source, (
        'the ceiling is not read from range_policy anywhere in relations.py')


def test_the_roadmap_line_that_names_this_site_is_now_true():
    """The document's claim and the code must agree, or the doc is the defect.

    This is the assertion that would have caught the original problem: the
    roadmap cites `relations.decompose_unsigned` as the enforcement site, so the
    site has to actually enforce. It is written as a check on the DOCUMENT and
    the CODE together, because either one alone can drift silently.
    """
    roadmap = (REPO / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
    assert "enforced by `relations.decompose_unsigned`" in roadmap, (
        "the roadmap no longer names this site; update this guard with it")
    with pytest.raises(ValueError):
        decompose_unsigned(1, range_policy.MAX_BIT_WIDTH + 1)


# ---------------------------------------------------------------- controls ---
# These pass on the pre-fix tree as well. They are here so the fix cannot be
# "refuse more widths", which would satisfy every guard above while breaking
# the module.


@pytest.mark.parametrize("width", [1, 2, 8, 13, 14, 32, 63, 64])
def test_control_every_legal_width_still_decomposes(width):
    bits = decompose_unsigned(1, width)
    assert len(bits) == width, (
        "width %d produced %d bits" % (width, len(bits)))
    assert bits[0] == 1 and sum(bits) == 1, bits


def test_control_the_ceiling_itself_is_still_legal():
    """64 is the boundary the policy calls legal, so it must not be refused."""
    assert len(decompose_unsigned(1, range_policy.MAX_BIT_WIDTH)) == \
        range_policy.MAX_BIT_WIDTH


def test_control_the_largest_value_at_the_ceiling_still_decomposes():
    """The per-amount bound is exclusive: 2^k - 1 fits at width k."""
    top = (1 << range_policy.MAX_BIT_WIDTH) - 1
    bits = decompose_unsigned(top, range_policy.MAX_BIT_WIDTH)
    assert len(bits) == range_policy.MAX_BIT_WIDTH
    assert sum(bit << index for index, bit in enumerate(bits)) == top
    with pytest.raises(ValueError):
        decompose_unsigned(top + 1, range_policy.MAX_BIT_WIDTH)


def test_control_a_non_positive_width_keeps_its_own_message():
    """Pre-existing behaviour: the message stays about positivity."""
    for width in (0, -1):
        with pytest.raises(ValueError) as caught:
            decompose_unsigned(1, width)
        assert "positive" in str(caught.value), str(caught.value)


def test_control_a_non_integer_value_is_still_a_type_error():
    for bad in (True, 1.0, "7", None):
        with pytest.raises(TypeError):
            decompose_unsigned(bad, 8)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
