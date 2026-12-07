"""Pins for the testnet amount ceiling (roadmap P1's last unowned residual).

WHY THIS EXISTS
---------------
`docs/ROADMAP.md` closed "Define overflow and balance-range policy" leaving one
residual named plainly: "no numeric amount ceiling is fixed for the testnet. ...
The amount ceiling remains OPEN and unowned."

A range policy stating `0 <= v < 2^k` has not fixed a ceiling until it says what
`k` is for a NAMED profile. `docs/AMOUNT_CEILING.md` fixes it for the profile the
executable testnet actually runs, and these tests pin that document to the code.

THE MEASURED DISAGREEMENT THESE TESTS HOLD SHUT
-----------------------------------------------
The shipped demo profile publishes `key.params.k == 1` while enforcing
`p5.k == key.message_width == 5`. Two defensible readers therefore compute two
different ceilings:

    reader using params.k   -> 2^1 = 2   -> max legal amount 1
    reader using p5.k       -> 2^5 = 32  -> max legal amount 31

The testnet moves amount 16. Under the first reading that transaction is
illegal; under the second it is legal and the decomposer accepts it. A peer
implementing this spec from the ring-parameter header alone would reject every
transaction we produce.

The rule that resolves it, and which both implementations must apply:

    1. the amount width is `p5.k`, cross-checked equal to `key.message_width`
       at VerifierConfig construction;
    2. the ceiling is the EXCLUSIVE bound 2^p5.k; the largest legal amount is
       2^p5.k - 1;
    3. `params.k` is NEVER the amount width -- it denotes a ring/matrix
       quantity and is unconstrained by HMCKey;
    4. `modulus_covers_amounts` is not the ceiling: coverage decides whether two
       amounts can collide mod q, not what an amount may be, and the paper
       profile legitimately fails coverage.

    python -m pytest tests/test_amount_ceiling.py -q
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqct import range_policy  # noqa: E402
from pqct.relations import decompose_unsigned  # noqa: E402


# ------------------------------------------------- the shipped demo profile --

def demo_config():
    """The one profile tools/run_testnet.py builds. Imported, never restated."""
    from tools.run_testnet import demo_config as build
    return build()


def test_demo_profile_amount_width_is_five():
    """The width the testnet actually runs at, read from the config object."""
    config = demo_config()
    assert config.p5.k == 5
    assert config.key.message_width == 5, (
        'VerifierConfig requires these equal; if they drift the ceiling is '
        'undefined')
    assert config.p5.k == config.key.message_width


def test_demo_profile_ceiling_is_31_and_the_bound_is_exclusive():
    """The fixed ceiling. Stated as a pair of numbers, not an adjective."""
    config = demo_config()
    width = config.p5.k
    assert range_policy.amount_upper_bound(width) == 32
    assert (1 << width) - 1 == 31

    # The executable gate agrees with the stated bound, in both directions.
    assert decompose_unsigned(31, width) == (1, 1, 1, 1, 1)
    with pytest.raises(ValueError):
        decompose_unsigned(32, width)


def test_testnet_amount_is_inside_the_ceiling():
    """16 is the amount the testnet demo moves; it must be legal at 5 bits."""
    config = demo_config()
    for value in (16,):
        assert range_policy.amount_fits(value, config.p5.k)
        assert len(decompose_unsigned(value, config.p5.k)) == config.p5.k


# --------------------------------------- the disagreement, held measurable ---

def ceiling_from(params_k, p5_k):
    """The two readings, as data, so the disagreement is a value not a story."""
    return {
        'params_k': {'width': params_k, 'ceiling': 1 << params_k,
                     'max_amount': (1 << params_k) - 1},
        'p5_k': {'width': p5_k, 'ceiling': 1 << p5_k,
                 'max_amount': (1 << p5_k) - 1},
    }


def readers_disagree(params_k, p5_k, amount):
    """Whether the two readings give different verdicts for one amount."""
    a = amount < (1 << params_k)
    b = amount < (1 << p5_k)
    return a != b, a, b


def test_demo_profile_header_contradicts_its_own_ceiling():
    """THE DEFECT, pinned. params.k=1 read as a width outlaws every amount."""
    config = demo_config()
    params_k = config.key.params.k
    p5_k = config.p5.k
    assert params_k == 1, 'this profile publishes k=1 in the ring header'
    assert p5_k == 5

    readings = ceiling_from(params_k, p5_k)
    assert readings['params_k']['max_amount'] == 1
    assert readings['p5_k']['max_amount'] == 31

    # And the two readings disagree on the amount the testnet actually moves.
    disagrees, legal_header, legal_p5 = readers_disagree(params_k, p5_k, 16)
    assert disagrees is True
    assert legal_header is False, 'the header reading calls 16 illegal'
    assert legal_p5 is True, 'the enforced reading calls 16 legal'


def test_the_two_readings_agree_at_and_beyond_the_true_ceiling():
    """Not everything disagrees -- 32 is illegal under both, which bounds the gap."""
    for amount in (32, 33, 1000):
        disagrees, _a, _b = readers_disagree(1, 5, amount)
        assert disagrees is False


# ------------------------------------------------------------- THE CONTROL ---

def test_control_disagreement_detector_can_report_agreement():
    """CONTROL: prove the detector is capable of reporting agreement.

    Without this, `test_demo_profile_header_contradicts_its_own_ceiling` could
    pass for the wrong reason -- a function that always returned True would
    satisfy it. A profile where params.k == p5.k == 5 must report NO
    disagreement for every amount inside and outside the ceiling.
    """
    for amount in (0, 1, 16, 31, 32, 1000):
        disagrees, a, b = readers_disagree(5, 5, amount)
        assert disagrees is False, (
            'equal widths must never disagree; a detector that always fires '
            'bounds nothing')
        assert a == b


def test_control_agreement_at_a_wider_header_also_reports_agreement():
    """A second agreeing profile at a different width, so the control is not a
    coincidence of the value 5."""
    for width in (1, 2, 8, 64):
        for amount in (0, 1, (1 << width) - 1, 1 << width):
            disagrees, _a, _b = readers_disagree(width, width, amount)
            assert disagrees is False


def test_control_a_strictly_narrower_header_is_detected():
    """CONTROL, other direction: a narrower header must be caught.

    The detector must fire for a header narrower than the enforced width, not
    only for the exact (1, 5) pair, or the pin would be fitted to one profile.
    """
    for params_k, p5_k in ((1, 5), (2, 5), (4, 5), (1, 64), (63, 64)):
        disagrees, _a, _b = readers_disagree(params_k, p5_k, 1 << (p5_k - 1))
        assert disagrees is True


# ------------------------------------------ rule 4: coverage is not the gate --

def test_modulus_coverage_is_not_the_amount_ceiling():
    """The ceiling comes from p5.k, never from whether 2^k <= q.

    The 5-bit demo profile does fail coverage against q=12289? No -- 32 <= 12289,
    so it passes. This test pins the DISTINCTION rather than one verdict: the
    paper profile fails coverage at 64-bit amounts and remains a legal profile,
    which is why coverage can never be a rejection.
    """
    from pqct.parameters import GaoPaperProfile
    paper = GaoPaperProfile()
    assert range_policy.modulus_covers_amounts(paper.amount_bits, paper.q) is False

    described = range_policy.describe(paper.amount_bits, paper.q)
    assert described['conservation_is_exact'] is True, (
        'a profile that fails coverage is still conserved over Z, which is why '
        'coverage is a report and never the ceiling')

    # And the demo profile's ceiling is unaffected by its own coverage verdict.
    config = demo_config()
    assert range_policy.amount_upper_bound(config.p5.k) == 32
