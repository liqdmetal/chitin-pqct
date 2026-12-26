"""A one-shot iterator of amounts must not yield a silent empty transcript.

Found 2026-12-26 while triaging the behavioural-audit survivors:
`build_balance_transcript` read `amounts` twice, once for the columns and once
for the commitments. A one-shot iterator is truthy, so it passed the empty-set
check. The column builder then consumed it, and the commit loop saw nothing.
The result was a transcript with NO amounts that reported `conservation_exact`
True, even for a set that creates value. Only the eq.(11) comparison made
`all_ok` False.

Fixed by reading the amounts once, as a tuple, at entry. Every existing caller
passes a tuple, so their output is unchanged. The arms below call the real
function. Each value-carrying arm failed on the module before the fix
(2026-12-26) and passes after it.
"""
from __future__ import annotations

import pytest

from pqct.balance_composition import SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import ToyParameters

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
KEY = generate_hmc_key(b"balance-transcript-one-shot", RING, 1, K)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=K, m=1, d=8, phi1=2, phi2=8)

CONSERVING = (SignedAmount(2, 1), SignedAmount(1, -1), SignedAmount(1, -1))
#: 3 in, 1 out: this set creates value, so conservation must be False.
CREATING = (SignedAmount(3, 1), SignedAmount(1, -1))


def build(amounts):
    return build_balance_transcript(
        seed=b"one-shot-seed", statement=b"one-shot-statement", base_key=KEY,
        key_e=KEY, key_f=KEY, key_g=KEY, amounts=amounts, bit_width=K, p=2, w=4,
        distribution=DIST, params=P1)


def test_a_value_creating_iterator_is_not_reported_conserved() -> None:
    """Before the fix: zero amounts, conservation_exact True."""
    transcript = build(iter(CREATING))
    assert len(transcript.amounts) == len(CREATING)
    assert transcript.conservation_exact is False
    assert transcript.all_ok is False


def test_a_generator_gives_the_same_transcript_as_the_tuple() -> None:
    """Before the fix the generator's transcript had no amounts."""
    from_tuple = build(CONSERVING)
    from_generator = build(amount for amount in CONSERVING)
    assert from_tuple.all_ok
    assert from_generator == from_tuple
    assert [entry.amount for entry in from_generator.amounts] == list(CONSERVING)


def test_an_iterator_of_a_conserving_set_opens_and_conserves() -> None:
    """Before the fix: combination_opening_ok False, amounts empty."""
    transcript = build(iter(CONSERVING))
    assert len(transcript.amounts) == len(CONSERVING)
    assert transcript.combination_opening_ok is True
    assert transcript.conservation_exact is True
    assert transcript.all_ok is True


def test_an_empty_iterator_is_refused_as_an_empty_set() -> None:
    with pytest.raises(BalanceTranscriptError) as caught:
        build(iter(()))
    assert str(caught.value) == "amount set cannot be empty"


def test_control_a_list_and_a_tuple_still_agree() -> None:
    """Valid callers: a sequence's transcript is unchanged by the fix."""
    assert build(list(CONSERVING)) == build(CONSERVING)
    assert build(CREATING).conservation_exact is False
