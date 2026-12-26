"""Behavioural pins for the balance_transcript campaign's five survivors.

Pins, one arm each: `empty_amount_set_accepted`,
`proof_parameters_may_forbid_all_vectors`, `combination_check_not_compared`,
`opening_and_proof_share_one_domain` and `proof_domain_drops_the_amount_index`.
Each arm calls the real `build_balance_transcript` and was shown to fail with
the mutant served at import (2026-12-26).

Why each is a real gap by observable output, not by security argument:

  empty_amount_set_accepted -- the column builder refuses an empty set in the
      same words, but only if it is reached. With a width that does not match the
      key, the empty set is named first by the guard; without it the caller is
      told about the width instead.
  proof_parameters_may_forbid_all_vectors -- the parameter constructor refuses
      max_vectors < 1, but a params object that skipped its constructor (a copy
      whose field was set afterwards, or one rebuilt by pickle) reaches the
      prover, which refuses it under a different message.
  combination_check_not_compared -- `amounts` is iterated twice: once for the
      columns and once for the commitments. A one-shot iterator yields columns and
      no commitments, so eq.(11) is genuinely false while the columns conserve.
      Only the comparison stops that transcript from reporting all_ok.
  opening_and_proof_share_one_domain / proof_domain_drops_the_amount_index --
      the opening and the proof are deterministic functions of the seed; each
      arm recomputes the published value from the public samplers under the
      documented domain and compares it to what the builder returned.
"""
from __future__ import annotations

import copy

import pytest

from pqct.balance_composition import SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampled import prove_protocol1_ring_sampled
from pqct.protocol1_sampling import (
    Protocol1DistributionParameters,
    XofByteSource,
    sample_box_ring_vector,
)
from pqct.ring_commitment import ToyParameters

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
KEY = generate_hmc_key(b"balance-transcript-survivors", RING, 1, K)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=K, m=1, d=8, phi1=2, phi2=8)
SEED = b"bt-seed"
STATEMENT = b"bt-statement"
AMOUNTS = (SignedAmount(5, 1), SignedAmount(5, -1))


def build(amounts, width=K, params=P1):
    return build_balance_transcript(
        seed=SEED, statement=STATEMENT, base_key=KEY, key_e=KEY, key_f=KEY,
        key_g=KEY, amounts=amounts, bit_width=width, p=2, w=4,
        distribution=DIST, params=params)


def index_bytes(index: int) -> bytes:
    return index.to_bytes(4, "big")


def test_an_empty_set_is_named_before_a_width_mismatch() -> None:
    """empty_amount_set_accepted."""
    with pytest.raises(BalanceTranscriptError) as caught:
        build((), width=K - 1)
    assert str(caught.value) == "amount set cannot be empty"


def test_params_forbidding_every_vector_are_named_at_the_boundary() -> None:
    """proof_parameters_may_forbid_all_vectors."""
    assert build(AMOUNTS).all_ok
    forbidding = copy.copy(P1)
    object.__setattr__(forbidding, "max_vectors", 0)
    with pytest.raises(BalanceTranscriptError) as caught:
        build(AMOUNTS, params=forbidding)
    assert str(caught.value) == "proof parameters must allow one vector"


def test_a_transcript_with_no_commitments_does_not_report_an_opening() -> None:
    """combination_check_not_compared."""
    # Conserved with non-zero columns: 2 - 1 - 1 = 0, c = (-2, +1, 0, 0, 0).
    amounts = (SignedAmount(2, 1), SignedAmount(1, -1), SignedAmount(1, -1))
    listed = build(amounts)
    assert listed.combination_opening_ok and listed.conservation_exact
    assert listed.all_ok

    once = build(iter(amounts))
    assert once.amounts == ()
    assert once.conservation_exact
    assert once.combination_opening_ok is False
    assert once.all_ok is False


def test_each_opening_is_drawn_from_the_opening_domain() -> None:
    """opening_and_proof_share_one_domain."""
    transcript = build(AMOUNTS)
    for index, entry in enumerate(transcript.amounts):
        expected = sample_box_ring_vector(
            XofByteSource(SEED + b"|opening|" + index_bytes(index)),
            KEY.params, KEY.randomness_width, DIST.B)
        assert entry.opening == expected
        assert entry.commitment == KEY.commit(entry.bits, expected)


def test_each_proof_is_seeded_with_its_amount_index() -> None:
    """proof_domain_drops_the_amount_index."""
    transcript = build(AMOUNTS)
    for index, entry in enumerate(transcript.amounts):
        expected = prove_protocol1_ring_sampled(
            SEED + b"|proof|" + index_bytes(index),
            STATEMENT + b"|amount|" + index_bytes(index),
            KEY, KEY, KEY, KEY,
            (entry.commitment,), (entry.bits,), (entry.opening,),
            2, 4, DIST, P1, max_attempts=512)
        assert entry.proof == expected
