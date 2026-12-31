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
  combination_check_not_compared -- first pinned with a one-shot iterator,
      which the builder used to consume before committing. That was a defect,
      fixed in `pqct/balance_transcript.py` (the amounts are now read once).
      Measured on the fixed module 2026-12-26: 2000 inputs with int signs
      (tuples, lists, iterators and generators; conserving, non-conserving
      and refused sets; three rings; widths 3 to 5) give the same output with
      and without the mutant, as the linearity proof in
      `tests/test_combination_check_is_provably_redundant.py` predicts. The
      adversarial review then found an ordinary input: SignedAmount accepted a
      float sign (1.0 == 1 passed the column builder), and on a ring with q
      above 2**53 `scalar_mul` by a float rounds, so the combined commitment
      was wrong while the columns stayed exact. That was a defect too, fixed in
      `pqct/balance_composition.py` (a sign must be an integer, checked in the
      constructor and again in the column builder; pinned in
      `tests/test_signed_amount_refuses_float_sign.py`), and the float arm
      below now pins the refusal. Re-measured on that fix, a second
      adversarial hunt found another ordinary input: ToyParameters accepted a
      float modulus that compares equal to the int one, so a key whose G_r
      elements carried the float-q parameters passed every parameter check,
      and its `commit` rounded products above 2**53. That is fixed too, in
      `pqct/ring_commitment.py` (n, q and k must be integers; pinned in
      `tests/test_ring_parameters_refuse_float_and_wide_modulus.py`), and so
      is a third route that hunt's verifier found on that fix: a dict as a key
      element's coefficients, whose float key fed the arithmetic while encode()
      read its int values (coefficients must now be a tuple of ints). What
      still separates the mutant needs a validation bypass: a hostile amount
      whose `sign` changes between reads makes eq.(11) false, and the mutant
      would publish the transcript as all_ok. Parameters edited to a float q
      after construction are now refused before eq.(11). The arms below pin
      both.
  opening_and_proof_share_one_domain / proof_domain_drops_the_amount_index --
      the opening and the proof are deterministic functions of the seed; each
      arm recomputes the published value from the public samplers under the
      documented domain and compares it to what the builder returned.
"""
from __future__ import annotations

import copy
import dataclasses

from unittest import mock

import pytest

import pqct.balance_transcript as balance_transcript_module

from pqct.balance_composition import BalanceCompositionError, SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampled import prove_protocol1_ring_sampled
from pqct.protocol1_sampling import (
    Protocol1DistributionParameters,
    XofByteSource,
    sample_box_ring_vector,
)
from pqct.ring_commitment import RingElement, ToyParameters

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


class _SignFlipsOnEachRead(SignedAmount):
    """A hostile amount: `sign` alternates +1, -1, ... on every read."""

    def __getattribute__(self, name):
        if name == "sign":
            reads = object.__getattribute__(self, "__dict__").setdefault("_reads", [0])
            reads[0] += 1
            return 1 if reads[0] % 2 else -1
        return object.__getattribute__(self, name)


def test_an_amount_whose_sign_changes_between_reads_does_not_report_an_opening() -> None:
    """combination_check_not_compared, on the module with the iterator fix."""
    # Conserved with non-zero columns: 2 - 1 - 1 = 0, c = (-2, +1, 0, 0, 0).
    amounts = (SignedAmount(2, 1), SignedAmount(1, -1), SignedAmount(1, -1))
    listed = build(amounts)
    assert listed.combination_opening_ok and listed.conservation_exact
    assert listed.all_ok
    # The fixed builder reads an iterator once, so it gives the same transcript.
    assert build(iter(amounts)) == listed

    # The hostile amount used to build a transcript whose eq.(11) comparison
    # was False; it is now refused before anything is committed.
    with pytest.raises(BalanceTranscriptError) as caught:
        build((_SignFlipsOnEachRead(3, 1), SignedAmount(3, -1)))
    assert str(caught.value) == "amount must be a SignedAmount, got _SignFlipsOnEachRead"


def test_columns_that_do_not_match_the_commitments_do_not_report_an_opening() -> None:
    """combination_check_not_compared, with no input left that reaches it.

    Every known input that made eq.(11) compare unequal is now refused up
    front, so the mismatch is supplied: the column builder is made to answer
    with columns for a different amount set than the one committed.
    """
    amounts = (SignedAmount(2, 1), SignedAmount(1, -1), SignedAmount(1, -1))
    real = balance_transcript_module.build_balance_columns

    def other_columns(_amounts, width):
        return real((SignedAmount(3, 1), SignedAmount(3, -1), SignedAmount(0, 1)), width)

    with mock.patch.object(balance_transcript_module, "build_balance_columns", other_columns):
        got = build(amounts)
    assert got.conservation_exact is True
    assert got.combination_opening_ok is False
    assert got.all_ok is False


#: A modulus above 2**53, where a float times a coefficient no longer rounds exactly.
WIDE_RING = ToyParameters(n=8, q=2**60 + 1, k=1)
WIDE_KEY = generate_hmc_key(b"balance-transcript-wide", WIDE_RING, 1, 4, ring_rows=1)
WIDE_P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=4, m=1, d=8, phi1=2, phi2=8)


def build_wide(amounts):
    return build_balance_transcript(
        seed=b"s", statement=b"t", base_key=WIDE_KEY, key_e=WIDE_KEY, key_f=WIDE_KEY,
        key_g=WIDE_KEY, amounts=amounts, bit_width=4, p=2, w=4,
        distribution=DIST, params=WIDE_P1)


def test_a_float_sign_on_a_wide_ring_is_refused_before_any_opening() -> None:
    """combination_check_not_compared: the ordinary-input route, now closed.

    Before the fix this input built a transcript with (combination_opening_ok,
    conservation_exact, all_ok) == (False, True, False), and the mutant turned
    it into (True, True, True). It is now refused at construction, and an
    amount whose frozen sign is edited to a float is refused by the builder.
    """
    exact = build_wide((SignedAmount(5, 1), SignedAmount(5, -1)))
    assert (exact.combination_opening_ok, exact.conservation_exact, exact.all_ok) == (
        True, True, True)
    with pytest.raises(BalanceCompositionError):
        SignedAmount(5, 1.0)
    edited = SignedAmount(5, 1)
    object.__setattr__(edited, "sign", 1.0)
    with pytest.raises(BalanceTranscriptError) as caught:
        build_wide((edited, SignedAmount(5, -1)))
    assert str(caught.value) == "amount sign must be +1 or -1"


def test_a_float_modulus_is_refused_even_when_edited_in_after_construction() -> None:
    """combination_check_not_compared: the float-modulus route, now closed.

    Before the fix this was an ORDINARY input: ToyParameters accepted a float q
    that compared equal to the int one, so a key could mix float-q and int-q
    elements, and its commit rounded once a product passed 2**53. With honest,
    conserving int signs the transcript gave (False, True, False) and the
    mutant (True, True, True). ToyParameters now refuses the float. Parameters
    edited to a float q after construction (a validation bypass) no longer
    reach eq.(11) either: the first product reduced mod the float is a float
    coefficient, which RingElement refuses, so the transcript names it.
    """
    q = 2**31 - 3
    ints = ToyParameters(n=2, q=q, k=1)
    with pytest.raises(ValueError, match="q must be an integer"):
        ToyParameters(n=2, q=float(q), k=1)
    floats = ToyParameters(n=2, q=q, k=1)
    object.__setattr__(floats, "q", float(q))
    assert ints == floats
    honest = generate_hmc_key(b"k", ints, 1, 2, ring_rows=1)
    # dataclasses.replace runs the key's own __post_init__ checks, as its constructor does.
    mixed = dataclasses.replace(
        honest,
        G_r=tuple(tuple(RingElement(e.coeffs, floats) for e in row) for row in honest.G_r))
    params = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=2, challenge_coefficient_bound=1,
        B=1, p=1, k=1, m=1, d=2, phi1=2, phi2=8)

    def build_with(base_key):
        return build_balance_transcript(
            seed=b"s", statement=b"t", base_key=base_key, key_e=honest, key_f=honest,
            key_g=honest, amounts=(SignedAmount(1, 1), SignedAmount(1, -1)), bit_width=2,
            p=1, w=2, distribution=DIST, params=params, max_attempts=512)

    exact = build_with(honest)
    assert (exact.combination_opening_ok, exact.conservation_exact, exact.all_ok) == (
        True, True, True)
    with pytest.raises(BalanceTranscriptError) as caught:
        build_with(mixed)
    assert str(caught.value) == "amount proof failed: coefficients must be integers"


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
