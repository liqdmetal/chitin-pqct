"""The Protocol 1 key contract is refused up front, in every ring path.

THE CONTRACT. After an accepted rejection plan the sampled prover runs
`verify_protocol1_ring`, whose two equations close only by the linearity of
ONE key each:

    G:  x * sum_i zeta^i B_i + G  ==  key_g.commit(sum_i zeta^i g_i, z_b)
    E:  x * E + F                 ==  key_e.commit(g o (x - g), z_g)

so key_g must equal base_key and key_f must equal key_e, by value; key_e itself
may be a separate key of the right shape. `pqct/binary_hmc.py` and
`pqct/protocol1_independent_oracle.py` already refused other keys up front.

WHAT WAS WRONG (recorded 2026-12-26, changed the same day at the owner's
request). The ring prover, the sampled wrapper and `build_balance_transcript`
checked key SHAPES only:

  * an out-of-contract key ran the whole sampling loop and failed late as the
    generic "accepted transcript failed independent verification";
  * the G equation is off only by (base_key - key_g).commit(b, r), so a key_g
    that differed from base_key only on G_m columns whose committed bit is 0
    was ACCEPTED end to end. Amount 5 has bits (1, 0, 1, 0, 0): columns 1, 3
    and 4 built a transcript and columns 0 and 2 failed, so the outcome
    revealed which committed bits were zero;
  * the verifier, handed such a transcript, accepted it.

NOW. `binary_protocol1_ring._check_key_contract` refuses key_f != key_e as
"F key must equal E key" and key_g != base_key as "G key must equal base key",
in `build_protocol1_ring_transcript`, in `verify_protocol1_ring` (which returns
False), in the sampled wrapper before any attempt is sampled, and in
`build_balance_transcript` before any amount is committed. Every arm below
except the controls fails on the module before the change.

This file replaces the recording test of the same day (renamed from it in
git), which pinned the old behaviour on purpose so that this change would be
a visible edit.
"""
from __future__ import annotations

import dataclasses
from unittest import mock

import pytest

from pqct import binary_protocol1_ring, protocol1_sampled
from pqct.balance_composition import SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import (
    RingProtocol1Error,
    RingProtocol1Parameters,
    build_protocol1_ring_transcript,
    verify_protocol1_ring,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampled import SampledProtocol1Error, prove_protocol1_ring_sampled
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.relations import decompose_unsigned
from pqct.ring_commitment import RingElement, ToyParameters

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
BASE = generate_hmc_key(b"balance-transcript-survivors", RING, 1, K)
OTHER = generate_hmc_key(b"other-seed", RING, 1, K)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=K, m=1, d=8, phi1=2, phi2=8)
AMOUNTS = (SignedAmount(5, 1), SignedAmount(5, -1))
F_REFUSED = "F key must equal E key"
G_REFUSED = "G key must equal base key"

# A one-vector ring fixture for the prover, the wrapper and the verifier:
# two bits (1, 0), randomness width three.
NS_BASE = generate_hmc_key(b"ns-base", RING, 3, 2, ring_rows=1)
NS_E = generate_hmc_key(b"ns-e", RING, 3, 2, ring_rows=1)
NS_OTHER = generate_hmc_key(b"ns-other", RING, 3, 2, ring_rows=1)
NS_PARAMS = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=2, challenge_coefficient_bound=1,
    B=1, p=1, k=2, m=3, d=8, phi1=2, phi2=8)
STATEMENT = b"key-contract-statement"


def el(*coeffs):
    return RingElement.from_coeffs(coeffs + (0,) * (RING.n - len(coeffs)), RING)


NS_BITS = ((el(1), el(0)),)
NS_OPENINGS = ((el(1), el(-1), el(0, 2)),)
NS_COMMITMENTS = (NS_BASE.commit(NS_BITS[0], NS_OPENINGS[0]),)


def with_column_from(key, other, column):
    """key with one G_m column taken from other; everything else equal."""
    rows = tuple(
        tuple(other.G_m[r][c] if c == column else key.G_m[r][c]
              for c in range(len(key.G_m[r])))
        for r in range(len(key.G_m)))
    return dataclasses.replace(key, G_m=rows)


def build(key_e, key_f, key_g):
    return build_balance_transcript(
        seed=b"bt-seed", statement=b"bt-statement", base_key=BASE,
        key_e=key_e, key_f=key_f, key_g=key_g, amounts=AMOUNTS, bit_width=K,
        p=2, w=4, distribution=DIST, params=P1)


def prove(key_e, key_f, key_g):
    return prove_protocol1_ring_sampled(
        b"ns-seed", STATEMENT, NS_BASE, key_e, key_f, key_g, NS_COMMITMENTS,
        NS_BITS, NS_OPENINGS, 1, 2, DIST, NS_PARAMS, max_attempts=64)


# ---- build_balance_transcript -------------------------------------------

@pytest.mark.parametrize(
    ("keys", "message"),
    (
        ((OTHER, BASE, BASE), F_REFUSED),
        ((BASE, OTHER, BASE), F_REFUSED),
        ((BASE, BASE, OTHER), G_REFUSED),
        ((OTHER, OTHER, OTHER), G_REFUSED),
    ),
    ids=("e-alone", "f-alone", "g-alone", "e-f-g-all-other"),
)
def test_the_transcript_names_an_out_of_contract_key(keys, message) -> None:
    with pytest.raises(BalanceTranscriptError) as caught:
        build(*keys)
    assert str(caught.value) == message


def test_the_transcript_refuses_before_committing_any_amount() -> None:
    with mock.patch(
            "pqct.balance_transcript.prove_protocol1_ring_sampled",
            side_effect=AssertionError("an amount was proved")) as prover:
        with pytest.raises(BalanceTranscriptError, match=F_REFUSED):
            build(BASE, OTHER, BASE)
    assert prover.call_count == 0


def test_the_transcript_refuses_a_g_key_off_base_on_any_column() -> None:
    """Zero-bit columns used to build; now no column reveals its bit."""
    assert decompose_unsigned(5, K) == (1, 0, 1, 0, 0)
    for column in range(K):
        key_g = with_column_from(BASE, OTHER, column)
        assert key_g != BASE
        with pytest.raises(BalanceTranscriptError) as caught:
            build(BASE, BASE, key_g)
        assert str(caught.value) == G_REFUSED, column


def test_control_the_transcript_still_builds_with_all_keys_equal() -> None:
    assert build(BASE, BASE, BASE).all_ok


def test_control_the_transcript_still_builds_with_a_separate_e_key() -> None:
    assert OTHER != BASE
    assert build(OTHER, OTHER, BASE).all_ok


def test_control_equal_keys_that_are_separate_objects_still_build() -> None:
    copies = [generate_hmc_key(b"balance-transcript-survivors", RING, 1, K) for _ in range(3)]
    assert all(copy == BASE and copy is not BASE for copy in copies)
    assert build(*copies).all_ok


# ---- the sampled wrapper -------------------------------------------------

def test_the_wrapper_names_a_g_key_off_base() -> None:
    with pytest.raises(SampledProtocol1Error) as caught:
        prove(NS_E, NS_E, with_column_from(NS_BASE, NS_OTHER, 1))
    assert str(caught.value) == f"Protocol 1 key contract refused: {G_REFUSED}"


def test_control_the_wrapper_still_proves_the_contract_keys() -> None:
    result = prove(NS_E, NS_E, NS_BASE)
    assert verify_protocol1_ring(
        STATEMENT, NS_BASE, NS_E, NS_E, NS_BASE, NS_COMMITMENTS, result.proof,
        NS_PARAMS, zeta=result.zeta, challenge_x=result.x)


# ---- the equation prover -------------------------------------------------

@pytest.mark.parametrize(
    ("keys", "message"),
    (((NS_E, NS_OTHER, NS_BASE), F_REFUSED), ((NS_E, NS_E, NS_OTHER), G_REFUSED)),
    ids=("f-differs", "g-differs"),
)
def test_the_equation_prover_names_an_out_of_contract_key(keys, message) -> None:
    with pytest.raises(RingProtocol1Error) as caught:
        build_protocol1_ring_transcript(
            STATEMENT, NS_BASE, *keys, NS_COMMITMENTS, NS_BITS, NS_OPENINGS,
            (), (), (), (), NS_PARAMS)
    assert str(caught.value) == message


# ---- the verifier --------------------------------------------------------

def test_the_verifier_refuses_a_transcript_proved_under_an_out_of_contract_g_key() -> None:
    """The verifier used to ACCEPT this transcript, since bit 1 is zero.

    The transcript is produced with the contract check and the wrapper's
    self-check switched off while proving, which is the only way to obtain one
    now; the verifier below runs unpatched.
    """
    key_g = with_column_from(NS_BASE, NS_OTHER, 1)
    off = lambda *a: None  # noqa: E731
    with mock.patch.object(protocol1_sampled, "_check_key_contract", off), \
            mock.patch.object(binary_protocol1_ring, "_check_key_contract", off), \
            mock.patch.object(protocol1_sampled, "verify_protocol1_ring", lambda *a, **k: True):
        result = prove(NS_E, NS_E, key_g)
    assert verify_protocol1_ring(
        STATEMENT, NS_BASE, NS_E, NS_E, key_g, NS_COMMITMENTS, result.proof,
        NS_PARAMS, zeta=result.zeta, challenge_x=result.x) is False
