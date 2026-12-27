"""TODAY'S behaviour of build_balance_transcript with proof keys that differ from base_key.

RECORDED, NOT CHANGED (2026-12-26). This file pins what the code does now so a
later change to the key contract is a visible, deliberate edit. Nothing here
says the behaviour is right.

What the self-check compares. After an accepted rejection plan the sampled
prover (`pqct/protocol1_sampled.py`) runs `verify_protocol1_ring`
(`pqct/binary_protocol1_ring.py`), which checks two equations:

    G:  x * sum_i zeta^i B_i + G  ==  key_g.commit(sum_i zeta^i g_i, z_b)
    E:  x * E + F                 ==  key_e.commit(g o (x - g), z_g)

B_i are the bit commitments under base_key, G is committed under key_g, E under
key_e and F under key_f. Each equation closes only by the linearity of ONE key:
G needs key_g.commit(b_i, r_i) == base_key.commit(b_i, r_i), and E needs
key_f.commit(-t^2, r_f) == key_e.commit(-t^2, r_f).

So the contract is key_f == key_e and key_g == base_key, compared by value; key_e
itself may be a separate key of the right shape. That pairing is the documented
contract elsewhere (`pqct/protocol1_independent_oracle.py` KEY CONTRACT,
`pqct/binary_hmc.py`, `pqct/binary_protocol1.py`), where it is refused up front.
The ring prover, the sampled wrapper and build_balance_transcript check only key
shapes, so out-of-contract keys run the full sampling loop and surface as the
generic "accepted transcript failed independent verification".

The G condition depends on the WITNESS, not only on the keys: a key_g that
differs from base_key only in G_m columns where every committed bit is 0 passes
end to end. Amount 5 has bits (1, 0, 1, 0, 0), so columns 1, 3 and 4 pass and
columns 0 and 2 fail. Whether the transcript builds then reveals which bits are
zero, for inputs outside the contract.
"""
from __future__ import annotations

import dataclasses

import pytest

from pqct.balance_composition import SignedAmount
from pqct.balance_transcript import BalanceTranscriptError, build_balance_transcript
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.relations import decompose_unsigned
from pqct.ring_commitment import ToyParameters

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
BASE = generate_hmc_key(b"balance-transcript-survivors", RING, 1, K)
OTHER = generate_hmc_key(b"other-seed", RING, 1, K)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=K, m=1, d=8, phi1=2, phi2=8)
AMOUNTS = (SignedAmount(5, 1), SignedAmount(5, -1))
SELF_CHECK = "amount proof failed: accepted transcript failed independent verification"


def build(key_e, key_f, key_g):
    return build_balance_transcript(
        seed=b"bt-seed", statement=b"bt-statement", base_key=BASE,
        key_e=key_e, key_f=key_f, key_g=key_g, amounts=AMOUNTS, bit_width=K,
        p=2, w=4, distribution=DIST, params=P1)


def base_with_column_from_other(column: int):
    """base_key with one G_m column taken from OTHER; everything else equal."""
    rows = tuple(
        tuple(OTHER.G_m[r][c] if c == column else BASE.G_m[r][c]
              for c in range(len(BASE.G_m[r])))
        for r in range(len(BASE.G_m)))
    return dataclasses.replace(BASE, G_m=rows)


def test_control_all_four_keys_equal_builds() -> None:
    assert build(BASE, BASE, BASE).all_ok


def test_the_documented_pairing_builds_with_a_separate_e_key() -> None:
    """key_e == key_f, a key of its own; key_g == base_key."""
    assert OTHER != BASE
    assert build(OTHER, OTHER, BASE).all_ok


@pytest.mark.parametrize(
    ("label", "keys"),
    (
        ("e alone differs", (OTHER, BASE, BASE)),
        ("f alone differs", (BASE, OTHER, BASE)),
        ("g alone differs", (BASE, BASE, OTHER)),
        ("e, f and g all OTHER", (OTHER, OTHER, OTHER)),
    ),
)
def test_today_an_out_of_contract_key_fails_late_with_the_generic_message(label, keys) -> None:
    with pytest.raises(BalanceTranscriptError) as caught:
        build(*keys)
    assert str(caught.value) == SELF_CHECK, label


def test_today_the_g_key_outcome_depends_on_the_witness_bits() -> None:
    """RECORDED GAP: a key_g off base_key only on zero-bit columns is accepted."""
    bits = decompose_unsigned(5, K)
    assert bits == (1, 0, 1, 0, 0)
    for column, bit in enumerate(bits):
        key_g = base_with_column_from_other(column)
        assert key_g != BASE
        if bit:
            with pytest.raises(BalanceTranscriptError) as caught:
                build(BASE, BASE, key_g)
            assert str(caught.value) == SELF_CHECK, column
        else:
            assert build(BASE, BASE, key_g).all_ok, column
