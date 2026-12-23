"""The ten mutants the `transaction_proof` campaign left alive, each now killed.

WHY THEY SURVIVED: `tests/test_transaction_proof_adversarial.py` drives
`verify_transaction`, the compatibility adapter for private results. The adapter
compares commitments and signs with the prover's own record and returns early on
a mismatch, so an empty list or a wrong sign never reached the gates of
`verify_public_transaction` -- the function an outside verifier runs. Every arm
here calls that function directly and breaks one thing.
"""
from __future__ import annotations

from dataclasses import replace
from decimal import Decimal

import pytest

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.ring_commitment import ToyParameters
from pqct.transaction_proof import prove_transaction, verify_public_transaction

K = 5
STATEMENT = b"tx-survivors"
KEY = generate_hmc_key(b"tx-survivors|key", ToyParameters(n=8, q=12289, k=1), 1, K)
P1 = RingProtocol1Parameters.from_paper_bounds(
    challenge_weight=4, challenge_coefficient_bound=2,
    B=1, p=2, k=K, m=1, d=8, phi1=2, phi2=8)
AMOUNTS = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
P5 = protocol5_params_for_lambdas(
    tuple(a.sign for a in AMOUNTS), p=2, w=4, k=K, B=1, m=1, d=8,
    phi2=Decimal("4"), phi3=Decimal("4"))


@pytest.fixture(scope="module")
def proof():
    return prove_transaction(
        seed=b"tx-survivors", statement=STATEMENT, key=KEY, amounts=AMOUNTS,
        bit_width=K,
        distribution=Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=1, phi2=2),
        p1_params=P1, p5=P5, phi2=Decimal("4"), phi3=Decimal("4"),
    ).public_proof()


def verify(proof, p5=P5):
    return verify_public_transaction(
        statement=STATEMENT, key=KEY, proof=proof, p1_params=P1, p5=p5)


def test_the_honest_proof_is_accepted(proof) -> None:
    """Every refusal below is about its one change, not a broken fixture."""
    result = verify(proof)
    assert result.accepted and result.binary_failures == ()
    assert all(result.conservation_gates)


# --- gate 1: dimensions --------------------------------------------------------

def test_a_proof_with_no_amounts_is_refused(proof) -> None:
    empty = replace(proof, bit_commitments=(), binary_proofs=(), signs=())
    result = verify(empty)
    assert not result.dimensions_ok and not result.accepted


def test_a_missing_sign_is_refused(proof) -> None:
    result = verify(replace(proof, signs=proof.signs[:-1]))
    assert not result.dimensions_ok and not result.accepted


@pytest.mark.parametrize("reshape", [lambda row: (), lambda row: row + row],
                         ids=["no-rows", "two-rows"])
def test_a_commitment_with_the_wrong_row_count_is_refused(proof, reshape) -> None:
    first, *rest = proof.bit_commitments
    result = verify(replace(proof, bit_commitments=(reshape(first), *rest)))
    assert not result.dimensions_ok and not result.accepted


def test_the_width_must_match_the_key(proof) -> None:
    """Proof and Protocol 5 agree on K - 1, so only the key disagrees."""
    result = verify(replace(proof, bit_width=K - 1), replace(P5, k=K - 1))
    assert not result.dimensions_ok and not result.accepted


def test_the_width_must_match_the_conservation_parameters(proof) -> None:
    """Proof and key agree on K, so only Protocol 5 disagrees."""
    result = verify(proof, replace(P5, k=K - 1))
    assert not result.dimensions_ok and not result.accepted


# --- gate 2: signs ---------------------------------------------------------------

@pytest.mark.parametrize("sign", [True, 1.0, 0, 2, -2])
def test_a_sign_outside_the_domain_is_refused(proof, sign) -> None:
    result = verify(replace(proof, signs=(sign, *proof.signs[1:])))
    assert result.dimensions_ok
    assert not result.signs_consistent and not result.accepted


# --- gates 3 and 4: what a failed dimension gate must do to each half -----------

def test_no_binary_proofs_is_not_a_binary_success(proof) -> None:
    """With no proofs there are no failures to list, so only the gate says no."""
    result = verify(replace(proof, binary_proofs=()))
    assert result.binary_failures == ()
    assert not result.binary_ok


def test_a_failed_dimension_gate_reports_every_binary_proof(proof) -> None:
    result = verify(replace(proof, signs=proof.signs[:-1]))
    assert result.binary_failures == (0, 1, 2)


def test_conservation_is_not_reported_past_a_failed_dimension_gate(proof) -> None:
    """The conservation half is untouched and would verify if it were run."""
    result = verify(replace(proof, binary_proofs=proof.binary_proofs[:-1]))
    assert not result.dimensions_ok
    assert not result.conservation_ok
    assert result.conservation_gates == (False,) * 4


def test_a_conservation_proof_that_raises_is_refused(proof) -> None:
    """A short response tail raises Protocol5Error inside the verifier."""
    broken = replace(proof.conservation,
                     response_tail=proof.conservation.response_tail[:-1])
    result = verify(replace(proof, conservation=broken))
    assert result.dimensions_ok and result.signs_consistent and result.binary_ok
    assert not result.conservation_ok and not result.accepted
