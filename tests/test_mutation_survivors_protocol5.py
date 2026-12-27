"""Pins for the protocol5 mutation campaign survivors, kept in the campaign's own slice.

The protocol5 campaign drops every foreign `test_mutation_survivors_*.py` file, so the
arms in `test_mutation_survivors_shape_guards.py` never ran against its mutants. This
file repeats the behavioural arms for seven survivors where the campaign can see them:

    t3_dimensions_not_checked, p5_dimensions_not_checked, phi_bounds_not_checked,
    account_counts_not_checked, verifier_bounds_not_checked,
    message_width_not_matched, response_z_width_not_matched

Each arm was shown to fail with the mutant served at import (2026-12-26). Every arm
calls the real module; none of them rebuilds it from its text.

`challenge_params_not_checked` is equivalent, not pinned: the derived challenge is
built in the very ring object the verifier passes in, so the guard cannot fire. The
last function below records that fact; it kills nothing and is not meant to.
"""
from __future__ import annotations

from dataclasses import replace
from decimal import Decimal

import pytest

from pqct.balance_composition import SignedAmount
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol5 import (
    Protocol5Error,
    Protocol5Verification,
    compute_t3,
    derive_protocol5_challenge,
    protocol5_params_for_lambdas,
    prove_linear_equation,
    verify_linear_equation,
)
from pqct.ring_commitment import ToyParameters

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
KEY = generate_hmc_key(b"protocol5-survivors", RING, 1, K)
AMOUNTS = (SignedAmount(5, 1), SignedAmount(5, -1))
P5 = protocol5_params_for_lambdas((1, -1), p=2, w=4, k=K, B=1, m=1, d=8,
                                  phi2=Decimal(4), phi3=Decimal(4))


# --- t3_dimensions_not_checked ----------------------------------------------------

def test_t3_is_computed_for_positive_dimensions() -> None:
    assert compute_t3((1, -1), 2, 4, 5) == Decimal(2) * Decimal(20).sqrt()


@pytest.mark.parametrize("p, w, k", [(0, 4, 5), (2, 0, 5), (2, 4, 0), (-1, 4, 5)])
def test_t3_refuses_a_non_positive_dimension(p, w, k) -> None:
    with pytest.raises(Protocol5Error, match="^p, w, k must be positive$"):
        compute_t3((1, -1), p, w, k)


# --- p5_dimensions / phi_bounds / account_counts / verifier_bounds ----------------

def test_the_fixture_parameters_are_accepted() -> None:
    assert replace(P5) == P5


@pytest.mark.parametrize("bad", [0, -1])
@pytest.mark.parametrize("field, message", [
    *((name, "Protocol 5 dimensions must be positive") for name in "pwkBmd"),
    ("phi2", "phi2 and phi3 must be positive"),
    ("phi3", "phi2 and phi3 must be positive"),
    ("omega_l1", "omega_l1 and account_count must be positive"),
    ("account_count", "omega_l1 and account_count must be positive"),
    ("f_bound", "verifier bounds must be positive"),
    ("z_bound", "verifier bounds must be positive"),
])
def test_protocol5_parameters_refuse_a_non_positive_field(field, message, bad) -> None:
    with pytest.raises(Protocol5Error, match="^%s$" % message):
        replace(P5, **{field: bad})


# --- message_width_not_matched / response_z_width_not_matched ---------------------

@pytest.fixture(scope="module")
def honest():
    return prove_linear_equation(
        seed=b"s", statement=b"t", key=KEY, amounts=AMOUNTS, bit_width=K,
        p5=P5, phi2=Decimal(4), phi3=Decimal(4))


def _verify(result, proof, p5=P5) -> Protocol5Verification:
    return verify_linear_equation(
        statement=b"t", key_c=KEY, bit_commitments=result.bit_commitments,
        lambdas=result.lambdas, proof=proof, p5=p5)


def test_the_honest_proof_verifies(honest) -> None:
    assert _verify(honest, honest.proof).accepted


@pytest.mark.parametrize("factor", [2, 3])
def test_a_wide_z_response_is_refused_by_name(honest, factor) -> None:
    """Without the guard the call returns a rejecting verdict instead of raising."""
    wide = replace(honest.proof, response_z=honest.proof.response_z * factor)
    with pytest.raises(Protocol5Error, match="^z width mismatch$"):
        _verify(honest, wide)


def test_an_empty_z_response_is_refused_by_name(honest) -> None:
    with pytest.raises(Protocol5Error, match="^z width mismatch$"):
        _verify(honest, replace(honest.proof, response_z=()))


def test_a_key_wider_than_k_is_refused_by_name(honest) -> None:
    """The tail is cut to match k - 1, so only the key's message width disagrees.
    Without the guard the commit inside the verifier fails, the failure is
    swallowed, and a rejecting verdict comes back instead of this refusal."""
    short = replace(honest.proof, response_tail=honest.proof.response_tail[:-1])
    with pytest.raises(Protocol5Error, match="^HMC message width must equal k$"):
        _verify(honest, short, replace(P5, k=K - 1))


# --- challenge_params_not_checked: the equivalence, recorded -----------------------

@pytest.mark.parametrize("ring", [RING, ToyParameters(n=8, q=97, k=2),
                                  ToyParameters(n=16, q=12289, k=1)])
def test_the_derived_challenge_lives_in_the_ring_object_it_was_given(ring) -> None:
    derived = derive_protocol5_challenge(b"t", ring, P5, (), ())
    assert derived.params is ring
