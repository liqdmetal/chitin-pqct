"""Challenge settings no challenge over the ring can be drawn from are refused, by name.

`RingProtocol1Parameters` does not know the ring, so it accepted four settings
that `challenge.sample_sparse_challenge` and `ring_challenge` later refuse
(the fourth, SHAPE, was found when the first three were closed: a rank k of 65,
one past the encoder's limit, built every honest proof and the verifier, which
hashes encodings, refused each one):

  WEIGHT   challenge_weight > n           "challenge weight exceeds the ring degree"
  BOUND    2 * coefficient_bound >= q     "challenge coefficient bound must satisfy 2 * bound < q"
  MODULUS  q >= 2**64                     "ring modulus must be below 2**64 to derive a challenge"
  SHAPE    a ring the encoder refuses     "ring cannot be encoded to derive a challenge: ..."
           (rank k above 64, degree n above 4096)

Nothing noticed until a Fiat-Shamir derivation ran. Found 2026-12-26 by the
re-measurement of `honest_verifier_verdict_ignored`: `compare_fixed_challenge`
hands the equation prover zeta and x, so the prover built every honest proof,
the verifier (which always derives zeta) refused each one with a bare False,
and the comparison reported a 0% honest acceptance rate for parameters that
cannot be used at all.

`RingProtocol1Parameters.check_against_ring` now names each condition, and it
runs at the first point that holds both the parameters and the ring: the
equation prover, the sampled wrapper and `build_balance_transcript` before they
sample, `compare_fixed_challenge` before its first sample, and the verifier
(which returns False, as it did). `from_paper_bounds` is not one of them: its
d is an input to the displayed bound formulas, and
`tests/test_protocol1_ring.py` pins golden values for a formula-only fixture
with weight 3 and d = 2, so it still builds; the ring check catches such
parameters wherever they meet a ring.

Every arm outside the "control" and "verifier" groups fails on the module before
the change. The verifier arms are not in that claim: the verifier already
returned False for all four, and still does. The controls pass on both.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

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
from pqct.protocol1_shvzk_compare import SHVZKComparisonError, compare_fixed_challenge
from pqct.ring_commitment import RingElement, ToyParameters

WEIGHT = "challenge weight exceeds the ring degree"
BOUND = "challenge coefficient bound must satisfy 2 * bound < q"
MODULUS = "ring modulus must be below 2**64 to derive a challenge"
SHAPE = "ring cannot be encoded to derive a challenge: ring rows k=65 is outside 1..64"

RING = ToyParameters(n=8, q=12289, k=1)
WIDE_RING = ToyParameters(n=8, q=2**64 + 1, k=1)
WIDE_RANK_RING = ToyParameters(n=8, q=12289, k=65)
DIST = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
STATEMENT = b"ring-check-statement"


def params(weight=2, bound=1):
    return RingProtocol1Parameters(weight, bound, 10**6, 10**6, 10**6)


class Fixture:
    """One vector of two bits (1, 0), randomness width one, on `ring`."""

    def __init__(self, ring):
        self.ring = ring
        self.key = generate_hmc_key(b"ring-check|" + str(ring.q).encode(), ring, 1, 2, ring_rows=1)
        self.bits = ((self.el(1), self.el(0)),)
        self.openings = ((self.el(1, 0, 1),),)
        self.commitments = (self.key.commit(self.bits[0], self.openings[0]),)

    def el(self, *coeffs):
        return RingElement.from_coeffs(coeffs + (0,) * (self.ring.n - len(coeffs)), self.ring)

    def keys(self):
        return (self.key,) * 4


NARROW = Fixture(RING)
WIDE = Fixture(WIDE_RING)
WIDE_RANK = Fixture(WIDE_RANK_RING)

#: condition -> (fixture, parameters, message)
CASES = {
    "weight": (NARROW, params(weight=9), WEIGHT),
    "bound": (NARROW, params(bound=6145), BOUND),
    "modulus": (WIDE, params(), MODULUS),
    "shape": (WIDE_RANK, params(), SHAPE),
}
CONDITIONS = tuple(CASES)


def build_equation(fx, p):
    return build_protocol1_ring_transcript(
        STATEMENT, *fx.keys(), fx.commitments, fx.bits, fx.openings,
        (), (), (), (), p)


def sample(fx, p):
    return prove_protocol1_ring_sampled(
        b"seed", STATEMENT, *fx.keys(), fx.commitments, fx.bits, fx.openings,
        1, 2, DIST, p, max_attempts=64)


def transcript(fx, p):
    return build_balance_transcript(
        seed=b"seed", statement=STATEMENT, base_key=fx.key, key_e=fx.key,
        key_f=fx.key, key_g=fx.key, amounts=(SignedAmount(1, 1), SignedAmount(1, -1)),
        bit_width=2, p=1, w=2, distribution=DIST, params=p)


def compare(fx, p):
    return compare_fixed_challenge(
        b"seed", STATEMENT, *fx.keys(), fx.commitments, fx.bits, fx.openings,
        1, 2, DIST, p, fx.el(0, 1), fx.el(1, 0, 1), 8)


# ---- the parameters ------------------------------------------------------

@pytest.mark.parametrize("condition", CONDITIONS)
def test_the_parameters_name_each_condition_against_a_ring(condition) -> None:
    fx, p, message = CASES[condition]
    with pytest.raises(RingProtocol1Error) as caught:
        p.check_against_ring(fx.ring)
    assert str(caught.value) == message


def test_the_check_accepts_the_boundary_settings() -> None:
    params(weight=8, bound=6144).check_against_ring(RING)
    params().check_against_ring(ToyParameters(n=8, q=2**64 - 15, k=1))


# ---- each path that holds both the parameters and the ring --------------

@pytest.mark.parametrize("condition", CONDITIONS)
def test_the_equation_prover_names_each_condition(condition) -> None:
    fx, p, message = CASES[condition]
    with pytest.raises(RingProtocol1Error) as caught:
        build_equation(fx, p)
    assert str(caught.value) == message


@pytest.mark.parametrize("condition", CONDITIONS)
def test_the_sampled_wrapper_names_each_condition(condition) -> None:
    fx, p, message = CASES[condition]
    with pytest.raises(SampledProtocol1Error) as caught:
        sample(fx, p)
    assert str(caught.value) == f"Protocol 1 parameters refused: {message}"


@pytest.mark.parametrize("condition", CONDITIONS)
def test_the_balance_transcript_names_each_condition(condition) -> None:
    fx, p, message = CASES[condition]
    with pytest.raises(BalanceTranscriptError) as caught:
        transcript(fx, p)
    assert str(caught.value) == message


@pytest.mark.parametrize("condition", CONDITIONS)
def test_the_fixed_challenge_comparison_refuses_before_sampling(condition) -> None:
    fx, p, message = CASES[condition]
    with pytest.raises(SHVZKComparisonError) as caught:
        compare(fx, p)
    assert str(caught.value) == f"proof parameters refused: {message}"


# ---- the verifier: False before, False now -------------------------------

@pytest.mark.parametrize("condition", CONDITIONS)
def test_verifier_still_refuses_each_condition(condition) -> None:
    fx, p, _ = CASES[condition]
    honest = sample(fx, params()) if fx is NARROW else None
    if honest is None:
        # No proof can be built on the wide ring; the verifier's own check runs
        # before it reads one, so a proof from the narrow ring stands in.
        honest = sample(NARROW, params())
    assert verify_protocol1_ring(
        STATEMENT, *fx.keys(), fx.commitments, honest.proof, p,
        zeta=honest.zeta, challenge_x=honest.x) is False


# ---- controls --------------------------------------------------------------

def test_control_the_boundary_settings_still_reach_the_comparison() -> None:
    """Weight n and 2 * bound = q - 1 are usable, so they are compared, not refused."""
    assert compare(NARROW, params(weight=8, bound=6144)).samples == 8


def test_control_valid_settings_still_prove_verify_and_compare() -> None:
    result = sample(NARROW, params())
    assert verify_protocol1_ring(
        STATEMENT, *NARROW.keys(), NARROW.commitments, result.proof, params(),
        zeta=result.zeta, challenge_x=result.x)
    assert transcript(NARROW, params()).all_ok
    assert compare(NARROW, params()).samples == 8


# ---- wrong-typed settings that only a derivation used to notice ----------

@pytest.mark.parametrize(
    ("arguments", "message"),
    (
        ((2.0, 1), "challenge_weight must be an integer"),
        ((True, 1), "challenge_weight must be an integer"),
        ((2, 1.0), "challenge_coefficient_bound must be an integer"),
    ),
    ids=("float-weight", "bool-weight", "float-bound"),
)
def test_the_parameters_refuse_a_non_integer_challenge_setting(arguments, message) -> None:
    with pytest.raises(RingProtocol1Error) as caught:
        RingProtocol1Parameters(*arguments, 10**6, 10**6, 10**6)
    assert str(caught.value) == message


def test_the_parameters_refuse_a_challenge_domain_that_is_not_bytes() -> None:
    with pytest.raises(RingProtocol1Error) as caught:
        RingProtocol1Parameters(2, 1, 10**6, 10**6, 10**6, 2, "PQCT-domain")
    assert str(caught.value) == "challenge domain must be bytes"


def test_the_comparison_refuses_a_statement_that_is_not_bytes() -> None:
    fx = NARROW
    with pytest.raises(SHVZKComparisonError) as caught:
        compare_fixed_challenge(
            b"seed", "statement", *fx.keys(), fx.commitments, fx.bits, fx.openings,
            1, 2, DIST, params(), fx.el(0, 1), fx.el(1, 0, 1), 8)
    assert str(caught.value) == "statement must be bytes"


def test_the_check_accepts_the_largest_encodable_rank() -> None:
    params().check_against_ring(ToyParameters(n=8, q=12289, k=64))


@pytest.mark.parametrize("which", ("zeta", "challenge_x"))
def test_the_comparison_refuses_a_challenge_that_is_not_a_ring_element(which) -> None:
    fx = NARROW
    lookalike = SimpleNamespace(params=RING)
    zeta = lookalike if which == "zeta" else fx.el(0, 1)
    x = lookalike if which == "challenge_x" else fx.el(1, 0, 1)
    with pytest.raises(SHVZKComparisonError) as caught:
        compare_fixed_challenge(
            b"seed", b"statement", *fx.keys(), fx.commitments, fx.bits, fx.openings,
            1, 2, DIST, params(), zeta, x, 8)
    assert str(caught.value) == "zeta and challenge x must be ring elements"
