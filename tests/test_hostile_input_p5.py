"""Hostile-input pins for Protocol 5 and its integer trace.

Each arm is an input found by an adversarial hunt on 2026-12-30 that the code
accepted and answered wrongly, or let escape as a foreign exception
(AttributeError, TypeError, decimal.InvalidOperation, OverflowError,
SamplingError, LinearEquationError). The arms are named for what is refused;
the controls show the honest path is unchanged.
"""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
from functools import lru_cache

import pytest

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import (
    MAX_GAUSSIAN_TAIL,
    FiniteDiscreteGaussian,
    SamplingError,
    Protocol1DistributionParameters,
    XofByteSource,
    sample_gaussian_ring_vector,
)
import signal

from pqct.protocol5 import (
    Protocol5Error,
    Protocol5Parameters,
    Protocol5Proof,
    compute_sign_max,
    compute_t3,
    derive_protocol5_challenge,
    derive_ring_cycle_mask,
    modulus_is_prime,
    protocol5_params_for_lambdas,
    prove_linear_equation,
    ring_cycle_mask_weighted_sum_is_zero,
    verify_linear_equation,
)
from pqct.protocol5_integer_trace import (
    Protocol5TraceError,
    trace_cycle_mask,
    trace_protocol5,
)
from pqct.ring_commitment import RingElement, ToyParameters
from pqct.transaction_proof import (
    PublicTransactionProof,
    prove_transaction,
    verify_public_transaction,
)

K = 5
RING = ToyParameters(n=8, q=12289, k=1)
Q = RING.q
KEY = generate_hmc_key(b"protocol5-hostile-input", RING, 1, K)
Z = RingElement.zero(RING)
KW = dict(p=2, w=4, k=K, B=1, m=1, d=8, phi2=Decimal(4), phi3=Decimal(4))
P5 = protocol5_params_for_lambdas((1, -1), **KW)
AMOUNTS = (SignedAmount(5, 1), SignedAmount(5, -1))
NAN = float("nan")
INF = float("inf")


def bits(value: int):
    return tuple(
        RingElement.from_coeffs(((value >> j) & 1,) + (0,) * 7, RING)
        for j in range(K)
    )


def prove(**over):
    kw = dict(
        seed=b"s", statement=b"t", key=KEY, amounts=AMOUNTS, bit_width=K,
        p5=P5, phi2=Decimal(4), phi3=Decimal(4),
    )
    kw.update(over)
    return prove_linear_equation(**kw)


@lru_cache(maxsize=None)
def honest():
    return prove()


def verify(**over):
    h = honest()
    kw = dict(
        statement=b"t", key_c=KEY, bit_commitments=h.bit_commitments,
        lambdas=h.lambdas, proof=h.proof, p5=P5,
    )
    kw.update(over)
    return verify_linear_equation(**kw)


def verify_refuses(message: str, **over) -> None:
    with pytest.raises(Protocol5Error) as caught:
        verify(**over)
    assert str(caught.value) == message


def prove_refuses(message: str, **over) -> None:
    with pytest.raises(Protocol5Error) as caught:
        prove(**over)
    assert str(caught.value) == message


# ---- controls: the honest path ---------------------------------------------

def test_control_an_honest_proof_is_still_produced_and_accepted() -> None:
    h = honest()
    assert h.conserved and h.lambdas == (1, -1)
    result = verify()
    assert result.accepted
    assert verify(challenge_x=h.challenge_x).accepted
    assert verify(lambdas=[1, -1], bit_commitments=list(h.bit_commitments)).accepted


def test_control_the_literal_false_is_still_the_fixed_challenge_escape_hatch() -> None:
    h = honest()
    assert verify(challenge_x=h.challenge_x, enforce_fiat_shamir=False).accepted
    assert verify(enforce_fiat_shamir=False).accepted
    assert verify(enforce_fiat_shamir=True).accepted


def test_control_an_override_opening_is_still_used() -> None:
    opening = (RingElement.from_coeffs((1, 0, -1, 0, 0, 0, 0, 0), RING),)
    result = prove(openings_override=(opening, opening))
    assert result.bit_commitments[0] == KEY.commit(bits(5), opening)
    assert verify_linear_equation(
        statement=b"t", key_c=KEY, bit_commitments=result.bit_commitments,
        lambdas=result.lambdas, proof=result.proof, p5=P5,
    ).accepted


# ---- a falsy flag that is not False switched the binding off ----------------

def zero_proof_for_non_conserving_commitments() -> dict:
    commitments = (KEY.commit(bits(5), (Z,)), KEY.commit(bits(3), (Z,)))
    return dict(
        bit_commitments=commitments,
        proof=Protocol5Proof((Z,) * KEY.ring_rows, (Z,) * (K - 1), (Z,)),
        challenge_x=Z,
    )


@pytest.mark.parametrize("flag", (None, 0, 0.0, "", [], (), b"", 1, "no"))
def test_verify_refuses_a_fiat_shamir_flag_that_is_not_a_bool(flag) -> None:
    verify_refuses(
        "enforce_fiat_shamir must be a bool",
        enforce_fiat_shamir=flag, **zero_proof_for_non_conserving_commitments(),
    )


def test_control_the_zero_proof_is_refused_when_the_binding_is_on() -> None:
    verify_refuses(
        "challenge_x does not match the Fiat-Shamir derived challenge",
        enforce_fiat_shamir=True, **zero_proof_for_non_conserving_commitments(),
    )


# ---- wrong-typed proof, commitment, lambda and challenge values ------------

def malformed_proofs():
    proof = honest().proof
    return {
        "tail_last_none": replace(proof, response_tail=proof.response_tail[:-1] + (None,)),
        "z_raw_coefficients": replace(proof, response_z=(proof.response_z[0].coeffs,)),
        "d_last_int": replace(proof, commitment_d=proof.commitment_d[:-1] + (5,)),
        "z_none": replace(proof, response_z=None),
        "tail_none": replace(proof, response_tail=None),
        "d_a_set": replace(proof, commitment_d=frozenset(proof.commitment_d)),
    }


@pytest.mark.parametrize(
    "which",
    ("tail_last_none", "z_raw_coefficients", "d_last_int", "z_none", "tail_none", "d_a_set"),
)
def test_verify_refuses_a_proof_field_that_is_not_ring_elements(which) -> None:
    verify_refuses(
        "proof fields must be tuples of ring elements", proof=malformed_proofs()[which]
    )


@pytest.mark.parametrize("proof", (None, 5, ((Z,), (Z,), (Z,))))
def test_verify_refuses_a_proof_that_is_not_a_protocol5_proof(proof) -> None:
    verify_refuses("proof must be a Protocol5Proof", proof=proof)


@pytest.mark.parametrize("which", ("row_none", "row_of_none", "none", "row_int"))
def test_verify_refuses_commitments_that_are_not_ring_elements(which) -> None:
    row = honest().bit_commitments[0]
    hostile = {
        "row_none": (row, None),
        "row_of_none": (row, (None,) * KEY.ring_rows),
        "none": None,
        "row_int": (row, row[:-1] + (5,)),
    }[which]
    verify_refuses("B_i must be ring elements", bit_commitments=hostile)


@pytest.mark.parametrize(
    "lambdas", (("1", "-1"), None, (1.0, -1.0), (1.4, -1.4), (True, -1), (Decimal(1), -1))
)
def test_verify_refuses_lambdas_that_are_not_integers(lambdas) -> None:
    verify_refuses("lambdas must be integers", lambdas=lambdas)


@pytest.mark.parametrize("challenge", (5, (1, 0, 0, 0, 0, 0, 0, 0), "x"))
def test_verify_refuses_a_challenge_that_is_not_a_ring_element(challenge) -> None:
    verify_refuses(
        "challenge_x must be a ring element",
        challenge_x=challenge, enforce_fiat_shamir=False,
    )
    verify_refuses("challenge_x must be a ring element", challenge_x=challenge)


@pytest.mark.parametrize("p5", (None, 5, KW))
def test_verify_and_prove_refuse_a_parameter_set_of_the_wrong_type(p5) -> None:
    verify_refuses("p5 must be a Protocol5Parameters", p5=p5)
    prove_refuses("p5 must be a Protocol5Parameters", p5=p5)


@pytest.mark.parametrize("key", (None, 5, P5))
def test_verify_and_prove_refuse_a_key_of_the_wrong_type(key) -> None:
    verify_refuses("key_c must be an HMCKey", key_c=key)
    prove_refuses("key must be an HMCKey", key=key)


def test_control_commitments_amounts_and_openings_may_come_from_a_generator() -> None:
    h = honest()
    assert verify(bit_commitments=(row for row in h.bit_commitments)).accepted
    assert prove(amounts=(amount for amount in AMOUNTS)).proof == h.proof
    fixed = prove(openings_override=((Z,), (Z,)))
    assert prove(openings_override=(row for row in ((Z,), (Z,)))).proof == fixed.proof


# ---- an empty or non-bytes statement ---------------------------------------

def test_verify_refuses_an_empty_statement() -> None:
    verify_refuses("statement cannot be empty", statement=b"")


@pytest.mark.parametrize("statement", ("t", None, 5, bytearray(b"t")))
def test_verify_refuses_a_statement_that_is_not_bytes(statement) -> None:
    verify_refuses("statement must be bytes", statement=statement)


def test_control_the_prover_still_refuses_an_empty_seed_or_statement() -> None:
    prove_refuses("seed and statement cannot be empty", statement=b"")
    prove_refuses("seed and statement cannot be empty", seed=b"")
    prove_refuses("amount must be a SignedAmount, got NoneType", amounts=(None, None))


# ---- lambdas the builder refuses, or that wrap modulo q ---------------------

def test_verify_refuses_a_zero_lambda() -> None:
    wide = Protocol5Parameters.from_research_bounds(
        sign_max=1, omega_l1=2, account_count=3, **KW
    )
    h = honest()
    riding_along = KEY.commit(bits(31), (Z,))
    verify_refuses(
        "lambda entries must be nonzero",
        lambdas=(1, -1, 0), p5=wide,
        bit_commitments=(*h.bit_commitments, riding_along),
    )


def mask_only_forgery() -> dict:
    """f = mask, z = r_d: uses no opening and no relation."""
    gaussian = FiniteDiscreteGaussian(Decimal(4), 52)
    mask = derive_ring_cycle_mask(
        sample_gaussian_ring_vector(XofByteSource(b"d"), RING, K - 1, gaussian), RING
    )
    r_d = sample_gaussian_ring_vector(XofByteSource(b"r"), RING, 1, gaussian)
    return dict(
        bit_commitments=(KEY.commit(bits(5), (Z,)), KEY.commit(bits(3), (Z,))),
        proof=Protocol5Proof(KEY.commit(mask, r_d), tuple(mask[1:]), r_d),
    )


@pytest.mark.parametrize("lambdas", ((Q, Q), (Q, -2 * Q), (-Q, Q)))
def test_verify_refuses_lambdas_that_vanish_modulo_q(lambdas) -> None:
    verify_refuses(
        "lambda vector can wrap modulo q",
        lambdas=lambdas, p5=protocol5_params_for_lambdas(lambdas, **KW),
        **mask_only_forgery(),
    )


@pytest.mark.parametrize(
    "lambdas", ((6144, 6144, 1), (-6144, -6144, -1), (4096, 4096, 4097), (6145, 6144))
)
def test_verify_refuses_lambdas_that_only_together_add_up_to_q(lambdas) -> None:
    """Each entry is its own residue, but one commitment repeated sums to q*B = 0."""
    assert abs(sum(lambdas)) == Q and max(map(abs, lambdas)) <= Q // 2 + 1
    forged = mask_only_forgery()
    forged["bit_commitments"] = (KEY.commit(bits(5), (Z,)),) * len(lambdas)
    verify_refuses(
        "lambda vector can wrap modulo q",
        lambdas=lambdas, p5=protocol5_params_for_lambdas(lambdas, **KW), **forged,
    )


@pytest.mark.parametrize("lambdas", ((1 + Q, -1), (1, -1 - Q)))
def test_verify_refuses_lambdas_congruent_to_the_honest_ones(lambdas) -> None:
    verify_refuses(
        "lambda vector can wrap modulo q",
        lambdas=lambdas, p5=protocol5_params_for_lambdas(lambdas, **KW),
    )


def test_verify_refuses_a_lambda_vector_one_past_the_centered_range() -> None:
    half = Q // 2
    for lambdas in ((half, -1), (1, -half), (-half, -1)):
        verify_refuses(
            "lambda vector can wrap modulo q",
            lambdas=lambdas, p5=protocol5_params_for_lambdas(lambdas, **KW),
        )
    # One less and no column can wrap: it is read, and the proof then fails.
    for lambdas in ((half - 1, -1), (1, 1 - half)):
        result = verify(lambdas=lambdas, p5=protocol5_params_for_lambdas(lambdas, **KW))
        assert not result.accepted and not result.commitment_equation_ok


class Flat(int):
    """An integer that tells every limit it is small."""

    def __abs__(self):
        return 1


def test_verify_refuses_a_lambda_that_misstates_its_size() -> None:
    lambdas = (Flat(Q), Flat(-Q))
    assert sum(abs(value) for value in lambdas) == 2
    verify_refuses("lambdas must be integers", lambdas=lambdas, **mask_only_forgery())


def test_the_trace_refuses_a_column_that_misstates_its_value() -> None:
    class Two(int):
        def __int__(self):
            return 2

    trace_refuses("columns must be integers", columns=(Two(5), -1))


def small_ring_parts(q: int, pairs: int) -> dict:
    """`pairs` inputs of 1 and as many outputs of 1 over a ring of modulus q."""
    key = generate_hmc_key(b"protocol5-small-ring", ToyParameters(n=8, q=q, k=1), 1, K)
    signs = (1,) * pairs + (-1,) * pairs
    return dict(key=key, p5=protocol5_params_for_lambdas(signs, **KW),
                amounts=tuple(SignedAmount(1, sign) for sign in signs))


def test_prove_refuses_a_lambda_vector_the_verifier_would_refuse() -> None:
    prove_refuses("lambda vector can wrap modulo q", **small_ring_parts(17, 5))


def test_control_prove_reads_a_lambda_vector_exactly_at_the_limit() -> None:
    """8 = 17 // 2 is let through; whether an attempt then succeeds is luck."""
    with pytest.raises(Protocol5Error) as caught:
        prove(max_attempts=1, **small_ring_parts(17, 4))
    assert "wrap" not in str(caught.value)


def test_control_the_mask_only_forgery_fails_under_honest_lambdas() -> None:
    result = verify(
        lambdas=(1, 1), p5=protocol5_params_for_lambdas((1, 1), **KW),
        **mask_only_forgery(),
    )
    assert not result.accepted and not result.commitment_equation_ok


# ---- the parameter set ------------------------------------------------------

@pytest.mark.parametrize(
    ("field", "value", "message"),
    (
        ("p", None, "p must be an integer"),
        ("p", 2.0, "p must be an integer"),
        ("w", "4", "w must be an integer"),
        ("k", 5.0, "k must be an integer"),
        ("B", True, "B must be an integer"),
        ("m", 1.5, "m must be an integer"),
        ("d", INF, "d must be an integer"),
        ("omega_l1", [2], "omega_l1 must be an integer"),
        ("omega_l1", 2.0, "omega_l1 must be an integer"),
        ("account_count", 2.0, "account_count must be an integer"),
        ("phi2", Decimal("NaN"), "phi2 must be a finite Decimal"),
        ("phi2", NAN, "phi2 must be a finite Decimal"),
        ("phi3", True, "phi3 must be a finite Decimal"),
        ("phi3", Decimal("Infinity"), "phi3 must be a finite Decimal"),
        ("f_bound", "5", "f_bound must be a finite Decimal"),
        ("f_bound", INF, "f_bound must be a finite Decimal"),
        ("f_bound", Decimal("Infinity"), "f_bound must be a finite Decimal"),
        ("z_bound", NAN, "z_bound must be a finite Decimal"),
        ("z_bound", Decimal("Infinity"), "z_bound must be a finite Decimal"),
        ("z_bound", Decimal("sNaN"), "z_bound must be a finite Decimal"),
        ("challenge_domain", bytearray(b"PQCT"), "challenge_domain must be non-empty bytes"),
        ("challenge_domain", "PQCT", "challenge_domain must be non-empty bytes"),
        ("challenge_domain", b"", "challenge_domain must be non-empty bytes"),
        ("k", 1, "k must be at least 2"),
    ),
)
def test_the_parameter_set_refuses_a_wrong_typed_or_unbounded_field(
    field, value, message
) -> None:
    with pytest.raises(Protocol5Error) as caught:
        replace(P5, **{field: value})
    assert str(caught.value) == message


def test_the_builder_refuses_k_of_one() -> None:
    with pytest.raises(Protocol5Error) as caught:
        protocol5_params_for_lambdas((1, -1), **{**KW, "k": 1})
    assert str(caught.value) == "k must be at least 2"


@pytest.mark.parametrize(
    ("over", "message"),
    (
        ({"phi2": 4.0}, "phi2 must be a finite Decimal"),
        ({"phi3": Decimal("NaN")}, "phi3 must be a finite Decimal"),
        ({"d": -8}, "Protocol 5 dimensions must be positive"),
        ({"sign_max": NAN}, "sign_max must be an integer"),
        ({"sign_max": True}, "sign_max must be an integer"),
        ({"p": "2"}, "p must be an integer"),
        ({"account_count": -8}, "omega_l1 and account_count must be positive"),
    ),
)
def test_from_research_bounds_refuses_what_its_square_roots_choke_on(over, message) -> None:
    kw = {**KW, "sign_max": 1, "omega_l1": 2, "account_count": 2, **over}
    with pytest.raises(Protocol5Error) as caught:
        Protocol5Parameters.from_research_bounds(**kw)
    assert str(caught.value) == message


def test_control_the_parameter_set_still_takes_integers_and_finite_decimals() -> None:
    assert replace(P5, phi2=4, phi3=4) == P5
    assert replace(P5, k=2).k == 2
    assert replace(P5, f_bound=Decimal("0.5"), z_bound=7).z_bound == 7
    rebuilt = Protocol5Parameters.from_research_bounds(
        sign_max=1, omega_l1=2, account_count=2, **KW
    )
    assert rebuilt == P5
    for field in ("p", "w", "k", "B", "m", "d"):
        with pytest.raises(Protocol5Error) as caught:
            replace(P5, **{field: 0})
        assert str(caught.value) == "Protocol 5 dimensions must be positive"
    with pytest.raises(Protocol5Error) as caught:
        replace(P5, phi2=Decimal(0))
    assert str(caught.value) == "phi2 and phi3 must be positive"
    with pytest.raises(Protocol5Error) as caught:
        replace(P5, account_count=0)
    assert str(caught.value) == "omega_l1 and account_count must be positive"
    with pytest.raises(Protocol5Error) as caught:
        replace(P5, z_bound=Decimal(-1))
    assert str(caught.value) == "verifier bounds must be positive"


# ---- a parameter set that does not fit the key ------------------------------

def test_verify_refuses_a_parameter_set_wider_than_the_key() -> None:
    wide = protocol5_params_for_lambdas(
        (1, -1), p=2, w=4, k=K, B=1000, m=64, d=4096,
        phi2=Decimal(4), phi3=Decimal(400),
    )
    assert wide.z_bound > 1000 * P5.z_bound
    verify_refuses("randomness width must equal m", p5=wide)
    prove_refuses("randomness width must equal m", p5=wide)


@pytest.mark.parametrize("degree", (1, 4, 16, 4096))
def test_verify_and_prove_refuse_a_degree_that_is_not_the_ring_degree(degree) -> None:
    other = protocol5_params_for_lambdas((1, -1), **{**KW, "d": degree})
    verify_refuses("ring degree must equal d", p5=other)
    prove_refuses("ring degree must equal d", p5=other)


# ---- the prover's own arguments ---------------------------------------------

@pytest.mark.parametrize(
    "over",
    (
        {"phi3": Decimal("0.5")},
        {"phi2": Decimal("0.5")},
        {"phi2": 1, "phi3": Decimal(12)},
        {"phi2": 0},
        {"phi3": Decimal(-4)},
    ),
)
def test_prove_refuses_a_phi_that_is_not_the_parameter_sets(over) -> None:
    prove_refuses("phi2 and phi3 must equal the parameter set's", **over)


@pytest.mark.parametrize(
    "over",
    (
        {"phi2": True, "phi3": True},
        {"phi3": Decimal("NaN")},
        {"phi2": Decimal("Infinity")},
        {"phi3": 4.0},
        {"phi2": "4"},
        {"phi2": None},
    ),
)
def test_prove_refuses_a_phi_that_is_not_a_finite_decimal(over) -> None:
    prove_refuses("phi2 and phi3 must be finite Decimals", **over)


@pytest.mark.parametrize(
    ("over", "message"),
    (
        ({"seed": "s"}, "seed and statement must be bytes"),
        ({"statement": "t"}, "seed and statement must be bytes"),
        ({"seed": None}, "seed and statement must be bytes"),
        ({"max_attempts": 2.0}, "max_attempts must be an integer"),
        ({"max_attempts": True}, "max_attempts must be an integer"),
        ({"bit_width": 5.0}, "bit_width must be an integer"),
        ({"amounts": None}, "amounts must be a sequence of signed amounts"),
        ({"amounts": 5}, "amounts must be a sequence of signed amounts"),
        ({"amounts": (SignedAmount(True, 1), SignedAmount(5, -1))},
         "malformed signed amount: value must be an integer"),
        ({"amounts": (SignedAmount("5", 1), SignedAmount(5, -1))},
         "malformed signed amount: value must be an integer"),
        ({"openings_override": ((Z,), (None,))}, "override openings must be ring elements"),
        ({"openings_override": 5}, "override openings must be ring elements"),
        ({"openings_override": ((Z,), 5)}, "override openings must be ring elements"),
        ({"openings_override": (((0,) * 8,), ((0,) * 8,))}, "override openings must be ring elements"),
    ),
)
def test_prove_refuses_a_wrong_typed_argument(over, message) -> None:
    prove_refuses(message, **over)


def test_control_the_prover_takes_integer_phis_equal_to_the_parameter_sets() -> None:
    assert prove(phi2=4, phi3=4).proof == honest().proof
    assert prove(amounts=list(AMOUNTS)).proof == honest().proof


# ---- the exported helpers ----------------------------------------------------

@pytest.mark.parametrize("signs", (b"x", "ab", None, 5, {1, -1}))
def test_the_lambda_helpers_refuse_what_is_not_a_sequence(signs) -> None:
    for call in (lambda: compute_t3(signs, 2, 4, 5), lambda: compute_sign_max(signs)):
        with pytest.raises(Protocol5Error) as caught:
            call()
        assert str(caught.value) == "lambdas must be a sequence of integers"


@pytest.mark.parametrize("signs", ((), []))
def test_compute_t3_refuses_an_empty_sign_vector(signs) -> None:
    with pytest.raises(Protocol5Error) as caught:
        compute_t3(signs, 2, 4, 5)
    assert str(caught.value) == "lambda vector cannot be empty"


@pytest.mark.parametrize(
    "signs", ((NAN,), ("a",), (1.5, -1), (True, True), (Decimal("0.1"),), (Decimal("NaN"),),
             (Decimal("sNaN"),), (0.0,))
)
def test_the_lambda_helpers_and_the_builder_refuse_entries_that_are_not_integers(signs) -> None:
    for call in (
        lambda: compute_t3(signs, 2, 4, 5),
        lambda: compute_sign_max(signs),
        lambda: protocol5_params_for_lambdas(signs, **KW),
    ):
        with pytest.raises(Protocol5Error) as caught:
            call()
        assert str(caught.value) == "lambdas must be integers"


@pytest.mark.parametrize("lambdas", (b"x", 5, {1: 1, -1: 1}))
def test_the_builder_refuses_what_is_not_a_sequence_of_lambdas(lambdas) -> None:
    with pytest.raises(Protocol5Error) as caught:
        protocol5_params_for_lambdas(lambdas, **KW)
    assert str(caught.value) == "lambdas must be a sequence of integers"


@pytest.mark.parametrize(
    "dimensions", ((NAN, 4, 5), (2, INF, 5), (2.5, 4, True), ("2", 4, 5), (2, 4, 5.0))
)
def test_compute_t3_refuses_dimensions_that_are_not_integers(dimensions) -> None:
    with pytest.raises(Protocol5Error) as caught:
        compute_t3((1, -1), *dimensions)
    assert str(caught.value) == "p, w, k must be integers"


@pytest.mark.parametrize("tail", (None, 5, (Z, 5), (Z, None), ((0,) * 8,)))
def test_the_cycle_mask_refuses_what_is_not_ring_elements(tail) -> None:
    with pytest.raises(Protocol5Error) as caught:
        derive_ring_cycle_mask(tail, RING)
    assert str(caught.value) == "sampled mask must be ring elements"


@pytest.mark.parametrize("mask", (5, (Z, None), (Z, 5), "ab"))
def test_the_mask_sum_check_answers_false_for_what_is_not_ring_elements(mask) -> None:
    assert ring_cycle_mask_weighted_sum_is_zero(mask) is False


def test_the_challenge_derivation_refuses_wrong_typed_parts() -> None:
    h = honest()
    good = dict(
        statement=b"t", ring_params=RING, p5=P5,
        bit_commitments=h.bit_commitments, commitment_d=h.proof.commitment_d,
    )
    assert derive_protocol5_challenge(**good) == h.challenge_x
    for over, message in (
        ({"p5": None}, "p5 must be a Protocol5Parameters"),
        ({"ring_params": None}, "ring_params must be ToyParameters"),
        ({"ring_params": 5, "bit_commitments": (), "commitment_d": ()},
         "ring_params must be ToyParameters"),
        ({"bit_commitments": ((None,),)}, "B_i must be ring elements"),
        ({"bit_commitments": None}, "B_i must be ring elements"),
        ({"commitment_d": (None,)}, "D must be ring elements"),
        ({"commitment_d": 5}, "D must be ring elements"),
        ({"statement": "t"}, "statement must be bytes"),
    ):
        with pytest.raises(Protocol5Error) as caught:
            derive_protocol5_challenge(**{**good, **over})
        assert str(caught.value) == message


def test_control_the_helpers_still_answer_for_honest_input() -> None:
    assert compute_t3((1, -1), 2, 4, 5) == Decimal(2) * Decimal(20).sqrt()
    assert compute_t3([2, -3, 1], 1, 1, 1) == Decimal(3)
    assert compute_sign_max((2, -3, 1)) == 3
    assert compute_sign_max([1, 1, -1]) == 2
    assert compute_sign_max(()) == 0
    gaussian = FiniteDiscreteGaussian(Decimal(4), 52)
    tail = sample_gaussian_ring_vector(XofByteSource(b"d"), RING, K - 1, gaussian)
    mask = derive_ring_cycle_mask(tail, RING)
    assert derive_ring_cycle_mask(list(tail), RING) == mask
    assert ring_cycle_mask_weighted_sum_is_zero(mask) is True
    assert ring_cycle_mask_weighted_sum_is_zero(list(mask)) is True
    assert ring_cycle_mask_weighted_sum_is_zero(mask[:-1]) is False
    assert ring_cycle_mask_weighted_sum_is_zero(()) is False
    assert ring_cycle_mask_weighted_sum_is_zero(None) is False
    with pytest.raises(Protocol5Error) as caught:
        protocol5_params_for_lambdas(None, **KW)
    assert str(caught.value) == "lambda vector cannot be empty"
    with pytest.raises(Protocol5Error) as caught:
        protocol5_params_for_lambdas((1, -1, 0), **KW)
    assert str(caught.value) == "lambda entries must be nonzero"
    with pytest.raises(Protocol5Error) as caught:
        compute_t3((1, -1), 0, 4, 5)
    assert str(caught.value) == "p, w, k must be positive"


# ---- the composed transaction verifier --------------------------------------

@lru_cache(maxsize=None)
def public_transaction():
    key = generate_hmc_key(b"binding|key", RING, 1, K)
    distribution = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
    p1 = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2, B=1, p=2, k=K, m=1, d=8,
        phi1=2, phi2=8,
    )
    amounts = (SignedAmount(10, 1), SignedAmount(4, 1), SignedAmount(14, -1))
    signs = (1, 1, -1)
    p5 = protocol5_params_for_lambdas(signs, **KW)
    proved = prove_transaction(
        seed=b"s", statement=b"st", key=key, amounts=amounts, bit_width=K,
        distribution=distribution, p1_params=p1, p5=p5,
        phi2=Decimal(4), phi3=Decimal(4),
    )
    public = PublicTransactionProof(
        K, proved.bit_commitments, tuple(r.proof for r in proved.binary_proofs),
        proved.conservation.proof, signs,
    )
    return key, p1, p5, public


def run_transaction_verifier(public):
    key, p1, p5, _ = public_transaction()
    return verify_public_transaction(
        statement=b"st", key=key, proof=public, p1_params=p1, p5=p5
    )


def test_control_the_honest_transaction_still_verifies() -> None:
    public = public_transaction()[3]
    assert run_transaction_verifier(public).accepted is True
    no_z = replace(public, conservation=replace(public.conservation, response_z=None))
    assert run_transaction_verifier(no_z).accepted is False


@pytest.mark.parametrize("which", ("tail_none", "d_int", "z_coefficients", "none"))
def test_the_transaction_verifier_rejects_a_malformed_conservation_proof(which) -> None:
    public = public_transaction()[3]
    c = public.conservation
    hostile = {
        "tail_none": replace(c, response_tail=c.response_tail[:-1] + (None,)),
        "d_int": replace(c, commitment_d=c.commitment_d[:-1] + (5,)),
        "z_coefficients": replace(c, response_z=(c.response_z[0].coeffs,)),
        "none": None,
    }[which]
    assert run_transaction_verifier(replace(public, conservation=hostile)).accepted is False


# ---- the integer trace -------------------------------------------------------

TRACE_RING = ToyParameters(n=4, q=17, k=1)


def el(*coeffs):
    return RingElement.from_coeffs(coeffs, TRACE_RING)


TZ = el(0, 0, 0, 0)
ONE = el(1, 0, 0, 0)


def trace(**over):
    kw = dict(
        q=17, challenge=ONE, columns=(2, -1), mask=(TZ, TZ),
        response_tail=(el(-1, 0, 0, 0),), openings=((ONE,), (ONE,)),
        lambdas=(1, -1), mask_randomness=(TZ,), response_z=(TZ,),
    )
    kw.update(over)
    return trace_protocol5(**kw)


def trace_refuses(message: str, **over) -> None:
    with pytest.raises(Protocol5TraceError) as caught:
        trace(**over)
    assert str(caught.value) == message


def test_control_the_honest_trace_is_still_safe() -> None:
    report = trace()
    assert report.safe
    assert report.observations[1].name == "column_weighted_sum"
    assert report.observations[1].integer_value == (0, 0, 0, 0)
    assert trace(columns=[2, -1], lambdas=[1, -1], mask=[TZ, TZ]).safe
    # A column sum that really is non-zero is still reported, not refused.
    unsafe = trace(columns=(3, -1))
    assert not unsafe.safe
    assert unsafe.observations[1].integer_value == (1, 0, 0, 0)
    assert trace_cycle_mask((TZ, TZ), 17).agrees_mod_q


@pytest.mark.parametrize(
    "columns",
    ((2.9, -1.0), (Decimal("2.7"), -1), ("2", "-1"), (b"2", b"-1"), ("x", "y"), (2, True)),
)
def test_the_trace_refuses_columns_that_are_not_integers(columns) -> None:
    trace_refuses("columns must be integers", columns=columns)


@pytest.mark.parametrize("lambdas", ((1.9, -1.9), ("1", "-1"), (1, True), (Decimal(1), -1)))
def test_the_trace_refuses_lambdas_that_are_not_integers(lambdas) -> None:
    trace_refuses("lambdas must be integers", lambdas=lambdas)


@pytest.mark.parametrize("q", (17.0, Decimal(17), "17", None, True))
def test_the_trace_refuses_a_modulus_that_is_not_an_integer(q) -> None:
    trace_refuses("q must be an integer modulus", q=q)
    with pytest.raises(Protocol5TraceError) as caught:
        trace_cycle_mask((TZ, TZ), q)
    assert str(caught.value) == "q must be an integer modulus"


@pytest.mark.parametrize(
    "over",
    (
        {"columns": None},
        {"lambdas": None},
        {"openings": None},
        {"response_z": 5},
        {"mask_randomness": None},
        {"mask": 5},
        {"response_tail": 5},
    ),
)
def test_the_trace_refuses_a_group_that_is_not_a_sequence(over) -> None:
    trace_refuses(
        "columns, mask, tail, openings, lambdas and z must be sequences", **over
    )


def test_the_trace_refuses_an_opening_that_is_not_a_sequence() -> None:
    trace_refuses("each opening must be a sequence", openings=((ONE,), 5))
    trace_refuses("each opening must be a sequence", openings=((ONE,), None))


@pytest.mark.parametrize(
    "over",
    (
        {"mask": (TZ, None)},
        {"challenge": None},
        {"challenge": 5},
        {"response_tail": ((0, 0, 0, 0),)},
        {"openings": ((ONE,), (None,))},
        {"mask_randomness": (5,)},
        {"response_z": (None,)},
    ),
)
def test_the_trace_refuses_a_part_that_is_not_a_ring_element(over) -> None:
    trace_refuses("expected a ring element", **over)


def test_the_cycle_mask_trace_refuses_wrong_typed_masks() -> None:
    with pytest.raises(Protocol5TraceError) as caught:
        trace_cycle_mask((TZ, 5), 17)
    assert str(caught.value) == "expected a ring element"
    with pytest.raises(Protocol5TraceError) as caught:
        trace_cycle_mask(5, 17)
    assert str(caught.value) == "expected a sequence of ring elements"
    with pytest.raises(Protocol5TraceError) as caught:
        trace_cycle_mask(None, 17)
    assert str(caught.value) == "mask must not be empty"

# ---- the ring modulus must be prime -----------------------------------------

COMPOSITE = ToyParameters(n=8, q=12321, k=1)  # 111 ** 2


def zero_proof_for(ring):
    """A proof built from nothing: zero mask, zero tail, zero z, D = Com(0; 0).

    The first commitment has every coefficient 4107 and the second is zero, so
    with lambdas (3, -3) the combined commitment C is 3 * 4107 per coefficient.
    Modulo 12321 that is zero, and x*C + D = Com(0; 0) holds without a witness.
    Modulo the prime 12289 it is 32, so the same proof fails the equation.
    """
    key = generate_hmc_key(b"protocol5-composite", ring, 1, K)
    zero = RingElement.zero(ring)
    rows = key.ring_rows
    spent = tuple(RingElement.from_coeffs((4107,) * 8, ring) for _ in range(rows))
    created = tuple(zero for _ in range(rows))
    proof = Protocol5Proof(tuple(zero for _ in range(rows)), (zero,) * (K - 1), (zero,))
    return dict(statement=b"t", key_c=key, bit_commitments=(spent, created),
                lambdas=(3, -3), proof=proof,
                p5=protocol5_params_for_lambdas((3, -3), **KW))


def test_verify_refuses_a_composite_modulus_where_a_proof_of_nothing_passed() -> None:
    """Lambda 3 is within the wrap bound, yet a zero divisor modulo 111 ** 2."""
    with pytest.raises(Protocol5Error) as caught:
        verify_linear_equation(**zero_proof_for(COMPOSITE))
    assert str(caught.value) == "ring modulus q must be prime"


def test_control_the_proof_of_nothing_fails_the_equation_at_a_prime_modulus() -> None:
    verification = verify_linear_equation(**zero_proof_for(RING))
    assert not verification.accepted
    assert not verification.commitment_equation_ok
    assert verification.f0_in_range and verification.f_norms_ok and verification.z_norm_ok


def test_prove_refuses_a_composite_modulus() -> None:
    key = generate_hmc_key(b"protocol5-composite", COMPOSITE, 1, K)
    with pytest.raises(Protocol5Error) as caught:
        prove(key=key)
    assert str(caught.value) == "ring modulus q must be prime"


def test_modulus_is_prime_answers_only_for_an_exact_integer() -> None:
    assert modulus_is_prime(12289) and modulus_is_prime(2 ** 61 - 1)
    for value in (12321, 1, 0, -12289, 2 ** 89 - 1, True, 12289.0, "12289", None):
        assert not modulus_is_prime(value), value


# ---- a masking width the sampler cannot build ---------------------------------

def bounded(seconds, call):
    """Run `call`, and fail instead of waiting if it works past `seconds`."""
    if not hasattr(signal, "SIGALRM"):
        return call()

    def expired(*_):
        pytest.fail("still running after %d seconds" % seconds)

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        return call()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


WIDE = Decimal(10 ** 9)


def test_prove_refuses_a_phi_whose_masking_table_would_never_finish() -> None:
    """A phi of 10**9 used to start a Decimal table of billions of points."""
    p5 = protocol5_params_for_lambdas((1, -1), **{**KW, "phi2": WIDE, "phi3": WIDE})
    with pytest.raises(Protocol5Error) as caught:
        bounded(20, lambda: prove(p5=p5, phi2=WIDE, phi3=WIDE))
    assert "needs a masking tail of" in str(caught.value)
    assert str(MAX_GAUSSIAN_TAIL) in str(caught.value)


def test_the_sampler_refuses_a_tail_past_its_ceiling() -> None:
    with pytest.raises(SamplingError) as caught:
        bounded(20, lambda: FiniteDiscreteGaussian(Decimal(10 ** 5), MAX_GAUSSIAN_TAIL + 1))
    assert "past the largest tail of" in str(caught.value)


def test_control_the_sampler_still_builds_a_suite_sized_table() -> None:
    assert FiniteDiscreteGaussian(Decimal(3000), 36000).tail == 36000


# ---- numbers too large for the decimal context ---------------------------------

@pytest.mark.parametrize("value", ("1E+200", "1E+999999", "1E-200"))
@pytest.mark.parametrize("name", ("phi2", "phi3"))
def test_the_parameter_set_refuses_a_phi_outside_its_range(name, value) -> None:
    """1E+999999 used to leave as decimal.Overflow; 1E+200 built a set nothing could use."""
    with pytest.raises(Protocol5Error) as caught:
        protocol5_params_for_lambdas((1, -1), **{**KW, name: Decimal(value)})
    assert str(caught.value) == f"{name} is outside the range a parameter set can hold"


@pytest.mark.parametrize("name", ("f_bound", "z_bound"))
def test_the_parameter_set_refuses_a_bound_outside_its_range(name) -> None:
    with pytest.raises(Protocol5Error) as caught:
        replace(P5, **{name: Decimal("1E+999999")})
    assert str(caught.value) == f"{name} is outside the range a parameter set can hold"


def test_the_parameter_set_refuses_an_integer_field_past_its_range() -> None:
    with pytest.raises(Protocol5Error) as caught:
        replace(P5, omega_l1=10 ** 100, account_count=2)
    assert str(caught.value) == "omega_l1 is outside the range a parameter set can hold"


def test_control_a_wide_but_ordinary_phi_is_still_a_parameter_set() -> None:
    p5 = protocol5_params_for_lambdas((1, -1), **{**KW, "phi2": Decimal("1E+30")})
    assert p5.phi2 == Decimal("1E+30")
