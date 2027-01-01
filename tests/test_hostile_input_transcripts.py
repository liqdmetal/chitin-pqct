"""Hostile-input pins for the four transcript modules.

Each arm is an input found by an adversarial hunt on 2026-12-30 that a
verifier let escape as an AttributeError or KeyError, that never returned,
or that a constructor accepted although it switched a gate off. The verifiers
answer False, the helpers raise their own error class, and the controls show
the honest path is unchanged.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import signal

import pytest

from pqct.binary_protocol1 import (
    Protocol1Error,
    Protocol1Parameters,
    derive_protocol1_challenge,
    prove_protocol1,
    verify_protocol1,
)
from pqct.hmc_transcript import prove_hmc_relation, verify_hmc_relation
from pqct.linear_equation_transcript import (
    LinearEquationError,
    build_cycle_mask_commitment,
    check_commitment_equation,
    compute_response_tail,
    reconstruct_f0_over_integers,
    verify_linear_equation_transcript,
)
from pqct.matrix_generation import generate_hmc_key
from pqct.reduced_transcript import (
    ReducedProof,
    ReducedRelationParameters,
    SequenceIntSampler,
    ToyVectorCommitmentKey,
    TranscriptError,
    derive_challenge,
    prove_reduced_relation,
    verify_reduced_relation,
)
from pqct.ring_commitment import RingElement, ToyParameters

NAN = float("nan")
INF = float("inf")
S = b"stmt"


@contextlib.contextmanager
def deadline(seconds: int):
    """Turn a call that never returns into a failure instead of a hung run."""
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def expired(*_):
        raise TimeoutError("still running after %d s" % seconds)

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


# ---- HMC transcript ---------------------------------------------------------

HP = ToyParameters(n=4, q=12289, k=2)
HK = generate_hmc_key(b"hmc-transcript|campaign", HP, 2, 3, ring_rows=2)


def hvec(rows):
    return tuple(RingElement.from_coeffs(row, HP) for row in rows)


H_COLS = hvec(((2, 0, -6, -8), (1, -2, 3, 0), (-1, 1, 0, 2)))
H_MASK = hvec(((-6, 8, -2, -2), (3, 0, -1, 1), (0, -2, 1, 0)))
H_RO = hvec(((1, 0, -1, 2), (0, 3, 0, -1)))
H_MO = hvec(((2, -1, 0, 0), (1, 1, 1, -3)))
H_PROOF = prove_hmc_relation(HK, S, H_COLS, H_RO, H_MASK, H_MO)
H_REL = HK.commit(H_COLS, H_RO)


def _swap(values, index, entry):
    out = list(values)
    out[index] = entry
    return tuple(out)


HMC_HOSTILE = {
    "proof_is_none": lambda: (H_REL, None),
    "proof_is_a_plain_tuple": lambda: (
        H_REL, (H_PROOF.mask_commitment, H_PROOF.response_tail, H_PROOF.opening_response)),
    "tail_entry_is_a_coefficient_tuple": lambda: (H_REL, dataclasses.replace(
        H_PROOF, response_tail=_swap(H_PROOF.response_tail, 0, (1, 2, 3, 4)))),
    "opening_entry_is_none": lambda: (H_REL, dataclasses.replace(
        H_PROOF, opening_response=_swap(H_PROOF.opening_response, 0, None))),
    "mask_commitment_entry_is_an_int": lambda: (H_REL, dataclasses.replace(
        H_PROOF, mask_commitment=_swap(H_PROOF.mask_commitment, 0, 0))),
    "relation_commitment_entry_is_bytes": lambda: (
        _swap(H_REL, 0, H_REL[0].encode()), H_PROOF),
    "tail_is_a_dict": lambda: (H_REL, dataclasses.replace(
        H_PROOF, response_tail={7: H_PROOF.response_tail[0], 8: H_PROOF.response_tail[1]})),
    "relation_commitment_is_none": lambda: (None, H_PROOF),
}


@pytest.mark.parametrize("name", sorted(HMC_HOSTILE))
def test_hmc_verifier_refuses_a_wrong_typed_proof_or_element(name) -> None:
    relation, proof = HMC_HOSTILE[name]()
    assert verify_hmc_relation(HK, S, relation, proof) is False


def test_hmc_verifier_refuses_a_key_that_is_not_a_key() -> None:
    assert verify_hmc_relation(None, S, H_REL, H_PROOF) is False


def test_control_the_honest_hmc_transcript_still_verifies() -> None:
    assert verify_hmc_relation(HK, S, H_REL, H_PROOF) is True
    assert verify_hmc_relation(HK, S, list(H_REL), H_PROOF) is True
    as_lists = dataclasses.replace(
        H_PROOF,
        mask_commitment=list(H_PROOF.mask_commitment),
        response_tail=list(H_PROOF.response_tail),
        opening_response=list(H_PROOF.opening_response),
    )
    assert verify_hmc_relation(HK, S, H_REL, as_lists) is True
    assert verify_hmc_relation(HK, b"other", H_REL, H_PROOF) is False


# ---- linear-equation transcript --------------------------------------------

LP = ToyParameters(n=4, q=17, k=1)
LK = generate_hmc_key(b"let|campaign", LP, 2, 3, ring_rows=2)


def lel(coeffs):
    return RingElement.from_coeffs(coeffs, LP)


L_X = lel((1, 0, 0, 0))
L_COLS = (2, -1, 0)
L_RC = (lel((2, 0, 0, 1)), lel((0, 3, 4, 0)))
L_RD = (lel((1, 2, 0, 3)), lel((5, 0, 1, 0)))
L_C = LK.commit(tuple(lel((c, 0, 0, 0)) for c in L_COLS), L_RC)
L_D = build_cycle_mask_commitment(LK, (0, 1, 0, 0), L_RD)
L_TAIL = compute_response_tail(L_X, L_COLS, L_D.mask)
L_Z = tuple(L_X.mul(a).add(b) for a, b in zip(L_RC, L_RD))
L_HONEST = (L_X, L_C, L_D.commitment, L_TAIL, L_Z)


def _arg(index, value):
    out = list(L_HONEST)
    out[index] = value
    return tuple(out)


LINEQ_HOSTILE = {
    "tail_entry_is_a_coefficient_tuple": lambda: _arg(3, _swap(L_TAIL, 0, (1, 2, 3, 4))),
    "tail_is_all_none": lambda: _arg(3, (None, None)),
    "tail_is_a_dict": lambda: _arg(3, {7: L_TAIL[0], 8: L_TAIL[1]}),
    "tail_is_an_int": lambda: _arg(3, 5),
    "challenge_is_none": lambda: _arg(0, None),
    "challenge_is_an_int": lambda: _arg(0, 1),
    "c_commitment_entry_is_an_int": lambda: _arg(1, _swap(L_C, 0, 0)),
    "mask_commitment_entry_is_none": lambda: _arg(2, _swap(L_D.commitment, 1, None)),
    "z_entry_is_a_coefficient_tuple": lambda: _arg(4, _swap(L_Z, 0, (1, 2, 3, 4))),
    "z_is_a_dict": lambda: _arg(4, {7: L_Z[0], 8: L_Z[1]}),
}


@pytest.mark.parametrize("name", sorted(LINEQ_HOSTILE))
def test_linear_equation_verifier_refuses_a_wrong_typed_argument(name) -> None:
    assert verify_linear_equation_transcript(LK, *LINEQ_HOSTILE[name]()) is False


def test_linear_equation_verifier_refuses_a_key_that_is_not_a_key() -> None:
    assert verify_linear_equation_transcript(None, *L_HONEST) is False


def _honest_f0():
    q = LP.q
    return lel(tuple(value % q for value in reconstruct_f0_over_integers(L_TAIL)))


@pytest.mark.parametrize("f0", (None, 0, (0, 0, 0, 0)))
def test_commitment_equation_refuses_an_f0_that_is_not_a_ring_element(f0) -> None:
    assert check_commitment_equation(LK, L_X, L_C, L_D.commitment, f0, L_TAIL, L_Z) is False


@pytest.mark.parametrize("challenge", (None, 1, (1, 0, 0, 0)))
def test_commitment_equation_refuses_a_challenge_that_is_not_a_ring_element(challenge) -> None:
    assert check_commitment_equation(
        LK, challenge, L_C, L_D.commitment, _honest_f0(), L_TAIL, L_Z) is False


def test_commitment_equation_refuses_a_dict_in_place_of_a_sequence() -> None:
    f0 = _honest_f0()
    as_dict = {7: L_TAIL[0], 8: L_TAIL[1]}
    assert check_commitment_equation(LK, L_X, L_C, L_D.commitment, f0, as_dict, L_Z) is False
    assert check_commitment_equation(LK, L_X, L_C, L_D.commitment, f0, (None, None), L_Z) is False
    assert check_commitment_equation(None, L_X, L_C, L_D.commitment, f0, L_TAIL, L_Z) is False


def test_commitment_equation_refuses_a_key_whose_message_matrix_is_missing() -> None:
    # Every argument has the right type, so the TypeError comes from the key
    # alone: the type gates above must not be the only thing answering False.
    key = copy.copy(LK)
    object.__setattr__(key, "G_m", None)
    assert check_commitment_equation(
        key, L_X, L_C, L_D.commitment, _honest_f0(), L_TAIL, L_Z) is False
    assert verify_linear_equation_transcript(key, *L_HONEST) is False


@pytest.mark.parametrize(
    "tail",
    ((1, 2), (None,), ((1, 2, 3, 4),), {7: L_TAIL[0]}, 5),
    ids=("ints", "none", "coefficient_tuple", "dict", "int"),
)
def test_f0_reconstruction_refuses_a_tail_that_does_not_hold_ring_elements(tail) -> None:
    with pytest.raises(LinearEquationError) as caught:
        reconstruct_f0_over_integers(tail)
    assert str(caught.value) == "response tail must hold ring elements"


def test_mask_commitment_refuses_an_infinite_sample() -> None:
    with pytest.raises(LinearEquationError) as caught:
        build_cycle_mask_commitment(LK, (0, INF, 0, 0), L_RD)
    assert str(caught.value) == "cannot convert float infinity to integer"


@pytest.mark.parametrize("randomness", (None, 5))
def test_mask_commitment_refuses_randomness_that_is_not_a_sequence(randomness) -> None:
    with pytest.raises(LinearEquationError) as caught:
        build_cycle_mask_commitment(LK, (0, 1, 0, 0), randomness)
    assert str(caught.value) == "randomness must be a sequence"


@pytest.mark.parametrize("randomness", ((None, None), (L_RD[0], (5, 0, 1, 0)), (1, 2)))
def test_mask_commitment_refuses_randomness_that_does_not_hold_ring_elements(randomness) -> None:
    with pytest.raises(LinearEquationError) as caught:
        build_cycle_mask_commitment(LK, (0, 1, 0, 0), randomness)
    assert str(caught.value) == "randomness must hold ring elements"


@pytest.mark.parametrize("columns", ((2, INF, 0), (2, NAN, 0), (2, -1.0, 0), (2, True, 0), (2, "-1", 0)))
def test_response_tail_refuses_a_column_that_is_not_an_integer(columns) -> None:
    with pytest.raises(LinearEquationError) as caught:
        compute_response_tail(L_X, columns, L_D.mask)
    assert str(caught.value) == "columns must be integers"


def test_control_the_honest_linear_equation_transcript_still_verifies() -> None:
    assert verify_linear_equation_transcript(LK, *L_HONEST) is True
    assert verify_linear_equation_transcript(
        LK, L_X, list(L_C), list(L_D.commitment), list(L_TAIL), list(L_Z)) is True
    assert check_commitment_equation(
        LK, L_X, L_C, L_D.commitment, _honest_f0(), L_TAIL, L_Z) is True
    assert reconstruct_f0_over_integers(list(L_TAIL)) == reconstruct_f0_over_integers(L_TAIL)
    # A wrong width still reports the width, and an iterator is still taken.
    with pytest.raises(LinearEquationError) as caught:
        build_cycle_mask_commitment(LK, (0, 1, 0, 0), (None,))
    assert str(caught.value) == "randomness width mismatch"
    assert build_cycle_mask_commitment(LK, (0, 1, 0, 0), iter(L_RD)) == L_D
    assert compute_response_tail(L_X, list(L_COLS), L_D.mask) == L_TAIL


# ---- Protocol 1 (scalar reference) -----------------------------------------

PP = ToyParameters(n=4, q=12289, k=1)
P_BASE = generate_hmc_key(b"p1|base", PP, 2, 2, ring_rows=2)
P_KE = generate_hmc_key(b"p1|e", PP, 2, 4, ring_rows=2)


def pel(coeffs):
    return RingElement.from_coeffs(coeffs, PP)


def pels(rows):
    return tuple(pel(row) for row in rows)


P_BITS = tuple(tuple(pel((b, 0, 0, 0)) for b in row) for row in ((0, 1), (1, 1)))
P_R = tuple(pels(v) for v in (((5, -2, 1, 0), (-3, 4, 0, 2)), ((1, 1, -1, 7), (0, -6, 3, 1))))
P_T = tuple(
    tuple(pels(row) for row in v)
    for v in ((((3, -1, 2, 0),), ((-4, 0, 1, 5),)), (((6, 2, -3, 1),), ((0, -5, 4, -2),)))
)
P_RE = pels(((4, 0, -2, 1), (2, 3, 0, -5)))
P_RF = pels(((-1, 2, 6, 0), (0, 0, 1, -3)))
P_RG = tuple(pels(v) for v in (((8, -1, 0, 3), (-2, 5, 1, 0)), ((0, 4, -3, 1), (6, 0, 2, -2))))
P_COMM = tuple(P_BASE.commit(b, o) for b, o in zip(P_BITS, P_R))
P_PRM = Protocol1Parameters(10**6, 10**6, 97)
P_PROOF = prove_protocol1(
    S, P_BASE, P_KE, P_KE, P_BASE, P_COMM, P_BITS, P_R, P_T, P_RE, P_RF, P_RG, P_PRM)


def p1_verify(proof, comm=P_COMM, params=P_PRM):
    return verify_protocol1(S, P_BASE, P_KE, P_KE, P_BASE, comm, proof, params)


def _row_swap(rows, row, index, entry):
    return _swap(rows, row, _swap(rows[row], index, entry))


P1_HOSTILE_PROOFS = {
    "proof_is_none": lambda: None,
    "proof_is_a_plain_tuple": lambda: dataclasses.astuple(P_PROOF),
    "responses_g_entry_is_a_coefficient_tuple": lambda: dataclasses.replace(
        P_PROOF, responses_g=_row_swap(P_PROOF.responses_g, 0, 0, (1, 2, 3, 4))),
    "response_zg_entry_is_none": lambda: dataclasses.replace(
        P_PROOF, response_zg=_swap(P_PROOF.response_zg, 0, None)),
    "response_zb_entry_is_an_int": lambda: dataclasses.replace(
        P_PROOF, response_zb=_row_swap(P_PROOF.response_zb, 1, 0, 0)),
    "commitment_e_entry_is_an_int": lambda: dataclasses.replace(
        P_PROOF, commitment_e=_swap(P_PROOF.commitment_e, 0, 0)),
    "commitment_f_entry_is_bytes": lambda: dataclasses.replace(
        P_PROOF, commitment_f=_swap(P_PROOF.commitment_f, 0, P_PROOF.commitment_f[0].encode())),
    "commitment_g_row_is_all_none": lambda: dataclasses.replace(
        P_PROOF, commitment_g=_swap(P_PROOF.commitment_g, 1, (None, None))),
    "responses_g_is_a_dict": lambda: dataclasses.replace(
        P_PROOF, responses_g={7: P_PROOF.responses_g[0], 8: P_PROOF.responses_g[1]}),
    "responses_g_is_a_dict_of_none": lambda: dataclasses.replace(P_PROOF, responses_g={5: None}),
    "responses_g_row_is_a_dict": lambda: dataclasses.replace(
        P_PROOF, responses_g=_swap(
            P_PROOF.responses_g, 0, {7: P_PROOF.responses_g[0][0], 8: P_PROOF.responses_g[0][1]})),
    "response_zb_is_a_dict": lambda: dataclasses.replace(
        P_PROOF, response_zb={7: P_PROOF.response_zb[0], 8: P_PROOF.response_zb[1]}),
}


@pytest.mark.parametrize("name", sorted(P1_HOSTILE_PROOFS))
def test_protocol1_verifier_refuses_a_wrong_typed_proof_or_element(name) -> None:
    assert p1_verify(P1_HOSTILE_PROOFS[name]()) is False


@pytest.mark.parametrize(
    "comm",
    (_swap(P_COMM, 0, (0, 0)), {7: P_COMM[0], 8: P_COMM[1]}, _swap(P_COMM, 1, None)),
    ids=("row_of_ints", "dict", "row_is_none"),
)
def test_protocol1_verifier_refuses_wrong_typed_bit_commitments(comm) -> None:
    assert p1_verify(P_PROOF, comm=comm) is False


@pytest.mark.parametrize("params", (None, 97, (10**6, 10**6, 97, 2)))
def test_protocol1_verifier_refuses_parameters_that_are_not_parameters(params) -> None:
    assert p1_verify(P_PROOF, params=params) is False


@pytest.mark.parametrize("position", range(4))
def test_protocol1_verifier_refuses_a_key_that_is_not_a_key(position) -> None:
    keys = [P_BASE, P_KE, P_KE, P_BASE]
    keys[position] = None
    assert verify_protocol1(S, *keys, P_COMM, P_PROOF, P_PRM) is False


@pytest.mark.parametrize("statement", ("stmt", 5))
def test_protocol1_verifier_refuses_a_statement_that_is_not_bytes(statement) -> None:
    # Every proof field has the right type, so the TypeError comes from the
    # statement alone: the type gates must not be the only thing answering False.
    assert verify_protocol1(
        statement, P_BASE, P_KE, P_KE, P_BASE, P_COMM, P_PROOF, P_PRM) is False


@pytest.mark.parametrize("field", ("response_bound", "opening_bound", "challenge_bound", "max_vectors"))
@pytest.mark.parametrize("value", (NAN, INF, 97.0, 1.5, True, "2", None))
def test_protocol1_parameters_refuse_a_setting_that_is_not_an_integer(field, value) -> None:
    settings = {"response_bound": 10**6, "opening_bound": 10**6, "challenge_bound": 97, "max_vectors": 2}
    settings[field] = value
    with pytest.raises(Protocol1Error) as caught:
        Protocol1Parameters(**settings)
    assert str(caught.value) == field + " must be an integer"


def test_protocol1_parameters_no_longer_hide_a_bad_bound_behind_a_nan() -> None:
    with pytest.raises(Protocol1Error) as caught:
        Protocol1Parameters(NAN, -5, 0)
    assert str(caught.value) == "response_bound must be an integer"
    with pytest.raises(Protocol1Error) as caught:
        Protocol1Parameters(5, -5, 97)
    assert str(caught.value) == "Protocol 1 bounds must be positive"


@pytest.mark.parametrize("bound", (97.0, 2.5, True, NAN, INF, "97", None))
def test_protocol1_challenge_refuses_a_bound_that_is_not_an_integer(bound) -> None:
    with pytest.raises(Protocol1Error) as caught:
        derive_protocol1_challenge(
            S, P_BASE, P_KE, P_KE, P_BASE, P_COMM,
            P_PROOF.commitment_e, P_PROOF.commitment_f, P_PROOF.commitment_g, bound)
    assert str(caught.value) == "invalid challenge inputs"


def test_control_the_honest_protocol1_transcript_still_verifies() -> None:
    assert p1_verify(P_PROOF) is True
    challenge = derive_protocol1_challenge(
        S, P_BASE, P_KE, P_KE, P_BASE, P_COMM,
        P_PROOF.commitment_e, P_PROOF.commitment_f, P_PROOF.commitment_g, 97)
    assert isinstance(challenge, int) and 1 <= challenge <= 97
    as_lists = dataclasses.replace(
        P_PROOF,
        commitment_e=list(P_PROOF.commitment_e),
        commitment_g=[list(row) for row in P_PROOF.commitment_g],
        responses_g=[list(row) for row in P_PROOF.responses_g],
        response_zg=list(P_PROOF.response_zg),
        response_zb=[list(row) for row in P_PROOF.response_zb],
    )
    assert p1_verify(as_lists, comm=[list(row) for row in P_COMM]) is True
    # The norm gate is live: the honest response norm is 484.
    assert p1_verify(P_PROOF, params=Protocol1Parameters(484, 10**6, 97)) is True
    assert p1_verify(P_PROOF, params=Protocol1Parameters(483, 10**6, 97)) is False
    assert Protocol1Parameters(1, 1, 1, 1).max_vectors == 1


# ---- reduced transcript -----------------------------------------------------

RK = ToyVectorCommitmentKey((3, 5, 7), 11, 12289)
R_PRM = ReducedRelationParameters(4, 50000, 100000)
R_COLS = (2, -1, 0)


def r_prove(columns=R_COLS, key=RK, params=R_PRM):
    return prove_reduced_relation(key, S, columns, 7, SequenceIntSampler((2, -1, 3)), params)


R_PROOF = r_prove()
R_REL = RK.commit(R_COLS, 7)


@pytest.mark.parametrize(
    ("proof", "params"),
    (
        (None, R_PRM),
        ((34, (-4494, -1), 31489), R_PRM),
        (R_PROOF, None),
        (R_PROOF, 50000),
        (R_PROOF, (4, 50000, 100000)),
    ),
    ids=("proof_none", "proof_plain_tuple", "params_none", "params_int", "params_plain_tuple"),
)
def test_reduced_verifier_refuses_a_proof_or_parameters_of_the_wrong_type(proof, params) -> None:
    assert verify_reduced_relation(RK, S, R_REL, proof, params) is False


@pytest.mark.parametrize("key", (None, ((3, 5, 7), 11, 12289)))
def test_reduced_verifier_refuses_a_key_that_is_not_a_key(key) -> None:
    assert verify_reduced_relation(key, S, R_REL, R_PROOF, R_PRM) is False


def test_reduced_verifier_refuses_a_dict_tail() -> None:
    # The keys are the honest tail, so iterating the dict rebuilds the proof.
    proof = dataclasses.replace(R_PROOF, response_tail={-4494: 0, -1: 0})
    assert verify_reduced_relation(RK, S, R_REL, proof, R_PRM) is False


def test_reduced_verifier_gives_one_verdict_for_a_float_tail() -> None:
    proof = dataclasses.replace(
        R_PROOF, response_tail=tuple(float(value) for value in R_PROOF.response_tail))
    assert verify_reduced_relation(RK, S, R_REL, proof, R_PRM) is False


@pytest.mark.parametrize("modulus", (2**256 + 2, 2**256 + 3, 2**300))
def test_key_refuses_a_modulus_the_challenge_sampler_cannot_serve(modulus) -> None:
    with pytest.raises(ValueError) as caught:
        ToyVectorCommitmentKey((3, 5), 11, modulus)
    assert str(caught.value) == "modulus must be at most 2**256 + 1"


def _key_with_forced_modulus(modulus):
    key = ToyVectorCommitmentKey((3, 5), 11, 2**256 + 1)
    object.__setattr__(key, "modulus", modulus)
    return key


@pytest.mark.parametrize("modulus", (2**256 + 2, 2**300))
def test_challenge_refuses_an_oversized_modulus_instead_of_never_returning(modulus) -> None:
    key = _key_with_forced_modulus(modulus)
    with deadline(5):
        with pytest.raises(TranscriptError) as caught:
            derive_challenge(key, S, 0, 0)
    assert str(caught.value) == "modulus too large for the challenge sampler"
    with deadline(5):
        assert verify_reduced_relation(key, S, 0, ReducedProof(0, (0,), 0), R_PRM) is False


@pytest.mark.parametrize("field", ("mask_sample_bound", "response_bound", "opening_bound"))
@pytest.mark.parametrize("value", (NAN, INF, 10.0, 1.5, True, "10", None))
def test_reduced_parameters_refuse_a_bound_that_is_not_an_integer(field, value) -> None:
    bounds = {"mask_sample_bound": 4, "response_bound": 50000, "opening_bound": 100000}
    bounds[field] = value
    with pytest.raises(ValueError) as caught:
        ReducedRelationParameters(**bounds)
    assert str(caught.value) == field + " must be an integer"


def test_reduced_parameters_no_longer_hide_a_negative_bound_behind_a_nan() -> None:
    with pytest.raises(ValueError) as caught:
        ReducedRelationParameters(NAN, -5, -7)
    assert str(caught.value) == "mask_sample_bound must be an integer"
    with pytest.raises(ValueError) as caught:
        ReducedRelationParameters(4, -5, -7)
    assert str(caught.value) == "bounds must be nonnegative"


@pytest.mark.parametrize(
    "columns",
    ((2.9, -1.7, 0.4), (2.0, -1.0, 0.0), ("2", "-1", "0"), (2, -1, NAN), (2, -1, INF), (2, -1, False)),
    ids=("fractions", "integral_floats", "digit_strings", "nan", "inf", "bool"),
)
def test_reduced_prover_refuses_a_column_that_is_not_an_integer(columns) -> None:
    with pytest.raises(TranscriptError) as caught:
        r_prove(columns)
    assert str(caught.value) == "columns must be integers"


@pytest.mark.parametrize(
    ("generators", "randomness_generator", "modulus", "message"),
    (
        ((3, 5, 7), 11, 12289.0, "modulus must be an integer"),
        ((3, 5, 7), 11, True, "modulus must be an integer"),
        ((3, 5, 7), 11, "12289", "modulus must be an integer"),
        ((3, 5, 7), 11.5, 12289, "randomness_generator must be an integer"),
        ((3, 5, 7), True, 12289, "randomness_generator must be an integer"),
        ((3.5, 5, 7), 11, 12289, "generators must be integers"),
        ((True, 5), 11, 12289, "generators must be integers"),
        ((3, 5, 7.0), 11, 12289, "generators must be integers"),
    ),
)
def test_key_refuses_a_setting_that_is_not_an_integer(
    generators, randomness_generator, modulus, message
) -> None:
    with pytest.raises(ValueError) as caught:
        ToyVectorCommitmentKey(generators, randomness_generator, modulus)
    assert str(caught.value) == message


@pytest.mark.parametrize("message", ((2.5, -1, 0), (2.0, -1, 0), (True, -1, 0), ("2", -1, 0), (2, None, 0)))
def test_commit_refuses_a_message_coordinate_that_is_not_an_integer(message) -> None:
    with pytest.raises(TranscriptError) as caught:
        RK.commit(message, 7)
    assert str(caught.value) == "message coordinates must be integers"


def test_control_the_honest_reduced_transcript_still_verifies() -> None:
    assert R_PROOF == ReducedProof(34, (-4494, -1), 31489)
    assert verify_reduced_relation(RK, S, R_REL, R_PROOF, R_PRM) is True
    as_list = dataclasses.replace(R_PROOF, response_tail=list(R_PROOF.response_tail))
    assert verify_reduced_relation(RK, S, R_REL, as_list, R_PRM) is True
    assert r_prove(list(R_COLS)) == R_PROOF
    assert r_prove(iter(R_COLS)) == R_PROOF
    assert RK.commit(list(R_COLS), 7) == R_REL
    assert verify_reduced_relation(RK, S, R_REL, R_PROOF, ReducedRelationParameters(4, 10, 100000)) is False
    assert verify_reduced_relation(RK, S, R_REL, R_PROOF, ReducedRelationParameters(4, 50000, 10)) is False


@pytest.mark.parametrize("modulus", (2**256 + 1, 2**256, 2**255 + 1))
def test_control_the_largest_served_modulus_is_still_accepted(modulus) -> None:
    key = ToyVectorCommitmentKey((3, 5), 11, modulus)
    with deadline(20):
        challenge = derive_challenge(key, S, 0, 0)
    assert 1 <= challenge <= modulus - 1
    with deadline(20):
        assert verify_reduced_relation(key, S, 0, ReducedProof(0, (0,), 0), R_PRM) is True
