"""Hostile-input pins for the ring objects, the HMC key and their settings.

Each arm is an input found by an adversarial hunt on 2026-12-30 that the code
either took and answered wrongly (a float coefficient truncated, a string
scalar repeated, a list held where a tuple is declared, a header no encoder
can write) or let escape as an AttributeError, TypeError or OverflowError
where the module has an error class of its own. The controls show that every
integer input and every declared container still works.
"""

from __future__ import annotations

import dataclasses
import types

import pytest

from pqct import hmc
from pqct.challenge import ChallengeError, SparseChallenge, sample_sparse_challenge
from pqct.hmc import HMCError, bounded_ring_element, decode_header
from pqct.matrix_generation import generate_hmc_key
from pqct.ring_challenge import (
    RingChallengeError,
    RingChallengeParameters,
    derive_ring_challenge,
)
from pqct.ring_commitment import (
    EncodingError,
    Matrix,
    Opening,
    RingElement,
    ToyParameters,
    Vector,
    commit,
    verify_opening,
)

P = ToyParameters(n=8, q=12289, k=2)
ZERO = RingElement.zero(P)
PAD = (0,) * 7
TOP = RingElement.from_coeffs(PAD + (5,), P)
KEY = generate_hmc_key(b"seed", P, 1, 1, 1)
CHALLENGE = RingChallengeParameters(3, 1)


def refusal(error, call) -> str:
    """The message of the module's own refusal; anything else fails the arm."""
    with pytest.raises(error) as caught:
        call()
    assert type(caught.value) is error
    return str(caught.value)


# ---- only integers enter the ring -----------------------------------------

@pytest.mark.parametrize(
    "value", (1.9, -0.9, 1e30, float("inf"), " 7 ", b"7", True, None)
)
def test_from_coeffs_refuses_a_coefficient_that_is_not_an_integer(value) -> None:
    message = refusal(EncodingError, lambda: RingElement.from_coeffs((value,) + PAD, P))
    assert message == "coefficients must be integers"


@pytest.mark.parametrize(
    "container", ("12345678", b"12345678", bytearray(b"12345678"), memoryview(b"12345678")))
def test_from_coeffs_refuses_text_or_bytes_as_the_coefficients(container) -> None:
    message = refusal(EncodingError, lambda: RingElement.from_coeffs(container, P))
    assert message == "coefficients must be integers"


def test_from_coeffs_refuses_something_that_cannot_be_iterated() -> None:
    message = refusal(EncodingError, lambda: RingElement.from_coeffs(5, P))
    assert message == "coefficients must be an iterable of integers"


def test_vector_from_rows_refuses_float_and_text_rows() -> None:
    for rows in (((1.9,) + PAD, (0,) * 8), ((0,) * 8, "12345678")):
        message = refusal(EncodingError, lambda: Vector.from_rows(rows, P))
        assert message == "coefficients must be integers"


@pytest.mark.parametrize("scalar", (1.5, 0.5, "2", True, float("inf"), None))
def test_scalar_mul_refuses_a_scalar_that_is_not_an_integer(scalar) -> None:
    element = RingElement((2, 3, 1, 1, 1, 1, 1, 1), P)
    message = refusal(EncodingError, lambda: element.scalar_mul(scalar))
    assert message == "scalar must be an integer"


@pytest.mark.parametrize("value", (2.7, "7", b"7", True, None))
def test_bounded_ring_element_refuses_a_coefficient_that_is_not_an_integer(value) -> None:
    message = refusal(HMCError, lambda: bounded_ring_element((value,) + PAD, P))
    assert message == "coefficients must be integers"


@pytest.mark.parametrize("container", ("12345678", b"12345678", memoryview(b"12345678")))
def test_bounded_ring_element_refuses_text_or_bytes_as_the_coefficients(container) -> None:
    message = refusal(HMCError, lambda: bounded_ring_element(container, P))
    assert message == "coefficients must be integers"


def test_bounded_ring_element_refuses_something_that_cannot_be_iterated() -> None:
    message = refusal(HMCError, lambda: bounded_ring_element(5, P))
    assert message == "coefficients must be an iterable of integers"


def test_control_every_integer_coefficient_still_reduces() -> None:
    big = 10**30
    assert RingElement.from_coeffs((big, -1, P.q, 2 * P.q + 3) + (0,) * 4, P).coeffs == (
        big % P.q, P.q - 1, 0, 3, 0, 0, 0, 0)
    assert RingElement.from_coeffs([1, 2, 3, 4, 5, 6, 7, 8], P).coeffs == (1, 2, 3, 4, 5, 6, 7, 8)
    assert RingElement.from_coeffs(range(8), P).coeffs == tuple(range(8))
    assert RingElement.from_coeffs((c for c in range(8)), P).coeffs == tuple(range(8))
    assert bounded_ring_element(range(8), P).coeffs == tuple(range(8))
    assert bounded_ring_element([-1] * 8, P).coeffs == (P.q - 1,) * 8
    assert Vector.from_rows((range(8), [0] * 8), P).elements[0].coeffs == tuple(range(8))


def test_control_every_integer_scalar_still_multiplies() -> None:
    element = RingElement((2, 3, 1, 1, 1, 1, 1, 1), P)
    assert element.scalar_mul(2).coeffs == (4, 6, 2, 2, 2, 2, 2, 2)
    assert element.scalar_mul(0) == ZERO
    assert element.scalar_mul(-1) == ZERO.sub(element)
    assert element.scalar_mul(10**30).coeffs[0] == (2 * 10**30) % P.q


# ---- the input is not read past the ring degree ---------------------------

class Counted:
    """A long iterable that records how much of itself was read."""

    def __init__(self, length: int) -> None:
        self.length = length
        self.read = 0

    def __iter__(self):
        for value in range(self.length):
            self.read += 1
            yield value


def test_from_coeffs_refuses_a_long_input_without_reading_all_of_it() -> None:
    source = Counted(200_000)
    message = refusal(EncodingError, lambda: RingElement.from_coeffs(source, P))
    assert message == "wrong coefficient count"
    assert source.read == P.n + 1


def test_bounded_ring_element_refuses_a_long_input_without_reading_all_of_it() -> None:
    source = Counted(200_000)
    message = refusal(HMCError, lambda: bounded_ring_element(source, P))
    assert message == "coefficient width mismatch"
    assert source.read == P.n + 1


def test_control_a_short_input_is_still_the_same_refusal() -> None:
    assert refusal(EncodingError, lambda: RingElement.from_coeffs(range(7), P)) == (
        "wrong coefficient count")
    assert refusal(HMCError, lambda: bounded_ring_element(range(7), P)) == (
        "coefficient width mismatch")


def test_control_a_ring_degree_past_the_platform_size_is_the_same_refusal() -> None:
    vast = ToyParameters(n=2**64, q=2**65 + 1)
    assert refusal(EncodingError, lambda: RingElement.from_coeffs((1,), vast)) == (
        "wrong coefficient count")
    assert refusal(HMCError, lambda: bounded_ring_element((1,), vast)) == (
        "coefficient width mismatch")


def test_control_an_error_inside_the_callers_iterator_is_not_renamed() -> None:
    def broken():
        yield 1
        raise TypeError("raised by the caller")

    for build in (RingElement.from_coeffs, bounded_ring_element):
        assert refusal(TypeError, lambda: build(broken(), P)) == "raised by the caller"


# ---- a vector and a matrix hold tuples of ring elements -------------------

def test_vector_refuses_a_list_of_elements() -> None:
    message = refusal(EncodingError, lambda: Vector([ZERO, ZERO], P))
    assert message == "vector elements must be a tuple, got list"


def test_vector_refuses_a_bare_number_for_its_elements() -> None:
    message = refusal(EncodingError, lambda: Vector(5, P))
    assert message == "vector elements must be a tuple, got int"


def test_vector_refuses_entries_that_are_not_ring_elements() -> None:
    for entries in ((1, 2), (ZERO, None), (ZERO, (0,) * 8)):
        message = refusal(EncodingError, lambda: Vector(entries, P))
        assert message == "vector elements must be ring elements"


@pytest.mark.parametrize(
    "rows",
    (
        [[ZERO, ZERO], [ZERO, ZERO]],
        [(ZERO, ZERO), (ZERO, ZERO)],
        ([ZERO, ZERO], [ZERO, ZERO]),
        ((ZERO, ZERO), [ZERO, ZERO]),
        5,
        (5, 5),
    ),
)
def test_matrix_refuses_rows_that_are_not_a_tuple_of_tuples(rows) -> None:
    message = refusal(EncodingError, lambda: Matrix(rows, P))
    assert message == "matrix rows must be a tuple of tuples"


def test_matrix_refuses_entries_that_are_not_ring_elements() -> None:
    for rows in (((ZERO, 1), (ZERO, ZERO)), ((ZERO, ZERO), (None, ZERO))):
        message = refusal(EncodingError, lambda: Matrix(rows, P))
        assert message == "matrix entries must be ring elements"


def test_a_list_cannot_be_grown_into_an_opening_the_constructor_refuses() -> None:
    """The list was accepted at length two and verified at length three."""
    held = [ZERO, ZERO]
    refusal(EncodingError, lambda: Vector(held, P))
    held.append(ZERO)
    assert refusal(EncodingError, lambda: Vector(tuple(held), P)) == "wrong vector length"


@pytest.mark.parametrize("rows", (None, 5, iter(((0,) * 8, (0,) * 8))))
def test_vector_from_rows_refuses_something_that_is_not_a_sequence(rows) -> None:
    message = refusal(EncodingError, lambda: Vector.from_rows(rows, P))
    assert message == "rows must be a sequence of coefficient rows"


@pytest.mark.parametrize("params", (None, 5, "ring"))
def test_the_zero_and_from_rows_builders_refuse_the_same_parameters(params) -> None:
    for build in (
        lambda: RingElement.zero(params),
        lambda: Vector.zero(params),
        lambda: Vector.from_rows(((0,) * 8, (0,) * 8), params),
    ):
        assert refusal(EncodingError, build) == "params must be ring parameters"


def test_ring_objects_refuse_the_parameter_class_itself() -> None:
    """The class carries the default n, q and k, so ToyParameters passed
    without its parentheses built elements that no element of the ring equals."""
    for build in (
        lambda: RingElement((0,) * 8, ToyParameters),
        lambda: RingElement.from_coeffs((0,) * 8, ToyParameters),
        lambda: RingElement.zero(ToyParameters),
        lambda: Vector.zero(ToyParameters),
        lambda: Vector.from_rows(((0,) * 8, (0,) * 8), ToyParameters),
    ):
        assert refusal(EncodingError, build) == "params must be ring parameters"


@pytest.mark.parametrize("missing", ("n", "q", "k"))
def test_ring_objects_refuse_parameters_with_a_number_missing(missing) -> None:
    carried = {name: getattr(P, name) for name in ("n", "q", "k") if name != missing}
    params = types.SimpleNamespace(**carried)
    for build in (
        lambda: RingElement((0,) * 8, params),
        lambda: RingElement.zero(params),
        lambda: Vector((ZERO, ZERO), params),
    ):
        assert refusal(EncodingError, build) == "params must be ring parameters"


@pytest.mark.parametrize("params", (None, 8, "ring"))
def test_bounded_ring_element_refuses_parameters_that_are_not_ring_parameters(params) -> None:
    message = refusal(HMCError, lambda: bounded_ring_element((0,) * 8, params))
    assert message == "params must be ToyParameters"


@pytest.mark.parametrize("params", (None, 5, "ring"))
def test_ring_objects_refuse_parameters_that_are_not_ring_parameters(params) -> None:
    for build in (
        lambda: RingElement((0,) * 8, params),
        lambda: RingElement.from_coeffs((0,) * 8, params),
        lambda: Vector((ZERO, ZERO), params),
        lambda: Matrix(((ZERO, ZERO), (ZERO, ZERO)), params),
    ):
        assert refusal(EncodingError, build) == "params must be ring parameters"


def test_control_the_existing_refusals_keep_their_order() -> None:
    assert refusal(EncodingError, lambda: Vector((ZERO,), P)) == "wrong vector length"
    assert refusal(EncodingError, lambda: Vector((1, 2, 3), P)) == "wrong vector length"
    assert refusal(EncodingError, lambda: Matrix(((ZERO,), (ZERO,)), P)) == (
        "wrong matrix dimensions")
    other = RingElement.zero(ToyParameters(n=8, q=97, k=2))
    assert refusal(EncodingError, lambda: Vector((ZERO, other), P)) == (
        "vector parameter mismatch")
    assert refusal(EncodingError, lambda: Matrix(((ZERO, ZERO), (ZERO, other)), P)) == (
        "matrix parameter mismatch")


def test_commit_refuses_arguments_of_the_wrong_kind() -> None:
    matrix = Matrix(((TOP, ZERO), (ZERO, TOP)), P)
    vector = Vector((TOP, ZERO), P)
    for arguments in (
        (None, vector, TOP, vector),
        (matrix, None, TOP, vector),
        (matrix, (TOP, ZERO), TOP, vector),
        (matrix, vector, 5, vector),
        (matrix, vector, TOP, []),
    ):
        message = refusal(EncodingError, lambda: commit(*arguments))
        assert message == "commit expects a matrix, a vector, a ring element and a vector"


def test_control_tuples_of_ring_elements_still_commit_and_open() -> None:
    matrix = Matrix(((TOP, ZERO), (ZERO, TOP)), P)
    generator = Vector((TOP, TOP), P)
    randomness = Vector.from_rows(((1,) * 8, (2,) * 8), P)
    commitment = commit(matrix, randomness, TOP, generator)
    assert verify_opening(commitment, Opening(randomness, TOP), matrix, generator) is True
    assert verify_opening(commitment, Opening(randomness, ZERO), matrix, generator) is False
    assert verify_opening(commitment, Opening(None, TOP), matrix, generator) is False
    assert verify_opening(commitment, None, matrix, generator) is False
    assert Vector((ZERO, ZERO), P) == Vector.zero(P)


# ---- the HMC key and its commit -------------------------------------------

def test_an_hmc_key_refuses_a_matrix_that_is_not_rows() -> None:
    for field in ("G_r", "G_m"):
        for matrix in (5, None, (5,)):
            message = refusal(HMCError, lambda: dataclasses.replace(KEY, **{field: matrix}))
            assert message == "matrix must be a sequence of rows"


def test_an_hmc_key_refuses_matrix_entries_that_are_not_ring_elements() -> None:
    for field in ("G_r", "G_m"):
        for matrix in (((1,),), "ab", ((None,),), (((0,) * 8,),)):
            message = refusal(HMCError, lambda: dataclasses.replace(KEY, **{field: matrix}))
            assert message == "matrix entries must be ring elements"


def test_control_an_hmc_key_still_takes_lists_and_iterators_of_rows() -> None:
    assert dataclasses.replace(KEY, G_r=[list(row) for row in KEY.G_r]) == KEY
    assert dataclasses.replace(KEY, G_m=(row for row in KEY.G_m)) == KEY
    assert refusal(HMCError, lambda: dataclasses.replace(KEY, G_r=())) == "matrix must be nonempty"


@pytest.mark.parametrize(
    ("message", "randomness"),
    (
        ((1,), (ZERO,)),
        ((ZERO,), (None,)),
        ((ZERO,), (1.5,)),
        ("a", (ZERO,)),
        ({0: ZERO}, (ZERO,)),
        ((ZERO,), {ZERO}),
        (5, (ZERO,)),
        ((ZERO,), None),
    ),
)
def test_hmc_commit_refuses_an_opening_that_is_not_ring_elements(message, randomness) -> None:
    text = refusal(HMCError, lambda: KEY.commit(message, randomness))
    assert text == "message and randomness must be sequences of ring elements"
    assert hmc.verify_opening(KEY, (ZERO,), message, randomness) is False
    assert hmc.verify_relaxed_opening(KEY, (ZERO,), TOP, message, randomness) is False


def test_control_hmc_commit_still_takes_tuples_and_lists() -> None:
    commitment = KEY.commit((TOP,), (ZERO,))
    assert KEY.commit([TOP], [ZERO]) == commitment
    assert hmc.verify_opening(KEY, commitment, (TOP,), (ZERO,)) is True
    assert hmc.verify_opening(KEY, list(commitment), [TOP], [ZERO]) is True
    assert hmc.verify_opening(KEY, commitment, (ZERO,), (ZERO,)) is False
    assert refusal(HMCError, lambda: KEY.commit((TOP, TOP), (ZERO,))) == "message width mismatch"
    assert refusal(HMCError, lambda: KEY.commit((TOP,), ())) == "randomness width mismatch"


# ---- the sparse challenge --------------------------------------------------

@pytest.mark.parametrize("element", (None, 5, (0,) * 8))
def test_a_sparse_challenge_refuses_an_element_that_is_not_a_ring_element(element) -> None:
    message = refusal(ChallengeError, lambda: SparseChallenge(element, (7,), (5,)))
    assert message == "challenge element must be a ring element"


@pytest.mark.parametrize(
    ("positions", "coefficients"),
    (((7,), [5]), ([7], (5,)), ([7], [5]), (7, 5), ((7,), 5), (None, (5,))),
)
def test_a_sparse_challenge_refuses_metadata_that_is_not_tuples(positions, coefficients) -> None:
    message = refusal(ChallengeError, lambda: SparseChallenge(TOP, positions, coefficients))
    assert message == "challenge metadata must be tuples"


@pytest.mark.parametrize(
    ("positions", "coefficients"),
    ((("7",), (5,)), (([7],), (5,)), ((None,), (5,))),
)
def test_a_sparse_challenge_refuses_metadata_that_is_not_integers(positions, coefficients) -> None:
    message = refusal(ChallengeError, lambda: SparseChallenge(TOP, positions, coefficients))
    assert message == "challenge metadata must be integers"


@pytest.mark.parametrize(
    ("positions", "coefficients"),
    (((7.0,), (5,)), ((7,), ("5",)), ((7,), (None,)), ((7,), (5.0,)), ((7,), (True,))),
)
def test_control_metadata_refused_before_keeps_the_same_refusal(positions, coefficients) -> None:
    message = refusal(ChallengeError, lambda: SparseChallenge(TOP, positions, coefficients))
    assert message == "challenge metadata must be integers"


def test_control_a_sparse_challenge_of_integer_tuples_is_still_built() -> None:
    built = SparseChallenge(TOP, (7,), (5,))
    assert built.hamming_weight == 1 and built.as_ring_element() == TOP
    assert refusal(ChallengeError, lambda: SparseChallenge(TOP, (7,), (5, 5))) == (
        "challenge metadata dimensions differ")
    assert refusal(ChallengeError, lambda: SparseChallenge(TOP, (7,), (4,))) == (
        "challenge metadata does not match element")


# ---- sampler, generator and transcript settings ----------------------------

@pytest.mark.parametrize("seed", ("s", None, 5, [115]))
def test_the_sampler_refuses_a_seed_that_is_not_bytes(seed) -> None:
    message = refusal(ChallengeError, lambda: sample_sparse_challenge(seed, P, 2, 1))
    assert message == "challenge seed must be bytes"


@pytest.mark.parametrize("params", (None, 8, "ring"))
def test_the_sampler_refuses_parameters_that_are_not_ring_parameters(params) -> None:
    message = refusal(ChallengeError, lambda: sample_sparse_challenge(b"s", params, 2, 1))
    assert message == "challenge params must be ToyParameters"


def test_control_the_sampler_draws_the_same_challenge_as_before() -> None:
    drawn = sample_sparse_challenge(b"s", P, 3, 2)
    assert drawn.hamming_weight == 3 and drawn.positions[-1] == P.n - 1
    assert {abs(c) for c in drawn.coefficients} == {2}
    assert sample_sparse_challenge(bytearray(b"s"), P, 3, 2) == drawn
    assert refusal(ChallengeError, lambda: sample_sparse_challenge(b"", P, 3, 2)) == (
        "invalid challenge sampler input")


@pytest.mark.parametrize("seed", ("s", None, 5))
def test_the_key_generator_refuses_a_seed_that_is_not_bytes(seed) -> None:
    assert refusal(HMCError, lambda: generate_hmc_key(seed, P, 1, 1, 1)) == "seed must be bytes"


@pytest.mark.parametrize("params", (None, 8, "ring"))
def test_the_key_generator_refuses_parameters_that_are_not_ring_parameters(params) -> None:
    message = refusal(HMCError, lambda: generate_hmc_key(b"s", params, 1, 1, 1))
    assert message == "params must be ToyParameters"


@pytest.mark.parametrize(
    ("widths", "name"),
    (
        ((1.0, 1, 1), "randomness_width"),
        ((True, 1, 1), "randomness_width"),
        ((1, "1", 1), "message_width"),
        ((1, None, 1), "message_width"),
        ((1, 1, 2.0), "ring_rows"),
        ((1, 1, True), "ring_rows"),
    ),
)
def test_the_key_generator_refuses_a_dimension_that_is_not_an_integer(widths, name) -> None:
    message = refusal(HMCError, lambda: generate_hmc_key(b"s", P, *widths))
    assert message == name + " must be an integer"


def test_the_key_generator_names_a_ring_degree_past_its_label_width() -> None:
    """The matrix label frames n in four bytes; it left as an OverflowError."""
    wide = ToyParameters(n=2**32, q=2**33 + 1)
    message = refusal(HMCError, lambda: generate_hmc_key(b"s", wide, 1, 1, 1))
    assert message == "ring degree n must fit in 32 bits"


def test_control_the_key_generator_builds_the_same_key_as_before() -> None:
    assert generate_hmc_key(b"seed", P, 1, 1, 1) == KEY
    assert generate_hmc_key(bytearray(b"seed"), P, 1, 1, 1) == KEY
    default = generate_hmc_key(b"seed", P, 2, 3)
    assert (default.ring_rows, default.randomness_width, default.message_width) == (8, 2, 3)
    assert default == generate_hmc_key(b"seed", P, 2, 3, None)
    assert refusal(HMCError, lambda: generate_hmc_key(b"", P, 1, 1)) == (
        "invalid seeded HMC dimensions")
    assert refusal(HMCError, lambda: generate_hmc_key(b"s", P, 1, 1, 0)) == (
        "ring row count must be positive")


@pytest.mark.parametrize("statement", ("st", [115, 116], [300], 5))
def test_the_ring_challenge_refuses_a_statement_that_is_not_bytes(statement) -> None:
    message = refusal(
        RingChallengeError, lambda: derive_ring_challenge(statement, P, CHALLENGE, ()))
    assert message == "statement must be bytes"


@pytest.mark.parametrize("params", (None, 8))
def test_the_ring_challenge_refuses_parameters_that_are_not_ring_parameters(params) -> None:
    message = refusal(
        RingChallengeError, lambda: derive_ring_challenge(b"st", params, CHALLENGE, ()))
    assert message == "params must be ToyParameters"


@pytest.mark.parametrize("settings", (None, (3, 1), P))
def test_the_ring_challenge_refuses_settings_of_the_wrong_kind(settings) -> None:
    message = refusal(
        RingChallengeError, lambda: derive_ring_challenge(b"st", P, settings, ()))
    assert message == "challenge parameters must be RingChallengeParameters"


@pytest.mark.parametrize("commitments", (5, None, (5,), ((TOP,), 5)))
def test_the_ring_challenge_refuses_commitments_that_are_not_rows(commitments) -> None:
    message = refusal(
        RingChallengeError, lambda: derive_ring_challenge(b"st", P, CHALLENGE, commitments))
    assert message == "commitments must be a sequence of rows"


def test_control_the_ring_challenge_is_unchanged_for_bytes_and_rows() -> None:
    plain = derive_ring_challenge(b"st", P, CHALLENGE, ((TOP,),))
    assert plain.hamming_weight == 3
    assert derive_ring_challenge(bytearray(b"st"), P, CHALLENGE, [[TOP]]) == plain
    assert derive_ring_challenge(b"st", P, CHALLENGE, (row for row in ((TOP,),))) == plain
    assert derive_ring_challenge(b"st", P, CHALLENGE, ((ZERO,),)) != plain
    assert derive_ring_challenge(b"st", P, CHALLENGE, ()) != plain
    assert refusal(RingChallengeError, lambda: derive_ring_challenge(b"", P, CHALLENGE, ())) == (
        "statement cannot be empty")


# ---- the header reader refuses a ring the writer cannot write -------------

def header(n: int, q: int, k: int = 1) -> bytes:
    width = (q.bit_length() + 7) // 8
    return (
        b"PQCT-HMC-V2"
        + n.to_bytes(4, "big")
        + bytes((width,))
        + q.to_bytes(width, "big")
        + k.to_bytes(4, "big")
        + (1).to_bytes(4, "big") * 3
        + bytes(2 * n * width)
    )


@pytest.mark.parametrize(
    ("n", "q", "names"),
    (
        (3, 12289, "must be a power of two"),
        (5, 7, "must be a power of two"),
        (8, 12288, "ring modulus q=12288"),
        (8, 1, "ring modulus q=1"),
    ),
)
def test_decode_header_refuses_ring_parameters_no_encoder_can_write(n, q, names) -> None:
    message = refusal(HMCError, lambda: decode_header(header(n, q)))
    assert message.startswith("HMC header ring parameters are not ones encode() can write: ")
    assert names in message


def test_control_decode_header_still_reads_what_encode_writes() -> None:
    read = decode_header(header(8, 12289))
    assert (read["n"], read["q"], read["k"], read["ring_rows"]) == (8, 12289, 1, 1)
    for params in (P, ToyParameters(n=4, q=17, k=2), ToyParameters(n=1, q=3, k=1)):
        key = generate_hmc_key(b"seed", params, 2, 3)
        read = decode_header(key.encode())
        assert (read["n"], read["q"], read["k"]) == (params.n, params.q, params.k)
        assert read["ring_rows"] == params.n

# ---- the encoder writes only what the decoder reads ---------------------------

def _key_with(rows, randomness=1, message=1):
    # The generator refuses these sizes itself, so the key is made by replacing
    # the matrices of a real one. That also adds no HMCKey construction site
    # to the census in tests/test_hmckey_site_count.py.
    return dataclasses.replace(KEY, G_r=((ZERO,) * randomness,) * rows,
                               G_m=((ZERO,) * message,) * rows)


@pytest.mark.parametrize("field, shape", (
    ("ring_rows", (65, 1, 1)), ("randomness_width", (1, 65, 1)),
    ("message_width", (1, 1, 65)),
))
def test_encode_refuses_a_dimension_past_the_wire_ceiling(field, shape) -> None:
    """The encoder used to write these bytes, and decode_header refused them."""
    message = refusal(HMCError, lambda: _key_with(*shape).encode())
    assert message == f"{field}=65 exceeds the wire ceiling of 64"


def test_control_a_key_at_the_ceiling_round_trips() -> None:
    header = decode_header(_key_with(64, 64, 64).encode())
    assert (header["ring_rows"], header["randomness_width"], header["message_width"]) == (64, 64, 64)
