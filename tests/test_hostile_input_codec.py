"""Hostile-input pins for the wire codec and the bounded integer encoding.

Each arm is an input found by an adversarial hunt on 2026-12-30 that the codec
either accepted and answered wrongly, or let escape as an AttributeError,
TypeError, OverflowError or bare ValueError where its own refusal is
CodecError (ValueError for `pqct.encoding`). The controls show that valid
input still encodes to the same bytes and decodes back.
"""

from __future__ import annotations

import pytest

from pqct import encoding, wire_codec
from pqct.ring_commitment import Matrix, RingElement, ToyParameters, Vector
from pqct.wire_codec import (
    CodecError,
    _Reader,
    decode_element,
    decode_matrix,
    decode_params,
    decode_vector,
    encode_element,
    encode_matrix,
    encode_params,
    encode_vector,
)

P = ToyParameters(n=8, q=12289, k=2)
OTHER_Q = ToyParameters(n=8, q=40961, k=2)
OTHER_N = ToyParameters(n=4, q=257, k=2)
TINY = ToyParameters(n=1, q=3, k=1)
# Legal to construct (the ring type does not bound q), and too wide for Python
# to print in decimal: the refusal message used to be the thing that failed.
WIDE = ToyParameters(n=1, q=2 ** 15000 + 1, k=1)
E = RingElement((1,) * 8, P)
F = RingElement((2,) * 8, P)


def refused(call, message: str) -> None:
    with pytest.raises(CodecError) as caught:
        call()
    assert str(caught.value) == message


# ---- a reader over something that is not bytes ----------------------------

@pytest.mark.parametrize(
    ("data", "name"),
    (
        (None, "NoneType"),
        ("abcd", "str"),
        ([True] * 16, "list"),
        (tuple(range(16)), "tuple"),
        (range(16), "range"),
        ([300] * 16, "list"),
        ([1.0] * 16, "list"),
        (bytearray(16), "bytearray"),
        (memoryview(bytes(16)), "memoryview"),
    ),
)
def test_the_reader_refuses_input_that_is_not_bytes(data, name) -> None:
    refused(lambda: _Reader(data), f"reader input must be bytes, got {name}")


@pytest.mark.parametrize("count", (1.0, "1", None, True))
def test_the_reader_refuses_a_read_length_that_is_not_an_integer(count) -> None:
    reader = _Reader(bytes(8))
    refused(lambda: reader.take(count),
            f"read length must be an integer, got {type(count).__name__}")
    assert reader.pos == 0


def test_the_reader_refuses_a_length_or_width_too_wide_to_print() -> None:
    """The refusal printed the value, so it failed as a bare ValueError."""
    reader = _Reader(bytes(8))
    refused(lambda: reader.take([10 ** 5000]),
            "read length must be an integer, got list")
    refused(lambda: reader.uint(-10 ** 5000),
            "uint width must be a positive integer")
    with pytest.raises(CodecError, match="positive integer, got -1; a field"):
        reader.uint(-1)
    assert reader.pos == 0


def test_control_the_reader_still_reads_bytes_and_reports_truncation() -> None:
    reader = _Reader(b"\x01\x02\x03")
    assert reader.take(2) == b"\x01\x02"
    assert reader.take(0) == b""
    refused(lambda: reader.take(2), "truncated encoding")
    refused(lambda: reader.take(-1), "negative read length")
    assert reader.take(1) == b"\x03"
    reader.finish()


# ---- a decoder handed something that is not a reader ----------------------

@pytest.mark.parametrize(
    ("reader", "name"),
    ((encode_params(P), "bytes"), (None, "NoneType"), ("reader", "str")),
)
def test_the_decoders_refuse_a_reader_that_is_not_a_reader(reader, name) -> None:
    message = f"decoder requires a reader over the encoded bytes, got {name}"
    refused(lambda: decode_params(reader), message)
    refused(lambda: decode_element(reader, P), message)
    refused(lambda: decode_vector(reader, P), message)
    refused(lambda: decode_matrix(reader, P), message)


@pytest.mark.parametrize(
    ("params", "name"),
    (((8, 12289, 2), "tuple"), (None, "NoneType"), ("junk", "str"), (3.5, "float")),
)
def test_the_decoders_refuse_params_that_are_not_ring_parameters(params, name) -> None:
    message = f"params must be ring parameters, got {name}"
    refused(lambda: decode_element(_Reader(bytes(16)), params), message)
    refused(lambda: decode_vector(_Reader(b"\x00\x00\x00\x01" + bytes(16)), params),
            message)
    refused(lambda: decode_matrix(_Reader(b"\x00\x00\x00\x01" + bytes(4)), params),
            message)


@pytest.mark.parametrize("params", (None, "junk", 3.5))
def test_an_empty_collection_does_not_excuse_bad_params(params) -> None:
    """A zero count returned () without ever looking at the params."""
    message = f"params must be ring parameters, got {type(params).__name__}"
    reader = _Reader(bytes(4))
    refused(lambda: decode_vector(reader, params), message)
    refused(lambda: decode_matrix(reader, params), message)
    two_empty_rows = _Reader(b"\x00\x00\x00\x02" + bytes(8))
    refused(lambda: decode_matrix(two_empty_rows, params), message)
    assert reader.pos == 0 and two_empty_rows.pos == 0


# ---- an encoder handed the wrong type -------------------------------------

@pytest.mark.parametrize(
    ("params", "name"), ((None, "NoneType"), ((8, 12289, 2), "tuple"), ("P", "str")),
)
def test_encode_params_refuses_what_is_not_ring_parameters(params, name) -> None:
    refused(lambda: encode_params(params),
            f"params must be ring parameters, got {name}")


@pytest.mark.parametrize(
    ("element", "name"),
    ((None, "NoneType"), ((1,) * 8, "tuple"), ("a", "str"), (Vector((E, E), P), "Vector")),
)
def test_encode_element_refuses_what_is_not_a_ring_element(element, name) -> None:
    refused(lambda: encode_element(element),
            f"only a ring element may be encoded, got {name}")


@pytest.mark.parametrize(
    ("elements", "name"),
    (
        (None, "NoneType"),
        (E, "RingElement"),
        (Vector((E, E), P), "Vector"),
        (5, "int"),
        ("ab", "str"),
        ("", "str"),
        (b"", "bytes"),
        (b"ab", "bytes"),
        (bytearray(), "bytearray"),
        (memoryview(b""), "memoryview"),
        ({}, "dict"),
        ({E: "x"}, "dict"),
    ),
)
def test_encode_vector_refuses_what_is_not_a_collection_of_elements(elements, name) -> None:
    refused(lambda: encode_vector(elements),
            f"vector must be an iterable of ring elements, got {name}")


@pytest.mark.parametrize(
    ("member", "name"), ((None, "NoneType"), ("a", "str"), (1, "int"), ((E,), "tuple")),
)
def test_encode_vector_refuses_a_member_that_is_not_a_ring_element(member, name) -> None:
    refused(lambda: encode_vector([E, member]),
            f"only a ring element may be encoded, got {name}")


@pytest.mark.parametrize(
    ("rows", "name"),
    (
        (None, "NoneType"),
        (E, "RingElement"),
        (Matrix(((E, E), (E, E)), P), "Matrix"),
        ("", "str"),
        (b"", "bytes"),
        ({}, "dict"),
        ({(E,): 1}, "dict"),
    ),
)
def test_encode_matrix_refuses_what_is_not_a_collection_of_rows(rows, name) -> None:
    refused(lambda: encode_matrix(rows),
            f"matrix must be an iterable of rows, got {name}")


@pytest.mark.parametrize(
    ("rows", "name"),
    (
        ([E], "RingElement"),
        ([[E], 5], "int"),
        ([b"", "", {}], "bytes"),
        ([[E], ""], "str"),
        ([{}], "dict"),
        ([Vector((E, E), P)], "Vector"),
    ),
)
def test_encode_matrix_refuses_a_row_that_is_not_a_collection(rows, name) -> None:
    refused(lambda: encode_matrix(rows),
            f"matrix row must be an iterable of ring elements, got {name}")


def test_encode_matrix_refuses_a_row_member_that_is_not_a_ring_element() -> None:
    refused(lambda: encode_matrix([[E], [E, None]]),
            "only a ring element may be encoded, got NoneType")


# ---- a writer emitting a count its own reader refuses ---------------------

def test_encode_matrix_refuses_more_rows_than_the_reader_accepts() -> None:
    refused(lambda: encode_matrix(((),) * 1_000_001),
            "implausible matrix row count")


def test_encode_vector_refuses_more_elements_than_the_reader_accepts() -> None:
    element = RingElement((0,), TINY)
    refused(lambda: encode_vector((element,) * 1_000_001),
            "implausible vector length")


def test_control_the_writer_ceiling_is_the_reader_ceiling() -> None:
    assert wire_codec.MAX_COLLECTION_COUNT == 1_000_000
    at_the_ceiling = _Reader((1_000_000).to_bytes(4, "big") + bytes(4_000_000))
    assert len(decode_matrix(at_the_ceiling, TINY)) == 1_000_000
    at_the_ceiling.finish()
    over = _Reader((1_000_001).to_bytes(4, "big"))
    refused(lambda: decode_matrix(over, TINY), "implausible matrix row count")
    over = _Reader((1_000_001).to_bytes(4, "big"))
    refused(lambda: decode_vector(over, TINY), "implausible vector length")


def test_control_the_writers_accept_a_count_at_the_ceiling(monkeypatch) -> None:
    """The boundary itself, with the ceiling lowered so the arm stays quick."""
    monkeypatch.setattr(wire_codec, "MAX_COLLECTION_COUNT", 3)
    assert encode_vector((E,) * 3).hex() == "00000003" + "0001" * 24
    refused(lambda: encode_vector((E,) * 4), "implausible vector length")
    assert encode_matrix(((),) * 3).hex() == "00000003" + "00000000" * 3
    refused(lambda: encode_matrix(((),) * 4), "implausible matrix row count")


# ---- one collection over two parameter sets -------------------------------

@pytest.mark.parametrize("other", (OTHER_Q, OTHER_N))
def test_encode_vector_refuses_elements_over_different_parameters(other) -> None:
    stranger = RingElement((2,) * other.n, other)
    message = "vector elements do not share one ring parameter set"
    refused(lambda: encode_vector([E, stranger]), message)
    refused(lambda: encode_vector([stranger, E]), message)
    refused(lambda: encode_vector([E, E, stranger]), message)


@pytest.mark.parametrize("other", (OTHER_Q, OTHER_N))
def test_encode_matrix_refuses_elements_over_different_parameters(other) -> None:
    stranger = RingElement((2,) * other.n, other)
    refused(lambda: encode_matrix([[E], [stranger]]),
            "matrix elements do not share one ring parameter set")
    refused(lambda: encode_matrix([[], [E, F], [F, stranger]]),
            "matrix elements do not share one ring parameter set")


# ---- a field width with no ceiling ----------------------------------------

@pytest.mark.parametrize("width", (65537, 2 ** 40, 2 ** 70))
def test_uint_refuses_a_width_above_its_ceiling(width) -> None:
    """It allocated the field, or escaped as MemoryError / OverflowError."""
    with pytest.raises(ValueError) as caught:
        encoding.uint(0, width)
    assert str(caught.value) == "uint width must not exceed 65536 bytes"
    refused(lambda: wire_codec._put_uint(0, width),
            "uint width must not exceed 65536 bytes")


def test_control_uint_still_writes_every_width_up_to_the_ceiling() -> None:
    assert encoding.MAX_UINT_WIDTH == 65536
    assert encoding.uint(258, 4) == b"\x00\x00\x01\x02"
    assert encoding.uint(255, 1) == b"\xff"
    widest = encoding.uint(1, encoding.MAX_UINT_WIDTH)
    assert len(widest) == 65536 and widest[-1] == 1 and not any(widest[:-1])
    with pytest.raises(ValueError, match="expected uint8"):
        encoding.uint(256, 1)
    with pytest.raises(ValueError, match="uint width must be a positive integer"):
        encoding.uint(0, 0)


# ---- a refusal whose own message could not be built -----------------------

def test_decode_element_refuses_a_non_canonical_coefficient_of_a_wide_modulus() -> None:
    width = 1876  # bytes in one coefficient of the wide modulus
    reader = _Reader(b"\xff" * width)
    refused(lambda: decode_element(reader, WIDE),
            "non-canonical coefficient of 15008 bits >= q (15001 bits); "
            "c and c+q must not both decode")
    # q itself is the first value that must not decode.
    exactly_q = _Reader(WIDE.q.to_bytes(width, "big"))
    refused(lambda: decode_element(exactly_q, WIDE),
            "non-canonical coefficient of 15001 bits >= q (15001 bits); "
            "c and c+q must not both decode")


def test_encode_element_refuses_a_non_canonical_coefficient_of_a_wide_modulus() -> None:
    element = RingElement((0,), WIDE)
    object.__setattr__(element, "coeffs", (WIDE.q + 5,))
    refused(lambda: encode_element(element),
            "non-canonical coefficient of 15001 bits outside [0,q) for a q of "
            "15001 bits -- refusing to encode a malleable representation")
    object.__setattr__(element, "coeffs", (-1,))
    refused(lambda: encode_element(element),
            "non-canonical coefficient of 1 bits outside [0,q) for a q of "
            "15001 bits -- refusing to encode a malleable representation")


def test_encode_element_refuses_a_value_too_wide_to_print_over_a_small_modulus() -> None:
    element = RingElement((0,) * 8, P)
    object.__setattr__(element, "coeffs", (1 << 20000,) + (0,) * 7)
    refused(lambda: encode_element(element),
            "non-canonical coefficient of 20001 bits outside [0,q) for a q of "
            "14 bits -- refusing to encode a malleable representation")


def test_control_a_wide_modulus_still_round_trips_and_a_small_one_keeps_its_message() -> None:
    width = 1876  # bytes in one coefficient of the wide modulus
    top = RingElement((WIDE.q - 1,), WIDE)
    blob = encode_element(top)
    assert len(blob) == width == 1876
    reader = _Reader(blob)
    assert decode_element(reader, WIDE) == top
    reader.finish()
    assert decode_element(_Reader(bytes(width)), WIDE).coeffs == (0,)
    refused(lambda: decode_element(_Reader(b"\xff" * 16), P),
            "non-canonical coefficient 65535 >= q=12289; "
            "c and c+q must not both decode")
    unreduced = RingElement((0,) * 8, P)
    object.__setattr__(unreduced, "coeffs", (12289,) + (0,) * 7)
    refused(lambda: encode_element(unreduced),
            "non-canonical coefficient 12289 outside [0,12289) -- refusing "
            "to encode a malleable representation")


# ---- controls: valid input is unchanged -----------------------------------

def test_control_params_round_trip() -> None:
    blob = encode_params(P)
    assert blob.hex() == "0000000802300100000002"
    reader = _Reader(blob)
    assert decode_params(reader) == P
    reader.finish()


def test_control_a_vector_round_trips_from_any_iterable_of_elements() -> None:
    expected = "00000002" + "0001" * 8 + "0002" * 8
    for elements in ([E, F], (E, F), iter([E, F]), (x for x in (E, F))):
        assert encode_vector(elements).hex() == expected
    assert encode_vector(()).hex() == "00000000"
    assert encode_vector([]).hex() == "00000000"
    reader = _Reader(bytes.fromhex(expected))
    assert decode_vector(reader, P) == (E, F)
    reader.finish()
    empty = _Reader(bytes(4))
    assert decode_vector(empty, P) == ()
    empty.finish()


def test_control_a_matrix_round_trips_with_ragged_and_empty_rows() -> None:
    rows = ((E, F), (), (F,))
    blob = encode_matrix(rows)
    assert blob.hex() == ("00000003" + "00000002" + "0001" * 8 + "0002" * 8
                          + "00000000" + "00000001" + "0002" * 8)
    assert encode_matrix([list(row) for row in rows]) == blob
    assert encode_matrix(iter(rows)) == blob
    reader = _Reader(blob)
    assert decode_matrix(reader, P) == rows
    reader.finish()
    assert encode_matrix(()).hex() == "00000000"
    assert decode_matrix(_Reader(bytes(4)), P) == ()


def test_control_an_element_round_trips() -> None:
    element = RingElement(tuple(range(8)), P)
    blob = encode_element(element)
    assert blob.hex() == "".join(f"{c:04x}" for c in range(8))
    reader = _Reader(blob)
    assert decode_element(reader, P) == element
    reader.finish()
