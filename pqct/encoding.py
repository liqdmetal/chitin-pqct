"""Bounded canonical integer/parameter encoding shared by transcripts and wire.

Version 2 is intentionally incompatible with the toy 32-bit-modulus encoding.
These are resource limits for the research implementation, not security claims.
"""

MAX_RING_DEGREE = 4096
MAX_MODULUS_BITS = 512
MAX_RING_ROWS = 64


def uint(value: int, width: int) -> bytes:
    """A fixed-width big-endian unsigned integer, or ValueError.

    A ZERO-WIDTH FIELD ENCODES TO NOTHING, and this returned `b''` for it.
    MEASURED 2026-12-05 against the live module:

        uint(0, 0)  -> b''        <- a field of width 0 is NO BYTES AT ALL
        uint(1, 0)  -> ValueError: expected uint0
        uint(0, 1)  -> b'\x00'    <- one byte, correct

    So width 0 was accepted for exactly the value that fits in no bytes, and the
    result is byte-identical to "this field was never written". That is the
    absent-as-zero shape this repository keeps finding: a caller that computed
    its width from `value.bit_length()` -- the natural way to write a
    minimally-sized field -- gets an empty encoding for zero instead of an
    error, and the surrounding header then reads back one field shorter than
    the writer believed it wrote.

    The refusal is now unconditional on width. There is no caller-visible use
    for a zero-byte integer field: a field that occupies no bytes carries no
    value and cannot be distinguished from a missing one.
    """
    if type(width) is not int or width < 1:
        raise ValueError(
            f"uint width must be a positive integer, got {width!r}; a field of "
            f"width 0 encodes to no bytes and is indistinguishable from an "
            f"absent field")
    if type(value) is not int or not 0 <= value < 1 << (8 * width):
        raise ValueError(f"expected uint{8 * width}")
    return value.to_bytes(width, "big")


def bigint(value: int) -> bytes:
    if type(value) is not int or not 0 <= value < 1 << MAX_MODULUS_BITS:
        raise ValueError("integer outside bounded encoding")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return uint(len(raw), 1) + raw


def ring_parameters(n: int, q: int, k: int) -> bytes:
    """The ring-parameter header: degree, modulus, then the matrix order.

    THE TYPE GUARD RAN AFTER THE COMPARISONS, SO A FOREIGN CLASS ESCAPED. The
    three bounds were tested with chained comparisons, which is the first thing
    the function does with each value. MEASURED 2026-12-05 against the live
    module:

        ring_parameters(8, "5", 2)     -> TypeError: '<=' not supported between
                                          instances of 'str' and 'int'
        ring_parameters(8, 12289, "2") -> TypeError: '<=' not supported between
                                          instances of 'int' and 'str'
        ring_parameters(8, None, 2)    -> TypeError: '<=' not supported between
                                          instances of 'NoneType' and 'int'

    A `TypeError` is not this module's refusal. `uint` and `bigint` above both
    type-check with `type(value) is not int` and raise `ValueError`; this one
    depended on the comparison to do it, and the comparison raises whatever the
    FOREIGN class raises. The consumer that matters is `wire_codec.encode_params`,
    which catches `ValueError` and re-raises `CodecError` -- so a non-int
    parameter escapes it as an unhandled traceback rather than a codec refusal.

    The second half is what the chained comparison NAMED. `True` is an `int`, so
    `ring_parameters(True, 12289, True)` passed both bounds checks and then died
    inside `uint(True, 4)` with "expected uint32" -- an error naming a WIDTH to a
    caller who passed a BOOLEAN degree. The parameter is what is wrong, so the
    parameter is what the message must name.
    """
    for name, value in (("n", n), ("q", q), ("k", k)):
        if type(value) is not int:
            raise ValueError(
                f"ring parameter {name} must be an integer, got "
                f"{type(value).__name__}")
    if not 1 <= n <= MAX_RING_DEGREE:
        raise ValueError(
            f"ring degree n={n} is outside 1..{MAX_RING_DEGREE}")
    if not 1 <= k <= MAX_RING_ROWS:
        raise ValueError(
            f"ring rows k={k} is outside 1..{MAX_RING_ROWS}")
    if q <= 1:
        raise ValueError(f"ring modulus q={q} must exceed 1")
    # THE THIRD BOUND NAMED NOTHING, while n and k name both their
    # parameter and their limit -- and this docstring says so above.
    #
    # MEASURED 2026-12-22 against the live module: the q ceiling was
    # enforced only by `bigint` one call down, so an over-ceiling
    # modulus surfaced as bigint's sentence about an INTEGER rather
    # than this module's sentence about a ring PARAMETER:
    #
    #     ring_parameters(8, 4097, 2)      -> ring degree n=4097 is
    #                                         outside 1..4096
    #     ring_parameters(8, 12289, 65)   -> ring rows k=65 is
    #                                         outside 1..64
    #     ring_parameters(8, q_520_bits, 2) -> integer outside bounded
    #                                          encoding
    #
    # The third line names no field and no limit, so an operator
    # hand-building a profile is told that SOME integer is out of
    # bounds. It is REACHABLE, not a boundary refusal: the shipped
    # `ToyParameters(n=8, q=<520-bit>, k=2)` CONSTRUCTS without
    # complaint (ring_commitment.py does not bound q against
    # MAX_MODULUS_BITS), and only `encode_params` refuses -- which
    # re-raises this ValueError, so the codec's own refusal carries
    # the unnamed message to the operator.
    #
    # The bound is bigint's, not a new one: `bigint` accepts
    # `0 <= value < 1 << MAX_MODULUS_BITS`, so this refuses exactly
    # the same set and only the WORDING changes. The phrase "bounded
    # encoding" is kept because the wire codec's redundancy pin
    # matches on it.
    if q >= 1 << MAX_MODULUS_BITS:
        raise ValueError(
            f"ring modulus q is {q.bit_length()} bits, outside the "
            f"{MAX_MODULUS_BITS}-bit bounded encoding")
    return uint(n, 4) + bigint(q) + uint(k, 4)
