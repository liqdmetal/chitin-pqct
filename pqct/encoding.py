"""Bounded canonical integer/parameter encoding shared by transcripts and wire.

Version 2 is intentionally incompatible with the toy 32-bit-modulus encoding.
These are resource limits for the research implementation, not security claims.
"""

MAX_RING_DEGREE = 4096
MAX_MODULUS_BITS = 512
MAX_RING_ROWS = 64
# The widest fixed-width field `uint` writes, in bytes. Every field of the
# format is 1, 2, 4 or 8 bytes or one coefficient of the modulus; this is a
# resource ceiling far above those, so that an absurd width is refused with
# ValueError before any integer of that many bits is built.
MAX_UINT_WIDTH = 1 << 16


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
    if width > MAX_UINT_WIDTH:
        raise ValueError(
            f"uint width must not exceed {MAX_UINT_WIDTH} bytes")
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
    # THE WRITER EMITTED A DEGREE ITS OWN READER REFUSES.
    #
    # MEASURED 2026-12-08 at blob cfe3bba8 against the live module: this
    # function bounded n only by 1..MAX_RING_DEGREE, while the reader that
    # consumes these bytes -- `wire_codec.decode_params`, which rebuilds a
    # `ToyParameters` -- enforces `n & (n - 1) == 0`. So a header could be
    # WRITTEN for a degree no implementation can READ BACK:
    #
    #     ring_parameters(8, 12289, 2)  -> 14 bytes, decode_params OK
    #     ring_parameters(5, 12289, 2)  -> 14 bytes, decode_params
    #                                      CodecError: n must be a positive
    #                                      power of two
    #     ring_parameters(6, 12289, 2)  -> the same refusal
    #     ring_parameters(3, 12289, 2)  -> the same refusal
    #     ring_parameters(100, 12289, 2)-> the same refusal
    #
    # Seven non-powers (3, 5, 6, 7, 9, 12, 100) all wrote bytes the reader
    # then refused. This is the class the file already records one layer up
    # at 28fdfd3, "the seed generator could build a key its own decoder
    # refuses", and the repair is in the same place: the WRITER.
    #
    # REACHABILITY IS STATED, NOT IMPLIED. Every production call site passes
    # `params.n` from a `ToyParameters`, whose `__post_init__` already
    # refuses a non-power-of-two, so NO current caller can reach this. The
    # defect is a disagreement between two halves of one format, and the
    # reason it is fixed here rather than pinned as a boundary is the
    # contract this module's own header claims: a bounded CANONICAL encoding
    # is one where the writer's accepted set is the reader's accepted set.
    # Two independent implementations that disagree produce silent
    # unreadable data at the seam; the seam is closed on the writing side
    # because a reader must never guess.
    #
    # The bound is `ToyParameters.__post_init__`'s, not a new one: n=1 IS a
    # power of two and still encodes (1 & 0 == 0), so nothing legal moves.
    if n & (n - 1):
        raise ValueError(
            f"ring degree n={n} must be a power of two; the ring is "
            f"Z_q[x]/(x^n+1), whose negacyclic wrap is defined only for a "
            f"power-of-two degree, and this module's own decode_params "
            f"refuses the header this would otherwise write")
    if not 1 <= k <= MAX_RING_ROWS:
        raise ValueError(
            f"ring rows k={k} is outside 1..{MAX_RING_ROWS}")
    if q <= 1:
        raise ValueError(f"ring modulus q={q} must exceed 1")
    # THE THIRD BOUND NAMED NOTHING, while n and k name both their
    # parameter and their limit -- and this docstring says so above.
    #
    # MEASURED 2026-12-08 against the live module: the q ceiling was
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
    # THE SECOND AXIS OF THE SAME DEFECT, and my own pin found it by asserting
    # the property instead of the fix.
    #
    # MEASURED 2026-12-08 against the live module: the power-of-two guard above
    # closed ONE disagreement between this writer and its reader. There was a
    # second, on q. `wire_codec.decode_params` rebuilds a `ToyParameters`, whose
    # `__post_init__` refuses BOTH `n & (n - 1)` AND `q % (2 * n) != 1`, so a
    # header could still be written for a modulus no implementation can read:
    #
    #     ring_parameters(8, 12289, 2)  -> 14 bytes, decode_params OK
    #     ring_parameters(8, 12290, 2)  -> 14 bytes, decode_params
    #                                      CodecError: q must satisfy
    #                                      q = 1 mod 2n
    #     ring_parameters(4, 19, 2)     -> the same refusal (19 mod 8 = 3)
    #     ring_parameters(4096, 12289, 2) -> the same refusal
    #                                      (12289 mod 8192 = 4097)
    #
    # The last line is why this is not decoration: 12289 is the tree's own
    # default modulus, and it is illegal the moment the degree is raised to
    # 4096 -- which `MAX_RING_DEGREE` permits. A caller scaling the ring up
    # while keeping the familiar modulus would write bytes that cannot be read
    # back, with every guard in this module silent.
    #
    # WHY THIS IS A RING REQUIREMENT AND NOT A TOY RESTRICTION: the negacyclic
    # NTT over Z_q[x]/(x^n+1) needs a primitive 2n-th root of unity in Z_q, and
    # one exists only when 2n divides q-1. `ToyParameters` is not inventing a
    # rule here; it is the same rule the arithmetic needs.
    #
    # q = 2 IS SUBSUMED, not forgotten: 2 mod 2n is 2 for n >= 2 and 0 for n=1,
    # never 1, so the old `q > 1` bound plus this one refuses exactly what
    # `ToyParameters`' `q > 2` refuses. No separate guard is needed and none is
    # added.
    #
    # With both axes closed, this function's accepted set IS the reader's:
    # 1 <= n <= MAX_RING_DEGREE, n a power of two, 1 <= k <= MAX_RING_ROWS,
    # q > 1, q = 1 mod 2n, q < 1 << MAX_MODULUS_BITS.
    if q % (2 * n) != 1:
        raise ValueError(
            f"ring modulus q={q} must satisfy q = 1 mod 2n (2n={2 * n}, "
            f"q mod 2n = {q % (2 * n)}); the negacyclic NTT needs a primitive "
            f"2n-th root of unity in Z_q, and this module's own decode_params "
            f"refuses the header this would otherwise write")
    return uint(n, 4) + bigint(q) + uint(k, 4)
