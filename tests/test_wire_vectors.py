"""Serialization test vectors, derived by hand from the stated format.

Roadmap P3: "Add serialization test vectors."

WHY THESE ARE DERIVED RATHER THAN RECORDED
A vector produced by the encoder it tests pins only today's behaviour: change
the encoder and you re-record the vector, and the test still passes. The only
vector worth writing down is one derived INDEPENDENTLY from the format, so a
format change has to be argued against a document rather than regenerated.

Each literal below was computed from `pqct.encoding`'s rules by hand, then
checked against the code. The derivation is written out beside the bytes so a
second implementation can reproduce them without reading this repo's encoder.

    uint(v, w)      = v.to_bytes(w, "big"), refusing 0 <= v < 2**(8w)
    bigint(v)       = uint(len(raw), 1) + raw, raw = v big-endian, no leading 0
    ring_parameters = uint(n, 4) + bigint(q) + uint(k, 4)
    element         = concat(uint(coeff, width) for coeff in coeffs)
                      width = (q.bit_length() + 7) // 8
    vector          = uint(len(items), 4) + concat(elements)
    matrix          = uint(rows, 4) + concat(vector(row) for row in rows)
    envelope        = uint(len(chain_id), 2) + chain_id + prev_state_root(32)
                      + uint(nonce, 8) + uint(expiry_height, 8)

WHAT THE GUARDS PIN
Canonicality, not round-tripping. Two distinct byte strings must never decode
to one value -- otherwise a txid is malleable without touching the proof. The
mutation sweep asserts that for every single-byte change: the decoder either
raises or produces a DIFFERENT value. An alias is a failure.
"""

from __future__ import annotations

import unittest

from pqct.ring_commitment import RingElement, ToyParameters
from pqct.tx_envelope import TransactionEnvelope
from pqct.wire_codec import (
    CodecError,
    MAGIC,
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

# The toy ring used by the rest of the suite: n=8, q=12289 (14 bits -> 2-byte
# coefficients), k=1. q = 1 mod 2n, as ToyParameters requires.
TOY = ToyParameters(n=8, q=12289, k=1)


def _hex(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


def decode_params_strict(raw: bytes) -> ToyParameters:
    """decode_params plus the trailing-data check the wire path always applies."""
    reader = _Reader(raw)
    value = decode_params(reader)
    reader.finish()
    return value


def decode_element_strict(raw: bytes) -> RingElement:
    reader = _Reader(raw)
    value = decode_element(reader, TOY)
    reader.finish()
    return value


def decode_vector_strict(raw: bytes):
    reader = _Reader(raw)
    value = decode_vector(reader, TOY)
    reader.finish()
    return value


def decode_matrix_strict(raw: bytes):
    reader = _Reader(raw)
    value = decode_matrix(reader, TOY)
    reader.finish()
    return value


def decode_envelope_strict(raw: bytes) -> TransactionEnvelope:
    reader = _Reader(raw)
    value = TransactionEnvelope.decode(reader)
    reader.finish()
    return value


class TestHandDerivedVectors(unittest.TestCase):
    """Encoding and decoding agree with a derivation that never called the code."""

    def test_params_n8_q12289_k1(self):
        # uint(8,4)                              = 00000008
        # bigint(12289): 12289 = 0x3001, 2 bytes  = 02 3001
        # uint(1,4)                              = 00000001
        self.assertEqual(
            encode_params(TOY).hex(),
            "00 00 00 08 02 30 01 00 00 00 01".replace(" ", ""),
        )

    def test_element_coefficients_0_to_7(self):
        # width = (12289.bit_length() + 7) // 8 = (14 + 7) // 8 = 2
        # coeff v -> uint(v, 2)
        element = RingElement(coeffs=tuple(range(8)), params=TOY)
        self.assertEqual(
            encode_element(element).hex(),
            "0000 0001 0002 0003 0004 0005 0006 0007".replace(" ", ""),
        )

    def test_element_top_coefficient_q_minus_1(self):
        # 12288 = 0x3000, the largest coefficient [0, q) allows.
        element = RingElement(coeffs=(12288,) + tuple(range(7)), params=TOY)
        self.assertEqual(
            encode_element(element).hex(),
            "3000 0000 0001 0002 0003 0004 0005 0006".replace(" ", ""),
        )

    def test_vector_of_two_elements(self):
        # uint(2, 4) + two encodings of coeffs 0..7
        element = RingElement(coeffs=tuple(range(8)), params=TOY)
        self.assertEqual(
            encode_vector((element, element)).hex(),
            "00000002"
            "00000001000200030004000500060007"
            "00000001000200030004000500060007",
        )

    def test_matrix_of_one_row_of_two(self):
        # uint(1, 4) + one vector
        element = RingElement(coeffs=tuple(range(8)), params=TOY)
        self.assertEqual(
            encode_matrix(((element, element),)).hex(),
            "00000001"
            "0000000200000001000200030004000500060007"
            "00000001000200030004000500060007",
        )

    def test_envelope(self):
        # chain_id b"\x00toy" (4 bytes), prev_state_root 32 x 0x11,
        # nonce 0, expiry_height 1000 = 0x3e8
        envelope = TransactionEnvelope(
            chain_id=b"\x00toy",
            prev_state_root=b"\x11" * 32,
            nonce=0,
            expiry_height=1000,
        )
        self.assertEqual(
            envelope.encode().hex(),
            "0004" "00746f79" + "11" * 32 + "0000000000000000" + "00000000000003e8",
        )

    def test_params_at_the_toy_ring_floor(self):
        # n=1 requires q = 1 mod 2, so q=3: bigint(3) = 01 03
        self.assertEqual(
            encode_params(ToyParameters(n=1, q=3, k=1)).hex(),
            "00000001" "0103" "00000001",
        )

    def test_params_with_a_modulus_wider_than_32_bits(self):
        # 2**48 + 1 = 0x1000000000001, 13 hex digits, so 7 bytes needs a
        # ZERO PAD on the left: 01000000000001. Getting this wrong is what
        # a hand derivation is for -- the first attempt omitted the pad.
        q = 2 ** 48 + 1
        self.assertEqual(
            encode_params(ToyParameters(n=1, q=q, k=1)).hex(),
            "00000001" "07" "01000000000001" "00000001",
        )

    def test_params_at_the_encoding_ceiling(self):
        # MAX_MODULUS_BITS = 512 -> a 64-byte modulus, and the decoder refuses
        # anything LONGER, so 64 is the boundary that must round-trip.
        q = 2 ** 512 - 1
        encoded = encode_params(ToyParameters(n=1, q=q, k=1))
        self.assertEqual(len(encoded), 4 + 1 + 64 + 4)
        self.assertEqual(encoded[4], 64)
        self.assertEqual(decode_params_strict(encoded).q, q)

    def test_hand_bytes_decode_too(self):
        # The vectors above were checked as ENCODINGS. Decoding the literals
        # directly is the direction that matters for interop: another
        # implementation sends these bytes and we must read them the same way.
        self.assertEqual(
            decode_params_strict(_hex("0000000802300100000001")),
            ToyParameters(n=8, q=12289, k=1),
        )
        self.assertEqual(
            decode_element_strict(_hex("00000001000200030004000500060007")).coeffs,
            tuple(range(8)),
        )
        self.assertEqual(
            len(decode_vector_strict(_hex(
                "00000002"
                "00000001000200030004000500060007"
                "00000001000200030004000500060007"
            ))),
            2,
        )
        envelope = decode_envelope_strict(_hex(
            "0004" "00746f79" + "11" * 32 + "0000000000000000" + "00000000000003e8"
        ))
        self.assertEqual(envelope.chain_id, b"\x00toy")
        self.assertEqual(envelope.prev_state_root, b"\x11" * 32)
        self.assertEqual(envelope.nonce, 0)
        self.assertEqual(envelope.expiry_height, 1000)


class TestCanonicalityIsNotMalleable(unittest.TestCase):
    """No two byte strings may decode to one value.

    This is the property a serialization vector exists to protect. A test that
    only round-trips survives an encoder change; this one goes red the day the
    codec learns a second spelling for a value it already accepts.
    """

    CASES = (
        ("params", "0000000802300100000001", decode_params_strict),
        ("element", "00000001000200030004000500060007", decode_element_strict),
        ("element_qminus1", "30000000000100020003000400050006", decode_element_strict),
        ("vector",
         "00000002"
         "00000001000200030004000500060007"
         "00000001000200030004000500060007", decode_vector_strict),
        ("matrix",
         "00000001"
         "0000000200000001000200030004000500060007"
         "00000001000200030004000500060007", decode_matrix_strict),
        ("envelope",
         "0004" "00746f79" + "11" * 32 + "0000000000000000" + "00000000000003e8",
         decode_envelope_strict),
    )

    def test_every_single_byte_mutation_raises_or_changes_the_value(self):
        aliases = []
        tried = 0
        for name, text, decode in self.CASES:
            raw = _hex(text)
            base = decode(raw)
            for offset in range(len(raw)):
                for new_byte in (0x00, 0x01, 0x7F, 0x80, 0xFF):
                    if new_byte == raw[offset]:
                        continue
                    mutated = raw[:offset] + bytes([new_byte]) + raw[offset + 1:]
                    tried += 1
                    try:
                        value = decode(mutated)
                    except (CodecError, ValueError):
                        continue
                    if value == base:
                        aliases.append((name, offset, raw[offset], new_byte))
        # 771 mutations across the six shapes; the count is asserted so a case
        # silently dropping out of the table cannot make this pass by emptiness.
        self.assertEqual(tried, 771)
        self.assertEqual(aliases, [], f"two encodings decode to one value: {aliases}")

    def test_every_proper_prefix_is_refused(self):
        accepted = []
        for name, text, decode in self.CASES:
            raw = _hex(text)
            for cut in range(len(raw)):
                try:
                    decode(raw[:cut])
                except (CodecError, ValueError):
                    continue
                accepted.append((name, cut))
        self.assertEqual(accepted, [], f"truncations accepted: {accepted}")

    def test_appended_bytes_are_refused(self):
        accepted = []
        for name, text, decode in self.CASES:
            raw = _hex(text)
            for extra in (b"\x00", b"\xff", b"\x00\x00"):
                try:
                    decode(raw + extra)
                except (CodecError, ValueError):
                    continue
                accepted.append((name, extra))
        self.assertEqual(accepted, [], f"extensions accepted: {accepted}")

    def test_a_coefficient_equal_to_q_is_refused(self):
        # c and c+q must not both decode to the same ring element. 12289 = q,
        # encoded at the same 2-byte width a valid coefficient uses.
        with self.assertRaises(CodecError):
            decode_element_strict(_hex("3001" + "0000" * 7))

    def test_a_padded_bigint_is_refused(self):
        # bigint(255) is 01 ff. 02 00 ff is the same number with a leading
        # zero, and accepting it would give the modulus two spellings. (The
        # FIRST byte must be the zero: 02 80 01 is not a padded value at all,
        # it is a different number, 32768.)
        self.assertEqual(
            decode_params_strict(_hex("00000001" + "01ff" + "00000001")).q, 255
        )
        with self.assertRaises(CodecError):
            decode_params_strict(_hex("00000001" + "0200ff" + "00000001"))


class TestControls(unittest.TestCase):
    """Controls: statements that must hold whether or not the guards above bite.

    A mutation sweep that compares values is vacuous if the comparison can
    never come out false, and a width derivation is vacuous if the ring it is
    derived from has changed. These pin both.
    """

    def test_the_comparison_can_come_out_false(self):
        # Two DIFFERENT valid encodings must decode to different values. If the
        # decoder ever returned the same thing regardless of input, the sweep
        # above would report zero aliases for the worst possible reason.
        first = decode_element_strict(_hex("00000001000200030004000500060007"))
        second = decode_element_strict(_hex("00000001000200030004000500060008"))
        self.assertNotEqual(first, second)

    def test_the_toy_ring_is_the_one_the_vectors_assume(self):
        # The 2-byte coefficient width and every literal above follow from
        # q=12289. If the toy ring changed, these vectors would be describing
        # a ring the suite no longer uses.
        self.assertEqual(TOY.q, 12289)
        self.assertEqual(TOY.n, 8)
        self.assertEqual(TOY.k, 1)
        self.assertEqual((TOY.q - 1) % (2 * TOY.n), 0, "q must be 1 mod 2n")
        self.assertEqual((TOY.q.bit_length() + 7) // 8, 2)

    def test_round_trip_of_an_arbitrary_element(self):
        # Independent of the literals: encode then decode must be identity.
        element = RingElement(coeffs=tuple((7 * i) % 12289 for i in range(8)), params=TOY)
        self.assertEqual(decode_element_strict(encode_element(element)), element)

    def test_a_different_ring_uses_a_different_coefficient_width(self):
        # Proves the width is derived from q and not hardcoded at 2: a 31-bit
        # modulus needs 4 bytes per coefficient. n=2 requires q = 1 mod 4, so
        # 2**31 - 3 = 2147483645 is the largest usable one below 2**31 and NOT
        # 2**31 - 1, which is 3 mod 4 and that the ring refuses.
        wide = ToyParameters(n=2, q=2 ** 31 - 3, k=1)
        self.assertEqual(wide.q % (2 * wide.n), 1, "q must be 1 mod 2n")
        element = RingElement(coeffs=(1, 2), params=wide)
        self.assertEqual(encode_element(element).hex(), "00000001" "00000002")
        self.assertEqual((wide.q.bit_length() + 7) // 8, 4)

    def test_the_primitive_codec_emits_no_magic(self):
        # The module docstring's rule 4 says the magic carries a version so
        # these bytes cannot be confused with a production format, but that
        # framing belongs to the transaction layer: public_transaction.py
        # frames with its own CHITIN-PUBLIC-TX-EXPERIMENTAL-V2 magic. The
        # primitives here are deliberately UNFRAMED, and this control says so
        # rather than leaving the docstring readable as evidence that they are.
        encoded = encode_params(TOY)
        self.assertFalse(encoded.startswith(MAGIC))
        self.assertEqual(MAGIC, b"CHITIN-TX-EXPERIMENTAL-V1")


if __name__ == "__main__":
    unittest.main()
