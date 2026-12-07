"""Hand-derived serialization vectors for the V2 DOCUMENT formats.

Roadmap P3: "Add serialization test vectors." Three such formats already had
them (`tests/test_wire_vectors.py`: ring parameters, wire elements, vectors,
matrices, the envelope). Three did not, and they are the ones every transcript
hashes:

    RingElement.encode()   b"PQCT-RING-V2" + params + coefficients
    Vector.encode()        the concatenation of its elements' documents
    Matrix.encode()        the same, row-major
    HMCKey.encode()        b"PQCT-HMC-V2" + params + three widths + G_r,G_m coeffs

MEASURED 2026-11-28: `PQCT-RING-V2` appears at 1 site in `pqct/` and 0 times in
`tests/`; `HMCKey.encode` is called from 6 transcript builders and had 1
incidental mention. `.encode()` on ring values has 32 production call sites and
no byte-level vector anywhere. They feed Fiat-Shamir challenges, so a silent
change to these bytes changes every challenge in the tree while every existing
test still passes -- the challenge is computed from whatever the encoder emits.

WHY THESE ARE DERIVED RATHER THAN RECORDED
A vector produced by the encoder it tests pins only today's behaviour. Each
literal below is built by `_derived_*`, which implements the format from the
stated rules and never calls the encoder, so the assertion compares two
independent implementations of one document. The derivation is written out
beside the bytes so a second implementation can reproduce them without reading
this repo's encoder.

    uint(v, w)        = v.to_bytes(w, "big")
    bigint(v)         = uint(len(raw), 1) + raw      raw = v big-endian, minimal
    ring_parameters   = uint(n, 4) + bigint(q) + uint(k, 4)
    coeff width w     = (q.bit_length() + 7) // 8
    element_doc       = "PQCT-RING-V2" + ring_parameters(n,q,k)
                        + concat(uint(c, w) for c in coeffs)
    vector_doc        = concat(element_doc for each element)          no count
    matrix_doc        = concat over rows, row-major, elements          no count
    hmckey_doc        = "PQCT-HMC-V2" + ring_parameters(n,q,k)
                        + uint(ring_rows,4) + uint(randomness_width,4)
                        + uint(message_width,4)
                        + concat(uint(c, w) for G_r then G_m, row/element/coeff)

WHAT IS MEASURED AND *NOT* CLAIMED
At k=1 an element document, a one-element vector document and a 1x1 matrix
document are the same bytes (pinned below). That is not repaired here and it is
not a break today: none of these three RING documents has a decoder
(`ring_commitment` exposes no decode/from_bytes, census 2026-11-28), so nothing
reads them back. `pqct.hmc.decode_header` was added 2026-11-28 and does NOT
change this: it accepts one magic, `PQCT-HMC-V2`, and never parses a ring,
vector or matrix document -- measured in
`TestMeasuredAmbiguity::test_the_one_decoder_refuses_the_ambiguous_documents`.
It IS a limit a second implementation must be told about, because
the document carries its parameters but no TYPE TAG and no element COUNT --
neither the params header nor the `_frame` length prefix distinguishes a vector
from a matrix of one element. Recorded as a residual rather than silently
accepted, and it is why `_derived_hmckey` writes the two matrices' coefficients
inline instead of reusing element documents: HMC's body has no inner headers.
"""

from __future__ import annotations

import unittest

from unittest import mock

from pqct import encoding
from pqct.hmc import HMCKey
from pqct.ring_commitment import Matrix, RingElement, ToyParameters, Vector


# ---------------------------------------------------------------- derivation --

def _uint(value: int, width: int) -> bytes:
    return value.to_bytes(width, "big")


def _bigint(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    return _uint(len(raw), 1) + raw


def _derived_ring_parameters(n: int, q: int, k: int) -> bytes:
    return _uint(n, 4) + _bigint(q) + _uint(k, 4)


def _coeff_width(q: int) -> int:
    return (q.bit_length() + 7) // 8


def _derived_element(coeffs, n, q, k) -> bytes:
    w = _coeff_width(q)
    return (b"PQCT-RING-V2" + _derived_ring_parameters(n, q, k)
            + b"".join(_uint(c, w) for c in coeffs))


def _derived_vector(rows_of_coeffs, n, q, k) -> bytes:
    return b"".join(_derived_element(c, n, q, k) for c in rows_of_coeffs)


def _derived_matrix(rows_of_coeffs, n, q, k) -> bytes:
    return b"".join(_derived_element(c, n, q, k)
                    for row in rows_of_coeffs for c in row)


def _derived_hmckey(coeff_pairs, n, q, k, ring_rows, randomness_width,
                    message_width) -> bytes:
    """HMC's body is raw coefficients at `w`, with NO inner element headers."""
    w = _coeff_width(q)
    header = (b"PQCT-HMC-V2" + _derived_ring_parameters(n, q, k)
              + _uint(ring_rows, 4) + _uint(randomness_width, 4)
              + _uint(message_width, 4))
    return header + b"".join(_uint(c, w) for c in coeff_pairs)


# The smallest ring the tree accepts that still exercises a sub-byte modulus:
# n=4, q=17 (5 bits -> 1-byte coefficients), k=1 and k=2.
P1 = ToyParameters(n=4, q=17, k=1)
P2 = ToyParameters(n=4, q=17, k=2)

A_COEFFS = (1, 2, 3, 4)
B_COEFFS = (5, 6, 7, 8)


def _element(coeffs, params):
    return RingElement(coeffs=coeffs, params=params)


# ------------------------------------------------------------------- vectors --

# Every literal below is what _derived_* produces; the tests assert the ENCODER
# agrees. Written out so the bytes are reviewable without running anything.
#
#   ring_parameters(4, 17, 1)
#     uint(4,4)=00000004  bigint(17)=01 11  uint(1,4)=00000001
#     -> 00000004011100000001                            (10 bytes)
#   "PQCT-RING-V2" -> 505143542d52494e472d5632            (12 bytes)
#   element: 12 + 10 + 4*1 = 26 bytes
VECTOR_RING_PARAMETERS = "00000004011100000001"

VECTOR_ELEMENT_A = ("505143542d52494e472d5632"      # PQCT-RING-V2
                    "00000004011100000001"          # params n=4 q=17 k=1
                    "01020304")                     # coeffs, 1 byte each

#   k=2 differs ONLY in the k field, which is the last 4 bytes of the params.
VECTOR_RING_PARAMETERS_K2 = "00000004011100000002"
VECTOR_ELEMENT_C_K2 = ("505143542d52494e472d5632"
                       "00000004011100000002"
                       "01020304")

# vector_doc of (c, d) = element(c) then element(d); 26 + 26 = 52 bytes
VECTOR_VECTOR_CD_K2 = ("505143542d52494e472d5632 00000004011100000002 01020304"
                      "505143542d52494e472d5632 00000004011100000002 05060708")

# matrix_doc 2x2 = rows (c,d) then (d,c); 4 * 26 = 104 bytes
VECTOR_MATRIX_2X2_K2 = (
    "505143542d52494e472d5632 00000004011100000002 01020304"
    "505143542d52494e472d5632 00000004011100000002 05060708"
    "505143542d52494e472d5632 00000004011100000002 05060708"
    "505143542d52494e472d5632 00000004011100000002 01020304"
)

#   hmckey_doc: "PQCT-HMC-V2" 505143542d484d432d5632          (11 bytes)
#     + params(4,17,2)                                        (10 bytes)
#     + ring_rows=1, randomness_width=1, message_width=1       (12 bytes)
#     + G_r coeffs 01020304, G_m coeffs 05060708               (8 bytes)
#     -> 41 bytes
VECTOR_HMCKEY = ("505143542d484d432d5632"      # PQCT-HMC-V2
                 "00000004011100000002"          # params n=4 q=17 k=2
                 "00000001" "00000001" "00000001"  # rows / rand / msg widths
                 "01020304"                     # G_r, coefficients only
                 "05060708")                    # G_m


def _hex(text: str) -> bytes:
    return bytes.fromhex("".join(text.split()))


# -------------------------------------------------------------------- guards --

class TestV2DocumentVectors(unittest.TestCase):
    """The encoder must reproduce bytes derived without it."""

    def test_ring_parameters_vector(self):
        self.assertEqual(encoding.ring_parameters(4, 17, 1).hex(),
                         VECTOR_RING_PARAMETERS)
        self.assertEqual(encoding.ring_parameters(4, 17, 2).hex(),
                         VECTOR_RING_PARAMETERS_K2)

    def test_element_document_k1(self):
        encoded = _element(A_COEFFS, P1).encode()
        self.assertEqual(encoded, _derived_element(A_COEFFS, 4, 17, 1))
        self.assertEqual(encoded.hex(), VECTOR_ELEMENT_A)
        self.assertEqual(len(encoded), 12 + 10 + 4)

    def test_element_document_k2(self):
        encoded = _element(A_COEFFS, P2).encode()
        self.assertEqual(encoded.hex(), VECTOR_ELEMENT_C_K2)

    def test_vector_document_k2(self):
        encoded = Vector((_element(A_COEFFS, P2), _element(B_COEFFS, P2)),
                         P2).encode()
        self.assertEqual(encoded, _derived_vector((A_COEFFS, B_COEFFS), 4, 17, 2))
        self.assertEqual(encoded.hex(), _hex(VECTOR_VECTOR_CD_K2).hex())
        self.assertEqual(len(encoded), 52)

    def test_matrix_document_2x2_k2(self):
        matrix = Matrix(((_element(A_COEFFS, P2), _element(B_COEFFS, P2)),
                         (_element(B_COEFFS, P2), _element(A_COEFFS, P2))), P2)
        encoded = matrix.encode()
        self.assertEqual(encoded,
                         _derived_matrix(((A_COEFFS, B_COEFFS),
                                          (B_COEFFS, A_COEFFS)), 4, 17, 2))
        self.assertEqual(encoded.hex(), _hex(VECTOR_MATRIX_2X2_K2).hex())
        self.assertEqual(len(encoded), 104)

    def test_hmckey_document(self):
        key = HMCKey(G_r=((_element(A_COEFFS, P2),),),
                     G_m=((_element(B_COEFFS, P2),),), params=P2)
        encoded = key.encode()
        self.assertEqual(encoded,
                         _derived_hmckey(A_COEFFS + B_COEFFS, 4, 17, 2,
                                         1, 1, 1))
        self.assertEqual(encoded.hex(), VECTOR_HMCKEY)
        self.assertEqual(len(encoded), 41)

    def test_the_hmc_body_carries_no_inner_element_documents(self):
        """A limit a second implementation must be told, not inferred.

        Every other document here embeds `PQCT-RING-V2` once per element; HMC's
        body is coefficients only, with the parameters stated once in its own
        header. A reader that assumed inner headers would mis-parse it, and a
        writer that added them would change every HMC transcript.
        """
        encoded = HMCKey(G_r=((_element(A_COEFFS, P2),),),
                         G_m=((_element(B_COEFFS, P2),),), params=P2).encode()
        self.assertEqual(encoded.count(b"PQCT-RING-V2"), 0)
        self.assertEqual(encoded.count(b"PQCT-HMC-V2"), 1)
        self.assertTrue(encoded.endswith(bytes(A_COEFFS + B_COEFFS)))


class TestMeasuredAmbiguity(unittest.TestCase):
    """The document carries parameters but no type tag and no element count."""

    def test_at_k1_three_distinct_values_share_one_document(self):
        element = _element(A_COEFFS, P1).encode()
        vector = Vector((_element(A_COEFFS, P1),), P1).encode()
        matrix = Matrix(((_element(A_COEFFS, P1),),), P1).encode()
        self.assertEqual(element, vector)
        self.assertEqual(element, matrix)
        # Stated as a fact with its scope: no RING decoder exists, so nothing
        # reads these bytes back today. Verified in the next two tests rather
        # than assumed -- one censuses the decoders, the other proves the HMC
        # decoder refuses these documents.
        self.assertEqual(len(element), 26)

    def test_no_decoder_exists_for_these_documents(self):
        """UPDATED 2026-11-28: `hmc` now has ONE decoder, and it does not touch
        this ambiguity.

        This test used to assert both modules expose no decode/from_bytes name.
        `pqct.hmc.decode_header` was added (it reads the HMC KEY document back so
        the `params.k`-beside-`ring_rows` contradiction is observable instead of
        being a choice each reader makes silently). Its own docstring said to
        update this test with the ambiguity rule when that happened, so here is
        the rule, stated and then executed:

        THE AMBIGUITY IS UNCHANGED. The k=1 collision above is between
        `RingElement`, `Vector` and `Matrix` documents, all prefixed
        `PQCT-RING-V2`. `decode_header` accepts exactly one magic,
        `PQCT-HMC-V2`, and reads the header + body LENGTH only -- it never parses
        a ring, vector or matrix document. So nothing in the tree can read those
        three back, and a second implementation still cannot tell them apart from
        the bytes alone.

        The name list is an explicit ALLOW-LIST, not a blanket exemption: a
        SECOND decoder arriving in either module still fails this test.
        """
        import pqct.hmc as hmc
        import pqct.ring_commitment as ring_commitment

        allowed = {"decode_header"}
        names = {n for n in dir(hmc)
                 if "decode" in n.lower() or "from_bytes" in n.lower()}
        self.assertEqual(names - allowed, set(),
                         "pqct.hmc grew an unlisted decoder: %r"
                         % sorted(names - allowed))

        names = [n for n in dir(ring_commitment)
                 if "decode" in n.lower() or "from_bytes" in n.lower()]
        self.assertEqual(names, [], "pqct.ring_commitment grew a decoder: %r"
                         % names)

    def test_the_one_decoder_refuses_the_ambiguous_documents(self):
        """The ambiguity rule above, executed rather than asserted in prose.

        If `decode_header` ever accepted a `PQCT-RING-V2` document, the k=1
        collision would become a real parsing hazard instead of a documented
        limit -- and this test is what would notice.
        """
        from pqct.hmc import HMCError, decode_header
        from pqct.ring_commitment import Matrix, RingElement

        element = _element(A_COEFFS, P1)
        for label, doc in (
            ("element", element.encode()),
            ("matrix", Matrix(((element,),), P1).encode()),
        ):
            with self.assertRaises(HMCError, msg=label):
                decode_header(doc)



# ------------------------------------------------------------------ controls --

class TestControls(unittest.TestCase):
    """Anti-vacuity: the literals must be able to disagree with a wrong encoder.

    A golden vector that matches because both sides call the same helper proves
    nothing, so these drive deliberately WRONG encoders and require the literal
    to reject each one.
    """

    def test_a_changed_prefix_does_not_reproduce_the_vector(self):
        wrong = (b"PQCT-RING-V3" + _derived_ring_parameters(4, 17, 1)
                 + bytes(A_COEFFS))
        self.assertNotEqual(wrong.hex(), VECTOR_ELEMENT_A)

    def test_a_wrong_coefficient_width_does_not_reproduce_the_vector(self):
        # q=17 needs one byte; two bytes per coefficient is the natural mistake
        # (it is what q >= 256 rings use) and must not match.
        wrong = (b"PQCT-RING-V2" + _derived_ring_parameters(4, 17, 1)
                 + b"".join(_uint(c, 2) for c in A_COEFFS))
        self.assertNotEqual(wrong.hex(), VECTOR_ELEMENT_A)
        self.assertEqual(len(wrong), 12 + 10 + 8)

    def test_a_k_field_change_is_visible_in_the_bytes(self):
        """k rides in the header, so two rings must not share a document.

        The k field is the LAST FOUR BYTES OF THE PARAMS BLOCK, not of the
        document -- the coefficients follow it. Located from the stated format
        rather than by eyeballing an offset: prefix(12) + uint(n,4) + bigint(q),
        and bigint(q) is one length byte plus its minimal width.
        """
        self.assertNotEqual(VECTOR_ELEMENT_A, VECTOR_ELEMENT_C_K2)
        # prefix(12) + uint(n,4) + bigint(q) where bigint = 1 length byte + the
        # MINIMAL width of q in bytes -- (bit_length+7)//8, not bit_length//8.
        k_offset = 12 + 4 + 1 + ((17).bit_length() + 7) // 8
        a, c = _hex(VECTOR_ELEMENT_A), _hex(VECTOR_ELEMENT_C_K2)
        self.assertEqual(len(a), len(c))
        self.assertEqual(a[:k_offset], c[:k_offset],
                         "everything before the k field must be identical")
        self.assertEqual(a[k_offset:k_offset + 4], bytes((0, 0, 0, 1)))
        self.assertEqual(c[k_offset:k_offset + 4], bytes((0, 0, 0, 2)))
        self.assertEqual(a[k_offset + 4:], c[k_offset + 4:],
                         "the coefficients must be identical")
        # exactly those four bytes differ, and nothing else does
        differing = [i for i in range(len(a)) if a[i] != c[i]]
        self.assertEqual(differing, [k_offset + 3])

    def test_a_nonminimal_bigint_does_not_reproduce_the_header(self):
        # bigint is minimal by rule; a leading zero byte is the malleable form.
        wrong = _uint(4, 4) + b"\x02\x00\x11" + _uint(1, 4)
        self.assertNotEqual(wrong.hex(), VECTOR_RING_PARAMETERS)

    def test_coefficients_at_or_above_q_are_refused_not_wrapped(self):
        """The canonicality rule these vectors depend on, in both directions."""
        _element((16, 0, 0, 0), P1).encode()          # q-1 is the largest legal
        with self.assertRaises(Exception) as caught:
            _element((17, 0, 0, 0), P1).encode()      # q is not a coefficient
        # The refusal must be a canonicality refusal, not any error at all.
        self.assertIn("canonical", str(caught.exception).lower())


if __name__ == "__main__":
    unittest.main()


# A ring wide enough that BOTH writer mistakes are observable: q=257 is 9 bits,
# so the coefficient width is 2 bytes (ceil) and a floor division would emit 1.
# At the narrower q=17 every coefficient fits in one byte, which makes
# byte-order and width mutants IDENTICAL to the real encoder -- a mutation that
# changes nothing proves nothing, and the first draft of this battery passed
# two vacuous arms for exactly that reason.
P_WIDE = ToyParameters(n=4, q=257, k=1)
WIDE_COEFFS = (1, 2, 3, 4)

#   ring_parameters(4, 257, 1)
#     uint(4,4)=00000004  bigint(257)=02 0101  uint(1,4)=00000001
#     -> 0000000402010100000001                        (11 bytes)
#   element: 12 + 11 + 4*2 = 31 bytes
VECTOR_RING_PARAMETERS_WIDE = "0000000402010100000001"
VECTOR_ELEMENT_WIDE = ("505143542d52494e472d5632"      # PQCT-RING-V2
                       "0000000402010100000001"        # params n=4 q=257 k=1
                       "0001000200030004")             # coeffs, 2 bytes each


class TestWideRingVector(unittest.TestCase):
    """The same format at a modulus that needs two bytes per coefficient."""

    def test_ring_parameters_wide(self):
        self.assertEqual(encoding.ring_parameters(4, 257, 1).hex(),
                         VECTOR_RING_PARAMETERS_WIDE)
        self.assertEqual(len(_hex(VECTOR_RING_PARAMETERS_WIDE)), 11)

    def test_element_document_wide(self):
        encoded = RingElement(coeffs=WIDE_COEFFS, params=P_WIDE).encode()
        self.assertEqual(encoded.hex(), VECTOR_ELEMENT_WIDE)
        self.assertEqual(encoded, _derived_element(WIDE_COEFFS, 4, 257, 1))
        self.assertEqual(len(encoded), 12 + 11 + 4 * 2)

    def test_the_width_rule_is_ceil_not_floor(self):
        """9 bits -> 2 bytes. A floor division would emit 1 and shrink the doc."""
        self.assertEqual(_coeff_width(257), 2)
        self.assertEqual(_coeff_width(17), 1)
        self.assertEqual(_coeff_width(256), 2)      # 8 bits + 1 = 9 -> 2
        self.assertEqual(_coeff_width(255), 1)      # 8 bits exactly -> 1


class TestMutationBattery(unittest.TestCase):
    """In-process battery: a mutated encoder must not reproduce the literals.

    These vectors are new pins on EXISTING code, so there is no pre-change tree
    for them to fail on. The honest control runs the other way: replace the
    encoder's behaviour with a plausible mistake and require the literal to
    reject it. A golden vector that cannot tell a mutated encoder from the real
    one pins nothing at all.

    A battery rather than a source edit on disk: rewriting the module and
    restoring it in a `finally` leaves the tree corrupt if the restore is
    skipped, and the same evidence is available by patching the method in
    process. The mutants are applied to the METHOD, so the literal alone decides.
    """

    def _mutant_encode(self, width_fn, endian, prefix, drop_params):
        def encode(self) -> bytes:
            width = width_fn(self.params.q)
            if drop_params:
                header = prefix
            else:
                header = prefix + encoding.ring_parameters(
                    self.params.n, self.params.q, self.params.k)
            return header + b"".join(
                c.to_bytes(width, endian) for c in self.coeffs)
        return encode

    def _real(self):
        return (lambda q: (q.bit_length() + 7) // 8, "big",
                b"PQCT-RING-V2", False)

    def _wide_bytes(self):
        return RingElement(coeffs=WIDE_COEFFS, params=P_WIDE).encode()

    def test_unmutated_encoder_matches_both_literals(self):
        """Control: the battery's identity arm must PASS, or it proves nothing."""
        self.assertEqual(self._wide_bytes().hex(), VECTOR_ELEMENT_WIDE)
        self.assertEqual(self._wide_bytes(),
                         _derived_element(WIDE_COEFFS, 4, 257, 1))
        self.assertEqual(_element(A_COEFFS, P1).encode().hex(), VECTOR_ELEMENT_A)

    def test_a_changed_prefix_is_caught(self):
        width_fn, endian, prefix, drop = self._real()
        with mock.patch.object(RingElement, "encode",
                               self._mutant_encode(width_fn, endian,
                                                   b"PQCT-RING-V3", drop)):
            self.assertNotEqual(self._wide_bytes().hex(), VECTOR_ELEMENT_WIDE)

    def test_a_floor_divided_coefficient_width_is_caught(self):
        """The natural mistake: floor instead of ceil on a 9-bit modulus."""
        _, endian, prefix, drop = self._real()
        with mock.patch.object(
                RingElement, "encode",
                self._mutant_encode(lambda q: max(1, q.bit_length() // 8),
                                    endian, prefix, drop)):
            mutant = self._wide_bytes()
            self.assertNotEqual(mutant.hex(), VECTOR_ELEMENT_WIDE)
            self.assertNotEqual(mutant, _derived_element(WIDE_COEFFS, 4, 257, 1))
            self.assertEqual(len(mutant), 12 + 11 + 4)   # the telling symptom

    def test_little_endian_coefficients_are_caught(self):
        width_fn, _, prefix, drop = self._real()
        with mock.patch.object(RingElement, "encode",
                               self._mutant_encode(width_fn, "little",
                                                   prefix, drop)):
            self.assertNotEqual(self._wide_bytes().hex(), VECTOR_ELEMENT_WIDE)

    def test_dropping_the_params_header_is_caught(self):
        width_fn, endian, prefix, _ = self._real()
        with mock.patch.object(RingElement, "encode",
                               self._mutant_encode(width_fn, endian,
                                                   prefix, True)):
            self.assertNotEqual(self._wide_bytes().hex(), VECTOR_ELEMENT_WIDE)

    def test_an_identity_mutant_would_be_vacuous(self):
        """Why the battery runs on the wide ring, stated as a measurement.

        At q=17 both writer mistakes produce the real bytes, so a battery on
        that ring would "catch" nothing while looking green. Pinned so a later
        reader cannot move the battery back to the narrow ring and lose the
        controls in silence.
        """
        width_fn, endian, prefix, drop = self._real()
        narrow = RingElement(coeffs=A_COEFFS, params=P1)
        for args in ((lambda q: max(1, q.bit_length() // 8), endian, prefix, drop),
                     (width_fn, "little", prefix, drop)):
            with mock.patch.object(RingElement, "encode",
                                   self._mutant_encode(*args)):
                self.assertEqual(narrow.encode().hex(), VECTOR_ELEMENT_A,
                                 "expected an identity mutant at q=17")

    def test_every_mutant_is_distinguishable(self):
        """Summary arm: no two mutants, and no mutant and the real bytes, agree."""
        width_fn, endian, prefix, drop = self._real()
        seen = {_derived_element(WIDE_COEFFS, 4, 257, 1)}
        for args in (
                (width_fn, endian, b"PQCT-RING-V3", drop),
                (lambda q: max(1, q.bit_length() // 8), endian, prefix, drop),
                (width_fn, "little", prefix, drop),
                (width_fn, endian, prefix, True),
        ):
            with mock.patch.object(RingElement, "encode",
                                   self._mutant_encode(*args)):
                produced = self._wide_bytes()
            self.assertNotIn(produced, seen,
                             "a mutant reproduced an already-counted encoding")
            seen.add(produced)
        self.assertEqual(len(seen), 5)   # the real derivation + 4 mutants


if __name__ == "__main__":
    unittest.main()
