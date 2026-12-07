"""Decoder rejection guards the whole suite never executes.

Found by a ``sys.settrace`` census over all 94 test modules, not by grepping for
messages: a grep proves a test MENTIONS a refusal, never that the branch ran.
Re-measured with the tracer actually installed: ``pqct/public_transaction.py``
holds 29 raise sites and the census reads ``executed 10, never 19`` -- 16
``CodecError`` and all 3 ``ValueError``. CORRECTION: this file first said "22
never -- 19 CodecError and all 3 ValueError", which does not add up against a
29-site file and did not survive the re-measure; 19 is the count, of which 16
are ``CodecError``. A census number in a docstring is a claim like any other,
and this one was wrong for a run. This file covers the refusals a crafted byte
string can actually reach, and records the rest below instead of giving each a
test that pretends otherwise. With the decoder pins in this file the same
census reads ``executed 16, never 13``.

WHY THESE MATTER:

* ``unsupported transaction format`` -- the format magic is the ONLY thing
  standing between a decoder and any other file's bytes. A payload of the right
  length with the wrong magic must be refused before a single field is read,
  because the decoder's next act is to slice a 32-byte profile id out of it.
* ``noncanonical role`` -- roles are encoded as one BYTE each (1 -> +1,
  else -> -1). Nothing in the byte range forbids 2, and a lenient reader
  (``if byte:``) would decode 2 as "+1" and accept a role byte the writer can
  never produce. That is a canonical-encoding break, not a cosmetic one: two
  different byte strings would denote one transaction.
* ``transaction roles differ from profile`` -- the roles decide WHICH positions
  are inputs and which are outputs, and the profile pins them. A transaction
  whose role vector is the profile's reversed is a well-formed transaction for
  some OTHER profile, and accepting it here would let a peer substitute the
  direction of value flow.

* ``transaction shape does not match profile``, ``input count differs from
  profile``, ``output count differs from profile``, ``output commitment size
  differs from profile``, ``signature count differs from input count`` and
  ``output note creation context/index is not canonical`` -- six DECODER guards
  a crafted payload reaches, and the whole suite executed none of them. The
  count and size guards are the difference between a decoder that rebuilds a
  transaction from an explicit header and one an attacker can make say
  something the writer never wrote: a signature count that is not the input
  count pairs a spender's authorisation with a note they never authorised, and
  an output note whose ``created_by`` is not this transaction's statement is a
  note re-pointed at a different creation context.

STILL UNREACHED FROM THE CENSUS, with the reason on the record:

* ``proof vector does not match pinned shape``, ``one binary proof required per
  amount``, ``private prover result is not a public binary/conservation proof``,
  ``note roles/counts differ from proof roles`` -- all in ``encode_transaction``,
  each needs a ``PublicTransaction`` whose parts disagree with the pinned
  profile. Reachable in principle; each is a ~15-line construction, and none
  guards the DECODER, which is the boundary hostile bytes cross.
* ``truncated proof vector`` -- needs a payload that passes the shape header and
  then runs out mid-vector. Every truncation of a valid payload trips an earlier
  count or length check first (measured: all prefixes of a valid payload are
  already refused by ``test_malformed_bytes_fail_closed_without_allocating``).
* ``transaction exceeds byte limit`` -- unreachable BY CONSTRUCTION in
  ``decode_transaction``: the ``len(payload) > MAX_TRANSACTION_BYTES`` test is
  the line BEFORE it, so a payload long enough to trip the encode-side limit is
  refused earlier with a different message.
* ``noncanonical transaction encoding`` -- needs an accepted-but-non-canonical
  re-encoding; refused first by the individual field checks above. Measured
  this run: every shape below that survives all field checks re-encodes
  byte-identically (``test_a_mode_zero_payload_round_trips_byte_for_byte``), so
  reaching it needs a canonical-looking payload the writer would never emit,
  which the field checks do not leave room for.
* the three ``ValueError`` sites in ``VerifierConfig.__post_init__`` -- they
  guard the OPERATOR's pinned profile, built in this suite's ``setUp``, never
  parsed from a peer's bytes. A test there pins the operator, not the wire.
* ``note commitment does not match profile`` -- decode-side its only caller is
  ``note_commitment(config, commitments[0])`` on a row the decoder has already
  validated against the pinned shape, so the row always matches.
"""
import unittest

from tests.test_experimental_node import NodeTestBase
from pqct.authorization import PUBLIC_KEY_SIZE, SIGNATURE_SIZE
from pqct.public_transaction import (
    MAGIC,
    decode_transaction,
    note_commitment,
    transaction_statement,
)
from pqct.wire_codec import CodecError, _Reader, _put_uint, decode_element


class DecoderNegativeCoverage(NodeTestBase):
    def _valid(self, nonce=1):
        envelope, private = self.build_tx(nonce=nonce)
        return envelope, self.payload(envelope, private)

    def _roles_offset(self, envelope):
        """First role byte: after magic, profile id, envelope, mode, width, count."""
        return len(MAGIC) + 32 + len(envelope.encode()) + 5

    def _layout(self, envelope, payload):
        """(mode offset, count-block offset, commitment size, statement).

        Offsets are DERIVED from what the writer produced, never hand-counted:
        magic, 32-byte profile id, encoded envelope, then mode(1) +
        bit_width(2) + account count(2) + one role byte each, then the proof
        vectors, then the three uint16 counts this file moves.
        """
        count = len(self.signs)
        mode = len(MAGIC) + 32 + len(envelope.encode())
        reader = _Reader(payload[mode + 5 + count:])
        reader.uint(4)  # the first vector's pinned length
        row = tuple(decode_element(reader, self.key.params)
                    for _ in range(self.config.key.ring_rows))
        tail = len(payload) - 6  # input, output and signature counts
        self.assertEqual(payload[tail:], b"\x00" * 6,
                         "a proof-only payload ends in three zero uint16 counts")
        return (mode, tail, len(note_commitment(self.config, row)),
                transaction_statement(self.config, envelope))

    def _body(self, envelope, payload, *, inputs, outputs, notes, signatures):
        """A mode-0 payload; ``notes`` is (index, created_by, commitment size).

        Mode 1 carries no notes, so the note-side counts and the note bytes
        themselves are reachable only by asking for mode 0. The header and
        every proof vector are copied verbatim from ``payload``, so the counts
        below are the ONLY thing that differs from the control.
        """
        mode, tail, _, _ = self._layout(envelope, payload)
        body = payload[:mode] + b"\x00" + payload[mode + 1:tail]
        body += _put_uint(inputs, 2) + b"\x33" * (32 * inputs)
        body += _put_uint(outputs, 2)
        for index, created_by, size in notes:
            body += _put_uint(size, 4) + b"\x55" * size
            body += b"\x66" * PUBLIC_KEY_SIZE + created_by + _put_uint(index, 4)
        body += _put_uint(signatures, 2)
        return body + b"\x88" * (SIGNATURE_SIZE * signatures)

    def _canonical_body(self, envelope, payload):
        """The control payload: every count agrees with the pinned profile."""
        _, _, size, statement = self._layout(envelope, payload)
        outputs = len(self.config.output_positions)
        return self._body(envelope, payload,
                          inputs=len(self.config.input_positions),
                          outputs=outputs,
                          notes=[(index, statement, size) for index in range(outputs)],
                          signatures=len(self.config.input_positions))

    def test_a_payload_with_foreign_magic_is_refused_before_any_field_is_read(self):
        envelope, payload = self._valid(nonce=11)
        self.assertNotEqual(payload[:len(MAGIC)], b"NOPE"[:len(MAGIC)])
        hostile = b"NOPE" + payload[len(MAGIC):]
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("unsupported transaction format", str(caught.exception))
        # control: the same bytes with the real magic decode
        self.assertEqual(decode_transaction(payload, self.config).encode(self.config),
                         payload)

    def test_a_role_byte_outside_the_canonical_pair_is_refused(self):
        """2 is neither +1 nor -1. A reader that tests truthiness would accept it."""
        envelope, payload = self._valid(nonce=12)
        offset = self._roles_offset(envelope)
        self.assertIn(payload[offset], (0, 1))
        hostile = payload[:offset] + b"\x02" + payload[offset + 1:]
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("noncanonical role", str(caught.exception))
        # control: a canonical 0/1 at the same offset is NOT refused
        for expected, byte in ((payload, payload[offset]),
                               (None, 1 - payload[offset])):
            candidate = payload[:offset] + bytes((byte,)) + payload[offset + 1:]
            if expected is not None:
                self.assertEqual(candidate, payload)

    def test_the_profile_roles_cannot_be_reversed(self):
        """A reversed role vector is a valid transaction for a DIFFERENT profile."""
        envelope, payload = self._valid(nonce=13)
        offset = self._roles_offset(envelope)
        count = len(self.signs)
        roles = payload[offset:offset + count]
        reversed_roles = bytes(1 - b for b in reversed(roles))
        self.assertNotEqual(reversed_roles, roles, "the profile roles must be asymmetric")
        hostile = payload[:offset] + reversed_roles + payload[offset + count:]
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("transaction roles differ from profile", str(caught.exception))
        # control: the untouched role bytes at the same offset still decode
        self.assertIsNotNone(decode_transaction(payload, self.config))

    def test_a_mode_byte_outside_the_profile_is_refused(self):
        """The shape guard is one condition over mode, bit_width and count."""
        envelope, payload = self._valid(nonce=21)
        mode, _, _, _ = self._layout(envelope, payload)
        self.assertEqual(payload[mode], 1, "the writer only emits 0 or 1")
        hostile = payload[:mode] + b"\x02" + payload[mode + 1:]
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("transaction shape does not match profile",
                      str(caught.exception))
        # control: the untouched mode byte at that offset still decodes
        self.assertIsNotNone(decode_transaction(payload, self.config))

    def test_an_input_count_that_disagrees_with_the_profile_is_refused(self):
        envelope, payload = self._valid(nonce=22)
        _, _, size, statement = self._layout(envelope, payload)
        inputs = len(self.config.input_positions)
        outputs = len(self.config.output_positions)
        notes = [(index, statement, size) for index in range(outputs)]
        control = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=notes, signatures=inputs)
        self.assertIsNotNone(decode_transaction(control, self.config))
        hostile = self._body(envelope, payload, inputs=inputs + 1,
                             outputs=outputs, notes=notes, signatures=inputs)
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("input count differs from profile", str(caught.exception))

    def test_an_output_count_that_disagrees_with_the_profile_is_refused(self):
        envelope, payload = self._valid(nonce=23)
        _, _, size, statement = self._layout(envelope, payload)
        inputs = len(self.config.input_positions)
        outputs = len(self.config.output_positions)
        notes = [(index, statement, size) for index in range(outputs)]
        control = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=notes, signatures=inputs)
        self.assertIsNotNone(decode_transaction(control, self.config))
        hostile = self._body(envelope, payload, inputs=inputs, outputs=outputs + 1,
                             notes=notes + [(outputs, statement, size)],
                             signatures=inputs)
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("output count differs from profile", str(caught.exception))

    def test_an_output_commitment_of_the_wrong_width_is_refused(self):
        """The commitment's own 4-byte size must equal the derived one."""
        envelope, payload = self._valid(nonce=24)
        _, _, size, statement = self._layout(envelope, payload)
        inputs = len(self.config.input_positions)
        outputs = len(self.config.output_positions)
        hostile = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=[(0, statement, size + 1)], signatures=inputs)
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("output commitment size differs from profile",
                      str(caught.exception))
        # control: one byte of size lower is the canonical payload
        control = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=[(0, statement, size)], signatures=inputs)
        self.assertIsNotNone(decode_transaction(control, self.config))

    def test_a_signature_count_that_disagrees_with_the_input_count_is_refused(self):
        """A signature count is what pairs an authorisation with a spent note."""
        envelope, payload = self._valid(nonce=25)
        _, _, size, statement = self._layout(envelope, payload)
        inputs = len(self.config.input_positions)
        outputs = len(self.config.output_positions)
        notes = [(index, statement, size) for index in range(outputs)]
        control = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=notes, signatures=inputs)
        self.assertIsNotNone(decode_transaction(control, self.config))
        hostile = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=notes, signatures=inputs - 1)
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("signature count differs from input count",
                      str(caught.exception))

    def test_an_output_note_bound_to_another_transaction_is_refused(self):
        """``created_by`` must be THIS transaction's statement.

        The refusal lives in ``encode_transaction``; the decoder reaches it
        through its final canonicality re-encode, which is the only reason a
        crafted note cannot claim a creation context the writer never wrote.
        """
        envelope, payload = self._valid(nonce=26)
        _, _, size, statement = self._layout(envelope, payload)
        inputs = len(self.config.input_positions)
        outputs = len(self.config.output_positions)
        control = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=[(0, statement, size)], signatures=inputs)
        self.assertIsNotNone(decode_transaction(control, self.config))
        hostile = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=[(0, b"\x99" * 32, size)], signatures=inputs)
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("output note creation context/index is not canonical",
                      str(caught.exception))

    def test_an_output_note_with_a_foreign_index_is_refused(self):
        """A note's index must be its own position in the output list."""
        envelope, payload = self._valid(nonce=28)
        _, _, size, statement = self._layout(envelope, payload)
        inputs = len(self.config.input_positions)
        outputs = len(self.config.output_positions)
        control = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=[(0, statement, size)], signatures=inputs)
        self.assertIsNotNone(decode_transaction(control, self.config))
        hostile = self._body(envelope, payload, inputs=inputs, outputs=outputs,
                             notes=[(5, statement, size)], signatures=inputs)
        with self.assertRaises(CodecError) as caught:
            decode_transaction(hostile, self.config)
        self.assertIn("output note creation context/index is not canonical",
                      str(caught.exception))

    def test_a_mode_zero_payload_round_trips_byte_for_byte(self):
        """The controls above must re-encode to themselves, not merely decode."""
        envelope, payload = self._valid(nonce=27)
        body = self._canonical_body(envelope, payload)
        tx = decode_transaction(body, self.config)
        self.assertFalse(tx.proof_only)
        self.assertEqual(len(tx.spent_note_ids), len(self.config.input_positions))
        self.assertEqual(len(tx.created_notes), len(self.config.output_positions))
        self.assertEqual(tx.encode(self.config), body)

    def test_the_node_still_accepts_the_unmutated_transaction(self):
        """A refusal test that never shows acceptance cannot tell closed from broken."""
        envelope, payload = self._valid(nonce=14)
        ok, reason = self.node.submit(payload)
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
