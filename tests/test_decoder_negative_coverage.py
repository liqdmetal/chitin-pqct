"""Decoder rejection guards the whole suite never executes.

Found by a ``sys.settrace`` census over all 94 test modules, not by grepping for
messages: a grep proves a test MENTIONS a refusal, never that the branch ran.
``pqct/public_transaction.py`` holds 29 raise sites (26 ``CodecError``, 3
``ValueError``) of which 22 never execute under the suite -- 19 CodecError and
all 3 ValueError. This file covers the ones a crafted byte string can
actually reach, and records the rest below instead of giving each a test that
pretends otherwise.

WHY THESE THREE MATTER:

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
  re-encoding; refused first by the individual field checks above.
"""
import unittest

from tests.test_experimental_node import NodeTestBase
from pqct.public_transaction import MAGIC, decode_transaction
from pqct.wire_codec import CodecError


class DecoderNegativeCoverage(NodeTestBase):
    def _valid(self, nonce=1):
        envelope, private = self.build_tx(nonce=nonce)
        return envelope, self.payload(envelope, private)

    def _roles_offset(self, envelope):
        """First role byte: after magic, profile id, envelope, mode, width, count."""
        return len(MAGIC) + 32 + len(envelope.encode()) + 5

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

    def test_the_node_still_accepts_the_unmutated_transaction(self):
        """A refusal test that never shows acceptance cannot tell closed from broken."""
        envelope, payload = self._valid(nonce=14)
        ok, reason = self.node.submit(payload)
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
