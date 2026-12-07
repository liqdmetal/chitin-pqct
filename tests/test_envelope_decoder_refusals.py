"""Two envelope refusals crafted bytes reach, which no test executes.

Method: the ``sys.settrace`` census over all 94 test modules, re-run today --
and this run's census is much wider than the one the decoder file was built
from, because it walks every module in ``pqct/`` rather than one file:

    raise sites   : 717
    executed      : 200
    never executed: 517

Per file that matters here: ``public_transaction.py`` 19 of 29 never,
``tx_envelope.py`` 3 of 5 never, ``wire_codec.py`` 5 of 14 never.

``TransactionEnvelope.decode`` is the one place in the decoder where a
refusal happens *inside* a field rather than at a length or count check, and
two of its refusals were never executed by any test:

* over-long ``chain_id`` -- the wire carries a 2-byte length, so 65 bytes fits
  in the field and only ``__post_init__`` forbids it. ``chain_id`` is bound
  into the Fiat-Shamir statement, and the docstring on the empty case says why
  an empty one is refused: no domain separation.
* empty ``chain_id`` -- a zero length prefix is the same reachable shape.

Both are reachable from a payload a peer can send, and neither had a test, so
nothing in the suite showed that these bytes are refused at all rather than
accepted with an empty or oversized domain separator.

WHAT THIS FILE DOES NOT CLAIM
-----------------------------
The two refusals escape as ``EnvelopeError``, while every neighbouring
refusal in ``decode_transaction`` raises ``CodecError``. That asymmetry is
RECORDED, not repaired: ``EnvelopeError`` subclasses ``ValueError``, the only
production caller (``experimental_node.submit``) catches ``ValueError``, and
``decode_transaction`` documents no exception contract anywhere -- so nothing
escapes uncaught and calling it a defect would be inventing one. It is pinned
below as a control so the observation stays true, and so a future caller that
catches only ``CodecError`` is caught by a red test rather than by a crash.
"""
import unittest

from tests.test_experimental_node import NodeTestBase
from pqct.public_transaction import MAGIC, decode_transaction
from pqct.tx_envelope import EnvelopeError
from pqct.wire_codec import CodecError


def _envelope_bytes(chain_id, root=b"\x22" * 32, nonce=1, expiry=1000):
    """A complete, well-formed envelope except for the chain_id it is given.

    The whole envelope has to be present: an earlier attempt sent only the
    chain_id and nothing after it, so "truncated encoding" fired before
    ``__post_init__`` could run -- and the legal-length control truncated for
    the same reason, which is what exposed the instrument error.
    """
    return (len(chain_id).to_bytes(2, "big") + chain_id
            + root + nonce.to_bytes(8, "big") + expiry.to_bytes(8, "big"))


class EnvelopeDecoderRefusals(NodeTestBase):
    def _payload(self, chain_id):
        return MAGIC + self.config.profile_id + _envelope_bytes(chain_id)

    # ------------------------------------------------------------- guards ---

    def test_an_overlong_chain_id_is_refused_by_the_decoder(self):
        """65 bytes fits the 2-byte wire length and breaks the 64-byte bound."""
        payload = self._payload(b"C" * 65)
        with self.assertRaises(EnvelopeError) as caught:
            decode_transaction(payload, self.config)
        self.assertIn("chain_id too long", str(caught.exception))

    def test_an_empty_chain_id_is_refused_by_the_decoder(self):
        """A zero length prefix is the same reachable shape, and it is worse:
        no chain_id means no domain separation in the statement."""
        payload = self._payload(b"")
        with self.assertRaises(EnvelopeError) as caught:
            decode_transaction(payload, self.config)
        self.assertIn("must not be empty", str(caught.exception))

    # ----------------------------------------------------------- controls ---

    def test_control_the_maximum_legal_chain_id_is_not_refused_for_length(self):
        """Passes on both trees. 64 bytes is legal, so the length refusal must
        not fire on it -- otherwise the guards above would only be proving the
        decoder refuses everything."""
        payload = self._payload(b"C" * 64)
        try:
            decode_transaction(payload, self.config)
            self.fail("a truncated transaction after a legal envelope was "
                      "accepted, which cannot be right")
        except (CodecError, EnvelopeError) as caught:
            self.assertNotIn("chain_id", str(caught), (
                "the chain_id length refusal fired on a LEGAL 64-byte "
                "chain_id, so the guards above bound nothing: %r"
                % (str(caught),)))

    def test_control_the_guards_mutate_only_the_chain_id_length(self):
        """Passes on both trees. The guards claim a length is what decides
        them, so the 64- and 65-byte payloads must differ by exactly the
        length prefix and one byte."""
        legal = self._payload(b"C" * 64)
        hostile = self._payload(b"C" * 65)
        self.assertEqual(len(hostile) - len(legal), 1)
        offset = len(MAGIC) + 32
        self.assertEqual(legal[offset:offset + 2], (64).to_bytes(2, "big"))
        self.assertEqual(hostile[offset:offset + 2], (65).to_bytes(2, "big"))
        # Everything AFTER the chain_id is identical in both payloads, so the
        # chain_id length is the only thing that can be deciding the outcome.
        start = offset + 2
        self.assertEqual(legal[start + 64:], hostile[start + 65:], (
            "the two payloads differ after the chain_id, so a length refusal "
            "would not be what separates them"))

    def test_control_the_refusal_type_is_still_caught_by_the_only_caller(self):
        """Passes on both trees, and is the reason the asymmetry is not a bug.

        ``experimental_node.submit`` catches ``ValueError``; ``EnvelopeError``
        subclasses it, so these bytes produce a clean rejection. This control
        goes red if the envelope error is ever moved off ``ValueError``, which
        IS the change that would make it a defect.
        """
        self.assertTrue(issubclass(EnvelopeError, ValueError))
        payload = self._payload(b"C" * 65)
        ok, reason = self.node.submit(payload)
        self.assertFalse(ok)
        self.assertIn("chain_id too long", reason)


if __name__ == "__main__":
    unittest.main()
