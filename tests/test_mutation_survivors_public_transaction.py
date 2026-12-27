"""Pins for the public_transaction campaign survivors.

Survivors pinned here: note_id_length_not_checked, responses_g_count_not_checked,
profile_not_compared and trailing_bytes_accepted. The campaign's slice keeps only
this survivors file, so the arms live here rather than in the shared pin file.

Each arm feeds the real codec one bad input and asserts the refusal class and
message of the guard under audit. Where a later check would refuse the same
input, it does so with another message, so the message is the observable
difference. Each arm was shown to fail with the mutant served at import
(2026-12-26).
"""
from __future__ import annotations

from dataclasses import replace

from pqct.authorization import PUBLIC_KEY_SIZE, SIGNATURE_SIZE, Note
from pqct.public_transaction import (
    decode_transaction,
    encode_transaction,
    note_commitment,
    transaction_statement,
)
from pqct.wire_codec import CodecError
from tests.test_experimental_node import NodeTestBase


class PublicTransactionSurvivorPins(NodeTestBase):
    def setUp(self):
        super().setUp()
        envelope, private = self.build_tx(nonce=1)
        self.bytes = self.payload(envelope, private)
        self.tx = decode_transaction(self.bytes, self.config)

    def test_the_fixture_round_trips(self):
        self.assertEqual(encode_transaction(self.tx, self.config), self.bytes)

    def _transfer(self):
        # The fixture is proof-only and spends no notes; give it a full set.
        config, proof = self.config, self.tx.proof
        statement = transaction_statement(config, self.tx.envelope)
        spent = tuple(bytes([i + 1]) * 32 for i in range(len(config.input_positions)))
        return replace(
            self.tx, proof_only=False, spent_note_ids=spent,
            created_notes=tuple(
                Note(note_commitment(config, proof.bit_commitments[position]),
                     bytes(PUBLIC_KEY_SIZE), statement, index)
                for index, position in enumerate(config.output_positions)),
            signatures=(bytes(SIGNATURE_SIZE),) * len(spent))

    # note_id_length_not_checked
    def test_a_note_id_of_the_wrong_length_is_not_written(self):
        transfer = self._transfer()
        written = encode_transaction(transfer, self.config)
        self.assertEqual(decode_transaction(written, self.config), transfer)
        first, *rest = transfer.spent_note_ids
        for bad in (first[:-1], first + b"\0", bytearray(first)):
            with self.assertRaisesRegex(CodecError, "^input note ID must be 32 bytes$"):
                encode_transaction(
                    replace(transfer, spent_note_ids=(bad, *rest)), self.config)

    # responses_g_count_not_checked
    def test_a_response_row_count_other_than_one_is_refused(self):
        first, *rest = self.tx.proof.binary_proofs
        for rows in (first.responses_g * 2, ()):
            bad = replace(first, responses_g=rows)
            proof = replace(self.tx.proof, binary_proofs=(bad, *rest))
            with self.assertRaisesRegex(CodecError, "^one binary proof required per amount$"):
                encode_transaction(replace(self.tx, proof=proof), self.config)

    # profile_not_compared
    def test_a_foreign_profile_is_named_before_the_body_is_read(self):
        at = self.bytes.index(self.config.profile_id)
        foreign = self.bytes[:at] + bytes(32) + self.bytes[at + 32:]
        with self.assertRaisesRegex(CodecError, "^unknown verifier profile$"):
            decode_transaction(foreign, self.config)

    # trailing_bytes_accepted
    def test_trailing_bytes_are_named_as_trailing(self):
        for tail in (b"\0", b"\x01\x02\x03"):
            with self.assertRaisesRegex(CodecError, "^trailing data: %d unconsumed bytes$"
                                        % len(tail)):
                decode_transaction(self.bytes + tail, self.config)
