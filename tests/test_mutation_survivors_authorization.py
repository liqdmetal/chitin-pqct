"""Tests that close the survivors of `tools/mutate_authorization.py`.

The campaign's first measurement left 24 of 57 mutants alive. The tests that
name `pqct.authorization` checked that a valid spend passes and that the
obvious forgeries fail, but they never pinned the bytes that are hashed: the
domains, the length prefixes and the set labels could all be dropped. They
also never compared two keypairs that differ in one field, and never asked
the registry about a note that had already been spent.

The hashes are checked against a second implementation written here from the
module's docstrings, not against the module itself.
"""

import hashlib
import unittest

from pqct import authorization as A
from pqct.authorization import (
    PUBLIC_KEY_SIZE,
    SECRET_KEY_SIZE,
    AuthorizationError,
    Keypair,
    Note,
    NoteRegistry,
    address_for,
    authorization_message,
    generate_keypair,
    sign_authorization,
)

PUBLIC_A = bytes([1]) * PUBLIC_KEY_SIZE
PUBLIC_B = bytes([2]) * PUBLIC_KEY_SIZE
SECRET_A = bytes([3]) * SECRET_KEY_SIZE
SECRET_B = bytes([4]) * SECRET_KEY_SIZE


def reference_note_id(commitment, owner, created_by, index):
    data = b"CHITIN-NOTE-V1"
    for part in (commitment, owner, created_by):
        data += len(part).to_bytes(4, "big") + part
    data += index.to_bytes(4, "big")
    return hashlib.shake_256(data).digest(32)


def reference_message(statement, spent, created):
    data = b"CHITIN-AUTH-V1" + len(statement).to_bytes(4, "big") + statement
    for label, ids in ((b"spend", spent), (b"create", created)):
        data += label + len(ids).to_bytes(4, "big")
        for note_id in ids:
            data += len(note_id).to_bytes(2, "big") + note_id
    return hashlib.shake_256(data).digest(32)


def note(commitment=b"c", owner=PUBLIC_A, created_by=b"tx", index=0):
    return Note(commitment=commitment, owner=owner, created_by=created_by, index=index)


class KeypairComparison(unittest.TestCase):
    def test_a_different_public_key_is_a_different_keypair(self):
        self.assertNotEqual(Keypair(PUBLIC_A, SECRET_A), Keypair(PUBLIC_B, SECRET_A))

    def test_a_different_secret_is_a_different_keypair(self):
        self.assertNotEqual(Keypair(PUBLIC_A, SECRET_A), Keypair(PUBLIC_A, SECRET_B))

    def test_equal_fields_are_an_equal_keypair(self):
        self.assertEqual(Keypair(PUBLIC_A, SECRET_A), Keypair(PUBLIC_A, SECRET_A))

    def test_another_type_is_deferred_to_not_refused(self):
        class EqualToAnything:
            def __eq__(self, other):
                return True

        keypair = Keypair(PUBLIC_A, SECRET_A)
        self.assertIs(keypair.__eq__(object()), NotImplemented)
        self.assertTrue(keypair == EqualToAnything())

    def test_the_hash_does_not_read_the_secret(self):
        self.assertEqual(
            hash(Keypair(PUBLIC_A, SECRET_A)), hash(Keypair(PUBLIC_A, SECRET_B))
        )
        self.assertNotEqual(
            hash(Keypair(PUBLIC_A, SECRET_A)), hash(Keypair(PUBLIC_B, SECRET_A))
        )


class PinnedBytes(unittest.TestCase):
    def test_the_address_is_shake256_under_its_domain(self):
        expected = hashlib.shake_256(b"CHITIN-ADDR-V1" + PUBLIC_A).digest(20)
        self.assertEqual(address_for(PUBLIC_A), expected)

    def test_the_note_id_matches_a_second_implementation(self):
        for commitment, created_by, index in (
            (b"c", b"tx", 0),
            (b"commitment", b"", 7),
            (b"\x00", b"genesis", 2**32 - 1),
        ):
            self.assertEqual(
                note(commitment, PUBLIC_B, created_by, index).note_id,
                reference_note_id(commitment, PUBLIC_B, created_by, index),
            )

    def test_bytes_cannot_move_between_note_fields(self):
        """Without length prefixes these two notes hash the same bytes."""
        owner = bytes(range(256)) * 8
        owner = owner[:PUBLIC_KEY_SIZE]
        first = note(b"a", owner, b"zz")
        moved = note(b"a" + owner[:1], owner[1:] + b"z", b"z")
        self.assertNotEqual(first.note_id, moved.note_id)

    def test_the_signed_message_matches_a_second_implementation(self):
        one, two, three = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
        for statement, spent, created in (
            (b"statement", (one,), (two,)),
            (b"", (one, two), ()),
            (b"s", (), (one, two, three)),
            (b"statement", (two,), (one,)),
        ):
            self.assertEqual(
                authorization_message(
                    statement=statement, spent_note_ids=spent, created_note_ids=created
                ),
                reference_message(statement, spent, created),
            )

    def test_statement_bytes_cannot_be_regrouped_into_the_input_set(self):
        """Without the statement length these two messages hash the same bytes."""
        inner = b"A" + b"spend" + (0).to_bytes(4, "big")
        first = authorization_message(
            statement=b"", spent_note_ids=(inner,), created_note_ids=()
        )
        regrouped = authorization_message(
            statement=b"spend" + (1).to_bytes(4, "big") + len(inner).to_bytes(2, "big") + b"A",
            spent_note_ids=(),
            created_note_ids=(),
        )
        self.assertNotEqual(first, regrouped)


class Gates(unittest.TestCase):
    def test_a_malformed_secret_key_is_refused_before_the_signer(self):
        with self.assertRaisesRegex(AuthorizationError, "malformed secret key"):
            sign_authorization(b"short", b"message")

    def test_a_bool_is_not_a_note_index(self):
        with self.assertRaisesRegex(AuthorizationError, "uint32"):
            note(index=True)

    def test_two_to_the_32_is_not_a_note_index(self):
        with self.assertRaisesRegex(AuthorizationError, "uint32"):
            note(index=2**32)
        self.assertEqual(note(index=2**32 - 1).index, 2**32 - 1)


class RegistryHistory(unittest.TestCase):
    def test_a_spent_genesis_note_cannot_be_minted_again(self):
        registry, genesis = NoteRegistry(), note()
        note_id = registry.mint_genesis(genesis)
        registry.mark_spent(note_id)
        with self.assertRaisesRegex(AuthorizationError, "genesis note already exists"):
            registry.mint_genesis(genesis)
        self.assertEqual(registry.unspent, {})

    def test_an_unspent_note_cannot_be_created_twice(self):
        registry, fresh = NoteRegistry(), note()
        registry.create(fresh)
        with self.assertRaisesRegex(AuthorizationError, "already exists"):
            registry.create(fresh)

    def test_a_spent_note_cannot_be_created_again(self):
        registry, fresh = NoteRegistry(), note()
        note_id = registry.create(fresh)
        registry.mark_spent(note_id)
        with self.assertRaisesRegex(AuthorizationError, "already exists"):
            registry.create(fresh)
        self.assertEqual(registry.unspent, {})

    def test_spending_an_unknown_note_raises_and_records_nothing(self):
        registry = NoteRegistry()
        with self.assertRaisesRegex(AuthorizationError, "unknown or spent"):
            registry.mark_spent(b"\x09" * 32)
        self.assertEqual(registry.spent, set())

    def test_an_output_that_was_already_spent_is_refused(self):
        keypair = generate_keypair()
        registry = NoteRegistry()
        source = note(owner=keypair.public, created_by=b"genesis")
        source_id = registry.mint_genesis(source)
        old = note(owner=keypair.public, created_by=b"old")
        registry.mark_spent(registry.create(old))
        message = authorization_message(
            statement=b"s", spent_note_ids=(source_id,), created_note_ids=(old.note_id,)
        )
        ok, reason = registry.authorize_spend(
            statement=b"s",
            spent_note_ids=(source_id,),
            created_notes=(old,),
            signatures=(sign_authorization(keypair.secret, message),),
        )
        self.assertFalse(ok)
        self.assertRegex(reason, "^output note .* already exists$")

    def test_a_failing_apply_leaves_the_registry_untouched(self):
        registry = NoteRegistry()
        source = note(created_by=b"genesis")
        source_id = registry.mint_genesis(source)
        existing = note(created_by=b"existing")
        existing_id = registry.create(existing)
        with self.assertRaises(AuthorizationError):
            registry.apply_spend(spent_note_ids=(source_id,), created_notes=(existing,))
        self.assertEqual(set(registry.unspent), {source_id, existing_id})
        self.assertEqual(registry.spent, set())

    def test_the_summary_counts_each_set_under_its_own_name(self):
        registry = NoteRegistry()
        ids = [registry.create(note(index=index)) for index in range(3)]
        registry.mark_spent(ids[0])
        self.assertEqual(
            registry.summary(),
            {"unspent_notes": 2, "spent_notes": 1, "algorithm": A.ALGORITHM},
        )


if __name__ == "__main__":
    unittest.main()
