"""Ownership and authorization: ML-DSA-65 keys, notes, and a spend registry.

WHY THIS MODULE IS THE REAL TESTNET BLOCKER
-------------------------------------------
Before this existed, the stack could prove:
  * committed amounts are bits           (Protocol 1)
  * amounts conserve over the integers   (Protocol 5)
and it bound proofs to a chain/state/nonce (tx_envelope). All true, and all
insufficient: NOTHING linked a transaction's inputs to previously created
outputs, and NOTHING checked that the spender owned them. A demonstration:

    inputs I never owned : 1,000,000
    output to me         : 1,000,000
    conserved?           : True

Conservation passes because 1,000,000 - 1,000,000 = 0. Perfect proofs of a
worthless statement. Value needs three more things, and this module supplies
them:

  1. OWNERSHIP     -- an output is bound to a public key; spending requires a
                      signature under the matching secret key.
  2. PROVENANCE    -- every input must name a note that a previous
                      transaction created (or genesis), so value cannot be
                      conjured.
  3. NO DOUBLE-SPEND -- each note may be consumed exactly once.

CRYPTO CHOICE
-------------
ML-DSA-65 (NIST FIPS 204, security category 3) via `pqcrypto`, i.e. a real
standardised implementation rather than something hand-rolled here. Keeping
the signature post-quantum matters: a classical Ed25519 authorization layer
on top of lattice commitments would leave the whole scheme breakable by a
quantum adversary through its weakest link.

API FOOTGUN, HANDLED: pqcrypto's `verify` returns None on success and RAISES
on failure. `if verify(...)` is therefore FALSY for a valid signature -- the
exact inversion that silently accepts forgeries. `verify_signature` below
normalises this to a real bool.

WHAT THIS DOES NOT DO
---------------------
It does not hide WHICH notes are spent (no ring signature / anonymity set),
so the transaction graph is public even though amounts are committed. It
does not encrypt amounts to the recipient (no note ciphertext), so an
out-of-band channel is still needed to tell a receiver what they got. Both
are named in docs/TESTNET_SCOPE.md. Authorization and provenance are
necessary for value; they are not sufficient for privacy.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from pqcrypto import ml_dsa_65

NOTE_DOMAIN = b"CHITIN-NOTE-V1"
AUTH_DOMAIN = b"CHITIN-AUTH-V1"

PUBLIC_KEY_SIZE = ml_dsa_65.PUBLIC_KEY_SIZE
SECRET_KEY_SIZE = ml_dsa_65.SECRET_KEY_SIZE
SIGNATURE_SIZE = ml_dsa_65.SIGNATURE_SIZE
ALGORITHM = "ML-DSA-65"


class AuthorizationError(ValueError):
    """Raised on ownership, provenance, or double-spend violations."""


@dataclass(frozen=True)
class Keypair:
    """An ML-DSA-65 keypair. `secret` never leaves the owner."""

    public: bytes
    secret: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.public) != PUBLIC_KEY_SIZE:
            raise AuthorizationError(
                f"public key must be {PUBLIC_KEY_SIZE} bytes, got {len(self.public)}"
            )
        if len(self.secret) != SECRET_KEY_SIZE:
            raise AuthorizationError(
                f"secret key must be {SECRET_KEY_SIZE} bytes, got {len(self.secret)}"
            )


    def __eq__(self, other: object) -> bool:
        """Compare the SECRET in constant time; ``==`` on bytes does not.

        ``@dataclass(frozen=True)`` synthesises ``__eq__`` over every field,
        and ``bytes.__eq__`` returns at the first differing byte. Measured
        here over a 4,032-byte secret: a difference in byte 0 compares in
        0.079 us and a difference in the LAST byte in 0.135 us -- 1.71x,
        an oracle that hands out the secret key one byte at a time to anyone
        who can time it. ``hmac.compare_digest`` measured 1.00x on the same
        input.

        Reachability is stated rather than implied: NOTHING in this tree
        compares two keypairs, so no live path leaks this today. It is fixed
        because the property has to hold before a caller exists, not after --
        a caller written later would not know this object ever had the
        problem.
        """
        if not isinstance(other, Keypair):
            return NotImplemented
        return self.public == other.public and hmac.compare_digest(
            self.secret, other.secret)

    def __hash__(self) -> int:
        """Hash the PUBLIC key only, so hashing never reads the secret."""
        return hash((Keypair, self.public))

    @property
    def address(self) -> bytes:
        """Short, collision-resistant handle for the public key."""
        return address_for(self.public)


def generate_keypair() -> Keypair:
    public, secret = ml_dsa_65.keygen()
    return Keypair(public=bytes(public), secret=bytes(secret))


def address_for(public_key: bytes) -> bytes:
    hasher = hashlib.shake_256()
    hasher.update(b"CHITIN-ADDR-V1")
    hasher.update(public_key)
    return hasher.digest(20)


def sign_authorization(secret_key: bytes, message: bytes) -> bytes:
    if len(secret_key) != SECRET_KEY_SIZE:
        raise AuthorizationError("malformed secret key")
    return bytes(ml_dsa_65.sign(secret_key, AUTH_DOMAIN + message))


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True iff `signature` is valid. Normalises pqcrypto's raise-on-failure.

    pqcrypto.verify returns None (falsy!) on success and raises on failure.
    Never call it directly in a boolean context.
    """
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        return False
    try:
        ml_dsa_65.verify(public_key, AUTH_DOMAIN + message, signature)
        return True
    except Exception:  # noqa: BLE001 - any failure means invalid
        return False


# THE TYPE RULES FOR THE NAMES ABOVE are attached here, below them, and not
# written inside them: docs/CONSTANT_TIME_BOUNDARY.md cites the library calls
# above by line number, so a line added above those calls makes it wrong.

def _require_bytes(**values: object) -> None:
    """Refuse a value that is not bytes, without printing the value."""
    for name, value in values.items():
        if not isinstance(value, bytes):
            raise AuthorizationError(f"{name.replace('_', ' ')} must be bytes")


def _members(collection, what: str) -> tuple:
    """The members of a caller-supplied collection, or AuthorizationError."""
    try:
        return tuple(collection)
    except TypeError:
        raise AuthorizationError(f"{what} must be iterable") from None


def _signed_ids(ids) -> tuple:
    """The note ids a signed message can carry: bytes, under a u16 length."""
    ids = _members(ids, "note ids")
    for note_id in ids:
        if not isinstance(note_id, bytes):
            raise AuthorizationError("note id must be bytes")
        if len(note_id) >= 2**16:
            raise AuthorizationError("note id too long")
    return ids


def _require_spend_types(statement, spent_ids, created, sigs) -> None:
    """Refuse a spend whose parts are not of the types it is judged by."""
    _require_bytes(statement=statement)
    for position, note_id in enumerate(spent_ids):
        if not isinstance(note_id, bytes):
            raise AuthorizationError(f"input {position} note id must be bytes")
    for position, note in enumerate(created):
        if not isinstance(note, Note):
            raise AuthorizationError(f"output {position} is not a note")
    for position, signature in enumerate(sigs):
        if not isinstance(signature, bytes):
            raise AuthorizationError(f"signature {position} must be bytes")


def _attach_type_rules(key_init, address, sign, verify):
    from functools import wraps

    @wraps(key_init)
    def checked_key_init(self) -> None:
        _require_bytes(public_key=self.public, secret_key=self.secret)
        key_init(self)

    @wraps(address)
    def checked_address(public_key: bytes) -> bytes:
        # A bytearray gives the same address as its bytes, and always did.
        if not isinstance(public_key, (bytes, bytearray)):
            raise AuthorizationError("public key must be bytes")
        return address(public_key)

    @wraps(sign)
    def checked_sign(secret_key: bytes, message: bytes) -> bytes:
        _require_bytes(secret_key=secret_key, message=message)
        return sign(secret_key, message)

    @wraps(verify)
    def checked_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        # A verifier answers; None used to leave as TypeError from len().
        if not isinstance(public_key, bytes) or not isinstance(signature, bytes):
            return False
        return verify(public_key, message, signature)

    return checked_key_init, checked_address, checked_sign, checked_verify


(Keypair.__post_init__, address_for, sign_authorization,
 verify_signature) = _attach_type_rules(
    Keypair.__post_init__, address_for, sign_authorization, verify_signature)


@dataclass(frozen=True)
class Note:
    """An owned output: a committed amount bound to a public key.

    `commitment` is the HMC commitment bytes for the amount (opaque here;
    the lattice layer owns its meaning). `owner` is the ML-DSA public key
    entitled to spend it. The note id is a hash over ALL fields plus the
    creating transaction, so two notes can never collide and a note cannot
    be re-pointed at a different owner or amount without changing its id.
    """

    commitment: bytes
    owner: bytes
    created_by: bytes
    index: int

    def __post_init__(self) -> None:
        # Types first: a bytearray owner hashed to the same note id, minted,
        # and could then never be spent; a non-bytes created_by built a note
        # whose id could not be computed.
        if not isinstance(self.commitment, bytes):
            raise AuthorizationError("note commitment must be bytes")
        if not isinstance(self.owner, bytes):
            raise AuthorizationError("note owner must be bytes")
        if not isinstance(self.created_by, bytes):
            raise AuthorizationError("note created_by must be bytes")
        if not self.commitment:
            raise AuthorizationError("note commitment must not be empty")
        if len(self.owner) != PUBLIC_KEY_SIZE:
            raise AuthorizationError("note owner must be an ML-DSA-65 public key")
        if type(self.index) is not int or not 0 <= self.index < 2**32:
            raise AuthorizationError("note index must be uint32")

    @property
    def note_id(self) -> bytes:
        hasher = hashlib.shake_256()
        hasher.update(NOTE_DOMAIN)
        for part in (self.commitment, self.owner, self.created_by):
            hasher.update(len(part).to_bytes(4, "big"))
            hasher.update(part)
        hasher.update(self.index.to_bytes(4, "big"))
        return hasher.digest(32)


def authorization_message(
    *, statement: bytes, spent_note_ids, created_note_ids
) -> bytes:
    """The exact bytes each spender signs.

    Binds the Fiat-Shamir statement (which already carries chain/state/nonce)
    together with the FULL input and output note sets. Signing only the
    inputs would let an attacker re-target the outputs of an authorized
    spend; signing only the statement would let them swap which notes are
    consumed. Both sets are length-prefixed so no re-grouping is possible.
    """
    _require_bytes(statement=statement)
    hasher = hashlib.shake_256()
    hasher.update(AUTH_DOMAIN)
    hasher.update(len(statement).to_bytes(4, "big"))
    hasher.update(statement)
    for label, ids in ((b"spend", spent_note_ids), (b"create", created_note_ids)):
        ids = _signed_ids(ids)
        items = tuple(ids)
        hasher.update(label)
        hasher.update(len(items).to_bytes(4, "big"))
        for note_id in items:
            hasher.update(len(note_id).to_bytes(2, "big"))
            hasher.update(note_id)
    return hasher.digest(32)


@dataclass
class NoteRegistry:
    """Tracks which notes exist and which have been spent.

    This is the ledger's memory. Provenance (an input must be a known,
    unspent note) and double-spend prevention both live here, because both
    are statements about HISTORY that no single-transaction proof can make.
    """

    unspent: dict = field(default_factory=dict)
    spent: set = field(default_factory=set)

    def mint_genesis(self, note: Note) -> bytes:
        """Create a note with no predecessor. Genesis only -- this is the one
        place value may enter, and a real network must bound it explicitly."""
        if not isinstance(note, Note):
            raise AuthorizationError("not a note")
        note_id = note.note_id
        if note_id in self.unspent or note_id in self.spent:
            raise AuthorizationError("genesis note already exists")
        self.unspent[note_id] = note
        return note_id

    def create(self, note: Note) -> bytes:
        if not isinstance(note, Note):
            raise AuthorizationError("not a note")
        note_id = note.note_id
        if note_id in self.unspent or note_id in self.spent:
            raise AuthorizationError(f"note {note_id.hex()[:16]} already exists")
        self.unspent[note_id] = note
        return note_id

    def get_unspent(self, note_id: bytes) -> Note:
        if not isinstance(note_id, bytes):
            raise AuthorizationError("note id must be bytes")
        note = self.unspent.get(note_id)
        if note is None:
            if note_id in self.spent:
                raise AuthorizationError(
                    f"note {note_id.hex()[:16]} already spent (double-spend)"
                )
            raise AuthorizationError(
                f"note {note_id.hex()[:16]} does not exist (no provenance)"
            )
        return note

    def mark_spent(self, note_id: bytes) -> None:
        if not isinstance(note_id, bytes):
            raise AuthorizationError("note id must be bytes")
        note = self.unspent.pop(note_id, None)
        if note is None:
            raise AuthorizationError("cannot spend an unknown or spent note")
        self.spent.add(note_id)

    def authorize_spend(
        self, *, statement: bytes, spent_note_ids, created_notes, signatures
    ) -> tuple[bool, str]:
        """Verify provenance + ownership + freshness WITHOUT mutating state.

        Returns (ok, reason). One signature per spent note, in order, each
        under that note's owner key. Verification is deliberately separate
        from application (`apply_spend`) so a rejected transaction cannot
        leave the registry half-updated.
        """
        # Wrong types are refusals like any other: this returns (ok, reason).
        try:
            spent_note_ids = _members(spent_note_ids, "spent note ids")
            created_notes = _members(created_notes, "created notes")
            signatures = _members(signatures, "signatures")
            _require_spend_types(
                statement, spent_note_ids, created_notes, signatures)
        except AuthorizationError as error:
            return False, str(error)
        spent_ids = tuple(spent_note_ids)
        created = tuple(created_notes)
        sigs = tuple(signatures)

        if not spent_ids:
            return False, "no inputs: value cannot be created outside genesis"
        if len(sigs) != len(spent_ids):
            return False, (
                f"signature count {len(sigs)} != input count {len(spent_ids)}"
            )
        if len(set(spent_ids)) != len(spent_ids):
            return False, "duplicate input note in the same transaction"

        notes = []
        for note_id in spent_ids:
            try:
                notes.append(self.get_unspent(note_id))
            except AuthorizationError as error:
                return False, str(error)

        created_ids = tuple(note.note_id for note in created)
        if len(set(created_ids)) != len(created_ids):
            return False, "duplicate output note in the same transaction"
        for note_id in created_ids:
            if note_id in self.unspent or note_id in self.spent:
                return False, f"output note {note_id.hex()[:16]} already exists"

        message = authorization_message(
            statement=statement,
            spent_note_ids=spent_ids,
            created_note_ids=created_ids,
        )
        for position, (note, signature) in enumerate(zip(notes, sigs)):
            if not verify_signature(note.owner, message, signature):
                return False, (
                    f"input {position} not authorized by its owner "
                    f"({note.note_id.hex()[:16]})"
                )
        return True, "authorized"

    def apply_spend(self, *, spent_note_ids, created_notes) -> None:
        """Atomically consume/create notes; authorization must already pass."""
        spent_note_ids = _members(spent_note_ids, "spent note ids")
        created_notes = _members(created_notes, "created notes")
        spent_ids, created = tuple(spent_note_ids), tuple(created_notes)
        pending = NoteRegistry(dict(self.unspent), set(self.spent))
        for note_id in spent_ids:
            pending.mark_spent(note_id)
        for note in created:
            pending.create(note)
        self.unspent, self.spent = pending.unspent, pending.spent

    def summary(self) -> dict:
        return {
            "unspent_notes": len(self.unspent),
            "spent_notes": len(self.spent),
            "algorithm": ALGORITHM,
        }


__all__ = [
    "ALGORITHM",
    "AUTH_DOMAIN",
    "AuthorizationError",
    "Keypair",
    "NOTE_DOMAIN",
    "Note",
    "NoteRegistry",
    "PUBLIC_KEY_SIZE",
    "SECRET_KEY_SIZE",
    "SIGNATURE_SIZE",
    "address_for",
    "authorization_message",
    "generate_keypair",
    "sign_authorization",
    "verify_signature",
]
