"""Balance-recovery encryption: how an owner learns what a note holds.

WHY THIS IS A SEPARATE LAYER
----------------------------
Roadmap P1 carried "Select and specify the separate balance-recovery encryption
layer" as its last unchecked item. `docs/LITERATURE_REVIEW.md` §2 already forbids
conflating the four objects, and this module is the one that was missing:

  commitment  -- public binding/hiding of an amount   (`hmc.py`)
  encryption  -- owner recovery of the amount         (this module)
  proof       -- ZK evidence of range/conservation    (`transaction_proof.py`)
  signature   -- authorization under a PQ identity    (`authorization.py`)

A commitment is not an encryption and cannot be made to act as one: it is
opened by whoever holds the opening, which in a note-based scheme is the sender.
Without this layer a receiver learns what they were paid only through an
out-of-band channel, which is exactly the state `authorization.py`'s own
docstring records ("no note ciphertext, so an out-of-band channel is still
needed").

WHAT THE PRIMITIVES MEASURE (2026-11-24, this box)
--------------------------------------------------
  ML-KEM-768   pk 1,184   sk 2,400   ct 1,088   ss 32   (FIPS 203 category 3)
  ML-DSA-65    pk 1,952   sk 4,032   sig 3,309           (FIPS 204 category 3)
  ChaCha20-Poly1305 tag 16 bytes, caller-supplied 12-byte nonce
  keygen+encaps+decaps 0.13 ms each

THE TWO TRAPS THIS MODULE EXISTS TO HANDLE
------------------------------------------
1. THE SIGNATURE KEY IS NOT A KEM KEY. It is tempting to reuse the ML-DSA key so
   an account has one keypair. The sizes already say no (1,952 vs 1,184) but the
   real reason is that ML-DSA-65 and ML-KEM-768 are different algorithms over
   different structures: there is no defined function from one to the other, so
   any "derive the KEM key from the signing key" step would be a bespoke
   construction with no analysis behind it. `RecoveryKeypair` is therefore a
   separate object and `seal` refuses a key of the wrong length rather than
   truncating or hashing one into shape.

2. ML-KEM DECAPS NEVER REPORTS FAILURE. Measured: decapsulating a ciphertext
   under the WRONG secret key returns 32 bytes in 0.06 ms with no exception,
   because ML-KEM uses implicit rejection (it returns a pseudorandom secret
   derived from the secret key). So "decaps succeeded" carries zero information
   about whether this ciphertext is addressed to us. Only the AEAD tag
   distinguishes, and only after the KDF. A caller that tests for an exception
   here will conclude every ciphertext is theirs.

   That is why `open` is the only way in and why `RecoveryError` is raised for
   an authentication failure specifically: a silent 32-byte "success" that then
   fails to decrypt is the shape of a bug that looks like data corruption.

NOT IN THE CONSENSUS PATH, AND THAT IS THE POINT
------------------------------------------------
A verifier never sees any of this. The recovery ciphertext is an out-of-band
artifact attached to a note; skipping it changes no proof, no balance, no
signature. So this layer can be absent from a transaction without making the
transaction invalid -- which is exactly why its absence is easy to miss and why
`docs/BALANCE_RECOVERY.md` states it as a product requirement rather than a
consensus rule.

THE GAP THIS MODULE DOES NOT CLOSE, STATED
------------------------------------------
The plaintext amount and the committed amount are two encodings of one value and
NOTHING in this tree checks that they agree. A malicious or buggy sender can
commit 5 and encrypt 1,000,000, and the receiver will believe 1,000,000 while
the chain believes 5. Closing that needs the ciphertext bound to the commitment
inside the proof (a G1-shaped change, `docs/BINDING_SPEC.md` territory), not a
check here -- a checker here would be verifying a value against itself. Pinned
by `tests/test_recovery.py::test_plaintext_and_commitment_are_not_linked`, which
asserts the mismatch is accepted, so nobody mistakes this module for a fix.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pqcrypto import ml_kem_768

from pqct.range_policy import MAX_BIT_WIDTH, MIN_BIT_WIDTH, amount_fits

ALGORITHM = "ML-KEM-768+ChaCha20-Poly1305"
KDF_DOMAIN = b"CHITIN-RECOVERY-KDF-V1"
NONCE_DOMAIN = b"CHITIN-RECOVERY-NONCE-V1"

#: THE INPUT FRAMING OF `_derive`, named so that the code and every description
#: of it are the same object.
#:
#: MEASURED 2026-12-06: `describe()` said the KDF was "SHAKE256, domain
#: CHITIN-RECOVERY-KDF-V1" and stopped there. That sentence is true and does not
#: reproduce the function -- `_derive` writes each input behind a 4-byte
#: big-endian length. A second implementation built from that sentence derives a
#: DIFFERENT key: with shared_secret = range(32) and note_id = b"N"*16, the code
#: yields eea1a774... and the described recipe yields 500ce9ae...
#:
#: That matters because `describe()`'s docstring promises "so a second
#: implementation can be built", and this is a research repo whose standard is
#: that a specification step is done only when two implementations would agree.
#: An implementation built from the old string could derive the AEAD key and
#: could not open a single note.
#:
#: The framing is written as a unit-separated token list so a pin can REBUILD
#: the digest from this string alone and fail if the two ever drift. Never
#: edit this without editing `_derive`.
DERIVATION_FRAMING = "|".join((
    "domain",
    "u32be(len(shared_secret))",
    "shared_secret",
    "u32be(len(note_id))",
    "note_id",
))

PUBLIC_KEY_SIZE = ml_kem_768.PUBLIC_KEY_SIZE
SECRET_KEY_SIZE = ml_kem_768.SECRET_KEY_SIZE
KEM_CIPHERTEXT_SIZE = ml_kem_768.CIPHERTEXT_SIZE
SHARED_SECRET_SIZE = ml_kem_768.SHARED_SECRET_SIZE
TAG_SIZE = 16
NONCE_SIZE = 12
AMOUNT_BYTES = 8

# The note identity this module binds to. `authorization.Note.note_id` is
# `hasher.digest(32)` and nothing else, and `public_transaction.py` refuses
# any other length on the SAME identity -- so a note_id of another length
# is not a note id at all, and a payload sealed on one can never be opened
# by the note's holder.
NOTE_ID_SIZE = 32

# 1,088 + 8 + 16 = 1,112. The nonce is DERIVED, not transmitted: see
# `_nonce_for`. A random nonce would add 12 bytes to every note for no gain,
# because the AEAD key is already fresh per note (see `seal`).
PAYLOAD_SIZE = KEM_CIPHERTEXT_SIZE + AMOUNT_BYTES + TAG_SIZE


class RecoveryError(ValueError):
    """A recovery payload is malformed, misaddressed, or does not open."""


class AuthenticationFailed(RecoveryError):
    """The AEAD tag did not verify: wrong key, wrong note, or a tampered body.

    Deliberately ONE error for all three. Separating them would tell an attacker
    which of the three they got wrong, and the receiver learns nothing useful
    from the distinction: in every case the payload cannot be trusted.
    """


@dataclass(frozen=True)
class RecoveryKeypair:
    """An ML-KEM-768 keypair, separate from the ML-DSA-65 spending keypair.

    `secret` never leaves the owner; it is the whole recovery authority for
    every note addressed to this key.
    """

    public: bytes
    secret: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.public) != PUBLIC_KEY_SIZE:
            raise RecoveryError(
                f"recovery public key must be {PUBLIC_KEY_SIZE} bytes, "
                f"got {len(self.public)}")
        if len(self.secret) != SECRET_KEY_SIZE:
            raise RecoveryError(
                f"recovery secret key must be {SECRET_KEY_SIZE} bytes, "
                f"got {len(self.secret)}")



    def __eq__(self, other: object) -> bool:
        """Compare the SECRET in constant time; ``==`` on bytes does not.

        ``@dataclass(frozen=True)`` synthesises ``__eq__`` over every field,
        and ``bytes.__eq__`` returns at the first differing byte. Measured
        here over a 2,400-byte secret: a difference in byte 0 compares in
        0.083 us and a difference in the LAST byte in 0.119 us -- 1.43x,
        an oracle that hands out the secret key one byte at a time to anyone
        who can time it. ``hmac.compare_digest`` measured 1.00x on the same
        input.

        Reachability is stated rather than implied: NOTHING in this tree
        compares two keypairs, so no live path leaks this today. It is fixed
        because the property has to hold before a caller exists, not after --
        a caller written later would not know this object ever had the
        problem.
        """
        if not isinstance(other, RecoveryKeypair):
            return NotImplemented
        return self.public == other.public and hmac.compare_digest(
            self.secret, other.secret)

    def __hash__(self) -> int:
        """Hash the PUBLIC key only, so hashing never reads the secret."""
        return hash((RecoveryKeypair, self.public))

def generate_keypair() -> RecoveryKeypair:
    public, secret = ml_kem_768.keygen()
    return RecoveryKeypair(public=bytes(public), secret=bytes(secret))


def _derive(domain: bytes, shared_secret: bytes, note_id: bytes,
            length: int) -> bytes:
    """Domain-separated SHAKE256 over the KEM secret and the note identity.

    THE INPUT FRAMING IS A WIRE-LEVEL CONTRACT, not an implementation detail:
    `DERIVATION_FRAMING` states it as `domain | u32be(len(ss)) | ss |
    u32be(len(note)) | note`, `describe()` publishes that constant, and every
    4-byte big-endian count is why a second implementation needs it. This
    docstring used to name the inputs and leave the framing unstated -- true, and
    not enough to reproduce the function.


    The note identity is in the KDF input AND in the AEAD associated data. Both
    are deliberate: the KDF inclusion means two notes that somehow shared a KEM
    secret still derive different keys, and the AEAD inclusion authenticates the
    note itself. EITHER ONE ALONE rejects a payload moved onto a different note.
    """
    hasher = hashlib.shake_256()
    hasher.update(domain)
    hasher.update(len(shared_secret).to_bytes(4, "big"))
    hasher.update(shared_secret)
    hasher.update(len(note_id).to_bytes(4, "big"))
    hasher.update(note_id)
    return hasher.digest(length)


def _key_for(shared_secret: bytes, note_id: bytes) -> bytes:
    return _derive(KDF_DOMAIN, shared_secret, note_id, 32)


def _nonce_for(shared_secret: bytes, note_id: bytes) -> bytes:
    """Derived nonce: safe ONLY because the AEAD key is fresh per note.

    Each seal encapsulates to a fresh KEM ciphertext, so the shared secret -- and
    therefore the key -- has never been used before. Under a reused key, a derived
    nonce would be a catastrophic (key, nonce) reuse; `seal` cannot reuse one
    because it never accepts a caller-supplied secret.
    """
    return _derive(NONCE_DOMAIN, shared_secret, note_id, NONCE_SIZE)


@dataclass(frozen=True)
class RecoveryPayload:
    """The bytes that travel beside a note so its owner can read the amount."""

    kem_ciphertext: bytes
    body: bytes

    def __post_init__(self) -> None:
        if len(self.kem_ciphertext) != KEM_CIPHERTEXT_SIZE:
            raise RecoveryError(
                f"KEM ciphertext must be {KEM_CIPHERTEXT_SIZE} bytes, "
                f"got {len(self.kem_ciphertext)}")
        if len(self.body) != AMOUNT_BYTES + TAG_SIZE:
            raise RecoveryError(
                f"body must be {AMOUNT_BYTES + TAG_SIZE} bytes, "
                f"got {len(self.body)}")

    def encode(self) -> bytes:
        return self.kem_ciphertext + self.body

    @classmethod
    def decode(cls, raw: bytes) -> "RecoveryPayload":
        """Refuse a payload of the wrong length instead of slicing one out.

        A short read that returns the first N bytes of a longer payload is how a
        truncated artifact reads as a valid one; the total is fixed, so any other
        length is a hard error.
        """
        if len(raw) != PAYLOAD_SIZE:
            raise RecoveryError(
                f"recovery payload must be {PAYLOAD_SIZE} bytes, got {len(raw)}")
        return cls(kem_ciphertext=raw[:KEM_CIPHERTEXT_SIZE],
                   body=raw[KEM_CIPHERTEXT_SIZE:])

    @property
    def size(self) -> int:
        return len(self.kem_ciphertext) + len(self.body)


def seal(recipient_public_key: bytes, amount: int, note_id: bytes, *,
         bit_width: int = MAX_BIT_WIDTH) -> RecoveryPayload:
    """Encrypt `amount` to a note's owner, bound to that note's identity.

    `note_id` must be `pqct.authorization.Note.note_id`. Reusing that value
    rather than inventing a second note-identity hash is the whole point: two
    independent notions of "which note is this" is the defect class that lets a
    bound field drift from the field it is supposed to bind.
    """
    if len(recipient_public_key) != PUBLIC_KEY_SIZE:
        raise RecoveryError(
            f"recovery public key must be {PUBLIC_KEY_SIZE} bytes, "
            f"got {len(recipient_public_key)}")
    if not isinstance(note_id, (bytes, bytearray)):
        raise RecoveryError("note id must be bytes")
    if len(note_id) != NOTE_ID_SIZE:
        raise RecoveryError(
            f"note id must be a {NOTE_ID_SIZE}-byte Note.note_id, "
            f"got {len(note_id)}"
        )
    note_id = bytes(note_id)
    # ONE MODULE, TWO ANSWERS TO ONE QUESTION ABOUT THE WIDTH.
    #
    # `open_payload` has guarded `bit_width` against the stated interval since
    # it existed. `seal` never did: it passed the width to `amount_fits`,
    # which reaches `range_policy.amount_upper_bound`, which raises
    # `RangePolicyError`. That is a DIFFERENT class from this module's own
    # `RecoveryError`, and neither is the other's parent (both subclass
    # `ValueError` and stop there).
    #
    # MEASURED 2026-12-06 at blob 5a819cca, through the real functions:
    #
    #   bit_width   seal() raises        open_payload() raises
    #   0           RangePolicyError     RecoveryError
    #   65          RangePolicyError     RecoveryError
    #   -3          RangePolicyError     RecoveryError
    #
    # and `isinstance(RangePolicyError, RecoveryError)` is **False**, so this
    # is not a cosmetic difference: a caller that writes the natural
    #
    #     try: payload = recovery.seal(pub, amount, note_id, bit_width=k)
    #     except recovery.RecoveryError: ...   # the module's documented class
    #
    # does NOT catch a bad width on the sealing side, while the same handler
    # on the opening side does. Measured directly: `k=0` and `k=65` escape as
    # `RangePolicyError`.
    #
    # This class of defect is the one this repository already records as
    # "two layers, one question, two answers" (`relations.decompose_unsigned`
    # against the policy layer, closed for the width ceiling). Here it is one
    # module against itself, so the intercept happens before the call rather
    # than by wrapping it: a function's own precondition should not be
    # delegated to a callee that answers in someone else's error vocabulary.
    #
    # `amount_fits` is still the one place the VALUE is judged, and it still
    # returns False rather than raising for an unfitting amount, so the
    # `raise RecoveryError("amount must satisfy ...")` below is unchanged and
    # the boundary it states stays exactly where it was.
    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:
        raise RecoveryError(f"bit width must be within 1..{MAX_BIT_WIDTH}")
    if not amount_fits(amount, bit_width):
        raise RecoveryError(
            f"amount must satisfy 0 <= amount < 2^{bit_width}")

    kem_ciphertext, shared_secret = ml_kem_768.encaps(recipient_public_key)
    kem_ciphertext = bytes(kem_ciphertext)
    shared_secret = bytes(shared_secret)
    key = _key_for(shared_secret, note_id)
    nonce = _nonce_for(shared_secret, note_id)
    body = ChaCha20Poly1305(key).encrypt(nonce,
                                        int(amount).to_bytes(AMOUNT_BYTES, "big"),
                                        note_id)
    return RecoveryPayload(kem_ciphertext=kem_ciphertext, body=body)


def open_payload(secret_key: bytes, payload: RecoveryPayload, note_id: bytes, *,
                 bit_width: int = MAX_BIT_WIDTH) -> int:
    """Recover an amount, or raise. This is the ONLY way in, on purpose.

    A caller cannot ask ML-KEM whether the ciphertext is theirs: decapsulation
    under the wrong key returns a pseudorandom 32 bytes with no error (measured,
    see the module docstring). The failure therefore surfaces here, as
    `AuthenticationFailed`, and never as a plausible-looking wrong number.
    """
    if len(secret_key) != SECRET_KEY_SIZE:
        raise RecoveryError(
            f"recovery secret key must be {SECRET_KEY_SIZE} bytes, "
            f"got {len(secret_key)}")
    if not isinstance(note_id, (bytes, bytearray)):
        raise RecoveryError("note id must be bytes")
    if len(note_id) != NOTE_ID_SIZE:
        raise RecoveryError(
            f"note id must be a {NOTE_ID_SIZE}-byte Note.note_id, "
            f"got {len(note_id)}"
        )
    note_id = bytes(note_id)
    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:
        raise RecoveryError(f"bit width must be within 1..{MAX_BIT_WIDTH}")

    shared_secret = bytes(ml_kem_768.decaps(secret_key, payload.kem_ciphertext))
    key = _key_for(shared_secret, note_id)
    nonce = _nonce_for(shared_secret, note_id)
    try:
        plaintext = ChaCha20Poly1305(key).decrypt(nonce, payload.body, note_id)
    except Exception:  # noqa: BLE001 - any failure means "not for us"
        raise AuthenticationFailed(
            "recovery payload did not authenticate: wrong recovery key, "
            "different note, or a tampered body") from None
    if len(plaintext) != AMOUNT_BYTES:
        raise RecoveryError(
            f"recovered plaintext must be {AMOUNT_BYTES} bytes, "
            f"got {len(plaintext)}")
    amount = int.from_bytes(plaintext, "big")
    if not amount_fits(amount, bit_width):
        raise RecoveryError(
            f"recovered amount does not fit {bit_width} bits")
    return amount


# THE TYPE RULES FOR THE NAMES ABOVE are attached here, below them, and not
# written inside them: docs/CONSTANT_TIME_BOUNDARY.md cites the library calls
# above by line number, so a line added above those calls makes it wrong.

def _require_bytes(**values: object) -> None:
    """Refuse a value that is not bytes, without printing the value."""
    for name, value in values.items():
        if not isinstance(value, bytes):
            raise RecoveryError(f"{name.replace('_', ' ')} must be bytes")


def _attach_type_rules(key_init, payload_init, decode, seal, open_payload):
    from functools import wraps

    @wraps(key_init)
    def checked_key_init(self) -> None:
        _require_bytes(public_key=self.public, secret_key=self.secret)
        key_init(self)

    @wraps(payload_init)
    def checked_payload_init(self) -> None:
        _require_bytes(kem_ciphertext=self.kem_ciphertext, body=self.body)
        payload_init(self)

    @wraps(decode)
    def checked_decode(cls, raw: bytes) -> "RecoveryPayload":
        if isinstance(raw, bytearray):
            raw = bytes(raw)
        _require_bytes(recovery_payload=raw)
        return decode(cls, raw)

    def own_refusals(entry_point, *names):
        """A width, key or payload fault leaves `entry_point` as `RecoveryError`.

        A key of the right length can still fail the library's own check, and
        that left as a bare ValueError, which `except RecoveryError` misses.
        """
        @wraps(entry_point)
        def checked(*args, **options):
            given = {**dict(zip(names, args)), **options}
            if names[0] in given:
                _require_bytes(**{names[0]: given[names[0]]})
            if "payload" in names and "payload" in given and not isinstance(
                    given["payload"], RecoveryPayload):
                raise RecoveryError("not a recovery payload")
            bit_width = options.get("bit_width", MAX_BIT_WIDTH)
            if isinstance(bit_width, bool) or not isinstance(bit_width, int):
                raise RecoveryError("bit width must be an integer")
            try:
                return entry_point(*args, **options)
            except ValueError as fault:
                if type(fault) is not ValueError:
                    raise  # already a named class, this module's or another's
                raise RecoveryError(f"ML-KEM-768 refused the key: {fault}") from None
        return checked

    return (checked_key_init, checked_payload_init, classmethod(checked_decode),
            own_refusals(seal, "recipient_public_key"),
            own_refusals(open_payload, "secret_key", "payload"))


(RecoveryKeypair.__post_init__, RecoveryPayload.__post_init__,
 RecoveryPayload.decode, seal, open_payload) = _attach_type_rules(
    RecoveryKeypair.__post_init__, RecoveryPayload.__post_init__,
    RecoveryPayload.decode.__func__, seal, open_payload)


def describe() -> dict:
    """The sizes and the algorithm, so a second implementation can be built.

    Every number here is measured in this environment, not quoted from a spec
    document: `tests/test_recovery.py` re-derives them from the library at test
    time and fails if they drift.
    """
    return {
        "algorithm": ALGORITHM,
        "kem": "ML-KEM-768",
        "aead": "ChaCha20-Poly1305",
        "public_key_bytes": PUBLIC_KEY_SIZE,
        "secret_key_bytes": SECRET_KEY_SIZE,
        "kem_ciphertext_bytes": KEM_CIPHERTEXT_SIZE,
        "shared_secret_bytes": SHARED_SECRET_SIZE,
        "amount_bytes": AMOUNT_BYTES,
        "tag_bytes": TAG_SIZE,
        # The one input a second implementation must size correctly: a
        # payload sealed on a note id of any other length round-trips for
        # its sender and can never be opened by the note's holder.
        "note_id_bytes": NOTE_ID_SIZE,
        "nonce_bytes": NONCE_SIZE,
        # DERIVED, not asserted. `False` was a bare literal, and a literal
        # cannot notice the day the payload layout changes underneath it.
        # The claim is exactly "the wire budget includes no nonce", which
        # is arithmetic over the same constants a second implementation
        # reads: if NONCE_SIZE ever joins PAYLOAD_SIZE, this flips to True
        # on its own. `tests/test_recovery.py` pinned the literal, so the
        # old pin would have stayed green while describe() said both
        # "nonce_bytes = 12" and "nonce_transmitted = False" for a payload
        # that had begun carrying it.
        "nonce_transmitted": PAYLOAD_SIZE == (
            KEM_CIPHERTEXT_SIZE + AMOUNT_BYTES + TAG_SIZE + NONCE_SIZE),
        # The KDF domain was stated and the NONCE domain was not, though
        # both are inputs to opening a payload. A second implementation
        # built from this record could derive the AEAD key and could not
        # derive the nonce, so it could not open a single note -- and
        # "nonce_transmitted": False told it the nonce was not the missing
        # piece. NONCE_DOMAIN is a constant in this module; a reader of
        # describe() had no way to learn it.
        "nonce_derivation": (
            "SHAKE256 over domain " + NONCE_DOMAIN.decode() + " then "
            + DERIVATION_FRAMING + "; " + str(NONCE_SIZE)
            + " bytes, derived rather than carried"),
        "payload_bytes": PAYLOAD_SIZE,
        "kdf": ("SHAKE256 over domain " + KDF_DOMAIN.decode()
                + " then " + DERIVATION_FRAMING + "; 32 bytes"),
        "derivation_framing": DERIVATION_FRAMING,
        "aad": "the note id (SHAKE256, domain CHITIN-NOTE-V1) verbatim",
    }
