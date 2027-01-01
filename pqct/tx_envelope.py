"""Transaction envelope: state binding, replay protection, canonical txid.

This is the layer between "a proof about numbers" and "a transaction a
network can accept twice-proof". Protocol 1 + Protocol 5 prove that committed
amounts are bits and that they conserve. Neither says WHICH chain, WHICH
block, or WHICH spend those amounts belong to -- so a valid proof could be
replayed onto another chain, another height, or simply submitted twice.

The envelope binds a proof to:
  chain_id     -- domain separation between networks (testnet vs anything else)
  prev_state   -- the state root the tx is built against (ordering/fork binding)
  nonce        -- per-tx uniqueness BY CONSTRUCTION ONLY: bound into the
                  statement (so it cannot be relabelled) and enforced by
                  NOTHING. It is not replay protection, and nothing here may
                  call it that: the node's replay key is (chain_id, txid), and
                  two valid txs sharing a nonce are both admitted. Pinned by
                  tests/test_nonce_is_not_described_as_replay_protection.py;
                  the shape is an open decision (docs/BINDING_SPEC.md section 2).
  expiry       -- bounded validity window, so a stuck tx cannot be revived
                  arbitrarily far in the future

...and makes ALL of it part of the Fiat-Shamir statement. That is the load-
bearing detail: binding fields that are merely *carried alongside* a proof are
not bound at all -- an attacker rewrites them and the proof still verifies.
Because `envelope_statement()` output IS the statement the proofs are
generated and verified against, mutating any field invalidates both proofs.

The txid is the hash of the canonical encoding, so it inherits the codec's
malleability rejection: for a FIXED proof and a FIXED signature set there is
exactly one byte string.

That qualifier is load-bearing, and the unqualified version of this sentence was
FALSE. MEASURED 2026-11-24: ML-DSA-65 signing is RANDOMIZED -- two signatures
over one message from one key are both 3,309 bytes and DIFFER. This encoder
appends those signatures and compute_txid hashes the whole payload, so an owner
who re-signs one logical spend produces a different payload (6,568 of 11,183
bytes differed in the run that found this) carrying a different txid, and each
is individually accepted. The txid is a PAYLOAD identity, not a TRANSACTION
identity.

What that means for replay, stated so no reader has to infer it: the guard
keyed on (chain_id, txid) catches VERBATIM replay only. A re-signed duplicate is
refused by the SPENT-NOTE SET instead -- measured: the same note, re-signed,
rejected as `note <id> already spent (double-spend)` and never as `replay`.
Double-spending is therefore prevented, but by note state rather than by the
txid, and nothing here may describe the txid as making replay impossible.
docs/TESTNET_SCOPE.md already gets this right by naming "verbatim replay"
specifically; only this docstring overclaimed.

PROOF-ONLY transactions (allow_proof_only, no notes, no signatures) ARE
deterministic: a seeded prover plus zero signature bytes yields one payload and
one txid, so verbatim replay is the only duplicate they can have. Pinned by
tests/test_txid_identity.py.

RESEARCH STATUS: this is replay/state plumbing for an EXPERIMENTAL network
with valueless tokens. It does not make the underlying proofs sound.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .wire_codec import (
    CodecError,
    _Reader,
    _put_uint,
    decode_params,
    encode_params,
)

TXID_DOMAIN = b"CHITIN-TXID-V1"
STATEMENT_DOMAIN = b"CHITIN-STATEMENT-V1"


class EnvelopeError(ValueError):
    """Raised on malformed or unbound envelopes."""


@dataclass(frozen=True)
class TransactionEnvelope:
    """Binding context for one experimental PQ-CT transaction."""

    chain_id: bytes
    prev_state_root: bytes
    nonce: int
    expiry_height: int

    def __post_init__(self) -> None:
        # Types first: a str, list or bytearray of an allowed length passed
        # every length rule below and then could not be encoded (or, for a
        # bytearray, could be changed after validation under a frozen object).
        if not isinstance(self.chain_id, bytes):
            raise EnvelopeError("chain_id must be bytes")
        if not isinstance(self.prev_state_root, bytes):
            raise EnvelopeError("prev_state_root must be bytes")
        if isinstance(self.nonce, bool) or not isinstance(self.nonce, int):
            raise EnvelopeError("nonce must be an integer")
        if isinstance(self.expiry_height, bool) or not isinstance(
                self.expiry_height, int):
            raise EnvelopeError("expiry_height must be an integer")
        if not self.chain_id:
            raise EnvelopeError("chain_id must not be empty (no domain separation)")
        if len(self.chain_id) > 64:
            raise EnvelopeError("chain_id too long")
        if len(self.prev_state_root) != 32:
            raise EnvelopeError("prev_state_root must be exactly 32 bytes")
        if not 0 <= self.nonce < 2 ** 64:
            raise EnvelopeError("nonce out of range")
        if not 0 <= self.expiry_height < 2 ** 64:
            raise EnvelopeError("expiry_height out of range")

    def encode(self) -> bytes:
        return (
            _put_uint(len(self.chain_id), 2)
            + self.chain_id
            + self.prev_state_root
            + _put_uint(self.nonce, 8)
            + _put_uint(self.expiry_height, 8)
        )

    @staticmethod
    def decode(reader: _Reader) -> "TransactionEnvelope":
        if not isinstance(reader, _Reader):
            raise EnvelopeError("envelope decoder requires a reader")
        length = reader.uint(2)
        chain_id = reader.take(length)
        prev_state_root = reader.take(32)
        nonce = reader.uint(8)
        expiry_height = reader.uint(8)
        return TransactionEnvelope(
            chain_id=chain_id,
            prev_state_root=prev_state_root,
            nonce=nonce,
            expiry_height=expiry_height,
        )

    def statement(self, *, bit_width: int, account_count: int) -> bytes:
        """The Fiat-Shamir statement. MUST be what the prover/verifier use.

        Shape/relation parameters (bit_width, account_count) are included so a
        proof for one shape cannot be replayed as a proof for another.
        """
        hasher = hashlib.shake_256()
        hasher.update(STATEMENT_DOMAIN)
        hasher.update(_put_uint(len(self.chain_id), 2))
        hasher.update(self.chain_id)
        hasher.update(self.prev_state_root)
        hasher.update(_put_uint(self.nonce, 8))
        hasher.update(_put_uint(self.expiry_height, 8))
        hasher.update(_put_uint(bit_width, 4))
        hasher.update(_put_uint(account_count, 4))
        return hasher.digest(32)

    def is_expired(self, current_height: int) -> bool:
        # A NaN height compared False and so never expired anything; True was
        # read as height 1; None and str left as TypeError.
        if isinstance(current_height, bool) or not isinstance(
                current_height, int):
            raise EnvelopeError("current_height must be an integer")
        return current_height > self.expiry_height


def envelope_statement(
    envelope: TransactionEnvelope, *, bit_width: int, account_count: int
) -> bytes:
    if not isinstance(envelope, TransactionEnvelope):
        raise EnvelopeError("not a transaction envelope")
    return envelope.statement(bit_width=bit_width, account_count=account_count)


def compute_txid(payload: bytes) -> bytes:
    """Canonical txid over the full encoded transaction."""
    # A bytearray gives the same txid as its bytes, and always did.
    if not isinstance(payload, (bytes, bytearray)):
        raise EnvelopeError("transaction payload must be bytes")
    hasher = hashlib.shake_256()
    hasher.update(TXID_DOMAIN)
    hasher.update(_put_uint(len(payload), 8))
    hasher.update(payload)
    return hasher.digest(32)


def _unreadable(envelope, current_height) -> str | None:
    """Why the guard cannot judge this pair at all, or None when it can."""
    if not isinstance(envelope, TransactionEnvelope):
        return "not a transaction envelope"
    if isinstance(current_height, bool) or not isinstance(current_height, int):
        return "current_height must be an integer"
    return None


@dataclass
class ReplayGuard:
    """Rejects duplicate (chain_id, nonce) pairs and expired transactions.

    Deliberately keyed on (chain_id, nonce) rather than txid: an attacker who
    can perturb any non-bound byte would get a fresh txid, so txid-only
    tracking is not replay protection. Since chain_id and nonce are bound into
    the statement, a duplicate pair cannot carry a different valid proof.

    TWO STORES, TWO POPULATIONS, NAMED APART. `seen` holds (chain_id, nonce)
    pairs with an integer nonce; `seen_txids` holds (chain_id, txid) pairs with
    a 32-byte digest. They are separate attributes because they answer
    different questions and a set holding both silently is a set nobody can
    read: `experimental_node` seeds its own admission check from `seen_txids`
    and never calls `check_and_record`, so it never touches `seen` at all.
    Merging them back into one attribute would make 'the node has recorded
    this transaction' and 'the nonce namespace has consumed 7' the same
    unlabelled fact, which is exactly what a reader cannot tell apart.

    `chain_id=b""` MEANS UNSCOPED, AND THAT IS A FAIL-OPEN DEFAULT. MEASURED
    2026-12-16 at `9fedc07`: the chain check was `if self.chain_id and ...`,
    so a guard built with no `chain_id` accepted envelopes from EVERY chain --
    three envelopes on chains A, B and C, all nonce 7, were all accepted by
    one guard -- while the sentence above promised it "rejects duplicate
    (chain_id, nonce) pairs" with no hint that chain scoping is optional. The
    two states were indistinguishable: the value is `b""` either way, there
    was no attribute saying which state the guard was in, and the accept
    reason was the bare string `"accepted"` in both. An empty `chain_id`
    cannot be a real scope -- `TransactionEnvelope.__post_init__` refuses it
    ("chain_id must not be empty (no domain separation)") -- so `b""` is
    unambiguously the unscoped sentinel, and the defect is that nothing said
    so rather than that the value is ambiguous.

    The store keys are NOT affected: `key = (envelope.chain_id, nonce)` still
    carries the envelope's own chain, so an unscoped guard never conflates two
    chains in one namespace. What it skips is the wrong-chain REFUSAL.

    Nothing in the shipped node reaches this default: `ExperimentalNode`
    validates `1 <= len(chain_id) <= 64` before constructing its guard, so the
    wildcard is a test-side convenience. It is stated here, published on the
    object as `chain_scoped`, and named in the accept reason so a caller who
    forgot the argument cannot read a clean verdict as a chain-bound one.
    """

    seen: set = None
    seen_txids: set = None
    chain_id: bytes = b""

    @property
    def chain_scoped(self) -> bool:
        """Whether this guard refuses envelopes from another chain.

        `False` means the guard accepts any chain, which is the fail-open
        default. It exists so a caller can ASK, rather than inferring the
        mode from `chain_id == b""` -- the same value a real chain id could
        never take, but an inference a reader should not have to make.
        """
        return bool(self.chain_id)


    def __post_init__(self) -> None:
        if self.seen is None:
            self.seen = set()
        if self.seen_txids is None:
            self.seen_txids = set()

    def check_and_record(
        self, envelope: TransactionEnvelope, current_height: int
    ) -> tuple[bool, str]:
        refusal = _unreadable(envelope, current_height)
        if refusal is not None:
            return False, refusal
        if self.chain_scoped and envelope.chain_id != self.chain_id:
            return False, (
                f"wrong chain: envelope {envelope.chain_id!r} != node "
                f"{self.chain_id!r}"
            )
        if (envelope.is_expired(current_height)
                and current_height.bit_length() > 4096):
            # An integer this wide cannot always be printed by the lines below.
            return False, (
                f"expired: height of {current_height.bit_length()} bits > "
                f"expiry {envelope.expiry_height}"
            )
        if envelope.is_expired(current_height):
            return False, (
                f"expired: height {current_height} > expiry "
                f"{envelope.expiry_height}"
            )
        key = (envelope.chain_id, envelope.nonce)
        if key in self.seen:
            return False, (
                f"replay: nonce {envelope.nonce} already used "
                "(recorded in this guard's own nonce store, which has no "
                "production caller -- the node's replay key is "
                "(chain_id, txid), not this store)"
            )
        self.seen.add(key)
        # The accept reason states its own scope. An unscoped guard that said
        # plain "accepted" was indistinguishable from a chain-bound one to
        # every caller reading the reason, which is the shape this module's
        # docstring already commits to for its store populations.
        #
        # THE REFUSAL REASON STATED ITS OWN STORE FOR THE SAME REASON, and
        # 2026-12-06 measured the asymmetry: the accept half was repaired on
        # 2026-12-06 and the refusal half was left as the bare
        # "replay: nonce N already used". A caller reading
        # `(False, 'replay: nonce 7 already used')` cannot tell whether the
        # NODE refused the transaction -- enforcement -- or a guard with zero
        # production callers did, which is the fact LIMITATIONS 3 publishes
        # and the reason string was hiding.
        if self.chain_scoped:
            return True, "accepted"
        return True, (
            "accepted (guard is unscoped: chain_id was not supplied, so no "
            "envelope was checked against a chain)"
        )


__all__ = [
    "EnvelopeError",
    "ReplayGuard",
    "STATEMENT_DOMAIN",
    "TXID_DOMAIN",
    "TransactionEnvelope",
    "compute_txid",
    "envelope_statement",
]
