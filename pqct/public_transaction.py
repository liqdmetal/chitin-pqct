"""Public-only, canonical experimental transactions and pinned verifier policy.

There are deliberately no prover result, mask, witness or supplied-verdict
fields. The format is a breaking V2 research format, not production crypto.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, fields
from decimal import Decimal

from .authorization import Note, PUBLIC_KEY_SIZE, SIGNATURE_SIZE
from .binary_protocol1_ring import RingProtocol1Parameters, RingProtocol1Proof
from .hmc import HMCKey
from .protocol5 import Protocol5Parameters, Protocol5Proof, lambdas_can_wrap, modulus_is_prime
from .ring_commitment import EncodingError, RingElement
from .transaction_proof import PublicTransactionProof
from .tx_envelope import EnvelopeError, TransactionEnvelope
from .wire_codec import CodecError, _Reader, _put_uint, encode_vector, decode_element

MAGIC = b"CHITIN-PUBLIC-TX-EXPERIMENTAL-V2"
MAX_TRANSACTION_BYTES = 2 * 1024 * 1024
MAX_AMOUNTS = 32


def _decimal_field(value):
    """One canonical text form per Decimal VALUE, not per Decimal spelling.

    `str()` is not canonical: `Decimal("10")` and `Decimal("1E+1")` are the
    same NUMBER and serialize as "10" and "1E+1", so two implementations that
    agree on every bound would derive different profile ids for the same
    profile. That is a cross-context defect: the profile id is what a proof is
    bound to, so a disagreement about its spelling is a disagreement about
    which proofs are valid.

    Plain notation, trailing zeros trimmed, so equal values collapse and
    distinct values stay distinct. Bounded: a pathological exponent falls back
    to the exponent form rather than materializing a million digits.
    """
    if not value.is_finite():
        return str(value)
    if value == 0:
        return "0"            # also collapses Decimal("-0") onto "0"
    # Bound on the EXPONENT, not on the printed length: real profile bounds are
    # ~100-digit plain decimals, so a length test would push legitimate bounds
    # onto the fallback and move every profile id. A pathological exponent is
    # the thing that must not be materialised.
    if value.adjusted() > 64 or value.adjusted() < -64:
        return str(value.normalize())
    plain = format(value, "f")
    if "." in plain:
        plain = plain.rstrip("0").rstrip(".")
    return plain or "0"


def _printable(value) -> bool:
    """Whether the profile id can print this field without leaving the
    decimal context or the int-to-text digit limit."""
    if isinstance(value, int) and not isinstance(value, bool):
        return -10 ** 100 < value < 10 ** 100
    if isinstance(value, Decimal) and value.is_finite() and value != 0:
        return -100 <= value.adjusted() < 100
    return True


def _policy_fields(value):
    out = {}
    for field in fields(value):
        raw = getattr(value, field.name)
        if isinstance(raw, bytes):
            out[field.name] = raw.hex()
        elif isinstance(raw, Decimal):
            out[field.name] = _decimal_field(raw)
        else:
            out[field.name] = str(raw)
    return out


@dataclass(frozen=True)
class VerifierConfig:
    """One operator-pinned research relation; transaction input cannot relax it.

    A configuration fixes the key, bounds, shape and input/output roles. A
    different shape requires an explicitly selected different profile.
    """

    key: HMCKey
    p1: RingProtocol1Parameters
    p5: Protocol5Parameters
    signs: tuple[int, ...]
    allow_proof_only: bool = False

    def __post_init__(self):
        if (type(self.signs) is not tuple or not 1 <= len(self.signs) <= MAX_AMOUNTS
                or any(type(s) is not int or s not in (-1, 1) for s in self.signs)
                or 1 not in self.signs or -1 not in self.signs):
            raise ValueError("profile needs bounded input/output roles")
        if (not isinstance(self.key, HMCKey)
                or not isinstance(self.p1, RingProtocol1Parameters)
                or not isinstance(self.p5, Protocol5Parameters)):
            raise ValueError("profile key and parameter sets have the wrong type")
        if type(self.allow_proof_only) is not bool:
            raise ValueError("allow_proof_only must be a bool")
        if (self.key.message_width != self.p5.k
                or self.key.randomness_width != self.p5.m
                or self.key.params.n != self.p5.d
                or len(self.signs) != self.p5.account_count
                or sum(abs(s) for s in self.signs) != self.p5.omega_l1
                or not 1 <= self.p5.k <= 64
                or not 1 <= self.key.randomness_width <= 64
                or not 1 <= self.key.ring_rows <= 64):
            raise ValueError("profile key, shape and conservation parameters disagree")
        if lambdas_can_wrap(self.p5.omega_l1, self.key.params.q):
            # No proof under such a profile can be made or accepted.
            raise ValueError("profile lambda vector can wrap modulo q")
        if not modulus_is_prime(self.key.params.q):
            raise ValueError("profile ring modulus must be prime")
        if self.p5.k < 2:
            # Protocol 5's cycle mask needs one sampled coordinate, so a
            # one-bit profile could never prove or verify anything.
            raise ValueError("profile bit width must be at least 2")
        bounds = (self.p1.g_bound, self.p1.zg_bound, self.p1.zb_bound,
                  self.p5.f_bound, self.p5.z_bound)
        if any(isinstance(bound, bool) or not isinstance(bound, (int, Decimal))
               for bound in bounds):
            raise ValueError("profile bounds must be Decimal or int")
        if any(not Decimal(bound).is_finite() for bound in bounds):
            raise ValueError("profile bounds must be finite")
        # The profile id prints each bound, which for 1E+999999999 raised
        # decimal.Overflow, also from decode_transaction.
        if any(Decimal(bound) != 0 and not -100 <= Decimal(bound).adjusted() < 100
               for bound in bounds):
            raise ValueError("profile bounds must lie between 10**-100 and 10**100")
        # The profile id prints every field of both parameter sets, not only
        # the bounds: a phi of 1E+999999999 set past its own constructor raised
        # decimal.Overflow there, and an integer of 5,000 digits the ValueError
        # of int-to-text conversion.
        for parameters in (self.p1, self.p5):
            for field in fields(parameters):
                if not _printable(getattr(parameters, field.name)):
                    raise ValueError(
                        f"profile parameter {field.name} must lie between "
                        f"10**-100 and 10**100")
        self.key.encode()  # bounded, canonical parameter encoding

    @property
    def profile_id(self) -> bytes:
        body = json.dumps({"p1": _policy_fields(self.p1), "p5": _policy_fields(self.p5),
                           "signs": self.signs, "proof_only": self.allow_proof_only},
                          sort_keys=True, separators=(",", ":")).encode("ascii")
        return hashlib.sha3_256(b"CHITIN-VERIFIER-PROFILE-V2" + self.key.encode() + body).digest()

    @property
    def input_positions(self):
        return tuple(i for i, sign in enumerate(self.signs) if sign == 1)

    @property
    def output_positions(self):
        return tuple(i for i, sign in enumerate(self.signs) if sign == -1)


def transaction_statement(config: VerifierConfig, envelope: TransactionEnvelope) -> bytes:
    return hashlib.sha3_256(
        b"CHITIN-TRANSACTION-STATEMENT-V2" + config.profile_id
        + envelope.statement(bit_width=config.p5.k, account_count=len(config.signs))
    ).digest()


def _foreign(element, params) -> bool:
    # 12289.0 equals 12289 and a signalling NaN raises when compared, so the
    # types are settled before the values.
    own = element.params
    return (type(own) is not type(params)
            or any(type(value) is not int for value in (own.n, own.q, own.k))
            or own != params)


def _encoded(elements, params) -> bytes:
    # Rebuilt over the pinned ring, so that each element passes its own
    # constructor's checks again: the codec turns a coefficient into an int,
    # and 1.9 would be written as 1.
    try:
        rebuilt = tuple(RingElement(e.coeffs, params) for e in elements)
        if any(type(c) is not int for e in rebuilt for c in e.coeffs):
            raise EncodingError("coefficients must be plain integers")
        return encode_vector(rebuilt)
    except EncodingError as error:
        raise CodecError(f"ring element is not canonical: {error}") from error


def note_commitment(config: VerifierConfig, row) -> bytes:
    if not isinstance(row, (tuple, list)) or any(type(e) is not RingElement for e in row):
        raise CodecError("note commitment does not match profile")
    if len(row) != config.key.ring_rows or any(_foreign(e, config.key.params) for e in row):
        raise CodecError("note commitment does not match profile")
    return b"CHITIN-NOTE-COMMITMENT-V2" + config.profile_id + _encoded(row, config.key.params)


@dataclass(frozen=True)
class PublicTransaction:
    profile_id: bytes
    envelope: TransactionEnvelope
    proof: PublicTransactionProof
    spent_note_ids: tuple[bytes, ...] = ()
    created_notes: tuple[Note, ...] = ()
    signatures: tuple[bytes, ...] = ()
    proof_only: bool = False

    def encode(self, config: VerifierConfig) -> bytes:
        return encode_transaction(self, config)

    def authorization_payload(self, config: VerifierConfig) -> bytes:
        # This covers every public proof byte, every note and the chain context.
        return b"CHITIN-TRANSACTION-AUTH-V2" + encode_transaction(self, config, unsigned=True)


def _vector(elements, count, config):
    if type(elements) is not tuple or any(type(e) is not RingElement for e in elements):
        raise CodecError("proof vector does not match pinned shape")
    if len(elements) != count or any(_foreign(e, config.key.params) for e in elements):
        raise CodecError("proof vector does not match pinned shape")
    return _encoded(elements, config.key.params)


def _read_vector(reader, count, config):
    if reader.uint(4) != count:
        raise CodecError("proof vector does not match pinned shape")
    needed = count * config.key.params.n * ((config.key.params.q.bit_length() + 7) // 8)
    if needed > len(reader.data) - reader.pos:
        raise CodecError("truncated proof vector")
    return tuple(decode_element(reader, config.key.params) for _ in range(count))


def encode_transaction(tx: PublicTransaction, config: VerifierConfig, *, unsigned=False) -> bytes:
    if type(tx) is not PublicTransaction or type(tx.proof) is not PublicTransactionProof:
        raise CodecError("only public transaction/proof types may be encoded")
    # The decoder judges bytes; this judges objects, so what it lets through by
    # type it would otherwise write for the decoder to refuse, or leak from.
    if type(tx.envelope) is not TransactionEnvelope:
        raise CodecError("only a transaction envelope may be encoded")
    if (any(type(part) is not bytes for part in (
                tx.profile_id, tx.envelope.chain_id, tx.envelope.prev_state_root))
            or any(type(part) is not int for part in (
                tx.envelope.nonce, tx.envelope.expiry_height))):
        raise CodecError("profile id or envelope field has the wrong type")
    try:
        TransactionEnvelope(tx.envelope.chain_id, tx.envelope.prev_state_root,
                            tx.envelope.nonce, tx.envelope.expiry_height)
    except EnvelopeError as error:
        raise CodecError(f"transaction envelope is not canonical: {error}") from error
    if (type(tx.proof.bit_width) is not int or type(tx.proof.signs) is not tuple
            or any(type(s) is not int for s in tx.proof.signs)
            or any(not isinstance(part, (tuple, list)) for part in (
                tx.proof.bit_commitments, tx.proof.binary_proofs,
                tx.spent_note_ids, tx.created_notes, tx.signatures))):
        raise CodecError("transaction parts have the wrong type")
    proof = tx.proof
    count, rows, width = len(config.signs), config.key.ring_rows, config.key.randomness_width
    if (tx.profile_id != config.profile_id or proof.bit_width != config.p5.k
            or proof.signs != config.signs or len(proof.bit_commitments) != count
            or len(proof.binary_proofs) != count or type(tx.proof_only) is not bool):
        raise CodecError("transaction does not match pinned verifier profile")
    if tx.proof_only:
        if not config.allow_proof_only or tx.spent_note_ids or tx.created_notes or tx.signatures:
            raise CodecError("proof-only mode is disabled or contains note transfers")
    elif (len(tx.spent_note_ids) != len(config.input_positions)
          or len(tx.created_notes) != len(config.output_positions)
          or (not unsigned and len(tx.signatures) != len(tx.spent_note_ids))):
        raise CodecError("note roles/counts differ from proof roles")
    out = bytearray(MAGIC + tx.profile_id + tx.envelope.encode())
    out += bytes((int(tx.proof_only),)) + _put_uint(proof.bit_width, 2) + _put_uint(count, 2)
    out += bytes(1 if s == 1 else 0 for s in proof.signs)
    for row in proof.bit_commitments:
        out += _vector(row, rows, config)
    for binary in proof.binary_proofs:
        if type(binary) is not RingProtocol1Proof:
            raise CodecError("private prover result is not a public binary proof")
        for vector in (binary.commitment_e, binary.commitment_f, binary.commitment_g):
            out += _vector(vector, rows, config)
        if not isinstance(binary.responses_g, (tuple, list)):
            raise CodecError("one binary proof required per amount")
        if len(binary.responses_g) != 1:
            raise CodecError("one binary proof required per amount")
        out += _vector(binary.responses_g[0], proof.bit_width, config)
        out += _vector(binary.response_zg, width, config)
        out += _vector(binary.response_zb, width, config)
    if type(proof.conservation) is not Protocol5Proof:
        raise CodecError("private prover result is not a public conservation proof")
    out += _vector(proof.conservation.commitment_d, rows, config)
    out += _vector(proof.conservation.response_tail, proof.bit_width - 1, config)
    out += _vector(proof.conservation.response_z, width, config)
    out += _put_uint(len(tx.spent_note_ids), 2)
    for note_id in tx.spent_note_ids:
        if type(note_id) is not bytes or len(note_id) != 32:
            raise CodecError("input note ID must be 32 bytes")
        out += note_id
    out += _put_uint(len(tx.created_notes), 2)
    for index, note in enumerate(tx.created_notes):
        if (type(note) is not Note or type(note.index) is not int
                or any(type(part) is not bytes for part in (
                    note.commitment, note.owner, note.created_by))):
            raise CodecError("output note has the wrong type")
        if len(note.commitment) != len(note_commitment(config, proof.bit_commitments[0])):
            raise CodecError("output commitment size differs from profile")
        if (note.created_by != transaction_statement(config, tx.envelope)
                or note.index != index or len(note.owner) != PUBLIC_KEY_SIZE):
            raise CodecError("output note creation context/index is not canonical")
        out += _put_uint(len(note.commitment), 4) + note.commitment + note.owner
        out += note.created_by + _put_uint(note.index, 4)
    signatures = () if unsigned else tx.signatures
    out += _put_uint(len(signatures), 2)
    for signature in signatures:
        if type(signature) is not bytes or len(signature) != SIGNATURE_SIZE:
            raise CodecError("invalid signature encoding length")
        out += signature
    if len(out) > MAX_TRANSACTION_BYTES:
        raise CodecError("transaction exceeds byte limit")
    return bytes(out)


def decode_transaction(payload: bytes, config: VerifierConfig) -> PublicTransaction:
    if type(payload) is not bytes or len(payload) > MAX_TRANSACTION_BYTES:
        raise CodecError("transaction must be bounded bytes")
    reader = _Reader(payload)
    if reader.take(len(MAGIC)) != MAGIC:
        raise CodecError("unsupported transaction format")
    profile = reader.take(32)
    if profile != config.profile_id:
        raise CodecError("unknown verifier profile")
    envelope = TransactionEnvelope.decode(reader)
    mode, bit_width, count = reader.uint(1), reader.uint(2), reader.uint(2)
    if mode not in (0, 1) or bit_width != config.p5.k or count != len(config.signs):
        raise CodecError("transaction shape does not match profile")
    encoded_signs = reader.take(count)
    if any(s not in (0, 1) for s in encoded_signs):
        raise CodecError("noncanonical role")
    signs = tuple(1 if s else -1 for s in encoded_signs)
    if signs != config.signs:
        raise CodecError("transaction roles differ from profile")
    rows, width = config.key.ring_rows, config.key.randomness_width
    commitments = tuple(_read_vector(reader, rows, config) for _ in range(count))
    binaries = tuple(RingProtocol1Proof(
        _read_vector(reader, rows, config), _read_vector(reader, rows, config),
        _read_vector(reader, rows, config), (_read_vector(reader, bit_width, config),),
        _read_vector(reader, width, config), _read_vector(reader, width, config),
    ) for _ in range(count))
    conservation = Protocol5Proof(_read_vector(reader, rows, config),
        _read_vector(reader, bit_width - 1, config), _read_vector(reader, width, config))
    inputs = reader.uint(2)
    if inputs != (0 if mode else len(config.input_positions)):
        raise CodecError("input count differs from profile")
    spent = tuple(reader.take(32) for _ in range(inputs))
    outputs = reader.uint(2)
    if outputs != (0 if mode else len(config.output_positions)):
        raise CodecError("output count differs from profile")
    notes = []
    commitment_size = len(note_commitment(config, commitments[0]))
    for _ in range(outputs):
        if reader.uint(4) != commitment_size:
            raise CodecError("output commitment size differs from profile")
        notes.append(Note(reader.take(commitment_size), reader.take(PUBLIC_KEY_SIZE),
                          reader.take(32), reader.uint(4)))
    signature_count = reader.uint(2)
    if signature_count != inputs:
        raise CodecError("signature count differs from input count")
    signatures = tuple(reader.take(SIGNATURE_SIZE) for _ in range(signature_count))
    reader.finish()
    tx = PublicTransaction(profile, envelope, PublicTransactionProof(
        bit_width, commitments, binaries, conservation, signs), spent, tuple(notes), signatures, bool(mode))
    if encode_transaction(tx, config) != payload:
        raise CodecError("noncanonical transaction encoding")
    return tx
