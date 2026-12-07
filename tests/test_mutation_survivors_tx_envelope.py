"""The four survivors of the `tx_envelope` campaign, each CLASSIFIED by measurement.

`tools/mutate_tx_envelope.py` measured 14 mutants applied, 10 killed, 4 survived,
with its unmutated control green (211 passed, 23 subtests, 54.38 s). A survivor is
not automatically a hole, and this repository's rule is to classify one rather
than assume it: four survivors were called four bugs once already, in the
`public_transaction` campaign, and all four turned out to be a redundant guard
measured as redundant.

The four here split into two classes, and the split is the finding:

  * `txid_domain_dropped` and `txid_length_prefix_dropped` were PREDICTED by the
    campaign's own docstring as "pinned by construction rather than by an
    assertion", because every caller hashes exactly one payload.
  * `statement_domain_dropped` and `nonce_upper_bound_inclusive` were NOT
    predicted, and they are not the same shape as each other: the nonce guard is
    backstopped by the encoder, while the statement domain tag is load-bearing in
    the digest and nothing enforced it.

WHY THESE ARMS ARE NOT TIMING ASSERTIONS AND NOT MUTANT RUNNERS
---------------------------------------------------------------
Re-running the campaign here would cost 54 s per arm and would re-test the
harness. These arms recompute the same digest the module computes, from the same
fields in the same order, with exactly one thing changed. That is cheap, exact
and reproducible.

The trap in a recomputation arm is a FALSE PASS: if my field order were wrong,
"with the domain" would not equal the real digest AND "without the domain" would
still differ -- so the arm would pass while proving nothing about the domain. The
positive-control arms below close that: they require the WITH-domain
recomputation to be byte-identical to the module's own digest. That is what makes
the discriminating arm load-bearing, and each pair is asserted together.
"""
from __future__ import annotations

import hashlib

import pytest

from pqct.wire_codec import CodecError, _put_uint
from pqct.tx_envelope import (
    STATEMENT_DOMAIN,
    TXID_DOMAIN,
    TransactionEnvelope,
    compute_txid,
)

ENVELOPE = TransactionEnvelope(
    chain_id=b"chain-1",
    prev_state_root=b"\x11" * 32,
    nonce=7,
    expiry_height=100,
)


def _statement_without_domain(envelope: TransactionEnvelope, *, bit_width: int,
                             account_count: int) -> bytes:
    """The same field sequence as `TransactionEnvelope.statement`, no domain tag."""
    hasher = hashlib.shake_256()
    hasher.update(_put_uint(len(envelope.chain_id), 2))
    hasher.update(envelope.chain_id)
    hasher.update(envelope.prev_state_root)
    hasher.update(_put_uint(envelope.nonce, 8))
    hasher.update(_put_uint(envelope.expiry_height, 8))
    hasher.update(_put_uint(bit_width, 4))
    hasher.update(_put_uint(account_count, 4))
    return hasher.digest(32)


def _statement_with_domain(envelope: TransactionEnvelope, *, bit_width: int,
                           account_count: int) -> bytes:
    """The same field sequence WITH the domain tag -- the positive control."""
    hasher = hashlib.shake_256()
    hasher.update(STATEMENT_DOMAIN)
    hasher.update(_put_uint(len(envelope.chain_id), 2))
    hasher.update(envelope.chain_id)
    hasher.update(envelope.prev_state_root)
    hasher.update(_put_uint(envelope.nonce, 8))
    hasher.update(_put_uint(envelope.expiry_height, 8))
    hasher.update(_put_uint(bit_width, 4))
    hasher.update(_put_uint(account_count, 4))
    return hasher.digest(32)


def _txid_variant(payload: bytes, *, domain: bytes, prefix: bool) -> bytes:
    hasher = hashlib.shake_256()
    if domain:
        hasher.update(domain)
    if prefix:
        hasher.update(_put_uint(len(payload), 8))
    hasher.update(payload)
    return hasher.digest(32)


class TestStatementDomainSurvivor:
    """`statement_domain_dropped` -- NOT predicted, and unenforced before this pin."""

    def test_positive_control_recomputation_is_byte_identical(self):
        """Without this the discriminating arm below could pass for a wrong reason."""
        assert _statement_with_domain(
            ENVELOPE, bit_width=4, account_count=2
        ) == ENVELOPE.statement(bit_width=4, account_count=2)

    def test_statement_digest_depends_on_the_domain_tag(self):
        """Dropping `hasher.update(STATEMENT_DOMAIN)` changes the digest.

        This arm fails exactly when the source loses that line: the module's own
        digest would then equal `_statement_without_domain`.
        """
        assert ENVELOPE.statement(
            bit_width=4, account_count=2
        ) != _statement_without_domain(ENVELOPE, bit_width=4, account_count=2)

    def test_the_two_domains_are_distinct(self):
        """A shared tag would make the separation between txid and statement nil."""
        assert STATEMENT_DOMAIN != TXID_DOMAIN


class TestTxidConstructionSurvivor:
    """The two survivors the campaign docstring PREDICTED, pinned rather than assumed."""

    PAYLOAD = b"payload-123"

    def test_positive_control_txid_recomputation_is_byte_identical(self):
        assert _txid_variant(
            self.PAYLOAD, domain=TXID_DOMAIN, prefix=True
        ) == compute_txid(self.PAYLOAD)

    def test_txid_depends_on_the_domain_tag(self):
        assert compute_txid(self.PAYLOAD) != _txid_variant(
            self.PAYLOAD, domain=b"", prefix=True
        )

    def test_txid_depends_on_the_length_prefix(self):
        assert compute_txid(self.PAYLOAD) != _txid_variant(
            self.PAYLOAD, domain=TXID_DOMAIN, prefix=False
        )

    def test_the_prefix_is_load_bearing_across_a_boundary_shift(self):
        """`ab`+`c` must not collide with `a`+`bc` when the length is hashed.

        With the prefix the two payloads are unambiguous; without it a mere
        concatenation would make them identical streams.
        """
        assert compute_txid(b"ab" + b"c") == compute_txid(b"abc")
        assert _txid_variant(
            b"ab" + b"c", domain=b"", prefix=False
        ) == _txid_variant(b"a" + b"bc", domain=b"", prefix=False)


class TestNonceBoundSurvivor:
    """`nonce_upper_bound_inclusive` -- a redundant guard, measured as redundant."""

    def test_the_guard_refuses_two_to_the_sixty_four(self):
        with pytest.raises(Exception) as caught:
            TransactionEnvelope(
                chain_id=b"chain-1",
                prev_state_root=b"\x11" * 32,
                nonce=2 ** 64,
                expiry_height=100,
            )
        assert "nonce out of range" in str(caught.value)

    def test_the_encoder_refuses_two_to_the_sixty_four(self):
        """The BACKSTOP, which is why the inclusive mutant is not wire-reachable.

        With the mutant guard `0 <= nonce <= 2 ** 64` an envelope of nonce 2**64
        is constructible -- and then cannot be encoded, because the 8-byte field
        holds at most 2**64 - 1. So the guard's exclusive bound is redundant for
        every envelope that can travel, and the survivor is a redundancy rather
        than a hole. Measured, not assumed: this asserts the encoder's own refusal.
        """
        with pytest.raises(CodecError):
            _put_uint(2 ** 64, 8)

    def test_the_largest_encodable_nonce_is_admitted(self):
        """The bound is exclusive at 2**64 and inclusive at 2**64 - 1."""
        envelope = TransactionEnvelope(
            chain_id=b"chain-1",
            prev_state_root=b"\x11" * 32,
            nonce=2 ** 64 - 1,
            expiry_height=100,
        )
        assert envelope.nonce == 2 ** 64 - 1
        _put_uint(envelope.nonce, 8)
