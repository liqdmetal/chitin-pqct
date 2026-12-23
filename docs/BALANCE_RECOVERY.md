# Balance-recovery encryption layer

Roadmap P1's last unchecked item: *"Select and specify the separate
balance-recovery encryption layer."*

This document specifies it precisely enough that two independent implementations
would agree, which is this repo's own standard for a specification step. The
executable reference is `pqct/recovery.py`; every number below is re-derived from
the installed libraries by `tests/test_recovery.py`, so a library upgrade that
changes a size fails a test instead of quietly redefining the wire format.

## Why this layer has to exist separately

`docs/LITERATURE_REVIEW.md` §2 forbids conflating four objects. The commitment and
the signature were already separate; this is the one that was missing:

| Object | Module | What it gives |
|---|---|---|
| Commitment | `hmc.py` | public binding/hiding of an amount |
| **Encryption** | **`recovery.py`** | **the owner can read the amount** |
| Proof | `transaction_proof.py` | ZK evidence of range and conservation |
| Signature | `authorization.py` | authorization under a PQ identity |

A commitment cannot do this job. It is opened by whoever holds the opening, and in
a note-based scheme that is the **sender**. A receiver cannot open a commitment
addressed to them, so without this layer they learn what they were paid only
through an out-of-band channel — which is exactly what `authorization.py`'s own
docstring records as a known gap.

## Construction

```
recipient holds an ML-KEM-768 keypair (recovery key), separate from the
ML-DSA-65 keypair that authorizes spending.

seal(recipient_pk, amount, note_id):
    (ct, ss)  = ML-KEM-768.Encaps(recipient_pk)          ct: 1,088 B
    key       = SHAKE256("CHITIN-RECOVERY-KDF-V1" || ss || note_id, 32)
    nonce     = SHAKE256("CHITIN-RECOVERY-NONCE-V1" || ss || note_id, 12)
    body      = ChaCha20-Poly1305-Seal(key, nonce, u64be(amount), aad=note_id)
    payload   = ct || body                                1,112 B

open(recipient_sk, payload, note_id):
    ss        = ML-KEM-768.Decaps(recipient_sk, ct)
    key, nonce as above
    amount    = u64be(ChaCha20-Poly1305-Open(key, nonce, body, aad=note_id))
```

`note_id` is `pqct.authorization.Note.note_id` — the SAME value the spend path
uses, not a second note-identity hash. Two independent notions of "which note is
this" is the defect class that lets a bound field drift from the field it is
supposed to bind.

## Sizes, measured 2026-11-24

| Component | Bytes |
|---|---|
| ML-KEM-768 public key | 1,184 |
| ML-KEM-768 secret key | 2,400 |
| ML-KEM-768 ciphertext | 1,088 |
| shared secret | 32 |
| amount plaintext (u64) | 8 |
| ChaCha20-Poly1305 tag | 16 |
| **payload per note** | **1,112** |
| nonce | 12, **not transmitted** |

For scale: an ML-DSA-65 spending public key is 1,952 bytes, so adding a recovery
key grows a wallet by less than one spending key, and grows each note's data by
1,112 bytes.

Timing: keygen + encaps + decaps measure 0.13 ms each here, so a wallet can
recover a whole block's notes for its owner without a perceptible delay.

### Why the nonce is derived and not transmitted

A random nonce would add 12 bytes to every note for no gain. Deriving it from
`(ss, note_id)` is safe **only because the key is fresh per note**: every `seal`
encapsulates anew, so the shared secret — and therefore the key — has never been
used before. `seal` never accepts a caller-supplied shared secret, so a
`(key, nonce)` reuse cannot be constructed through this API. The test
`test_the_derived_nonce_is_actually_derived` pins the freshness that makes this
sound.

## Two traps, both measured

### 1. The spending key is not a KEM key

ML-DSA-65 public keys are 1,952 bytes; ML-KEM-768 public keys are 1,184. Beyond
the size, they are different algorithms over different structures with **no
defined function from one to the other**. Deriving a KEM key from a signing key
would be a bespoke construction with no analysis behind it, so
`RecoveryKeypair` is a separate object and `seal` refuses a wrong-length key
rather than truncating or hashing one into shape.

### 2. ML-KEM decapsulation never reports failure

Measured here: decapsulating a ciphertext under the **wrong** secret key returns
32 pseudorandom bytes in 0.06 ms with **no exception**, because ML-KEM uses
implicit rejection (FIPS 203). So "decaps returned" carries zero information
about whether the ciphertext is addressed to us.

A caller who tests for an exception will conclude that every ciphertext on the
chain is theirs. Only the AEAD tag distinguishes, and only after the KDF — which
is why `open_payload` is the only way in and why a failure raises the named
`AuthenticationFailed` rather than returning a plausible wrong number.

`AuthenticationFailed` is deliberately **one** error for three conditions (wrong
recovery key, different note, tampered body). Separating them would tell an
attacker which one they achieved, and the receiver can act identically in all
three cases: the payload cannot be trusted.

## The binding that is enforced here, and the one that is not

**Enforced:** the payload is bound to its note, twice. The note id is an input to
the key derivation and it is the AEAD associated data, and either one alone makes
a payload moved onto a different note fail to open. Three tests in
`tests/test_recovery.py` cover moving the whole payload, taking only the body,
and deriving under a different note id. None of them can tell whether the
associated data is there (measured 2026-12-23: all stay green without it), so
`tests/test_mutation_survivors_recovery.py` checks it separately.

**NOT enforced, and this module cannot enforce it:** the plaintext amount and the
committed amount are two encodings of one value, and *nothing in this tree checks
that they agree*. A malicious or buggy sender can commit 5 and encrypt 1,000,000;
the receiver will believe 1,000,000 while the chain believes 5. Both checks pass.

The repair belongs in the proof — bind the ciphertext to the commitment inside
the circuit — not here. A checker here would only compare a value against itself.
`tests/test_recovery.py::test_plaintext_and_commitment_are_not_linked` asserts
the mismatch is accepted, so this module is never mistaken for a fix.

## Status

Reference implementation. Toy-scope, no consensus change, no value. It is not in
the verifier's path at all: a verifier never sees the payload, so a transaction
without one is still valid. That is why its absence is easy to miss, and why it
is stated here as a **product requirement** rather than a consensus rule.

Open, and not addressed by this layer:

- the plaintext/commitment link above (needs the proof change);
- whether the recovery ciphertext is stored on-chain or distributed
  out-of-band (a policy decision, not a crypto one);
- key rotation and recovery-of-recovery (an account-lifecycle question);
- constant-time review of the wallet's decapsulation path.
