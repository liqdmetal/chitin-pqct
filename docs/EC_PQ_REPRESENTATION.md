# EC and PQ representations: a comparison, NOT an equivalence

Roadmap P4: "Compare EC and PQ representations without claiming equivalence."

That sentence has two halves and the second is the load-bearing one. An EC
signature and a PQ signature are both byte strings with a length, and comparing
those lengths is arithmetic. Comparing what they MEAN is not arithmetic, and any
sentence that slides from one to the other is the defect this document exists to
avoid.

## 1. What is NOT claimed

Stated first, because a reader who skims a table of numbers will otherwise supply
the equivalence himself.

- **No security equivalence.** ML-DSA-65 (FIPS 204) and a secp256k1/Ed25519
  signature do not rest on comparable assumptions. Lattice schemes rest on
  Module-LWE and Module-SIS; EC signatures rest on the discrete logarithm
  problem on a specific curve. Nobody has a reduction between them in either
  direction, and the NIST category numbers (ML-DSA-65 is category 3) are a
  schedule of attack cost against the named models, not a conversion table.
- **No interchangeable encoding.** A 1,952-byte public key is not "an EC key with
  more bytes". Nothing in this tree parses one as the other, and no field is
  shared.
- **No substitutability at a call site.** `pqct.authorization` signs with
  ML-DSA-65 and verifies with it; a caller cannot swap an EC keypair in without
  changing the scheme, the wire format and the verifier.
- **No claim about relative performance.** Length is measured here. Verify cost,
  sign cost and keygen cost are not, and a length ratio says nothing about them.
- **No claim that PQ is "stronger".** It is different. A smaller key is not a
  weaker one; a longer signature is not a safer one.

## 2. What IS measured, and how

Every figure below is produced by running the code, not by copying a spec table.
The sizes for the PQ schemes are the tree's OWN constants
(`pqct.authorization.PUBLIC_KEY_SIZE` etc., re-exported from `pqcrypto`), so a
dependency bump that changes them breaks the pin instead of silently dating this
document. The EC figures come from `cryptography` in the same environment.

| representation | public key | secret key | signature | signature length |
|---|---|---|---|---|
| ML-DSA-65 (FIPS 204, cat. 3) | 1952 B | 4032 B | 3309 B | **fixed** |
| Ed25519 (RFC 8032) | 32 B | 32 B | 64 B | **fixed** |
| secp256k1 + ECDSA-SHA256 | 33 B compressed / 65 B uncompressed | 32 B | 69–72 B (DER) | **variable** |

Balance-recovery side, which is a KEM and not a signature at all:

| representation | public key | secret key | ciphertext | shared secret |
|---|---|---|---|---|
| ML-KEM-768 (FIPS 203, cat. 3) | 1184 B | 2400 B | 1088 B | 32 B |

## 3. The one structural difference that matters on the wire

**ECDSA in DER is variable-length and the PQ schemes here are fixed-length.**
Measured over 20,000 signatures, secp256k1 ECDSA produced lengths of 69, 70, 71
and 72 bytes (32 / 4,964 / 9,867 / 5,137 occurrences); ML-DSA-65 produced exactly
one length, 3,309, over 200 signatures across 200 fresh keypairs.

The 69 is worth stating rather than rounding away: an earlier draft of this
document recorded 70–72 from a 300-signature sample, which is what a small
sample looks like when it is trusted. The floor is 69 because DER drops a leading
zero byte when the high bit is clear in both integers, so the short case is rare
but real, and "the signature is at least 70 bytes" is the kind of assumption a
decoder would build on and then fail on.

That is not a curiosity, it changes what a parser may assume. A fixed-length
field can be read by offset. A variable-length one needs a length prefix or DER
parsing, and a decoder written against "the signature is 71 bytes" is wrong
roughly whenever it matters. Nothing in this tree decodes an ECDSA signature, so
nothing here is exposed; the fact is recorded because the comparison was asked
for and a comparison that omitted it would be the flattering half.

## 4. Where the bytes actually go in this tree

An account-mode signature is ML-DSA-65 only. There is no hybrid and no EC half,
so the honest statement of wire cost is the PQ row and nothing else:

- authorization signature: 3,309 B per transaction
- sender public key, where carried: 1,952 B
- recovery payload per note: 1,088 + 8 + 16 = 1,112 B (`docs/BALANCE_RECOVERY.md`)

For scale only: an Ed25519 signature is 64 B, so the signature alone is 51.7x
larger. That ratio is arithmetic on two measured lengths. It is **not** a
statement that the transaction is 51.7x more expensive to verify, and it is not a
statement about block space under compression, which is unmeasured here.

## 5. Consequences this comparison does support

1. **A per-transaction fixed overhead is now a named number**, so a block-space
   estimate can be computed rather than guessed.
2. **A decoder must not assume fixed signature length for an EC-type field**, and
   must assume it for ML-DSA-65. The two rules are different on purpose.
3. **A recovery layer is required and is separate** (ML-KEM-768, its own keypair,
   `docs/BALANCE_RECOVERY.md`). EC's usual "the signing key also does ECDH" shape
   does not transfer: ML-DSA-65 is signature-only, so nothing may be derived from
   it. That is the single largest representational gap and it is why the recovery
   key is a separate 1,184-byte public key rather than a reuse.

## 6. Open

- Verify/sign/keygen cost for both families on this hardware: unmeasured.
- Whether a hybrid (EC + PQ) is wanted at all: undecided, and out of scope here.
- Aggregation or batch verification: neither implemented, neither claimed.

Pinned by `tests/test_ec_pq_representation.py`, which re-derives every figure in
§2 from the live code and fails if this document and the code disagree. That same
file also carries a census over this document's prose which refuses any positive
assertion of an EC/PQ relation, and it tells such an assertion apart from a
denial, since §1 is made of denials.
