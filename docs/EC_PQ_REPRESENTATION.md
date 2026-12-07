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
| secp256k1 + ECDSA-SHA256 | 33 B compressed / 65 B uncompressed | 32 B | 68–72 B (DER) | **variable** |

Balance-recovery side, which is a KEM and not a signature at all:

| representation | public key | secret key | ciphertext | shared secret |
|---|---|---|---|---|
| ML-KEM-768 (FIPS 203, cat. 3) | 1184 B | 2400 B | 1088 B | 32 B |

## 3. The one structural difference that matters on the wire

**ECDSA in DER is variable-length and the PQ schemes here are fixed-length.**
Measured over 20,000 signatures, secp256k1 ECDSA produced lengths of 69, 70, 71
and 72 bytes (32 / 4,964 / 9,867 / 5,137 occurrences); ML-DSA-65 produced exactly
one length, 3,309, over 200 signatures across 200 fresh keypairs.

The floor is **68, not 69**, and both numbers were sample artefacts of exactly the
kind this paragraph exists to warn about. A DER signature is `6 + len(r) +
len(s)` with the two integers minimally encoded big-endian: 33 bytes when the top
bit is set (a `0x00` is prepended), 32 when it is clear, and 31 when the leading
byte is zero as well.

**The mechanism is NOT "both integers at 31 bytes", and an earlier draft of this
paragraph said it was.** A signature of length `S` needs `len(r) + len(s) = S - 6`,
so `S = 68` means that sum is 62 — which FIVE length pairs satisfy. "Both at 31"
is one of the five, and it carries 33 percent of 68-byte signatures, not all of
them. The `2^-16` the earlier draft quoted is the TOTAL 68-byte rate, which is a
factor of 3 larger than the both-at-31 half it was attributed to.

Derived from the secp256k1 group order rather than sampled. For a group element
uniform in `[0, n)`, the DER body is `L` bytes over two disjoint intervals —
"byte length `L`, top bit clear" and "byte length `L-1`, top bit set" — so

    P(len = L) = ( 127 * 2^(8L-8) + 2^(8L-9) ) / n

and `P(signature = S) = sum over a + b = S - 6 of P(len = a) * P(len = b)`:

| signature | probability | one in | routes |
|---|---|---|---|
| 72 B | 2^-2.00 | 4 | 1 |
| 71 B | 2^-1.01 | 2 | 2 |
| 70 B | 2^-2.00 | 4 | 3 |
| 69 B | 2^-9.01 | 514 | 4 |
| **68 B** | **2^-16.42** | **88,000** | **5** |
| 67 B | 2^-24.01 | 17 million | 6 |
| 64 B | 2^-47.20 | 1.6e14 | 9 |

The ordering is the part a single-mechanism story gets wrong: **68 is MORE likely
than 69**, because the count of routes falls by one per byte and the cross terms
carry 68 above where 69 sits. The 20,000-signature sample above expects 0.23
signatures of 68 bytes and 0.000 of 69 bytes, so both were invisible — and this
derivation reproduces that same sample's common lengths to within 3 percent
(derived 38.9 / 5,000 / 9,961 / 5,000 against observed 32 / 4,964 / 9,867 /
5,137), which is what makes the short rows trustworthy rather than asserted.

Verified independently against 400,000 fresh secp256k1 signatures: 68 B observed
**8** against 4.55 derived (Poisson), 69 B observed **828** against 778, and
70/71/72 within 0.4 percent. By route the eight 68-byte ones split (30,32)=3,
(31,31)=2, (32,30)=3 — cross terms outnumbering both-at-31, as deriving requires.

**68 is not a structural floor either, and the earlier draft called it one.** The
body is `6 + len(r) + len(s)` with nothing bounding `len(r)`, so
`encode_dss_signature(1, 1)` is a well-formed **8-byte** DER pair that round-trips
through `decode_dss_signature`. Two floors therefore have to be kept apart:

* **Encoding floor: 8 bytes.** Any well-formed DER pair, including one no signer
  would emit.
* **Signer floor: 68 bytes at ~1 in 88,000.** A real signer draws `r` and `s`
  uniformly from `[0, n)`, and 68 is the shortest length that a 20,000-signature
  sample should expect to notice and that a decoder can therefore be written
  against without an arbitrary rule. Below it the signer distribution falls away
  fast (67 at 1 in 17 million), so a decoder must STATE a rejection floor rather
  than infer one.

The rule for a decoder is unchanged and is the point of the table: **accept 68,
never assume 69 or 70, and treat anything below 68 as a stated rejection rather
than an accident.** What the table adds is that 68 must be accepted as one of five
length-pair shapes, not as one special case.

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
