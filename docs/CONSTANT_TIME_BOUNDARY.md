# Constant-time and side-channel boundary

Roadmap P3: *"Add constant-time and side-channel review for secret operations."*
That item is NOT one thing, and its own text says so: it records the secret
COMPARISON as reviewed and repaired, and states that *"the rest is not."*

This document exists because the rest had no artefact. The facts were spread
across four roadmap paragraphs and three test files, and a reader asking the one
question that matters — **where is a constant-time property claimed, and where is
it merely hoped for?** — had no single place to look. Every number here is
re-derived from the installed libraries or from the tree by
`tests/test_constant_time_boundary.py`, so a dependency upgrade or a new call
site fails a test instead of quietly widening the claim.

## 1. Three states, and nothing in between

Every operation in this tree that consumes a secret, or a value derived from one,
is in exactly one of these. There is no fourth state and no "probably fine".
THE POPULATION, NOT A SAMPLE: this sentence used to stand over a §2 that
enumerated only the third-party families, and read as if those were everything.
They are 8 of 35 measured call sites. §2 now carries the arithmetic in three
family tables and states the total, so "every" can be checked against a number
rather than against the word.

| state | meaning | how it is known |
|---|---|---|
| **LOCAL-HARDENED** | implemented in this tree, and the property is pinned by a test that fails if the property breaks | a test asserts it |
| **DELEGATED-UNMEASURED** | implemented by a third party, and its constant-time property is **not measured here** | the boundary is enumerated in §2 and the census pins the list |
| **REFERENCE-LEAKY** | implemented here, research-reference, **measured to leak** and not claimed otherwise | an instrument reports the leak by operation count |

A fourth state — "delegated and therefore safe" — is the one this document
refuses to create. Delegation transfers the *implementation* to a dependency; it
transfers none of the knowledge about it.

## 2. The delegation surface, enumerated

**Measured 2026-12-08, by AST over `pqct/*.py`** (not by grep: a mention in a
docstring is not a call). The delegation surface is TWO families, and until
2026-12-03 this section named only the first while §1 claimed to cover both:

**(a) The post-quantum primitives.** Exactly six call sites:

| file:line | call | operates on a secret? |
|---|---|---|
| `pqct/authorization.py:130` | `ml_dsa_65.keygen()` | produces one |
| `pqct/authorization.py:148` | `ml_dsa_65.sign()` | **takes** the signing secret |
| `pqct/authorization.py:163` | `ml_dsa_65.verify()` | public only |
| `pqct/recovery.py:212` | `ml_kem_768.keygen()` | produces one |
| `pqct/recovery.py:369` | `ml_kem_768.encaps()` | produces a shared secret |
| `pqct/recovery.py:411` | `ml_kem_768.decaps()` | **takes** the recovery secret |

**(b) The AEAD that seals the amount.** Exactly two call sites, both in
`pqct/recovery.py`, and both operate on the KEM-derived key and the recovered
plaintext:

| file:line | call | operates on a secret? |
|---|---|---|
| `pqct/recovery.py:376` | `ChaCha20Poly1305(key).encrypt()` | **takes** the derived key |
| `pqct/recovery.py:417` | `ChaCha20Poly1305(key).decrypt()` | **takes** the derived key |

WHY (b) IS ITS OWN PARAGRAPH. It was missing, and §1's *"every secret-touching
operation ... is in exactly one of these"* was therefore false: two calls on key
material were in NO state, and MEASURED 2026-12-03 a THIRD AEAD call site added
to `pqct/recovery.py` left the census green (11 passed) because it scanned only
`ml_dsa_65`/`ml_kem_768`. That is the fabricated-complete direction this
repository keeps closing: a boundary document that enumerates the family someone
thought of and over-claims for the family nobody did.

(b) IS ALSO UNMEASURABLE HERE, for a reason that must be stated rather than
inherited. `cryptography` is compiled too — one `_rust.pyd` beside 78 Python
modules — so the ChaCha20-Poly1305 core is native code this repository does not
contain, and the same "a Python harness would measure the wrapper" argument
applies. The two families are separate claims because they are separate
dependencies: a `pqcrypto` review says nothing about `cryptography`, and an
upstream constant-time assessment of one must not be read as covering the other.

Eight are third-party. The count above is the third-party subtotal and NOT the
whole surface, which is the distinction §1 now makes. `ml_kem_768.decaps`,
`ml_dsa_65.sign` and the two AEAD calls are the four that touch a long-term
secret or a key derived from one, so they are the four a timing leak would hurt
most. Both sets are pinned, so a ninth arriving — the natural shape of a future
fix — fails the build until someone decides which state it is in.

**(c) The standard-library hashing and RNG surface.** TWENTY-FIVE call sites across
seventeen modules, and this family was absent from this document until it was
measured: by AST over `pqct/*.py` with import aliases resolved, `hashlib` 24,
`hmac` 2, `secrets` 1 — 27 sites, of which the 2 `hmac.compare_digest` calls are
§3's LOCAL-HARDENED comparison layer and are counted there rather than here. The
25 are:

| family | calls | sites |
|---|---|---|
| `hashlib.shake_256` | 16 | `authorization.py:138,237,258`, `challenge.py:126`, `experimental_node.py:49,53`, `gaussian.py:200`, `matrix_generation.py:27`, `protocol1_sampling.py:71`, `recovery.py:233`, `ring_challenge.py:94,107`, `tx_envelope.py:144,177`, `zeta_grinding.py:91,97` |
| `hashlib.sha256` | 6 | `binary_hmc.py:121`, `binary_protocol1.py:149`, `hmc_transcript.py:67`, `reduced_transcript.py:163`, `ring_commitment.py:316`, `shvzk_empirical_stats.py:85` |
| `hashlib.sha3_256` | 2 | `public_transaction.py:153,165` |
| `secrets.randbelow` | 1 | `reduced_transcript.py:34` |

A CENSUS IS ONLY AS GOOD AS ITS BINDING FORMS, and the first draft of this table
was itself a sample: it scanned `hashlib.shake_256(...)` attribute calls only, so
every `from hashlib import sha256` binding was invisible and 11 sites in 10
modules were missing from a paragraph whose purpose is to be the population. The
scanner that produced this table resolves imports, and a control in the pin file
fails if it stops doing so.

ONE OF THEM IS FED A SECRET, and that is why the family cannot be left out.
`recovery.py:233` is the SHAKE256 inside `_derive`, and `_derive` is reached as
`_key_for(shared_secret, note_id)` and `_nonce_for(shared_secret, note_id)` from
`seal()` and `open_payload()`, where `shared_secret` is the `ml_kem_768.encaps` /
`decaps` output. So the KDF that turns the KEM secret into the AEAD key and nonce
hashes a secret with a standard-library primitive, and under the previous text it
fell outside all three states.

ITS STATE IS DELEGATED-UNMEASURED, for the same reason and by the same evidence
as (a): `hashlib.shake_256` resolves to `_hashlib.HASHXOF` — OpenSSL's native
implementation, not Python — so a Python-level harness here would time the
wrapper, exactly the wrong subject. The claim is therefore identical in shape to
the pqcrypto one and is stated the same way: whether OpenSSL's SHAKE256/SHA3 is
constant-time is **not verified by this repository**.

The other 24 are NOT given a constant-time claim, and that is a statement about
them rather than a gap: they hash or sample data that is public or an input whose
length is already public (note ids, statements, txids, grinding seeds, a
commitment challenge), and one is a CSPRNG draw. §5 records that explicitly so a
reader cannot mistake their absence from §3 for an oversight.

Thirty-three call sites are third-party plus standard-library (8 + 25), and the
total measured surface is 35 once §3's two comparisons are counted. The census in
`tests/test_constant_time_boundary.py` walks the imports rather than a
hand-written list, so a FOURTH family arriving — a direct `hashlib` call in a
module that had none, or a new dependency — fails the build until someone decides
which state it is in. That is the rule §6 states.

### Why no measurement here can reach them

`pqcrypto` is **a compiled extension, not Python**: `pqcrypto.pyd`, **2,618,880
bytes**, with only four `.py` files in the whole package (`__init__.py` ×3 and
`_base.py`). The ML-KEM and ML-DSA arithmetic therefore executes in native code
this repository does not contain.

That has a hard consequence, and it is the reason §2 is a list rather than a
sentence: **no instrument in this tree can observe the timing of that code.** A
Python-level harness measures the Python call overhead and the marshalling
around a native call, which is a measurement of the wrapper, not of the
algorithm. Reporting a flat ratio from such a harness would be an instrument
measuring the wrong subject — the defect class this repo keeps closing.

So the honest statement, and the one this document makes:

> The ML-KEM-768 and ML-DSA-65 implementations behind `pqcrypto` 1.0.0 have
> constant-time properties that are **not verified by this repository**. Whether
> they hold is a question for the upstream implementation and an independent
> reviewer, not for a test in `chitin-pqct`.

`rlwe`'s KEM and DSA are the two operations where a timing leak is most
damaging — signing and decapsulation both consume a long-term secret — so this
is stated plainly rather than buried.

## 3. What IS hardened here, and what that covers

The comparison layer, which is the one place this tree previously *created* an
oracle out of whole cloth:

- `Keypair.__eq__` (`pqct/authorization.py:116`) and `RecoveryKeypair.__eq__`
  (`pqct/recovery.py:204`) compare their secrets with `hmac.compare_digest`, and
  compare their public halves first.
- Both define `__hash__` over the PUBLIC key only, so hashing never walks key
  material.
- Pinned by `tests/test_constant_time_secret_comparison.py` (**14 tests**), whose
  discriminator is deterministic — a `bytes` subclass that logs every buffer
  dispatched to Python-level `==` — because a 1.43x timing assertion is flaky and
  a flaky test is a broken instrument.

Measured pre-fix, min of 5 × 20,000: early-diff **0.083 µs** vs late-diff
**0.119 µs** on the 2,400-byte secret (**1.43x**), 0.079 vs 0.135 on the 4,032-byte
secret (**1.71x**), with `compare_digest` at **1.00x** on the same input.

Reachability is stated rather than implied, and stated PRECISELY — because the
first version of this paragraph was wrong in a way worth recording. It claimed
"zero hits for `Keypair ==` / `== Keypair` across `pqct/`, `tests/`, `tools/`".
An AST census of real comparisons (an operand that is actually a `Keypair(...)` /
`RecoveryKeypair(...)` call, not a match on prose) measured:

| tree | real keypair comparisons |
|---|---|
| `pqct/` (production) | **0** |
| `tools/` | **0** |
| `tests/` | **4** — `test_constant_time_secret_comparison.py:231` and `:234` (`==`), `:242` and `:250` (`!=`) |

The four in `tests/` are the deliberate controls: two assert equality still WORKS, so a fix that refused everything would fail them, and two assert a differing secret or public key still reads as unequal, so one that always said equal would fail them. Neither class defines `__ne__`, so a `!=` dispatches to `__eq__` and reaches the same secret comparison; that is why the two `!=` controls are counted here beside the two `==` ones. So the accurate claim is narrower than the one first written: **no production path compares two keypairs** — `pqct/` and `tools/` are both zero — and every comparison in the tree is one of those four controls.

It is fixed because the property must hold before a caller exists, since the
natural thing a future caller writes — `if recovered == expected` — is exactly
the oracle.

## 4. Reference code that is measured to leak, and does not claim otherwise

These are research references. They are NOT constant-time and this document does
not suggest they are:

| path | leak | measured |
|---|---|---|
| `gaussian.sample_truncated` | iteration count is ONE-TO-ONE with the returned value — a local observer recovers the sample with no cryptanalysis | **x13.00** span, 13 distinct counts over a 13-value support |
| `protocol1_sampling.FiniteDiscreteGaussian.sample` | bisect probe count varies with the value's CDF position | **x1.33**, 2 distinct counts, bounded by binary search |
| `_uniform_bounded` (behind `sample_box`) | draws more than once per value on rejection | 68 draws for 64 values at bound 3 and at bound 100 |

Pinned by `tests/test_sampling_leak_instrument.py` (**10 tests**), which asserts
NO timing bound and instead pins that the linear-scan count is distinct for every
value, that the bisect spread is smaller than it, and that the rejection arm
really exercised a retry.

Amount paths are the mildest case and are recorded as measured:
`int.from_bytes` is FLAT at **x1.033** spread across seven magnitudes
(0..2^63−1) against the `compare_digest` control's **x1.021**; `int.to_bytes`
moves with magnitude at **x1.145** (0.0515 → 0.0590 µs, a 0.0075 µs absolute
delta), monotone in population count rather than in value. Pinned by
`tests/test_amount_timing_instrument.py` (**5 tests**), which likewise asserts no
timing bound.

Re-run the instruments rather than trusting those sentences; the numbers are
recorded so a re-run can be compared, not so they can be repeated as a claim.

## 5. What this document does NOT claim

- That `pqcrypto` is constant-time. It is unmeasured here, by construction (§2).
- That OpenSSL's SHAKE256/SHA3, `hashlib`, or the `secrets` CSPRNG are
  constant-time. Unmeasured here, by construction (§2c), and stated as such.
- That the other 24 standard-library hash and RNG call sites need a constant-time
  property: they hash or sample public data, so no property is claimed for them.
- What a remote observer sees, or any cache model or microarchitectural channel.
- That the amount paths are constant-time: they are measured nearly flat on this
  harness, which is a different statement.
- That range-check predicates in `range_policy.py` need constant time: they
  compare PUBLIC amounts by design.

## 6. The rule that keeps this list true

**A new call to a third-party cryptographic primitive must be declared here.** The
census in `tests/test_constant_time_boundary.py` walks `pqct/*.py` by AST and
fails when either family's call-site set differs from §2: the
`ml_dsa_65`/`ml_kem_768` sites and the `ChaCha20Poly1305` AEAD sites are two
separate censuses, because a rule that named only one family is exactly how the
other went unclassified while §1 claimed completeness. That is deliberate
friction: the moment a caller starts consuming a secret through a new dependency
is the moment this document stopped being complete, and nothing else in the tree
would notice.

Roadmap P3 therefore stays open, and honestly so. The comparison layer is
LOCAL-HARDENED and pinned; the delegation boundary is now enumerated and pinned;
the two research samplers are measured and disclaimed. What remains open is the
one thing this repo cannot do from here: **obtain an independent constant-time
assessment of the upstream `pqcrypto` implementations**, which is P4's
"independent cryptographic review" as well.
