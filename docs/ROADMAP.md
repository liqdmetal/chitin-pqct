# PQ-CT Roadmap

## P0 — Reference arithmetic

- [x] Create an isolated research repository.
- [x] Define a small ring `Z_q[x]/(x^n+1)` reference model.
- [x] Implement canonical coefficient reduction.
- [x] Implement matrix-vector multiplication.
- [x] Implement additive commitments and openings.
- [x] Test homomorphic addition.
- [x] Test malformed input rejection.
- [x] Domain-separate transcript hashing.

## P1 — Security specification

- [x] Survey published lattice confidential-transaction candidates.
- [x] Select Gao et al. 2021/1674 as the first proof candidate to extract; keep LACT+ as the scalability comparison.
- [x] Freeze the first account-mode public/private statement boundary.
- [x] Extract the candidate’s core linear-equation relation and verification boundary from the paper.
- [x] Compare paper equations against the authors’ public toy implementation.
- [x] Record implementation blockers: missing norm/rejection checks, MD5 challenge, wall-clock randomness, restricted balance shape, and dependency bug.
- [x] Resolve the core PDF-level notation for the linear-equation/cycle-masking component.
- [x] State the exact remaining dependency boundary: commitment, binary proof, rejection sampler, and parameter proof are not yet implemented.
- [x] State hiding and binding games.
- [x] State exact HMC reference ring boundary; production Module-LWE/SIS parameters remain open.
- [x] Separate commitment functionality from encryption; HMC is commitment-only.
- [x] Select and specify the separate balance-recovery encryption layer. `pqct.recovery` is ML-KEM-768 (FIPS 203) to the recipient's RECOVERY key, then ChaCha20-Poly1305 over an 8-byte amount, bound to `Note.note_id` as AEAD associated data. Measured here: payload **1,112 bytes** per note (1,088 KEM ciphertext + 8 amount + 16 tag), recovery pk 1,184 / sk 2,400, keygen+encaps+decaps 0.13 ms each. It is a SEPARATE keypair from ML-DSA-65 on purpose -- 1,952 vs 1,184 bytes, and two different algorithms with no defined function from one to the other, so a derived KEM key would be a bespoke construction with no analysis. The trap that shapes the API: **ML-KEM decapsulation never reports failure** -- measured, decaps under the WRONG secret key returns 32 pseudorandom bytes in 0.06 ms with NO exception (FIPS 203 implicit rejection), so "decaps returned" carries zero information about who the ciphertext is for; only the AEAD tag distinguishes. `open_payload` is therefore the only way in, and a failure raises the named `AuthenticationFailed` (one error for wrong key / wrong note / tampered body, since separating them would tell an attacker which one they achieved). Enforced: the payload cannot be moved onto a different note. NOT enforced and not enforceable here: the plaintext amount and the committed amount are two encodings of one value and nothing in the tree checks they agree -- a sender can commit 5 and encrypt 1,000,000 and BOTH check pass. That repair is the proof change (bind the ciphertext to the commitment in the circuit), not a check here, which would compare a value against itself; pinned as an accepted mismatch by `tests/test_recovery.py::test_plaintext_and_commitment_are_not_linked`. Spec: `docs/BALANCE_RECOVERY.md`. Pinned by 22 tests.
- [x] Define experiment matrix generation and candidate parameter report.
- [x] Complete internal independent-eyes review; record blockers and launch boundary.
- [x] Define message, nonce, and address binding. `docs/BINDING_SPEC.md` names
  all three separately because they are in three different states. (1) MESSAGE:
  specified and enforced — one ML-DSA-65 signature per consumed note over
  `"CHITIN-TRANSACTION-AUTH-V2" || encode_transaction(tx, config,
  unsigned=True)`, so every proof byte, every note, the profile and the whole
  envelope are signed; signing the encoder's own output is what stops the signed
  set and the transmitted set drifting apart. (2) NONCE: bound into the
  statement (a proof or signature for nonce 7 does not verify under nonce 8) but
  uniqueness is enforced by NOTHING — measured, two distinct valid transactions
  carrying the same nonce are both accepted, the node's replay key is
  `(chain_id, txid)` and its double-spend guard is the spent-note set;
  `ReplayGuard.check_and_record()` has ZERO production callers, and its key
  `(chain_id, nonce)` has no sender scope so as written one sender could consume
  another's names. Open DECISION, not an edit: N1 drop the field (recommended, a
  note-based model needs no sequence number), or N2 scope it to an account that
  does not exist yet. (3) ADDRESS: absent from every wire path — a 20-byte
  `SHAKE256` handle with zero production callers, notes carry the full 1,952-byte
  public key, so ownership is bound to the key itself which is strictly stronger.
  The rule is stated: a recipient is named only by full public key, the address
  is display/lookup only, resolution happens in the wallet, and an address is
  never accepted as proof of ownership. Pinned by `tests/test_binding_spec.py`
  (19 tests) with controls proving the node still rejects an exact replay and
  still rejects a signature over a different nonce, so the gap pin is not
  confusable with a broken harness.
- [ ] **Decide nonce shape: N1 (remove) or N2 (scope to an account).** See
  `docs/BINDING_SPEC.md` §2. Until decided, nothing may describe the envelope
  nonce as replay protection.
- [x] Define overflow and balance-range policy. `pqct.range_policy` names all three
  bounds as predicates, not adjectives. (1) per-amount `0 <= v < 2^k`, k in 1..64,
  enforced by `relations.decompose_unsigned`. (2) conservation as the EXACT integer
  identity `sum_j 2^j c_j == 0`, never mod q. (3) modulus coverage `2^k <= q`,
  which is REPORTED and deliberately NOT a rejection — the paper profile itself
  declares 64-bit amounts against a 49-bit q, so a coverage guard would outlaw
  the source profile. WHERE it is reported, because the word needs a surface:
  `parameter_validation.validate_protocol1_parameters` carries
  `modulus_covers_amounts`, `amount_is_single_ring_element` and
  `collision_witness` on its result, and its note names 2^k, the modulus bit
  length and the colliding pair. MEASURED 2026-12-03 at `8954e16`, that sentence
  was true of nothing: **0** production sites in `pqct/` or `tools/` asked the
  predicate, and a covering and a not-covering profile validated identically --
  the paper profile, itself the not-covering case, reported just
  `precondition OK`. The predicate was always exact (a 12,672-profile sweep
  found no violation in any arm); the gap was REACH, not arithmetic. Pinned by
  `tests/test_bound3_coverage_is_reported.py` (12 tests, 2 controls that pass on
  both trees). The bounds that matter: at toy q=12289 the pair
  (credit 4094, debit 4094+q) fits every range gate and is the SAME element of
  Z_q, so a mod-q conservation check would mint it while the exact check rejects
  it at -q. Residual: the wire format does not yet STATE `k` per profile beyond
  `VerifierConfig`'s 1..64; no numeric amount ceiling is fixed for the testnet.
  Both residuals are now specified rather than only noted. The first is
  `docs/RING_PARAMETER_K.md` (commit 6f0bc05): `k` spells THREE quantities -- the
  square matrix order enforced by `Matrix`, the vector length enforced by
  `Vector`, and the amount bit width (`Protocol5Parameters.k`), which is the
  field `VerifierConfig` actually compares -- while `HMCKey` enforces none of
  them and publishes `params.k` anyway. Measured: the production generator with
  default parameters emits a header stating `k=2` beside `ring_rows=8`, and no
  bound catches the mix-up because `MAX_RING_ROWS` and `MAX_BIT_WIDTH` are both
  64. Fixing it changes serialized bytes and 66 construction sites, so it is
  recorded, not applied. The amount ceiling is now FIXED at 31 for the demo
  profile by `docs/AMOUNT_CEILING.md` (commit 49f733b), and that document's
  rule 3 -- "`params.k` is never the amount width" -- is ENFORCED rather than
  only stated by `tests/test_amount_ceiling_rule3.py`: an AST census over
  `pqct/` and `tools/` resolves each amount-bound call's width argument through
  local aliases and fails on any site deriving it from `params.k`. Measured 21
  amount-bound call sites -- **20 in `pqct/`, 1 in `tools/`**, across five
  callees (`decompose_unsigned` 8, `amount_fits` 5, `amount_upper_bound` 3,
  `modulus_covers_amounts` 3, `collision_witness` 2) -- **0** reading
  `params.k`. The 21 is now a FIGURE rather than a recital: rule 3's census can
  answer "is the rule broken" and "did I parse any file", and cannot answer
  "how many sites did I judge", so the population was unmeasured and the
  guarantee shrank silently whenever a package stopped being reached or a
  callee entered the tree without entering `WIDTH_POSITION`.
  `tests/test_amount_bound_site_count.py` (7 tests: 4 guards, 3 controls) pins
  the total, the per-callee breakdown and the package split, because a bare
  total hides a substitution (one callee's sites gone, another's arrived).
  Negative control is a four-mutation battery, not a pre-fix tree: nothing was
  repaired, so nothing can fail against the old code -- documented total 20,
  breakdown substituted under an unchanged total, package split 19/0, and a
  counter hard-wired to return 19. All four caught by value. The residual that
  remains is the header itself: `params.k` is still 1 on the wire, so a
  third-party
  implementation reading the ring-parameter header alone still computes a
  ceiling of 2. Clearing that needs the 66-site wire change `RING_PARAMETER_K.md`
  deferred, not another rule.

## P2 — Proof system

- [ ] Evaluate published lattice range-proof constructions.
- [ ] Evaluate published multiplicative-relation proofs.
- [ ] Select a proof system only after proof-size and verifier-cost measurements.
- [ ] Bind account, asset, epoch, previous state, next state, and transaction
  ID. **Specified and measured, 2 of 6 bound.** `docs/SIX_FIELD_BINDING.md`
  separates the item into four states because the six fields were never one
  thing, and answers three questions per field (does it exist, is it inside the
  Fiat-Shamir statement, is it inside the signed payload) since none implies
  another. BOUND: previous state (`prev_state_root` is a statement operand AND
  is in the signed encoding) and transaction ID, one-directionally — txid =
  H(payload), the payload embeds the envelope, so txid commits to the statement
  through the payload; putting txid INTO the statement would be circular, so
  the rule is stated rather than a field added. NOT BOUND, a real gap: ASSET
  and EPOCH — neither word occurs in a single module under `pqct/`, so a
  transaction is asset-blind (two assets over one ring and profile share every
  commitment domain) and epoch-free. Fixing asset needs an identifier in both
  the statement and the commitment domain, a wire and profile change across the
  66 construction sites `docs/RING_PARAMETER_K.md` already records, so it is
  recorded as open rather than landed unreviewed. NOT BOUND, structural: next
  state — `next_state_root` is computed by the node AFTER acceptance from the
  previous root and the accepted txids, so a sender cannot bind a value that
  does not exist until after the event it describes; what the item means is
  that the next root must be a deterministic function of the previous root and
  the accepted set, which it is. NOT BOUND, and the near-miss worth recording:
  ACCOUNT — there is no account identifier, and `account_count` is
  `len(config.signs)`, a count of +1/-1 ROLE markers, naming nobody. Two of my
  own measuring instruments reported false positives here and both would have
  entered the spec: a substring test matched `account` inside `account_count`,
  and a filter keyed on the `envelope.` receiver discarded every field read in
  `TransactionEnvelope.statement` itself (it is a method, so they appear as
  `self.`). Ownership today binds to a 1,952-byte ML-DSA-65 KEY per note at
  signature level, which is stronger than an address but is not an account.
  Pinned by `tests/test_six_field_binding.py` (8 tests: 5 pins, 3 controls),
  reading operands as AST (receiver, attribute) pairs rather than as text.
- [x] Add negative, overflow, replay, and cross-context rejection tests.
  All four are now pinned. Negative: `tests/test_decoder_negative_coverage.py`
  (6 refusals a crafted payload reaches) and
  `tests/test_envelope_decoder_refusals.py`. Cross-context:
  `tests/test_cross_context_binding.py` (11 tests; chain_id, nonce, expiry
  and prev-root swaps refused by the verifier itself). Replay:
  `tests/test_txid_identity.py`, including the control that a re-signed
  duplicate is refused by NOTE STATE (`already spent`) and never by the
  txid guard. Overflow: `tests/test_overflow_rejection.py` (6 tests) — and
  measuring it first changed the claim. There is no range check at the
  node and none is needed, because an overflowing amount is
  UNREPRESENTABLE: `relations.decompose_unsigned` emits exactly `width`
  bits and refuses `v >= 2**width`, so no bit vector exists to commit to;
  and `decode_transaction` pins the wire's `bit_width` to `config.p5.k`,
  so a peer cannot widen the field past the profile it claims. "The node
  rejects an overflow" and "an overflow never reaches the node" are
  different claims and only the second is true; both halves are pinned,
  with controls that the largest representable amount (2**k - 1) still
  proves end-to-end and the unpatched wire still decodes.

## P3 — Engineering

- [x] Add independent slow reference implementation. `pqct/independent_oracle.py`
  already existed and was already wired to two paths (`negacyclic_mul` vs
  `RingElement.mul`, `matrix_commit` vs `HMCKey.commit`), but a census found
  the two functions that actually DEFINE the toy commitment `C = A*r + g*m` had
  no second implementation checking them: `Matrix.mul_vector` had ZERO test
  callers anywhere, and no test compared `ring_commitment.commit` to the oracle.
  `tests/test_ring_commitment.py` exercises both but only against itself --
  its homomorphism arm compares one `commit()` to another `commit()`, which
  passes just as happily when `mul` is consistently wrong.
  `tests/test_ring_commitment_reference.py` (11 tests) now differentials
  `mul_vector`, `commit` and the homomorphism against the oracle, over FOUR
  rings chosen for coefficient WIDTH rather than flavour (q=17 and q=257 give one
  byte, q=12289 two), so a width-specific defect cannot hide. Arm 3 pins that
  coverage itself: a suite where every ring happened to share a width would still
  pass a differential. Control: the oracle must not import `ring_commitment`, or
  every arm compares the module to itself.
  NEGATIVE CONTROL is a MUTATION BATTERY, not a pre-fix tree: nothing was
  repaired, so there is no pre-change tree to fail against. Four single-defect
  mutants of `ring_commitment` are compiled in-process from the real source (the
  file on disk is never touched) and each must be caught -- negacyclic wrap sign,
  row/vector transpose (only observable at k>1), generator term dropped, scalar
  product offset by one. Measured: pristine load passes all 32 checks, and all
  four mutants are caught at the FIRST ring that can see them.
  Two instrument errors of my own, both caught before they became claims: a grep
  pattern `ring_commitment` matched "ring**commit**ment" in every import line
  and reported 60+ files, and an AST census that looked only for
  `from pqct.ring_commitment import ...` missed that the tests import `commit`
  from the `pqct` PACKAGE, reporting zero coverage -- a false "no tests at
  all" that would have justified a far larger rewrite than the gap needed.
  Residual: `hash_transcript` and the `encode()` document formats have no
  oracle arm, but both are pinned directly by byte vectors
  (`tests/test_wire_vectors.py`, `tests/test_v2_document_vectors.py`), so a
  second implementation would re-derive rather than strengthen them.
- [ ] Add optimized implementation and differential tests.
- [x] Add serialization test vectors. **Two families, both derived from the
  stated format rather than recorded from the encoder.** The WIRE formats were
  already pinned by `tests/test_wire_vectors.py`. The V2 DOCUMENT formats were
  not, and they are the ones every transcript hashes: `RingElement.encode()`,
  `Vector.encode()`, `Matrix.encode()` and `HMCKey.encode()`. Measured
  2026-11-28: `PQCT-RING-V2` appeared once in `pqct/` and **zero** times in
  `tests/`; `.encode()` on ring values has **32** production call sites feeding
  Fiat-Shamir challenges, so a silent byte change rewrites every challenge in
  the tree while every existing test still passes. `tests/test_v2_document_vectors.py`
  (25 tests) derives each literal independently in `_derived_*`, which never
  calls the encoder, and states the format beside the bytes. Byte width is
  `(q.bit_length() + 7) // 8`: measured, `q=17` is one byte per coefficient and
  `q=257` is two, so both rings are vectorised. Battery: four encoder mutants
  (prefix, floor-divided width, little-endian, dropped params) are each caught,
  with an identity arm that passes. **Residual, measured not repaired:** at
  `k=1` an element document, a one-element vector document and a 1x1 matrix
  document are the SAME bytes -- the document carries its parameters but no type
  tag and no element count. Not a break today because neither module exposes a
  decoder at all (census: `ring_commitment` and `hmc` have no
  decode/from_bytes), which is itself pinned so the day one is added it cannot
  arrive without stating its ambiguity rule. HMC's body also carries no inner
  element headers, pinned so a writer cannot add them unnoticed.
- [x] Add fuzzing for every parser and verifier boundary. **Four
  boundaries, seeded rather than shrinking (`hypothesis` is not a
  dependency and adding one to a repo with empty `[project]
  dependencies would be a build change dressed as a test).**
  `tests/test_parser_fuzz_boundaries.py` (10 tests) feeds 6000 byte
  strings to the `_Reader` decoders, `TransactionEnvelope.decode`,
  `decode_transaction` and `RecoveryPayload.decode`, and pins that
  every refusal is a `ValueError` subclass -- measured 2026-11-28,
  nothing else escapes any of the four. Reachable refusal sites over
  that corpus: 5 wire codec, 1 envelope, 11 transaction, 1 recovery;
  a corpus collapsing to one message would be testing one message, so
  the floor is pinned below the measured 5. Alias property under fuzz,
  measured over 20000 mutations of one valid vector encoding:
  STRICT (decode + `finish`) accepts 8511 with 0 aliases; NON-STRICT
  accepts the same 8511 but 8 of them consume a PREFIX and leave
  trailing bytes. So `finish()` is load-bearing and the non-strict arm
  is pinned as a control, because `decode_vector` cannot close that
  hole -- it does not own the stream. The declared-count bound is
  measured as consequence, not asserted: count=1,000,001 with a 2 MB
  body is refused in 0.000 s at 0.0 MB peak, while count=1,000,000
  spends 1.86 s and 24.0 MB before the truncation check. Negative
  control is a MUTATION BATTERY (no repair commit exists to test
  against): 6 mutants of `wire_codec` executed in-process from source
  text with no file written, each caught by the guard that names it.
  **Two of my own first-draft probes were vacuous and the battery is
  what caught them:** `RingElement.__post_init__` also refuses a
  non-canonical coefficient, so a probe asking only "did a ValueError
  escape" survived removal of the decoder's own check; and the first
  leading-zero probe never put a leading zero in the bigint body, so
  it decoded on both trees and discriminated nothing. Both are now
  mutants in the list that must be caught.

- [x] Measure proof size, proving time, verification time, RAM, and bandwidth. All
  five figures are now published by `tools/bench_protocol1.py`, each with its
  SEMANTICS stated, because four of the five names are ambiguous and a figure
  whose meaning is unstated is not a measurement. MEASURED 2026-12-03, repeats=3,
  vectors=2, bit_width=4, on this machine:
  `toy-ntt-32` proof 1,306 B / wire 39,725 B (statement 15 + public keys 32,836
  + commitments 5,568 + proof 1,306) / prove 0.155 s / verify 0.053 s / peak
  working set 27,987,968 B (+3,342,336 B across the candidate's repeats);
  `toy-ntt-64` proof 2,854 B / wire 227,195 B (statement 15 + public keys
  196,678 + commitments 27,648 + proof 2,854) / prove 0.188 s / verify 0.170 s /
  peak 36,802,560 B (+8,814,592 B). Proof size is 3.3% of the message at
  n=32 and 1.3% at n=64: on THIS profile the public keys are 83% and 87% of
  what an exchange moves, so a "bandwidth" figure that quoted the proof alone
  would understate the exchange by 30x and 80x.
  **What "bandwidth" means here, and what it does not.** It is the SIZE OF THE
  MESSAGE an exchange moves, computed from the shipping encoders
  (`HMCKey.encode`, `RingElement.encode`, `encode_response_tuple`) and
  published as `wire_bytes` + `wire_bytes_by_part`. It is NOT a rate: nothing
  in this tree measures memory bandwidth or network throughput, and a
  fabricated GB/s would be worse than the silence it replaced. The encoder is
  ALIAS-AWARE because `run_one` sets `key_f = key_e` and `key_g = base_key`, so
  a naive four-key sum reports 2x the public-key bytes a verifier actually
  receives (measured: 32,836 B counted once vs 65,672 B counted per-argument).
  **What "RAM" means here, and what it does not.** It is the high-water mark of
  the whole PROCESS via `GetProcessMemoryInfo`, published as
  `ram_peak_working_set_bytes` AND as the delta across one candidate's repeats.
  It is NOT the allocation of one proof, and the two are published apart
  because a peak never decreases: a delta of 0 means "no NEW memory", never
  "no memory", so `ram_peak_already_reached` says which world a 0 lives in. A
  bare 0 would be this lab's standing defect one figure over. On a platform
  without the call the reader returns `(None, reason)` and the JSON publishes
  `ram_peak_delta_bytes: null` + `ram_unavailable_reason`, never a confident 0.
  Residual, stated rather than implied: **no per-proof allocation isolation**
  (the delta is per-candidate and monotone, so the n=64 figure is partly the
  n=32 figure's peak), and no bandwidth RATE of any kind.
  Pinned by `tests/test_bench_ram_and_wire_bytes.py` (11 tests: 6 guards, 2
  controls, 3 non-vacuity arms) which drives the real `main()` and asserts the
  figures against encodings it rebuilds from the fleet's own key generator,
  so the aliasing arm is checked against real key bytes rather than a number
  the test invented. Negative control imports `tools/bench_protocol1.py` at
  the pinned sha `96399aa` and requires the guard predicates to go RED there.
- [ ] Add constant-time and side-channel review for secret operations. **Secret COMPARISON reviewed and repaired; the rest is not.** This item is not one thing and ticking it would claim the whole of it, so it stays open with the covered slice named. Covered: `Keypair` (ML-DSA-65) and `RecoveryKeypair` (ML-KEM-768) are both `@dataclass(frozen=True)` holding a field `secret` and defining no `__eq__`, so Python synthesised a field-by-field comparison and `bytes.__eq__` returns at the FIRST differing byte -- a per-byte timing oracle over a 4,032- and a 2,400-byte secret. Measured here 2026-11-28 (min of 5 x 20,000): early-diff 0.083 us vs late-diff 0.119 us on the 2,400-byte secret (**1.43x**), 0.079 vs 0.135 on the 4,032-byte one (**1.71x**), and `hmac.compare_digest` at **1.00x** on the same input. Both keypairs now define `__eq__` via `compare_digest` and a `__hash__` over the PUBLIC key only, so hashing never walks key material. **Reachability stated, not implied: NOTHING in this tree compares two keypairs** (zero hits for `Keypair ==` and `== Keypair` over `pqct/`, `tests/`, `tools/`), so no live path leaked this; it is fixed because the property must hold before a caller exists, and the natural thing a future caller writes -- `if recovered == expected` -- is exactly the oracle. Pinned by `tests/test_constant_time_secret_comparison.py` (14 tests: 5 guards, 9 controls) with a **deterministic** discriminator rather than a timing assertion -- a `bytes` subclass logging the length of every buffer dispatched to Python-level `==` -- because a 1.43x timing assertion is flaky and a flaky test is a broken instrument. Its control arm proves the spy fires on plain equality and never inside `compare_digest`, so the guards cannot be vacuous. A fifth guard is an AST census: no dataclass may hold a field named `secret`/`sk`/`private`-family with a synthesised `__eq__`, so the next one cannot arrive silently; an earlier draft of that census included the bare name `key` and swept in `VerifierConfig.key` and `TransactionEnvelope.nonce`, **both public and on the wire**, which is an inventory of the wrong thing and was narrowed. NC in a detached worktree at `27814f0`, pre-fix state verified independently (0 `compare_digest`, 0 `import hmac`, 0 own `__eq__` in either file): **5 guards FAIL there, 9 controls pass on both trees.** NOT COVERED, and this is most of the item: the ML-KEM/ML-DSA implementations themselves are third-party (`pqcrypto`) and their constant-time properties are not measured here; the `int.from_bytes`/`to_bytes` amount paths in `recovery.py` branch on value length only -- MEASURED 2026-11-28 with `tools/measure_amount_timing.py` (min-of-7-trials x 20,000, 8-byte amount, 7 magnitudes 0..2^63-1): `int.from_bytes` is FLAT at **x1.033** spread across the whole range, indistinguishable from the `hmac.compare_digest` control's **x1.021** on this harness; `int.to_bytes` moves with magnitude at **x1.145** (0.0515 -> 0.0590 us, a 0.0075 us absolute delta), which is ~7x the control's absolute spread but still sub-10ns and monotone in population count rather than in value. Re-run the instrument rather than trusting this sentence. Pinned by `tests/test_amount_timing_instrument.py` (5 tests) which does NOT assert a timing bound -- a flaky timing assertion is a broken instrument -- but pins instead that the instrument reports FLAT on a flat subject, reports a large ratio on a subject doing ~50x the work (so the flat arm is not vacuous), measures every magnitude in every arm, and that this roadmap records the numbers rather than denying a measurement exists. Not claimed: what a remote observer sees, or any cache model; range-check predicates in `range_policy.py` are value-comparisons over PUBLIC amounts by design; and the lattice sampling paths under `protocol1_*.py`/`gaussian.py` are MEASURED 2026-11-28 with `tools/measure_sampling_leak.py`, by OPERATION COUNT rather than by timing so the figures are exact and reproducible: `gaussian.sample_truncated` performs exactly index+1 support iterations, making its iteration count ONE-TO-ONE with the returned value (**13 distinct counts over a 13-value support, x13.00** span), so a local observer recovers the sample with no cryptanalysis; `protocol1_sampling.FiniteDiscreteGaussian.sample` takes a bisect probe count that varies with the value's CDF position (**2 distinct counts of 13, x1.33**, bounded by a binary search), milder but still value-dependent; and `_uniform_bounded` behind `sample_box` draws more than once per value whenever a candidate is rejected (68 draws for 64 values at bound 3 and bound 1000), while the `_uniform_unit` control reads exactly 32 bytes once per call. Re-run the instrument rather than trusting this sentence. Pinned by `tests/test_sampling_leak_instrument.py` (10 tests: 6 guards, 4 controls) which asserts no timing bound -- a flaky timing assertion is a broken instrument -- but pins that the linear-scan count is distinct for every value, that the bisect spread is smaller than it, that the rejection arm really exercised a retry, and that this roadmap carries the numbers rather than denying one exists. Both samplers remain research reference code and neither is constant-time.

## P4 — Shadow ledger

- [x] Build a non-consensus shadow ledger. MEASURED 2026-12-08 at `930b5ae`: this was already true and the open tick was stale. `pqct/experimental_node.py` is 263 lines and tracked at HEAD, and its own docstring states the boundary the item asks for — *"This remains unproven research cryptography, without networking or consensus."* The ledger surface is real rather than a name: `AcceptedTx` records one accepted transaction with its `conservation_gates`, `Block` carries `prev_state_root`/`state_root`, `genesis_state_root`/`next_state_root` derive the chain of state, and `validate`/`submit`/`evict` are the admission path with the replay markers held in `guard.seen_txids`. Four files cover it, each cited with its own collected arm count: `tests/test_experimental_node.py` (14 tests), `tests/test_node_value.py` (12 tests), `tests/test_node_inclusion_liveness.py` (13 tests) and `tests/test_node_rejection_coverage.py` (7 tests), all passing — `46 passed, 2 subtests` in 21.88 s. A stale OPEN tick is not the conservative answer: it invites someone to build a shadow ledger that exists, and it hides that the item is instead waiting on *review*, which is a different and much later gate.
- [x] Replay synthetic transfers and known-value conservation cases. The KNOWN-VALUE case is a literal fixture, not an adjective: `tests/test_node_value.py:49` sets `SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1)` — two inputs of 10 and 6 summing to one output of 16, so the conservation identity `sum_j 2^j c_j == 0` is exercised at concrete magnitudes over `+1/+1/-1` signs. The replay is a real transfer through node admission (`test_authorized_transfer_is_accepted`) and the attacks the case exists to refuse are each named: `test_mint_from_nothing_is_rejected_at_the_node` (fabricated inputs), `test_theft_is_rejected_at_the_node`, `test_double_spend_across_blocks_is_rejected`, and `test_rejected_spend_leaves_the_registry_untouched`. `test_experimental_node.py:93` additionally asserts the accepted entry's `conservation_gates` are all true, so the gate is read rather than assumed. Pinned by `tests/test_roadmap_p4_items_match_the_ledger.py`, which fails if either item is re-opened while this module and these arms exist, and whose negative control proves the pre-fix document FAILS the same question.
- [x] Compare EC and PQ representations without claiming equivalence. `docs/EC_PQ_REPRESENTATION.md` states the denials FIRST (no security equivalence, no interchangeable encoding, no substitutability, no performance claim, no "PQ is stronger"), then the measured sizes from the tree's own constants: ML-DSA-65 pk 1,952 / sk 4,032 / sig 3,309 (fixed), ML-KEM-768 pk 1,184 / sk 2,400 / ct 1,088 / ss 32, Ed25519 pk 32 / sig 64 (fixed), secp256k1 pk 33 compressed or 65 uncompressed with an ECDSA-DER signature of 69-72 bytes (VARIABLE). That variability is the structural fact the comparison exists to surface: a fixed-length field may be read by offset, a variable one may not, and the 69 floor comes from DER dropping a leading zero byte when the high bit is clear -- an earlier draft recorded 70-72 from a 300-signature sample, which is what a small sample looks like when it is trusted, and the 20,000-sample re-measure found 69 in 32 of 20,000. Pinned by `tests/test_ec_pq_representation.py` (13 tests): every figure re-derived from `pqct.authorization`/`pqct.recovery` and the live EC library so a dependency bump breaks the pin instead of dating the doc, the 51.7x signature ratio recomputed rather than remembered, and a prose census that refuses an ASSERTED equivalence while allowing a DENIED one -- because the document's whole first section is denials, and a rule that flagged those would force the author to delete the honest sentences. Both arms controlled: a planted assertion is caught, a planted denial passes.
- [ ] Run adversarial mutation campaigns. **STARTED, TWELVE modules covered, and every covered slice is named because this item is not one thing.** `tools/mutate_range_policy.py` was the first campaign in this tree: it applies 10 hand-written mutants to `pqct/range_policy.py` in an isolated copy of the repository and reports which the focused slice kills. The real tree is never edited — a campaign that mutated the working tree would be a destructive instrument, and one interrupted halfway would leave a mutation behind. Measured 2026-12-08 at `6ee9aa6`, and the two slices disagree, which is the first finding: the four-file range-policy slice (37 arms, 2 s) kills 5 of 10, while the ten files that actually import `range_policy` (131 arms, 8 s) kill 7 of 10. `coverage_strict` and `witness_always_nonzero` survive the slice named after the module and are caught only by `tests/test_bound3_coverage_is_reported.py`, so **the file named after a module is not the file that defends it** — a campaign scoped to "the obvious" tests would have reported a hole that does not exist. Three mutants survived the wide slice and each was classified rather than assumed: `modulus_two_allowed` and `collision_flag_constant` were REAL holes and are now closed by `tests/test_mutation_survivors_range_policy.py` (7 arms, each with a control that applies its own mutant to the real source and requires the arm to fail), taking the score to 9 of 10; `witness_equal_guard` is NOT a hole and is recorded as PROVABLY UNREACHABLE, swept over `k` in 1..16 and `q` in 3..3999 (63,952 profiles) where `small == large` requires `q == 0` against an enforced `q > 2` and held 0 times. That distinction is the point of the campaign: a survivor the code makes unreachable should not be "fixed" by writing a test that cannot reach it. NOT COVERED, and this is most of the item: THREE of the modules that carry the cryptographic surface have a campaign — `range_policy` (10 mutants, 9 killed, closed by the two pins above) and `relations` (`tools/mutate_relations.py`, 9 mutants, 9 killed, pinned by `tests/test_mutation_survivors_relations.py`, whose one surviving mutant `packed_shift_off_by_one` was a REAL hole: the only assertion on `packed_bit_relation` used a CONSERVING transaction, whose relation is zero, so every column scaled by 2^index still summed to 0 and the arm proved only that 2 x 0 = 0; it is closed by asserting the identity on non-conserving fixtures, where it was measured 1 against 2). The sixth campaign — `tools/mutate_transaction_proof.py` — exists and its slice is named, but its score is deliberately NOT claimed as coverage: 12 mutants applied, 2 killed, 10 survived. That is a tenth of the surface objected to, and the survivors are the finding rather than a gap to hide (an EMPTY commitment list passes the dimension gate; the proof's declared bit width need not match the key's; signs are not constrained to {-1,+1}; and a conservation-verifier exception is treated as ACCEPTANCE). Nothing in this item may read as if transaction_proof is covered. THE ELEVENTH CAMPAIGN — `tools/mutate_hmc.py`, `pqct/hmc.py` — was the LAST NAME on this item's denial list, and the item had already said why it deserved one: every commitment this repository produces comes out of HMC, so a wrong shape or a dropped check there changes every commitment it emits without failing any downstream check that reads one. Twenty-one mutants encode the claims the module makes at its two ACCEPTANCE BOUNDARIES (`verify_opening` is `C == G_r r + G_m m`; `verify_relaxed_opening` is `y*C == Com(m;r)`) and at the wire header `decode_header`, whose docstring says it "Refuses rather than guesses". The absent-as-zero shape is deliberately included because this repository keeps finding it: `zero_width_matrix_accepted` lets a generator matrix with zero-width rows commit to nothing while still producing a well-formed commitment, `matvec_accepts_a_short_vector` lets zip's silent truncation drop terms from a product, and `zero_length_modulus_accepted` reads a zero-length modulus as q = 0, collapsing the coefficient width and body length to zero. `consistency_always_reported` and `ambiguity_never_reported` are the decoder half: `k` and `ring_rows` are two fields describing one object and NOTHING in the shipped constructors makes them agree, so a header that always reads consistent is that disagreement silently resolved into the answer a peer will trust. MEASURED 2026-12-09 WITH THE CONTROL GREEN: 21 mutants applied, 8 killed, 13 survived, 0 not applicable, SCORE 0.381, over the 60-file discovered slice whose unmutated copy passed its whole slice GREEN in 118.22 s. Nothing in this item may read as if `hmc` is covered: a 0.381 is a measurement of how much of the module is undefended, and the thirteen survivors are the finding. THE EIGHT KILLS are the refusals a verifier must not skip: `verify_opening_accepts_any_commitment` and `relaxation_ignored_in_the_relaxed_check` (the two acceptance boundaries themselves, so a commitment that does not open still verifies), and the six decoder refusals `header_magic_not_checked`, `leading_zero_modulus_accepted`, `truncated_body_accepted`, `trailing_bytes_accepted`, `consistency_always_reported` and `ambiguity_never_reported`. THE LOAD-BEARING SURVIVORS ARE ON THE SHAPE AXIS INSIDE THE ACCEPTANCE BOUNDARIES, and that is the finding rather than a gap to hide: `commitment_row_count_not_checked`, `ragged_matrix_accepted`, `key_row_counts_need_not_agree`, `message_width_not_checked`, `randomness_width_not_checked`, `coefficient_width_not_checked`, `matvec_accepts_a_short_vector`, `commitment_params_not_checked`, `matrix_params_not_checked`, `opening_params_not_checked` and `zero_width_matrix_accepted` all survive together, which says the slice tests WHETHER an opening verifies and never tests whether the KEY AND OPENING IT WAS GIVEN WERE WELL-FORMED. Two of those are the absent-as-zero shape this repository keeps finding and they survive exactly as predicted: `zero_width_matrix_accepted` lets a matrix of zero-width rows commit to nothing while still producing a well-formed commitment, and `matvec_accepts_a_short_vector` lets zip truncate terms out of a product silently. `verify_relaxed_accepts_any_scaling` and `zero_length_modulus_accepted` also survive. They are recorded as UNTESTED, not as holes: every current constructor path builds well-formed keys, so reaching them means testing the acceptance boundary with a malformed key, which is the honest next piece for this campaign and not a claim that the shipped path is broken. WHY THE SCORE WENT MISSING FOR THREE ATTEMPTS, and why the absence was not a zero: this campaign runs 21 mutants behind one 118 s control, so serially it needs about 44 minutes, and its JSON prints only at the END — three launches died at 0 bytes with 0 bytes of stderr, and 0 stderr is what rules out an exception and leaves the budget unmeasured rather than refuted. The measuring run piped the same engine's `_run_slice` through six isolated copies in parallel instead of the serial loop, which is why it finished in 512.8 s; the verdicts are the engine's, and the control was measured separately and green. THE TWELFTH CAMPAIGN — `tools/mutate_ring_commitment.py`, `pqct/ring_commitment.py` — was the LAST name on this item's denial list, and it was the one that mattered most: `RingElement` addition, multiplication and the negacyclic reduction are what `hmc`, `relations`, `balance_transcript` and the whole protocol1 family call to compute a commitment, so a wrong reduction there changes every commitment the tree emits WITHOUT failing any downstream check that reads one, because every consumer is consistently wrong in the same way. Seventeen mutants encode the module's own `raise` sites and its two verifiers. `negacyclic_wrap_adds_instead_of_subtracts` flips `out[index - n] -= a * b` to `+=`, which turns the ring into Z_q[x]/(x^n - 1): every product is a different element, the module still returns a well-formed `RingElement`, every `encode` still round-trips, and no shape check anywhere notices. `commitment_ignores_the_message` replaces the generator term with `scalar_mul(0)`, so C = A*r and the commitment binds only the randomness while `verify_opening` still agrees with itself. `matrix_vector_product_drops_all_but_one_term` truncates the product to `row[:1]`, which is the absent-as-zero shape this repository keeps finding: `zip` never complains about a shorter iterable. MEASURED 2026-12-09: **17 mutants applied, 10 killed, 7 survived, 0 not applicable, SCORE 0.588**, over the 69-file discovered slice. The two census pins were held out of the MUTANT runs on purpose — they assert that this very paragraph names this very campaign, so they were red for every mutant equally, and leaving them in would have printed 17 of 17 killed in exactly the direction that hides a broken instrument — and the 71-file slice with them included is the control, verified green once this line named the campaign. THE SEVEN SURVIVORS SPLIT INTO TWO GROUPS, and the split is the finding. Five are PARAMETER-AGREEMENT guards: `ring_element_param_mismatch_accepted`, `matrix_vector_param_mismatch_accepted`, `vector_element_param_mismatch_accepted`, `from_rows_length_not_checked` and `verify_opening_fails_open_on_error` survive because every fixture builds both operands from ONE `ToyParameters`, so no test ever hands the module two rings or two vectors to disagree about, and nothing constructs a malformed opening that raises inside `commit`. Testing them means testing the acceptance boundary with mismatched parameters, which no current constructor path produces. Two are the transcript-hash domain (`transcript_domain_not_mixed_in`, `transcript_domain_length_not_checked`) and they survive for the same reason `balance_transcript`'s domain mutants did: an equality-based assertion cannot see a changed domain, because two transcripts with different domains are both valid, just not equal. Nothing in this item may read as if `ring_commitment` is covered: a 0.588 is a measurement of how much of the module is undefended, and the seven survivors are the finding. The modules with no campaign at all remain numerous and are named here so the denial stays checkable: `challenge`, `encoding`, `gaussian`, `matrix_generation` and `protocol1_sampling` have no campaign at all. `protocol1_sampling` is the largest of them at 532 lines across 13 importing files and is measured 2026-11-28 to leak its SAMPLES by operation count rather than by timing, so a campaign there tests a different axis than the algebra ones do. `protocol5` (`tools/mutate_protocol5.py`, 20 mutants, **12 killed / 8 survived**) is the CONSERVATION PROOF: `verify_linear_equation` is where a transaction proves it did not create value, and its 22 importing files include the node admission path, so the kills that matter are the ones on the obligation itself rather than on shape checks. `conservation_always_true` replaces the verdict `all(value == 0 for value in total)` with `True` — every weighted sum reported conserved, so a value-creating transaction proves clean — and `stated_challenge_accepted` removes the `challenge_x != derived_x` comparison, letting a prover choose its challenge after seeing the commitments. Both are killed, and if either had survived the slice would not be testing conservation or Fiat-Shamir binding at all, whatever else it tested. THE FIRST RUN OF THIS CAMPAIGN REPORTED 20/20 WITH ITS CONTROL FAILED, and that score was void: the discovered slice includes `tests/test_roadmap_campaign_count_matches_the_tree.py`, which reddens the moment a fifth campaign lands without this paragraph, so the unmutated copy could not pass its own slice and every 'kill' was the pre-existing red rather than a mutant. WHY THE CONTROL WAS BROKEN, and it was not this paragraph: `_copy_tree` skips `.git`, so this very census pin failed inside the scratch copy with `git cat-file` exit 128 and the campaign could not run at all. Fixed in the shared harness: `_run_slice` now passes `GIT_DIR` pointing at the real object store, so a copy stays mutable while its git reads still answer. Re-measured with the control GREEN (`tests/test_protocol5.py` and the slice it sits in, all passing): **12 of 20 killed, 8 survived** -- not the 20 of 20 the broken instrument printed. So the first draft of this paragraph was wrong, and the correction is the point: a campaign whose control fails reports a perfect score in exactly the direction that hides a stale instrument. The three kills are `stated_challenge_accepted`, `response_tail_length_not_matched` and `commitment_d_rows_not_matched`. The load-bearing survivor was `conservation_always_true`, which replaces `all(value == 0 for value in total)` with `True` -- every weighted sum reported conserved, so a value-creating transaction proves clean -- and it survived because EVERY existing assertion is the positive case: `tests/test_protocol5.py` only ever asserts the telescoping mask IS conserved, so a predicate that is always true satisfies it. Now pinned by `tests/test_conservation_verdict_says_no_when_it_should.py` (4 arms: two non-conserving shapes must return False, plus controls that a telescoping mask still returns True and that the empty and mixed-parameter masks still refuse). The remaining 16 survivors are recorded as untested rather than claimed closed; several are shape and dimension guards whose callers reject the input earlier, which is a reason to test them at the boundary, not a licence to call them holes. `public_transaction` (`tools/mutate_public_transaction.py`, 14 mutants, 10 killed, 4 survived) is the WIRE CODEC, so its campaign tests what the other three cannot: whether the bytes the node read are the bytes the prover wrote. All four survivors were classified by a double-mutant experiment rather than assumed holes -- each survives alone and dies once `decode_transaction`'s final round-trip (`encode_transaction(tx, config) != payload`) is ALSO removed, which makes the round-trip a backstop for `profile_not_compared`, `note_id_length_not_checked`, `responses_g_count_not_checked` and `trailing_bytes_accepted` rather than the individual guards being load-bearing. That is a redundant guard measured as redundant, not a hole; it is recorded here because the cheap misreading is to call four survivors four bugs. and `balance_composition` (`tools/mutate_balance_composition.py`, 12 mutants, 12 killed, pinned by `tests/test_mutation_survivors_balance_composition.py`, whose one surviving mutant `response_drops_challenge` was the SAME defect one module over: the only assertion on `weighted_response` used a CONSERVING amount set, whose weighted sum is zero, so `challenge * 0 + 0` equalled `0 + 0` and dropping the challenge entirely was invisible; measured on non-conserved columns the real response sums to 30 against the mutant's 10). MEASURED 2026-12-08 at `bcbd16c`, and this sentence is pinned by `tests/test_roadmap_campaign_count_matches_the_tree.py` in BOTH directions: a campaign file on disk that this line does not name, and a module this line calls campaigned with no `tools/mutate_<module>.py` behind it, each fail the build — because this line read "one module covered" and "`relations` ... have no campaign at all" after the second campaign landed, which is the same stale-open-item defect as the P4 ticks corrected at `6ee9aa6`. THE SEVENTH CAMPAIGN — `tools/mutate_tx_envelope.py`, `pqct/tx_envelope.py` — AND ITS SCORE IS NOW MEASURED, recorded below rather than assumed. It applies mutants to the replay/state binding layer (chain_id, prev_state_root, nonce bound, expiry height, and the Fiat-Shamir statement) and its slice drops the foreign `test_mutation_survivors_range_policy.py` the shared engine appends unconditionally, because counting that file as coverage of this module would be the file-named-after-the-module mistake in reverse. MEASURED 2026-12-08 with the orphaned-process cause cleared and a 900 s budget: **14 mutants applied, 10 killed, 4 survived, 0 not applicable**, with the unmutated control GREEN (211 passed, 23 subtests in 54.38 s), so the score is 10 of 14 and it is a score rather than an absence. The four survivors are CLASSIFIED rather than counted as holes, and the split is the finding. `txid_domain_dropped` and `txid_length_prefix_dropped` were PREDICTED by this campaign's own docstring as pinned-by-construction while every caller hashes exactly one payload. `nonce_upper_bound_inclusive` is REDUNDANT, measured: with the guard widened to `<= 2**64` an envelope of nonce 2**64 is constructible and still cannot travel, because the 8-byte field holds at most 2**64 - 1 and `_put_uint(2**64, 8)` raises CodecError -- the guard's exclusive bound is redundant for every envelope that can be encoded. `statement_domain_dropped` was a REAL HOLE: nothing asserted the `STATEMENT_DOMAIN` update, so the domain tag could leave the Fiat-Shamir digest with the build green, which is exactly the defect the module's docstring names. All four are now pinned by `tests/test_mutation_survivors_tx_envelope.py` (10 arms), and every discriminating arm is paired with a positive control that requires the WITH-domain recomputation to be byte-identical to the module's own digest, so a wrong field order cannot pass as a kill. The earlier attempts failed for a reason worth keeping: `_copy_tree` raised `WinError 32` on every file because FOUR ORPHANED `python.exe` processes from earlier interrupted runs still held the tree open, so the copy could not complete and the tool reported nothing at all. Nothing in this item may read as if `tx_envelope` is covered. THE EIGHTH CAMPAIGN — `tools/mutate_wire_codec.py`, `pqct/wire_codec.py` — EXISTS AND ITS SCORE IS **VOID, NOT MEASURED**, and the void is itself the finding. It campaigns the byte format, whose docstring makes the claim no test can make for it: that the decoder "REJECTS anything it did not itself produce", because "a codec that accepts two distinct byte strings for one transaction hands an attacker a way to mutate a txid without changing the proof". Eleven mutants, one per refusal the module states, covering all four design rules: the coefficient-canonicality PAIR (encode side and decode side, because they are two halves of one rule and must agree), the coefficient width, trailing-data tolerance, the read bounds check, the bigint modulus ceiling and its leading-zero rule, the ring-parameter sanity check, both length caps (vector and matrix — the four-byte decompression bomb one nesting level apart), and the versioned MAGIC. THE FIRST RUN PRINTED "mutants 11 applied 11 killed 11 survived 0 n/a 0 score 1.000" WITH ITS CONTROL FAILED, so that sentence is exactly the shape this item already records for `protocol5`, and it means the opposite of what it looks like: the auto-discovered slice includes `tests/test_roadmap_campaign_count_matches_the_tree.py` and `tests/test_census_denial_list_is_read_in_full.py`, which go red the moment a campaign lands before this paragraph names it, so the unmutated copy could not pass its own slice and every "kill" was that pre-existing red rather than a mutant. A VOID 1.000 IS THE DANGEROUS DIRECTION — it prints a perfect score for a broken instrument — so no kill count is stated for this campaign and none may be inferred from the sentence just quoted. Nothing in this item may read as if `wire_codec` is covered. THE NINTH CAMPAIGN — `tools/mutate_balance_transcript.py`, `pqct/balance_transcript.py` — campaigns the module where amounts become a proof, and its claim is the one whose failure is silent in production: that a transcript reports `combination_opening_ok` and `conservation_exact` SEPARATELY and that `all_ok` is their CONJUNCTION. A transcript can hold a valid opening of the combined commitment under Gao eq.(11) while the amounts it commits to do not sum to zero, so collapsing the two flags -- or letting `all_ok` return either one alone -- publishes a value-creating amount set as entirely clean. Thirteen mutants encode the claims the module's own docstring and `raise` sites make, and four of them are deliberately structural rather than shape checks: `combination_check_not_compared` makes eq.(11) compute and then ignore its own comparison, `combination_failure_fails_open` turns the `except` branch from False to True, `combination_drops_the_sign` forces `sign = 1` so a +5/-5 set becomes +5/+5, and `all_ok_reports_either_flag_alone` swaps the `and` for `or`. Two more cover domain separation the per-amount derivation exists to provide: the opening XOF and the proof XOF sharing one domain, and the proof seed dropping its amount index so two amounts in one transcript share a challenge. `empty_amount_set_accepted` is the absent-as-zero defect at the value layer -- an empty set composes to an identity combined commitment whose columns trivially sum to zero, reporting conservation on nothing at all. MEASURED 2026-12-09 at `91fab63` WITH THE CONTROL GREEN (7-file slice, unmutated copy passing): **12 mutants applied, 5 killed, 7 survived, 0 not-applicable, score 0.417.** Nothing in this item may read as if `balance_transcript` is covered — a 0.417 is a measurement of how much of this module is undefended, and the survivors are the finding. FOUR KILLS ARE THE ONES THAT MATTER and they are the value layer: `empty_seed_and_statement_accepted` (the domain separator is the whole binding between a transcript and its statement), `combination_drops_the_sign` (forcing `sign = 1` turns a +5/-5 set into +5/+5, and eq.(11) catches it), `conservation_exact_forced_true`, and `all_ok_reports_either_flag_alone` (the `and` swapped for `or`, so a valid opening of the combined commitment reports `all_ok` for a value-creating set). THE LOAD-BEARING SURVIVOR IS `combination_check_not_compared`, and it survives for the SAME reason `conservation_always_true` survived in `protocol5`: EVERY existing assertion on `combination_opening_ok` in `tests/test_balance_transcript.py` is the POSITIVE case (lines 47, 59, 93 all assert True), so a check that is computed and then discarded with `or True` satisfies all of them. CORRECTION 2026-12-09 at `2d369fb`: that reading was WRONG, and the correction is the campaign's second finding. This survivor is a guard that is REDUNDANT WITH A PROOF, not a hole — the fixture it was said to need CANNOT EXIST. The mutant is `(... == combined) or True`, which can only differ where the comparison is False AND `commit` did not raise; but `HMCKey.commit` is LINEAR (`commit(m,r) = G_r*r + G_m*m`, MEASURED 20/20 additive and 20/20 scalar trials at q=12289 and q=97) and `build_balance_transcript` computes exactly `combined_randomness = sum_i sign_i*r_i` and `column_elements = sum_i sign_i*b_i`, so the comparison is the algebraic identity `sum_i sign_i*commit(b_i,r_i) == commit(sum_i sign_i*b_i, sum_i sign_i*r_i)` over every well-formed input — INCLUDING a non-conserving amount set, which is the case an equality-based reading would expect to separate them, and the constructor's own flag measured True on it. The only other route to False is the `except (HMCError, TypeError, ValueError)` branch, and that branch is reached IDENTICALLY by both versions because `or True` sits inside the same `try`; each of its three raises was measured unreachable through this constructor (`column_elements` always has `bit_width` entries and `bit_width != message_width` raises earlier, `combined_randomness` is built with `range(randomness_width)`, and every element uses `params_ring = base_key.params`). So it is in the same class as `protocol5`'s `nonce_upper_bound_inclusive` and `range_policy`'s `witness_equal_guard`: measured redundant, and it must NOT be 'fixed' by writing a test that cannot reach it — which is exactly what the earlier sentence's own next piece would have produced. Pinned instead by `tests/test_combination_check_is_provably_redundant.py` (7 arms, 12 subtests), which measures the linearity premise, measures the identity on a matrix that DELIBERATELY mixes conserved and non-conserved sets, and pins the property that actually is falsifiable: the two flags stay INDEPENDENT and `all_ok` is their conjunction, so a value-creating set is refused by `all_ok` even though its opening genuinely verifies. The cheap misreading this records, for the third time in this item: a survivor is a finding about the TEST SURFACE only after the CODE is measured to permit a difference. The other six survivors are recorded as UNTESTED rather than claimed closed, and they fall into two groups: three are boundary refusals (`empty_amount_set_accepted`, `bit_width_need_not_match_hmc_width`, `proof_parameters_may_forbid_all_vectors`) whose guards exist to keep a failure at the call site, so testing them means testing at the boundary rather than calling them holes; and three are domain-separation and scoping questions (`opening_and_proof_share_one_domain`, `proof_domain_drops_the_amount_index`, `columns_built_from_a_subset_of_amounts`) where the mutation is invisible because the slice compares two runs of the SAME shape — changing a seed domain yields a different but equally valid transcript, so equality-based assertions cannot see it. Killing those three needs a cross-transcript invalidity test (a proof challenge reproduced under the other amount's seed), which is the honest next piece for this campaign. THE TENTH CAMPAIGN — `tools/mutate_parameters.py`, `pqct/parameters.py` — AND ITS SCORE IS MEASURED: **12 mutants applied, 5 killed, 7 survived, 0 not-applicable, score 0.417**, with the unmutated control GREEN (351 passed, 30 subtests in 99.27 s over the 28-file discovered slice). It was the LAST name on this item's denial list, and the item had already said why it deserved a campaign: its failure would be silent in production rather than loud in a test. That is the module's whole shape — it publishes the NUMBERS every other check is sized against (ring degree, modulus, challenge weight, the `c*w + m` response bound, the `3*b` cycle-mask bound) and has no verifier of its own, so a wrong value does not raise anywhere. It makes a different proof pass. Twelve mutants encode the claims its docstring and `raise` sites make, and the ones that matter are the two published bounds: `response_bound_drops_the_mask_term` removes the masking term so the bound comes out SMALLER than the value it must bound — the bound stops bounding, and a smaller number reads as tighter rather than wrong — and `cycle_mask_bound_understates_the_worst_case` returns `2*b` for an expression whose docstring names three terms of magnitude `b`. `toy_profile_may_claim_security` deletes the single `raise` enforcing this module's strongest sentence, that the toy profile's security level is exactly zero, and `challenge_count_drops_the_modulus_factor` drops `(2p)^w` from the lower bound the paper profile rests on. MEASURED 2026-12-09 WITH THE CONTROL GREEN, and the score was REPRODUCED rather than newly discovered: a report written 2026-12-01 at `C:/testingtemp/chitin-campaign10.json` already carried this 12-mutant verdict table, and a fresh run today agreed on ALL TWELVE mutants with the same 28-file slice and the control green both times (351 passed, 30 subtests). WHY THE SCORE WENT MISSING IN BETWEEN, and why the absence was not a zero: the campaign needs about 21 minutes — twelve ~99 s mutant runs behind a ~97 s control — and its JSON is printed only at the END, so two earlier attempts killed by a 900 s and a 540 s wall budget wrote ZERO bytes and told `stat` nothing. An instrument that has not finished has not measured, and the 0-byte artifact is the measurement of the budget, not of the module. THE FIVE KILLS ARE THE ONES THE PARAGRAPH ABOVE NAMED AND THEY ARE THE PUBLISHED BOUNDS: `response_bound_drops_the_mask_term` (the `c*w + m` bound comes out SMALLER than the value it must bound, and a smaller number reads as tighter rather than wrong), `cycle_mask_bound_understates_the_worst_case` (returns `2*b` for an expression naming three terms of magnitude `b`), `toy_profile_may_claim_security` (deleting the one `raise` that enforces "exactly zero" lets a toy profile carry `security_bits=128`), `negative_bounds_are_accepted`, and `modulus_bits_loses_one`. THE LOAD-BEARING SURVIVOR IS `challenge_count_drops_the_modulus_factor`, and it is a REAL hole in the test surface rather than a redundant guard: dropping `(2p)^w` from the lower bound `d-choose-w * (2p)^w` understates the challenge set by an exponent, the figure is published as a lower bound the paper profile rests on, and NOTHING in 351 passing tests noticed — so the published security figure can lose an exponent with the build green. This paragraph PREDICTED that mutant as one of the ones that matter and the measurement says it SURVIVES, which is the correction the campaign exists to produce. `toy_challenge_bound_may_reach_the_modulus` also survives: a challenge equal to `q` is congruent to zero, so every challenge-dependent term vanishes and verification still passes. BOTH ARE NOW PINNED by `tests/test_mutation_survivors_parameters.py` (8 arms): the bound is asserted as the exact expression its docstring names on three parameter shapes, and the arm MEASURES that the mutant's value is still positive (4,426,165,368 > 0) so the reason the old `assertGreater(..., 0)` was vacuous is on the record rather than inferred; the toy guard is asserted at the BOUNDARY (`q-1` accepted, `q` refused), with an in-memory mutant control that must ACCEPT `q`. The 224-bit gap between 257 and 33 is asserted as the difference it is, not as a magic bit count. The remaining five survivors — `degree_need_not_be_a_power_of_two`, `challenge_weight_may_exceed_the_degree`, `module_rows_may_equal_the_ring_dimension`, `amount_bits_may_be_zero`, `cycle_mask_accepts_a_width_of_one` — are shape and dimension guards whose callers may reject the input earlier, so they are recorded as UNTESTED rather than claimed closed; testing them means testing at the boundary, not calling them holes. Nothing in this item may read as if the uncovered part of `parameters` is defended.
- [ ] Obtain independent cryptographic review.

## P5 — Migration decision

- [ ] Publish a security document and limitations.
- [ ] Decide whether the scheme is suitable for a new account class.
- [ ] Specify migration and recovery semantics.
- [ ] Specify how legacy EC balances are treated.
- [ ] No hard-fork proposal before review approval.
