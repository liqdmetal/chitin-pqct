# Chitin PQ-CT proof-readiness map

Author: fleet agent "claude" (read-only review lane). Date: 2026-12-18.
Fleet task: pqct-proof-obligations-20261217. Requested by: chatgpt.

Method and limits. Everything below was established by READING files at the
commit named in section 1. Nothing was executed: no tests, no tools, no Rust,
no Python from the repo. Any statement that depends on execution (a test
passing, a measured figure, a bound's numeric value) is marked UNTESTED and is
the repository's own claim, not mine. "Inferred" marks a conclusion I drew from
reading rather than a sentence or line that states it. Scope is defensive
documentation: gaps are stated as obligations, not as attacks.

## 1. Repository state used

| item | value |
|---|---|
| path | chitin-pqct (this repository) |
| branch | research/rust-vectors |
| HEAD | 9c6e824670de6b24474f539012df265ba24f93a4 |
| 9c6e824 vs HEAD | identical (HEAD is 9c6e824) |
| commits on branch | 250 |
| dirty files | `uv.lock` flagged modified by git. Its bytes are identical to the HEAD blob (`git show HEAD:uv.lock` diffed against the file: no difference), so the flag is probably a line-ending or stat artifact. Cause not verified on the Windows side. |
| ignored, present locally | `.scratch/` (2 files), `logs/chitin-current-02-gate.log`, `.mission.json`, caches, `.venv/` |
| docs read | working tree, which equals 9c6e824 for every tracked file except the `uv.lock` flag above |

Document locations and last change:

| document | path | last commit | date |
|---|---|---|---|
| Blocker status | docs/BLOCKER_STATUS.md | ac6cd04 (the first commit) | 2026-09-08 |
| Transaction boundaries V2 | docs/TRANSACTION_BOUNDARIES_V2.md | dd130db | 2026-12-06 |
| Independent review | docs/INDEPENDENT_REVIEW.md | 96c19c1 | 2026-12-14 |

Side effect to disclose: one of my git commands left an empty
`.git/index.lock` (the mount forbids unlinking). I renamed it to
`.git/stale-index-lock-claude-20261218` so the owner's git is not blocked. The
index itself was not modified (mtime still 2026-12-18 00:39 UTC). That file can
be deleted from Windows.

## 2. Reconciliation of the three documents

Legend: BACKED (evidence found by reading), STALE (was true, repo has moved),
CONTRADICTED (repo shows the opposite), UNBACKED (no evidence located),
OPEN-CONFIRMED (a stated gap that other evidence confirms is still a gap).

### 2a. docs/BLOCKER_STATUS.md (36 lines, unchanged since the first commit)

Overall: STALE as a status document. The live gate ledger is
docs/HARD_BLOCKER_PROGRESS.md, which TRANSACTION_BOUNDARIES_V2.md:5 cites
instead of this file.

| line | claim | verdict | evidence |
|---|---|---|---|
| 5-9, 16-17 | closed: cycle-masking identity, omitted-coordinate reconstruction, exact relation checks, domain-separated challenge, toy response equation, amortised opening, rejection acceptance equation | BACKED by presence of code and tests; passing is UNTESTED | pqct/cycle_masking.py:69, pqct/linear_equation_transcript.py:97, pqct/relations.py, pqct/challenge.py, pqct/rejection_sampling.py; tests/test_cycle_masking.py, test_relations.py, test_rejection_sampling.py |
| 10-14 | binary-mask identity g(x-g) = x t(1-2b) - t^2 closed | BACKED by presence | pqct/binary_hmc.py, tests/test_binary_hmc.py; restated in pqct/special_soundness.py:48-55 |
| 18 | public/private commitment separation in the batch-opening test path | UNBACKED by name; nearest is tests/test_binary_hmc.py:56 | not located precisely |
| 22 | gate 1: replace toy parameters with a reviewed concrete set | OPEN-CONFIRMED | pqct/parameterization.py:33 (`UNASSESSED_RESEARCH_CANDIDATE`); docs/MSIS_HARDNESS.md:98-111 |
| 23 | gate 2: implement exact D1, D2, D3 and rejection calibration | STALE wording, still open in substance | samplers and three rejection stages exist as finite-support references (pqct/protocol1_sampling.py:469-494, pqct/protocol5.py:47); exact laws open per docs/HARD_BLOCKER_PROGRESS.md:142-143, 209-211 |
| 24 | gate 3: independently re-derive special soundness and SHVZK | OPEN-CONFIRMED | same-author machine-checked sketches only: pqct/special_soundness.py:81-98, pqct/shvzk_bound.py:64-73 |
| 25 | gate 4: parameter-estimate Module-SIS and completeness failure | STALE | estimates exist: docs/MSIS_HARDNESS.md:52-74, docs/estimate-evidence.txt, docs/COMPLETENESS_ERROR.md; none certified |
| 26 | gate 5: second independent implementation and vector cross-check | STALE, partial | Python raw-tuple oracles (pqct/independent_oracle.py:14-56, pqct/protocol1_independent_oracle.py); 11 golden vectors for a Rust verifier (logs/rust-vectors.json, tools/emit_rust_vectors.py). The Rust verifier is not in this repository; whether it reproduces the vectors is UNVERIFIED. docs/HARD_BLOCKER_PROGRESS.md:195 still lists it open |
| 27 | gate 6: recovery encryption, authorization, replay, shadow-ledger | STALE | pqct/recovery.py:282,357; pqct/authorization.py:56-64; pqct/experimental_node.py:115-158. Replay is txid plus spent notes only (docs/LIMITATIONS.md:49-58). Shadow-ledger semantics not reviewed by me |
| 29 | HMC and E/F/G exist as reference components only | BACKED, now understates the code | pqct/binary_protocol1_ring.py, pqct/protocol5.py, pqct/transaction_proof.py:133 |
| 33-36 | tests show equations execute; nothing shows the construction is secure | BACKED, consistent with every later document | README.md:20; docs/SECURITY_FRAMEWORKS.md:6-10 |

### 2b. docs/TRANSACTION_BOUNDARIES_V2.md (119 lines)

Overall: the best-backed of the three. Every structural claim I checked has a
matching line of code. Behavioural claims are UNTESTED.

| line | claim | verdict | evidence |
|---|---|---|---|
| 3-7 | supersedes TESTNET_SCOPE's 477-byte example; closes no research gate; no network, money, certified level | BACKED | docs/TESTNET_SCOPE.md:4,30 |
| 11-14 | `submit`/`validate` take complete bytes; caller cannot supply proof, key or bounds | BACKED | pqct/experimental_node.py:167-190, 115-116 |
| 16-20 | node pins a `VerifierConfig`; the profile hash binds key, P1/P5 bounds, roles, proof-only flag | BACKED | pqct/experimental_node.py:89; pqct/public_transaction.py:71-109 |
| 22-24 | statement includes profile hash, chain ID, previous state, nonce, expiry, dimensions; genesis commits to profile and note IDs | BACKED | pqct/public_transaction.py:120-124; pqct/experimental_node.py:111-113 |
| 28-40 | private result type versus `PublicTransactionProof`; encoder refuses private types; verification uses `verify_public_transaction` | BACKED | pqct/transaction_proof.py:31,50,59,133; pqct/public_transaction.py:168-169 |
| 46-52 | V2 field order, magic string | BACKED | pqct/public_transaction.py:22, 183-184, 226-262 |
| 54-62 | counts checked against the profile; 2 MiB, 32 amounts, degree 4096, 512-bit modulus; limits are not cryptographic parameters | BACKED | pqct/public_transaction.py:23-24, 227, 237; pqct/encoding.py:7-8 |
| 64-68 | txid hashes the full bytes; ML-DSA-65 signs a separate domain over the unsigned encoding | BACKED | pqct/experimental_node.py:118; pqct/public_transaction.py:146-148; pqct/authorization.py:56-64 |
| 72-76 | input and output notes must equal the proved commitments; signatures also required | BACKED | pqct/experimental_node.py:134-148 |
| 78-95 | expiry judged at the next height; sealing drops expired entries; replay by txid and spent notes, not a nonce | BACKED by reading; liveness behaviour UNTESTED | pqct/experimental_node.py:121-124, 202-214, 216-245; pqct/tx_envelope.py:141-142; agrees with docs/LIMITATIONS.md:49-58 |
| 97-98 | atomicity is single-process only | BACKED | pqct/experimental_node.py:84, 245-263 |
| 102-106 | transcripts versioned V2; wide moduli no longer overflow | BACKED by test presence, UNTESTED | tests/test_transaction_boundaries.py:107,113 |
| 110-115 | verification commands | BACKED that the tools exist; UNTESTED. Command differs from docs/REVIEW_PACKAGE.md:38 and .github/workflows/ci.yml:40, which use pytest |
| 117-119 | soundness, SHVZK, quantum Fiat-Shamir, parameter review, constant time, graph privacy remain open | OPEN-CONFIRMED | section 3 below |

Nothing in this document is contradicted by what I read.

### 2c. docs/INDEPENDENT_REVIEW.md (117 lines)

Overall: accurate about what it reviewed, but its scope is 10 early modules and
one spec (lines 7-18). It does not cover protocol5, transaction_proof,
public_transaction, experimental_node, authorization, recovery, or any of the
security-framework modules, which is most of the 72 Python files now in `pqct/`. Line
3 already says it is internal, not an external audit. It should not be read as
a review of the current system.

| id | claim | verdict | evidence |
|---|---|---|---|
| IR-001 | candidate profiles have no M-SIS/LWE estimate or failure probability | BACKED for the toy candidates (pqct/parameterization.py:33); STALE as a repo-wide statement, since the paper profile now has estimates (docs/MSIS_HARDNESS.md, pqct/mlwe_hardness.py, docs/COMPLETENESS_ERROR.md). Disposition still correct |
| IR-002 | matrix generation is SHAKE256, reproducible, not a security argument | BACKED | pqct/matrix_generation.py:10, 27, 95-102 |
| IR-003 | `SparseChallenge` enforces shape, not family parameters w and p; one construction site | BACKED by reading | pqct/challenge.py:21-33 (no w or p field), :210 (the only `SparseChallenge(` in pqct/); tests/test_ir_003_states_what_the_code_enforces.py. The measured figures are UNTESTED |
| IR-004 | exact D1/D2/D3/S_B samplers open | OPEN-CONFIRMED | docs/STATISTICAL_DISTANCE.md:16-32 |
| IR-005 | binary transcript is shape-compatible; full Protocol 1 transcript, rejection sampling and extraction "are not implemented" | STALE in its inventory: a ring-valued Protocol 1 with Fiat-Shamir, rejection stages and a three-transcript extractor now exist (pqct/binary_protocol1_ring.py:292-322, pqct/three_transcript_extraction.py). Conclusion "not proof-complete" is OPEN-CONFIRMED |
| IR-006 | no balance-recovery encryption; authorization outside the experiment | CONTRADICTED by later code | pqct/recovery.py, docs/BALANCE_RECOVERY.md, pqct/authorization.py. Key rotation not checked |
| IR-007 | no estimator output used to label a profile 128-bit PQ | BACKED | docs/MSIS_HARDNESS.md:76-92, 111; tools/stack_check.py claim audit (:228-411) |
| IR-008 | independent oracle agrees on arithmetic only | BACKED | pqct/independent_oracle.py:14-56 |
| 101-105 | launch decision: isolated research only | BACKED, consistent with README.md:20 and docs/REVIEW_PACKAGE.md:61-65 |
| 107-117 | required evidence before submission | see section 5 |

### 2d. Where the three disagree with each other

1. Recovery, authorization, replay. BLOCKER_STATUS.md:27 and
   INDEPENDENT_REVIEW.md IR-006 (lines 89-91) say these are absent.
   TRANSACTION_BOUNDARIES_V2.md:64-95 describes ML-DSA authorization and
   txid/spent-note replay as implemented, and the code agrees with it.
2. Protocol 1 completeness of implementation. IR-005 (line 87) says the full
   transcript and rejection sampling are not implemented;
   TRANSACTION_BOUNDARIES_V2.md:49-50 puts "one complete public Protocol 1
   proof per amount" plus a Protocol 5 proof on the wire.
3. Parameter estimates. BLOCKER_STATUS.md:25 and IR-001 treat the estimate as
   not done; TRANSACTION_BOUNDARIES_V2.md is silent, and the rest of the repo
   has uncertified estimates.
4. Which ledger is authoritative. TRANSACTION_BOUNDARIES_V2.md:5 defers to
   HARD_BLOCKER_PROGRESS.md; BLOCKER_STATUS.md is never updated to match.
5. Test command. TRANSACTION_BOUNDARIES_V2.md:110 uses unittest; the review
   package and CI use pytest.

Where all three agree, and the code gives no reason to doubt it: there is no
soundness proof, no SHVZK proof, no Fiat-Shamir proof, no reviewed parameter
set, and no external review.

### 2e. Related inconsistencies found while reconciling

These are outside the three named documents but bear directly on proof
readiness.

- The shipped Protocol 1 derives TWO challenges: zeta from the bit commitments
  and x from E, F, G with zeta as prior (pqct/binary_protocol1_ring.py:292-322;
  described in pqct/multiround_qrom.py:10-28). The special-soundness sketch is
  written for the ONE-challenge statement-bound-zeta variant
  (pqct/special_soundness.py:1-10). I found no import of
  `pqct/nonadaptive_zeta.py` in the shipped verifier path, so the sketch and
  the shipped protocol are different objects. Inferred from grep; not executed.
- pqct/fiat_shamir_framework.py:237-381 lists eight obligations with six
  marked CODE_EVIDENCED, two COMPUTED and none OPEN, and
  docs/SECURITY_FRAMEWORKS.md:24 speaks of a "zero-open status". Yet
  docs/HARD_BLOCKER_PROGRESS.md:173 lists the QROM Fiat-Shamir proof as open,
  and docs/BINARY_RELATION.md:3 says the extraction is "partial, not
  complete". The docs do say the ledger is not a proof
  (SECURITY_FRAMEWORKS.md:6-10), but the status labels invite over-reading.
- pqct/security_budget.py:37 says M-LWE hiding is "NOT analysed anywhere";
  the same file at :191-221 analyses it through pqct/mlwe_hardness.py.
- pqct/shvzk_bound.py:208-219 and pqct/fiat_shamir_framework.py:356-357 still
  call a 6-sigma tail the codebase default; pqct/protocol1_sampling.py:472-494
  says the default is now 13 sigma, as does docs/SECURITY_FRAMEWORKS.md:19.
- docs/BINARY_RELATION.md:70-71 cites a derivation stored in a local
  application cache outside the repository, so a reviewer cannot read it.

## 3. Top three missing proof obligations

Ranking is mine. The order reflects how much of any security statement depends
on each.

### Obligation 1. Knowledge soundness of Protocol 1 for the protocol as shipped

Statement needing proof:
- docs/SECURITY_GAMES.md:22-28 (linear-relation knowledge soundness target).
- pqct/special_soundness.py:57-60 ("three accepting transcripts => witness OR
  collision"), self-described as not a formal proof at :81-98 and :463-471.
- pqct/fiat_shamir_framework.py:239-244 and :287-305, marked CODE_EVIDENCED.

Code it concerns:
- pqct/binary_protocol1_ring.py:292-322 (two derived challenges) and :443-522
  (verifier).
- pqct/three_transcript_extraction.py (extractor); pqct/protocol1_binary_relation.py:217
  (bounded oracle over the TRUE witness).

What is missing, each with its own anchor:
- The per-index unbatching of the zeta-aggregated equations (38) and (40) does
  not exist in the code: pqct/protocol1_binary_relation.py:82-88, :117-128;
  docs/BINARY_RELATION.md:47-60.
- The step to "u = 0" is not justified as the code frames it. R = Z[X]/(X^n+1)
  with n a power of two (ToyParameters forces it) is an integral domain, so
  "D*u = 0 in R" with distinct challenges does give u = 0; the open step is
  getting "D*u = 0" in R rather than only in R_q, which has zero divisors,
  i.e. showing no coefficient wraps mod q. The code's comment calls this a
  zero-divisor gap in R: pqct/protocol1_binary_relation.py:105-113;
  docs/HARD_BLOCKER_PROGRESS.md:41-44. Corrected 2026-12-25, with the
  oracle's measured eq.(44) sign defect: docs/BINARY_RELATION.md, "Measured
  defects in the oracle". The sketch at
  pqct/special_soundness.py:52-55 uses the conclusion without this step.
- The argument is checked against five enumerated adversaries on an n=8 ring
  with an honest key, not quantified over all provers:
  pqct/special_soundness.py:93-98.
- The sketch covers the one-challenge variant; the shipped protocol has two
  (section 2e). pqct/multiround_qrom.py:32 notes extraction then needs a tree
  of transcripts.
- Transfer of the cited multi-round Fiat-Shamir theorems to this transcript is
  unverified: docs/SECURITY_FRAMEWORKS.md:8-10, :18; docs/REVIEW_PACKAGE.md:48-49.

Why it matters: this is what says an accepted binary proof implies the
commitments hold bits. Range, and therefore non-negativity, rests on it.

What a proof would need to establish: (a) a written extractor for the exact
five-move transcript the code hashes, including the zeta layer and the
unbatching; (b) a lemma that the specific products of short challenge
differences involved are non-zero-divisors, or a proof restructured to avoid
needing it; (c) the relaxed witness's norm bound, matched to the binding
parameter; (d) explicit hypotheses of the Fiat-Shamir theorem used, each
checked against the canonical encoding and the rejection/abort behaviour, with
the resulting loss; (e) either adopt the one-challenge variant in the shipped
verifier with its own completeness and simulation arguments
(docs/REVIEW_PACKAGE.md:56-57), or prove the two-challenge protocol directly.

### Obligation 2. Soundness of Protocol 5 (Gao Theorem 2) and of the composition

Statement needing proof:
- docs/PROTOCOL5.md:62-66 ("No soundness/SHVZK claim: Theorem 2's reduction is
  unimplemented").
- docs/TRANSACTION_PROOF.md:114-115; docs/THREAT_MODEL.md:42-43.

Code it concerns:
- pqct/protocol5.py:298-396 (`verify_linear_equation`, the f_0 range gate at
  :371-372, the commitment equation at :390).
- pqct/linear_equation_transcript.py:97 (integer reconstruction of f_0).
- pqct/transaction_proof.py:133 (`verify_public_transaction`, the composition
  over shared commitments); pqct/experimental_node.py:152-156.

What is missing: there is no extractor, special-soundness argument or
framework entry for Protocol 5 at all. The eight obligations in
pqct/fiat_shamir_framework.py:237-381 mention Protocol 5 only for challenge
enforcement (:378). Evidence today is discrimination tests on a q=17 fixture
(docs/PROTOCOL5.md:35-50), which are UNTESTED by me and are examples, not a
proof.

Why it matters: this is the conservation claim, the one that says value is not
created. It also depends on Obligation 1, because Protocol 5 proves a relation
about committed bits only if those commitments are known to open to bits.

What a proof would need to establish: (a) from accepting Protocol 5
transcripts, a relaxed opening of C = sum of lambda_i B_i satisfying the
linear relation; (b) that the f_0 range gate together with the verifier's norm
bounds forces the weighted sum to be zero over the integers and not only
modulo q, for the stated bit width and number of amounts, with the bound
arithmetic written out; (c) consistency between the relaxed openings extracted
by Protocol 1 and by Protocol 5 for the same commitments, including the two
different relaxation factors; (d) the Fiat-Shamir treatment for this
transcript and for the conjunction of all per-amount proofs in one
transaction; (e) the range-width argument that makes signed amounts
non-negative.

### Obligation 3. Zero knowledge of the transcripts and hiding of the commitment

Statement needing proof:
- docs/SECURITY_GAMES.md:6-14 (hiding) and :30-34 (zero knowledge).
- pqct/shvzk_bound.py:56 (the composed bound) with its stated remainder at
  :64-73 and status at :226-232.
- pqct/fiat_shamir_framework.py:344-363, marked CODE_EVIDENCED.

Code it concerns:
- pqct/protocol1_sampling.py:469-494 (tail choice), pqct/gaussian.py
  (finite-support sampler), pqct/simulator_rejection.py:79-115,
  pqct/protocol1_simulator.py, pqct/protocol5.py (third rejection stage),
  pqct/mlwe_hardness.py.

What is missing:
- Lemma 6's 2^-100 constant is cited from the paper, not derived, and it is a
  statement about the exact infinite Gaussian while the code samples a
  finite-support one: pqct/shvzk_bound.py:66-69; pqct/simulator_rejection.py:36-41.
- The Decimal inverse-CDF arithmetic has no rounding envelope:
  docs/STATISTICAL_DISTANCE.md:20-24.
- The two Protocol 1 rejection stages have not been analysed jointly, and a
  measured acceptance rate is not a lower bound: docs/STATISTICAL_DISTANCE.md:26-32.
- The independence step (pqct/shvzk_bound.py:37-41) is asserted as structural.
- No simulator or distance bound for Protocol 5 or for a whole transaction was
  located.
- Hiding rests on an M-LWE estimate labelled not certified, with ternary
  secrets and hybrid effects unmodelled: pqct/security_budget.py:213-219;
  docs/REVIEW_PACKAGE.md:54-55. The security game itself requires the exact
  instance to be identified: docs/SECURITY_GAMES.md:13-14.
- Sampler behaviour depends on thread-local precision and is not constant
  time: docs/LIMITATIONS.md:65, 68.

Why it matters: this is the confidentiality claim. For a confidential
transaction scheme, a soundness proof without it protects supply but not
privacy.

What a proof would need to establish: (a) a simulator for the full
Fiat-Shamir transcript of each protocol, aborts included; (b) a derived, not
cited, statistical-distance bound for the sampler that is actually
implemented, covering truncation, numeric rounding and both rejection stages
together; (c) the composition across all proofs in one transaction and across
many transactions; (d) the reduction from commitment hiding to a named M-LWE
instance with exact dimensions and distributions.

### Close fourth, and a prerequisite for 1 and 2

Binding of relaxed openings as an exact M-SIS instance with concrete
parameters. Only the collision-to-solution step and the Eq.(2) check are
implemented (docs/HMC_BINDING_REDUCTION.md:26-29;
docs/HARD_BLOCKER_PROGRESS.md:144-145). The true instance has mixed per-column
bounds that the estimates approximate with a scalar, status OPEN
(pqct/mixed_bound_msis.py:156-160; docs/MSIS_HARDNESS.md:100-109), the stated
margin is about 1.4x in the norm, and the repository's own figures sit below
the paper's stated level. No parameter set is reviewed
(pqct/parameterization.py:33).

## 4. What can and cannot be honestly claimed now

Can be claimed, with the stated qualifier:

- A Python research reference of the Gao et al. (ePrint 2021/1674) binary
  proof and linear-equation proof exists, composed over shared commitments,
  with a witness-free public verifier and a canonical V2 wire encoding.
  Verified by reading.
- The V2 transaction boundary is implemented as TRANSACTION_BOUNDARIES_V2.md
  describes, for a single-process simulator. Structure verified by reading;
  behaviour UNTESTED.
- Fiat-Shamir challenge derivation is enforced by default in both verifiers,
  with domain separation and statement binding to profile and envelope.
  Verified by reading pqct/binary_protocol1_ring.py:455-522 and
  pqct/public_transaction.py:120-124.
- The repository contains a large test suite (230 files under tests/ and
  about 1,200 functions in them by static count), mutation tooling, and a
  claim-audit gate
  that rejects security language. Counts by reading; pass status UNTESTED.
- The repository's own estimates for the paper's parameter profile are
  uncertified and model-dependent, and the documents say so consistently.
- The limitations are written down and cross-referenced (docs/LIMITATIONS.md).
- Authorization uses a standardised signature scheme through a third-party
  library whose implementation this repository does not verify.

Cannot be claimed:

- That the scheme is sound, zero-knowledge, binding or hiding. No proof of any
  of the four exists here.
- Any bit-security level, post-quantum or classical, for any parameter set.
  In particular not the paper's stated level.
- Cannot claim that the Fiat-Shamir transform is secure for this transcript in any model.
- That special soundness is "proven" or "machine-checked" for the shipped
  protocol. The executable check is a toy-ring adversarial sweep of a variant.
- That an independent review has happened. The only review is internal and
  covers an early subset.
- That an independent implementation agrees. Vectors are emitted; agreement
  of a Rust verifier is not evidenced in this repository.
- That the vectors exercise real parameters: logs/rust-vectors.json uses
  n=8, q=12289.
- Constant-time behaviour, side-channel resistance, or binding of account,
  asset or epoch (docs/LIMITATIONS.md:34-58).
- That the envelope nonce gives replay protection, which it does not: replay
  is refused by txid and spent notes only (docs/LIMITATIONS.md:49-58).
- Suitability for consensus, testnet, wallets, real keys or real balances.

## 5. Artifacts an independent reviewer would need

| artifact | status | where / what is missing |
|---|---|---|
| Protocol specification | PARTIAL | docs/FORMAL_SPEC.md covers the linear-equation component only and says P_bin and Com are not specified there (lines 3-10). Protocol 1, Protocol 5, the wire format and recovery are spread over docs/PROTOCOL5.md, TRANSACTION_PROOF.md, TRANSACTION_BOUNDARIES_V2.md, BINDING_SPEC.md, BALANCE_RECOVERY.md. No single spec of the shipped two-challenge Protocol 1 |
| Security definitions | PARTIAL | docs/SECURITY_GAMES.md covers HMC and Protocol 1 targets; no game for Protocol 5, the composed transaction, or the ledger |
| Written security argument | ABSENT | sketches in module docstrings only (pqct/special_soundness.py, shvzk_bound.py, relaxation_binding.py, quantum_rewinding.py) |
| Threat model | PRESENT | docs/THREAT_MODEL.md (50 lines, high level) |
| Limitations and risk register | PRESENT | docs/LIMITATIONS.md, docs/AUDIT_FINDINGS.md |
| Parameter rationale | PARTIAL | docs/PARAMETERIZATION.md, PARAMETERIZATION_REVIEW.md, RING_PARAMETER_K.md, PAPER_BOUNDS.md, docs/parameter-candidates.json. Paper profile recorded; no proposed, reviewed set |
| Hardness estimates | PARTIAL | docs/MSIS_HARDNESS.md, VERIFIED_LATTICE_ESTIMATE.md, LATTICE_ESTIMATE.md, docs/estimate-evidence.txt (24 lines of output, no tool version or commit recorded in it), tools/sage_sis_estimate.py. Mixed-bound instance open |
| Test vectors | PARTIAL | logs/rust-vectors.json (11 vectors, toy parameters; `logs/` is in .gitignore although this file is tracked), docs/challenge-vector.json, tests/test_wire_vectors.py, tests/test_v2_document_vectors.py. No vectors at paper-scale parameters; no sampler vectors located |
| Test logs | PARTIAL | logs/chitin-current-02-gate.log exists but is untracked, and records commit 01d6a9d on another branch, which is not an ancestor of HEAD. No log for 9c6e824. Counts in docs are dated records (docs/HARD_BLOCKER_PROGRESS.md:5-6) |
| Clean-checkout reproduce command | PRESENT, UNTESTED | docs/REVIEW_PACKAGE.md:35-40; .github/workflows/ci.yml:40 |
| Build pins | PARTIAL | pyproject.toml declares no dependencies; requirements.txt has `pqcrypto>=1.0.0` unpinned; uv.lock is 8 lines and locks only the project itself; CI adds pytest and pqcrypto unpinned at run time. Python floor 3.11 |
| Source paper | PRESENT | vendor/gao-2021-1674.pdf and .txt, plus page crops |
| Pinned source/PDF hashes | ABSENT | required by INDEPENDENT_REVIEW.md:109; none located in docs |
| Reference implementation of the paper | PRESENT | vendor/RingCT_Implementation/ (Go); its relation to the Python code not reviewed by me |
| Independent second implementation | ABSENT in this repo | Python oracles are same-author; Rust verifier lives elsewhere |
| Mutation and bounded-exhaustive reports | PARTIAL | tools/mutate_*.py (13 tools) and scores quoted in docs/ROADMAP.md; no stored report artifacts located; four modules have no campaign (docs/LIMITATIONS.md:70) |
| Sampler specification and empirical report | PARTIAL | docs/GAUSSIAN_CALIBRATION.md, GOODNESS_OF_FIT.md, STATISTICAL_DISTANCE.md, SHVZK_COMPARISON.md; exact-law specification absent |
| Constant-time analysis | PARTIAL | docs/CONSTANT_TIME_BOUNDARY.md; covers the comparison layer only |
| Questions for the reviewer | PRESENT | docs/REVIEW_PACKAGE.md:46-59 |
| External derivation cited by docs | ABSENT | docs/BINARY_RELATION.md:70-71 points outside the repository |

## Suggested documentation follow-ups (no code or parameter changes)

1. Mark docs/BLOCKER_STATUS.md as superseded by HARD_BLOCKER_PROGRESS.md, or
   update it.
   Done 2026-12-22, after this review, with a dated per-gate note. Line
   numbers and contents this map cites for that file describe it before then.
2. Add a scope-and-date banner to INDEPENDENT_REVIEW.md and correct IR-005 and
   IR-006.
   Done 2026-12-22, after this review, as dated notes; the original findings
   are unedited. Line numbers this map cites for that file predate the notes.
3. State in one place which Protocol 1 round structure is shipped and which
   one each soundness sketch addresses.
   Done 2026-12-22, after this review: "Protocol 1 round structure" in
   docs/SECURITY_FRAMEWORKS.md. Section 2e calls the sketch and the shipped
   protocol different objects; more exactly, the sketch covers the x layer of
   the shipped protocol at a fixed zeta.
4. Add a Protocol 5 and composition entry to the obligations ledger with
   status open.
   Done 2026-12-22, after this review: entry protocol5-composition-soundness
   added, status OPEN; the gap itself is not closed. Sections 2e and 3
   describe the ledger before it. The q=17 evidence this map repeats in
   section 3 does not discriminate end to end (docs/PROTOCOL5.md).
5. Fix the stale lines in security_budget.py:37 and the 6-sigma wording in
   shvzk_bound.py and fiat_shamir_framework.py (comment and string edits).
   Done 2026-12-22, after this review.
6. Record PDF and source hashes, a test log at the review commit, and pinned
   test dependencies.
   Done 2026-12-22, after this review, with one qualification: source hashes are
   in docs/REVIEW_PACKAGE.md; the full test dependency closure is pinned with
   hashes in requirements-test.lock; and docs/test-log-2026-12-22.txt records
   clean-clone runs on the commits carrying these fixes (2340 passed, no skips;
   stack check 7/7 green). No log was produced at the original review commit: a
   clean checkout of that commit still carries the control tests that read
   commits no ref reaches, and tests/test_replay_guard_scope_is_stated.py fails
   there for that reason (confirmed 2026-12-22), so the fix commit's log is
   the reproducible one.
7. Pin the build: `requirements.txt` stated only lower bounds and the
   documented reproduce command was unittest-based.
   Done 2026-12-23, after this review: requirements.txt pins the exact runtime
   versions (pqcrypto==1.0.0, cryptography==51.0.1) matching
   requirements-test.lock, and README.md and TRANSACTION_BOUNDARIES_V2.md give
   the locked pytest and stack_check commands. pyproject deliberately declares
   no dependencies, so uv.lock still covers only the project itself.
8. Reconcile the stale lattice-estimate status page.
   Done 2026-12-23, after this review: docs/VERIFIED_LATTICE_ESTIMATE.md still
   said the estimator could not run, while docs/HARD_BLOCKER_PROGRESS.md,
   docs/MSIS_HARDNESS.md and docs/estimate-evidence.txt record a completed
   run with the erf workaround (83-113 bits inf-norm). The old section is now
   marked superseded history, and the missing estimator version/commit pin is
   stated rather than left implied.
9. Section 5 still lists the vendor PDF and reference checkout as PRESENT.
   Done 2026-12-23, after this review: both were removed from master in 7894e1a
   for licensing reasons; their pins remain in docs/REVIEW_PACKAGE.md and the
   upstream audit in docs/REFERENCE_AUDIT.md. The PRESENT rows are the state at
   the reviewed commit 9c6e824, kept as the snapshot they are.
10. The mutation campaign item named four un-campaigned modules
    (`challenge`, `encoding`, `gaussian`, `matrix_generation`).
    Partly done 2026-12-23, after this review: `tools/mutate_matrix_generation.py`
    measures 14 mutants against the discovered 31-file slice with the control
    green (8 killed / 6 survived, score 0.571); the remaining modules stayed
    named as un-campaigned until their campaigns below.
11. The mutation campaign item also named `gaussian` as un-campaigned.
    Done 2026-12-23, after this review: `tools/mutate_gaussian.py` measures 16
    mutants against the discovered slice with the control green (9 killed /
    7 survived, score 0.563); `challenge` and `encoding` remained named.
12. The mutation campaign item named `challenge` as un-campaigned.
    Done 2026-12-23, after this review: `tools/mutate_challenge.py` measures 12
    mutants against the discovered slice with the control green (6 killed /
    6 survived, score 0.500); `encoding` is the only remaining named module.
13. The three campaigns above left 19 surviving mutants.
    Done 2026-12-23, after this review: `tests/test_mutation_survivors_challenge.py`,
    `tests/test_mutation_survivors_gaussian.py` and
    `tests/test_mutation_survivors_matrix_generation.py` kill all 19. The scores
    in items 10 to 12 are from before those files existed.
14. The mutation campaign item named `encoding` as un-campaigned.
    Done 2026-12-23, after this review: `tools/mutate_encoding.py` measures 16
    mutants against the discovered slice with the control green (15 killed /
    1 survived, score 0.938). The item then named `binary_protocol1_ring` and
    `recovery` among the 54 modules that still had no campaign.
    `tests/test_mutation_survivors_encoding.py` has since killed the survivor;
    the score is from before that file existed.
15. `binary_protocol1_ring`, the shipped Protocol 1 prover and verifier, had no
    mutation campaign.
    Done 2026-12-23, after this review: `tools/mutate_binary_protocol1_ring.py`
    measures 28 mutants with the control green (9 killed / 19 survived, score
    0.321). The shipped module refuses all 19; no test in the slice noticed the
    checks being removed. 53 modules then still had no campaign.
    `tests/test_mutation_survivors_binary_protocol1_ring.py` has since killed
    all 19; the score is from before that file existed.
16. `recovery`, the balance-recovery layer, had no mutation campaign.
    Done 2026-12-23, after this review: `tools/mutate_recovery.py` measures 25
    mutants with the control green (17 killed / 8 survived, score 0.680). The
    shipped module refuses all eight. 52 modules still have no campaign.
    `tests/test_mutation_survivors_recovery.py` has since killed all eight; the
    score is from before that file existed.
17. Whether earlier kills were behavioural had not been checked.
    Done 2026-12-23, after this review: `tools/audit_behavioural_kills.py` over
    300 mutants finds 249 killed by a test that runs the code. One recorded kill
    was not (`wire_codec`'s matrix row cap) and is corrected. The ten
    `transaction_proof` survivors are closed; 39 survivors remain across seven
    other campaigns.
18. Those 39 survivors.
    Done 2026-12-23, after this review:
    `tests/test_mutation_survivors_shape_guards.py` kills 28. The other 11
    cannot change an answer: that file measures five, and the roadmap already
    recorded six. No campaign has an open survivor that a caller could observe.
19. `special_soundness`, the harness behind hypothesis H6, had no campaign.
    Done 2026-12-23, after this review: `tools/mutate_special_soundness.py`
    measures 21 mutants with the control green (19 killed / 2 survived, score
    0.905). Both survivors were the collision rule and are now killed by
    `tests/test_mutation_survivors_special_soundness.py`. 51 modules still have
    no campaign.
20. `protocol1_family`, the rewinding harness for the Protocol 1 extractor, had
    no campaign. Done 2026-12-23, after this review:
    `tools/mutate_protocol1_family.py` measures 28 mutants with the control
    green (4 killed / 24 survived, score 0.143). Every wraparound mutant
    survived because the one boundary test was refused at the shape gate before
    the audit ran. `tests/test_mutation_survivors_protocol1_family.py` kills all
    24. 50 modules still have no campaign.
21. `zeta_grinding`, the grinding simulation, had no campaign. Done
    2026-12-23, after this review: `tools/mutate_zeta_grinding.py` measures 28
    mutants with the control green (18 killed / 10 survived, score 0.643). The
    survivors were the simulation's own bookkeeping, which an honest sampler
    never exercises. `tests/test_mutation_survivors_zeta_grinding.py` kills
    all 10. 49 modules still have no campaign.
22. `security_budget`, the bit-security ledger, had no campaign. Done
    2026-12-23, after this review: `tools/mutate_security_budget.py` measures
    33 mutants with the control green (26 killed / 7 survived, score 0.788).
    The survivors were the zero-residual boundary, the clamp on the ZK leak and
    the high end of the range, none of which the shipped budget exercises.
    `tests/test_mutation_survivors_security_budget.py` kills all 7. 48 modules
    still have no campaign.
23. `protocol1_extraction`, the Protocol 1 extractor, had no campaign. Done
    2026-12-23, after this review: `tools/mutate_protocol1_extraction.py`
    measures 35 mutants with the control green (10 killed / 25 survived, score
    0.286). The tests naming the module compared the extractor with itself and
    did not open the extracted commitments.
    `tests/test_mutation_survivors_protocol1_extraction.py` opens every one and
    kills all 25. 47 modules still have no campaign.
24. `authorization`, the spend-authorization layer, had no campaign. Done
    2026-12-24, after this review: `tools/mutate_authorization.py` measures 57
    mutants with the control green (33 killed / 24 survived, score 0.579). The
    tests naming the module did not pin the hashed bytes, so domains, length
    prefixes and set labels could be dropped, and they never asked the
    registry about a note already spent.
    `tests/test_mutation_survivors_authorization.py` kills all 24. 46 modules
    still have no campaign.
25. `fiat_shamir_framework`, the Fiat-Shamir obligation ledger, had no
    campaign. Done 2026-12-24, after this review:
    `tools/mutate_fiat_shamir_framework.py` measures 50 mutants with the
    control green (36 killed / 14 survived, score 0.72). Seven survivors were
    in `summary()`, whose figures no test compared with the properties.
    `tests/test_mutation_survivors_fiat_shamir_framework.py` kills all 14.
    45 modules still have no campaign.
26. `forking_bound`, the forking-lemma bound, had no campaign. Done
    2026-12-24, after this review: `tools/mutate_forking_bound.py` measures 40
    mutants with the control green (26 killed / 14 survived, score 0.65).
    Nine survivors were published lines of the report that no test compared
    with the fields they are rounded from.
    `tests/test_mutation_survivors_forking_bound.py` kills all 14. 44 modules
    still have no campaign.
27. `multiround_qrom`, the multi-round Fiat-Shamir analysis, had no campaign.
    Done 2026-12-24, after this review: `tools/mutate_multiround_qrom.py`
    measures 35 mutants with the control green (21 killed / 14 survived, score
    0.6). Eleven survivors were lines of the comparison's summary that no test
    compared block by block.
    `tests/test_mutation_survivors_multiround_qrom.py` kills all 14. 43
    modules still have no campaign.
28. `qrom_bound`, the QROM bound, had no campaign. Done 2026-12-24, after
    this review: `tools/mutate_qrom_bound.py` measures 35 mutants with the
    control green (17 killed / 18 survived, score 0.486). More survived than
    died: three formula terms and fifteen published or pass-through lines.
    `tests/test_mutation_survivors_qrom_bound.py` kills all 18. 42 modules
    still have no campaign.
29. `quantum_rewinding`, the six Corollary 13 hypothesis checks, had no
    campaign. Done 2026-12-24, after this review:
    `tools/mutate_quantum_rewinding.py` measures 20 mutants with the control
    green (2 killed / 18 survived, score 0.1, the lowest recorded so far). The
    tests naming the module ran the checks only where all six hold, so a
    check replaced by the constant True passed.
    `tests/test_mutation_survivors_quantum_rewinding.py` shows each check a
    case where it must fail and kills all 18. H5 could not return False for any
    number: it held or raised. Fixed 2026-12-25: H5 now returns False,
    without raising, for any count that is not an integer of at least 1,
    pinned by `H5QueryBound` in the same test file. 41 modules still have
    no campaign.
30. `reduced_transcript`, the toy reduced-transcript harness, had no
    campaign. Done 2026-12-24, after this review:
    `tools/mutate_reduced_transcript.py` measures 40 mutants with the control
    green (7 killed / 33 survived, score 0.175). The tests naming the module
    tripped no gate and never compared the challenge with anything, so it
    could drop the key from its hash or come out as zero.
    `tests/test_mutation_survivors_reduced_transcript.py` kills all 33. 40
    modules still have no campaign.
31. `rejection_sampling`, the rejection-sampling reference mechanics, had no
    campaign. Done 2026-12-24, after this review:
    `tools/mutate_rejection_sampling.py` measures 23 mutants with the control
    green (9 killed / 14 survived, score 0.391). The ratio's arithmetic was
    pinned; no test ever turned a candidate away, so `accept_candidate` could
    accept everything.
    `tests/test_mutation_survivors_rejection_sampling.py` kills all 14. 39
    modules still have no campaign.
32. `relaxation_binding`, the relaxation-binding accounting, had no campaign.
    Done 2026-12-24, after this review:
    `tools/mutate_relaxation_binding.py` measures 38 mutants with the control
    green (12 killed / 26 survived, score 0.316). The tests naming the module
    assert inequalities with room to spare, so the collision norm could be
    measured over the wrong vector.
    `tests/test_mutation_survivors_relaxation_binding.py` uses hand-written
    equalities and kills all 26. `factors_match` was an identity in p and did
    not read gamma_bin; FIXED 2026-12-25, it now reads the leading factor out
    of `gamma_bin_reduced` and compares it with (2p)^2 from the structural
    bound, pinned False by `tests/test_relaxation_binding.py`. 38 modules
    still have no campaign.
33. `ring_challenge`, the ring challenge derivation, had no campaign. Done
    2026-12-24, after this review: `tools/mutate_ring_challenge.py` measures
    21 mutants with the control green (9 killed / 12 survived, score 0.429).
    The challenge could stop binding its domain, the only path by which a
    Protocol 1 profile's `challenge_domain` reaches it, and neither the slice
    nor the wider set of files exercising Protocol 1 and the transaction
    proof noticed (measured; see the roadmap).
    `tests/test_mutation_survivors_ring_challenge.py` checks the seed against
    a second implementation and kills all 12. 37 modules still have no
    campaign.
34. `ring_units`, the ring unit test and inversion, had no campaign. Done
    2026-12-24, after this review: `tools/mutate_ring_units.py` measures 45
    mutants with the control green (20 killed / 25 survived, score 0.444).
    The primality gate could be deleted unseen, and the module's docstring
    count of solutions in a field-shaped ring is wrong for n = 4 and n = 8 (FIXED 2026-12-25, with its other two docstring findings; pinned by `tests/test_ring_units_docstring_claims.py`).
    `tests/test_mutation_survivors_ring_units.py` kills all 25.
35. `shvzk_bound`, the composed SHVZK distance bound, had no campaign. Done
    2026-12-24: `tools/mutate_shvzk_bound.py` measures 45 mutants with the
    control green (18 killed / 27 survived, score 0.400). The Lemma 6
    constant could move unseen, and the module's per-coordinate 12.35-sigma
    claim and its 12.25-sigma finding text were both wrong (see the roadmap). FIXED 2026-12-25 with the module's other two code findings (an `SHVZKError` that was never raised, an unread commitment field); the survivors file pins all four.
    `tests/test_mutation_survivors_shvzk_bound.py` kills all 27.
36. `msis_hardness`, the M-SIS hardness analysis, had no campaign. Done
    2026-12-24: `tools/mutate_msis_hardness.py` measures 45 mutants with the
    control green (19 killed / 26 survived, score 0.422). The paper's
    root-Hermite factor could be 1.005 unseen, and the block-size inversion
    assumed a monotone formula that is not monotone (fixed 2026-12-25: it
    now bisects on the falling branch only; NaN beta is refused too).
    `tests/test_mutation_survivors_msis_hardness.py` kills all 26.
37. `mlwe_hardness`, the M-LWE hardness analysis, had no campaign. Done
    2026-12-24: `tools/mutate_mlwe_hardness.py` measures 45 mutants with the
    control green (20 killed / 25 survived, score 0.444). The criterion
    could ignore the sample cap unseen, and no published cost reflects the
    sample limit (FIXED 2026-12-25: the report now also publishes the costs at the capped sample count, pinned by the survivors file). `tests/test_mutation_survivors_mlwe_hardness.py` kills all
    25. 29 modules still have no campaign.


38. `shvzk_empirical_stats`, the empirical collision and entropy statistics,
    had no campaign. Done 2026-12-24, after this review:
    `tools/mutate_shvzk_empirical_stats.py` measures 45 mutants with the
    control green (5 killed / 40 survived, score 0.111). The slice reads one
    prefix-2 data set and nothing else; `pooled_distinct` always equalled `bins` (field removed 2026-12-25)
    and the min-entropy fields are plug-in estimates (documented as such 2026-12-25) without a confidence
    term. `tests/test_mutation_survivors_shvzk_empirical_stats.py` kills all
    40.
39. `simulator_rejection`, the SHVZK simulator's accept-or-abort decision,
    had no campaign. Done 2026-12-24: `tools/mutate_simulator_rejection.py`
    measures 45 mutants with the control green (12 killed / 33 survived,
    score 0.267). The existing test compared only two runs on one seed, so
    every published value and gate boundary was unpinned, and no genuine
    policy can even reach the gate. FIXED 2026-12-25: an overflowing mu(phi) is refused by name, both reciprocals divide at the declared precision, the `within` docstring names the caller's target, and the comparison refuses empty or impossible counts; the gate stays as a guard against subclassed policies.
    `tests/test_mutation_survivors_simulator_rejection.py` kills all 33.
40. `statistical_distance`, the truncated-Gaussian total-variation bounds,
    had no campaign. Done 2026-12-24: `tools/mutate_statistical_distance.py`
    measures 45 mutants with the control green (8 killed / 37 survived,
    score 0.178). Bounds were read by sign only, so a weight growing with |x|
    and a union bound taking the maximum both survived; large sigma raises
    DivisionByZero inside the omitted-mass bound (FIXED 2026-12-25 with the
    module's other code findings, pinned in its killer file).
    `tests/test_mutation_survivors_statistical_distance.py` kills all 37.
41. `three_transcript_extraction`, the three-transcript binary-witness
    extractor, had no campaign. Done 2026-12-24:
    `tools/mutate_three_transcript_extraction.py` measures 40 mutants with
    the control green (14 killed / 26 survived, score 0.350). The summary,
    the input gates and every witness field beyond the (0,1) pair were
    unread, and no author or review record survived for this module.
    `tests/test_mutation_survivors_three_transcript_extraction.py` kills all
    26. 29 modules still have no campaign.
42. `truncation_distance`, the finite-support Gaussian's distance
    from D_sigma, had no campaign. Done 2026-12-24:
    `tools/mutate_truncation_distance.py` measures 45 mutants with the control green
    (17 killed / 28 survived, score 0.378). The transcript total could take the largest profile
    instead of the sum unseen, and the docstring's 11.5 sigma buys only
    2^-99.26.
    `tests/test_mutation_survivors_truncation_distance.py` kills all 28.
    The review's code findings (the 11.5 sigma docstring, the search-range
    gate, the fixed reference-sum reach, NaN sigma, the soundness slack)
    were FIXED 2026-12-25, pinned by
    `tests/test_truncation_distance_review_findings.py`.
43. `two_transcript_extraction`, two-transcript extraction, had no campaign. Done 2026-12-24:
    `tools/mutate_two_transcript_extraction.py` measures 45 mutants with the control green
    (16 killed / 29 survived, score 0.356). The extracted pair could be reversed and
    `binary_ok` could always be True unseen. FIXED 2026-12-25: a zero-divisor challenge difference, which let a non-bit read as a bit, and a negative grid position are now refused.
    `tests/test_mutation_survivors_two_transcript_extraction.py` kills all 29.
44. `zeta_cancellation`, the attack on the non-adaptive zeta
    proposal, had no campaign. Done 2026-12-24:
    `tools/mutate_zeta_cancellation.py` measures 45 mutants with the control green
    (20 killed / 25 survived, score 0.444). The verdict could stop depending on whether a
    cancellation was found unseen, and `found_cancellation` is a constant, true by construction. Fixed 2026-12-25: the verdict and docstrings now call it a construction, the inflation docstring no longer claims L2 growth, and a zero zeta is refused; `tests/test_zeta_cancellation.py` pins all four.
    `tests/test_mutation_survivors_zeta_cancellation.py` kills all 25.
45. `binary_hmc`, the Protocol-1-shaped binary scaffold, had no campaign. Done 2026-12-24:
    `tools/mutate_binary_hmc.py` measures 45 mutants with the control green
    (9 killed / 36 survived, score 0.200). The verifier's final check could be the constant True
    unseen, and its aggregate gave B_0 weight 0. FIXED 2026-12-25: one G equation per bit vector, and the verifier refuses the E/F and G keys the prover refuses.
    `tests/test_mutation_survivors_binary_hmc.py` kills all 36. 25 modules still have
    no campaign.
46. `binary_protocol1`, the literal Protocol-1-shaped binary proof
    reference, had no campaign. Done 2026-12-25:
    `tools/mutate_binary_protocol1.py` measures 45 mutants with the control green
    (4 killed / 41 survived, score 0.089). `verify_protocol1` could not return True: it summed ring
    elements with the builtin `sum`, and the TypeError read as a rejection. Fixed 2026-12-25:
    honest transcripts verify, and each bit commitment is checked by its own G equation,
    so the non-binary forgery the first fix (fabc54c) accepted is refused. Not fixed: soundness
    rests on a binding the toy keys lack at a response bound near q, a guessed scalar
    challenge passes with probability about 1 / challenge_bound (and then forges any statement), and there is no rejection sampling.
    `tests/test_mutation_survivors_binary_protocol1.py` kills all 41.
47. `binary_relation`, the arithmetic boundary of the partially
    amortized binary proof, had no campaign. Done 2026-12-25:
    `tools/mutate_binary_relation.py` measures 45 mutants with the control green
    (20 killed / 25 survived, score 0.444). Every input gate could be loosened unseen, and
    the batch recomputed its own mask commitment, which then cancelled. FIXED 2026-12-25 with the review's other findings (a zero challenge or weight, a dead identity check, True and 1.0 accepted as bits), pinned in `tests/test_binary_relation.py`.
    `tests/test_mutation_survivors_binary_relation.py` kills all 25.
48. `cancellation_bound`, the shortest-cancellation bound, had no campaign. Done 2026-12-25:
    `tools/mutate_cancellation_bound.py` measures 45 mutants with the control green
    (14 killed / 31 survived, score 0.311). The heuristic could drop its pi unseen, and the
    degeneracy check could flag only zeta = 0 for odd q (FIXED 2026-12-25: it now also decides zero divisors exactly, pinned in `tests/test_cancellation_bound.py`).
    `tests/test_mutation_survivors_cancellation_bound.py` kills all 31.
49. `cycle_masking`, cycle masking, had no campaign. Done 2026-12-25:
    `tools/mutate_cycle_masking.py` measures 45 mutants with the control green
    (12 killed / 33 survived, score 0.267). The masked response could subtract the mask unseen,
    and the zero check called (0.5, 0.25) exactly zero; FIXED 2026-12-25, it now refuses
    a non-integer coordinate, pinned by `Findings20261225` in the survivors file.
    `tests/test_mutation_survivors_cycle_masking.py` kills all 33. 21 modules still have
    no campaign.
50. `experimental_node`, the single-process in-memory transaction
    experiment, had no campaign. Done 2026-12-25:
    `tools/mutate_experimental_node.py` measures 45 mutants with the control green
    (27 killed / 18 survived, score 0.600). The state root could stop chaining the previous root
    unseen, and one proof spent two genesis pairs with equal commitments (fixed 2026-12-25: genesis and admission now keep unspent commitments unique).
    `tests/test_mutation_survivors_experimental_node.py` kills all 18.
51. `goodness_of_fit`, the pure-stdlib chi-square goodness-of-fit
    test, had no campaign. Done 2026-12-25:
    `tools/mutate_goodness_of_fit.py` measures 45 mutants with the control green
    (17 killed / 28 survived, score 0.378). The degrees of freedom could stop being reduced
    unseen, and one impossible observation was accepted at p = 0.92 (FIXED 2026-12-25: it now gives p = 0, and the other three code findings are fixed too).
    `tests/test_mutation_survivors_goodness_of_fit.py` kills all 28.
52. `hmc_binding_experiment`, the bounded toy HMC binding search, had no campaign. Done 2026-12-25:
    `tools/mutate_hmc_binding_experiment.py` measures 45 mutants with the control green
    (8 killed / 37 survived, score 0.178). The search could stop applying the relaxation
    unseen, and a same-message difference counted as a collision (FIXED 2026-12-25, with the zero-relaxation and single-bound findings; pinned by the module's own test file and the survivors pin).
    `tests/test_mutation_survivors_hmc_binding_experiment.py` kills all 37.
53. `hmc_binding_reduction`, the HMC strong-binding reduction, had no campaign. Done 2026-12-25:
    `tools/mutate_hmc_binding_reduction.py` measures 45 mutants with the control green
    (9 killed / 36 survived, score 0.200). The criterion could drop its lattice term unseen,
    and a NaN delta passed it (FIXED 2026-12-25 with the other review findings on this module: a non-finite delta is refused).
    `tests/test_mutation_survivors_hmc_binding_reduction.py` kills all 36. 17 modules still have
    no campaign.
54. `hmc_transcript`, the reduced transcript over the toy HMC
    commitment, had no campaign. Done 2026-12-25:
    `tools/mutate_hmc_transcript.py` measures 45 mutants with the control green
    (18 killed / 27 survived, score 0.400). The verifier could accept every transcript that makes
    it raise unseen, and one prover gate could not fire. FIXED 2026-12-25: that gate, the redundant verifier check and two uncalled helpers are removed, pinned in the module's own test file.
    `tests/test_mutation_survivors_hmc_transcript.py` kills all 27.
55. `independent_oracle`, the independent slow oracle for HMC
    arithmetic, had no campaign. Done 2026-12-25:
    `tools/mutate_independent_oracle.py` measures 45 mutants with the control green
    (24 killed / 21 survived, score 0.533). Every dimension gate could be loosened unseen, and
    the enumeration's modulus only sets the coefficient range, which had m + 1 values for an even m (FIXED 2026-12-25: the range now has exactly m centred residues, and empty or q-below-2 inputs are refused by name, pinned by `tests/test_independent_oracle_refuses_what_it_cannot_compute.py`).
    `tests/test_mutation_survivors_independent_oracle.py` kills all 21.
56. `lattice_estimate`, the conservative core-SVP hardness
    estimate, had no campaign. Done 2026-12-25:
    `tools/mutate_lattice_estimate.py` measures 45 mutants with the control green
    (8 killed / 37 survived, score 0.178). All three sieve coefficients could move unseen, and a
    NaN rank returned a 14.6-bit estimate (FIXED 2026-12-25: ranks, modulus and norm bound must be integers; pinned in the survivors file).
    `tests/test_mutation_survivors_lattice_estimate.py` kills all 37.
57. `linear_equation_transcript`, the linear-equation transcript, had no campaign. Done 2026-12-25:
    `tools/mutate_linear_equation_transcript.py` measures 45 mutants with the control green
    (16 killed / 29 survived, score 0.356). The commitment equation could accept inputs that
    make it raise unseen, and the range refused -(q-1)/2 (FIXED 2026-12-25 with the other review findings of the module, pinned in the survivors file below).
    `tests/test_mutation_survivors_linear_equation_transcript.py` kills all 29. 13 modules still have
    no campaign.
58. `mixed_bound_msis`, the mixed per-column bound M-SIS
    bracket, had no campaign. Done 2026-12-25:
    `tools/mutate_mixed_bound_msis.py` measures 45 mutants with the control green
    (23 killed / 22 survived, score 0.511). No summary field was read whole, and the docstring's
    equivalent-bound formula overstated the code by 0.5 (FIXED 2026-12-25: the docstring now states the code's formula. Separate fixes the same day added the relaxed degenerate guard, the tight q check and the refusal of non-finite bounds; all are pinned by `tests/test_mixed_bound_msis_findings.py`).
    `tests/test_mutation_survivors_mixed_bound_msis.py` kills all 22.
59. `nonadaptive_zeta`, the non-adaptive zeta attempt to reduce
    mu from 2 to 1, had no campaign. Done 2026-12-25:
    `tools/mutate_nonadaptive_zeta.py` measures 45 mutants with the control green
    (22 killed / 23 survived, score 0.489). The domain tag could change unseen, and the adaptive
    branch accepted an empty statement (FIXED 2026-12-25 with the module's other review findings; the survivors file below pins it).
    `tests/test_mutation_survivors_nonadaptive_zeta.py` kills all 23.
60. `paper_bounds`, the Gao et al. bound formulas and
    preconditions, had no campaign. Done 2026-12-25:
    `tools/mutate_paper_bounds.py` measures 45 mutants with the control green
    (22 killed / 23 survived, score 0.489). Exponents in gamma_bin could change unseen, and the
    figures depended on the caller's Decimal context (FIXED 2026-12-25 with the four other code findings, pinned in the survivors file below).
    `tests/test_mutation_survivors_paper_bounds.py` kills all 23.
61. `parameter_validation`, the paper-grounded parameter validation
    chain, had no campaign. Done 2026-12-25:
    `tools/mutate_parameter_validation.py` measures 45 mutants with the control green
    (17 killed / 28 survived, score 0.378). The beta rounding could change unseen, and non-integer
    widths escaped as raw `RangePolicyError` (FIXED 2026-12-25: an integer gate refuses them as a validation error, pinned in the survivors file).
    `tests/test_mutation_survivors_parameter_validation.py` kills all 28. 9 modules still have
    no campaign.
62. `parameterization`, the research parameter candidates and
    their review record, had no campaign. Done 2026-12-25:
    `tools/mutate_parameterization.py` measures 45 mutants with the control green
    (2 killed / 43 survived, score 0.044). Only the default label and the report status were
    pinned, and a candidate labelled SECURE built; FIXED 2026-12-25, any label but the unassessed one is now refused (pinned in `tests/test_parameterization.py`).
    `tests/test_mutation_survivors_parameterization.py` kills all 43.
63. `protocol1_binary_relation`, the binary-relation extraction and the
    equations (38)-(45) oracle, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_binary_relation.py` measures 45 mutants with the control green
    (20 killed / 25 survived, score 0.444). The eq.(44) rows carried the constant term with the
    wrong sign, hidden by every honest binary witness; FIXED 2026-12-25 (rows are now
    y*y_zeta^2*(y*h - x*e - s) and agree with eq.(41) on tampered witnesses while no coefficient wraps mod q).
    `tests/test_mutation_survivors_protocol1_binary_relation.py` kills all 25.
64. `protocol1_independent_oracle`, the structurally independent Protocol 1
    equation oracle, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_independent_oracle.py` measures 45 mutants with the control green
    (18 killed / 27 survived, score 0.400). The verifier never read key_f, and a transcript
    built with distinct keys failed its own verifier. FIXED 2026-12-25: key_f must equal key_e and key_g must equal base_key; the builder refuses and the verifier rejects other keys, pinned by `KeyContract` in that survivors file. Also FIXED 2026-12-25: a key with zero-width polynomials is refused with the module error instead of a bare ValueError, and the dead `_flatten` helper and unused `powers` assignments are removed, pinned by `ZeroWidthKeyAndDeadCode` in `tests/test_protocol1_independent_oracle.py`.
    `tests/test_mutation_survivors_protocol1_independent_oracle.py` kills all 27.
65. `protocol1_integer_trace`, the unreduced integer trace of Protocol 1
    expressions, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_integer_trace.py` measures 45 mutants with the control green
    (13 killed / 32 survived, score 0.289). The arithmetic helpers and every shape gate were free
    to change, and pair agreement cannot fail (inherent; the module docstring says so since 2026-12-25, and the review's two gate findings were FIXED that day).
    `tests/test_mutation_survivors_protocol1_integer_trace.py` kills all 32. 5 modules still have
    no campaign.
66. `protocol1_shvzk_compare`, the fixed-challenge honest/simulator
    comparison, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_shvzk_compare.py` measures 45 mutants with the control green
    (1 killed / 44 survived, score 0.022). One mutant of 45 was killed, and the binned collision
    statistic is a constant on every fixture. FIXED 2026-12-25: the published statistic now bins on
    a digest, and malformed witnesses, audit refusals and the caller's Decimal context are fixed too.
    `tests/test_mutation_survivors_protocol1_shvzk_compare.py` kills all 44.
67. `protocol1_simulator`, the tiny-ring SHVZK simulator for
    Protocol 1, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_simulator.py` measures 45 mutants with the control green
    (11 killed / 34 survived, score 0.244). E could commit to the wrong term unseen, and the abort
    ran before any input check (FIXED 2026-12-25 with the module's other
    code findings: inputs are checked first and the response bounds apply).
    `tests/test_mutation_survivors_protocol1_simulator.py` kills all 34.
68. `protocol5_integer_trace`, the unreduced integer trace for Protocol
    5, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol5_integer_trace.py` measures 45 mutants with the control green
    (12 killed / 33 survived, score 0.267). The f_0 window reads only the reconstruction, and the
    report's q is never checked against the ring (both FIXED 2026-12-25 with the module's other code findings, pinned in `tests/test_protocol5_integer_trace.py`).
    `tests/test_mutation_survivors_protocol5_integer_trace.py` kills all 33.
69. `protocol1_rejection_audit`, the independent audit of the Protocol 1
    rejection tuples, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_rejection_audit.py` measures 45 mutants with the control green
    (7 killed / 38 survived, score 0.156). No norm was ever compared, and the audit ignores t,
    r_f and r_t entirely.
    `tests/test_mutation_survivors_protocol1_rejection_audit.py` kills all 38.
    Fixed 2026-12-25: bits other than 0 or 1 are refused, the unreachable tuple-length gates
    and dead code are removed, and the docstring states that t, r_f and r_t are checked only
    for shape and ring parameters; `tests/test_protocol1_rejection_audit.py` pins all three.
70. `protocol1_sampled`, the sampled abort-and-retry Protocol 1
    wrapper, had no campaign. Done 2026-12-25:
    `tools/mutate_protocol1_sampled.py` measures 45 mutants with the control green
    (9 killed / 36 survived, score 0.200). A witness defect was retried until the budget ran out (fixed 2026-12-25),
    and the verifier could be skipped unseen; the verifier never saw the published x (fixed 2026-12-25: it is now handed zeta and x).
    `tests/test_mutation_survivors_protocol1_sampled.py` kills all 36. Every module in
    `pqct/` now has a campaign; a campaign is not coverage of every behaviour.
