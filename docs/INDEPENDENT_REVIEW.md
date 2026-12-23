# Independent-Eyes Review — Parameterized PQ-CT Experiment

**Review status:** internal pre-university review, not an external audit.

> **Scope and date (note added 2026-12-22).** This review is dated 2026-09-07 in
> `docs/EXPERIMENT_LOG.md` and entered the repository in its first commit
> (ac6cd04, 2026-09-08). It covers only the ten modules, one specification and
> the paper extraction listed below. It did not cover the ring-valued Protocol 1
> modules already present in that commit, or anything added since, including
> Protocol 5, the transaction composition, the node, authorization and recovery.
> IR-003 was revised on 2026-12-08, and IR-005 and IR-006 carry dated notes. The
> other findings are as first written. Do not read this as a review of the
> current system.

## Scope reviewed

- `pqct/parameterization.py`
- `pqct/parameters.py`
- `pqct/matrix_generation.py`
- `pqct/challenge.py`
- `pqct/gaussian.py`
- `pqct/independent_oracle.py`
- `pqct/hmc.py`
- `pqct/hmc_transcript.py`
- `pqct/binary_hmc.py`
- `pqct/rejection_sampling.py`
- `docs/FORMAL_SPEC.md`
- Gao et al. IACR 2021/1674 PDF extraction

## Findings

### IR-001 — Candidate parameters are not security parameters

**Severity:** blocking for deployment; accepted for experiment.

The candidate profiles are useful for arithmetic, serialization, and performance experiments. They do not have a Module-SIS/LWE estimate, concrete failure probability, or verified relation to the paper's claimed target.

**Disposition:** retain `UNASSESSED_RESEARCH_CANDIDATE`; no wallet or consensus use.

### IR-002 — Public matrix generation is reproducible, not secure

The experiment generates `G_r` and `G_m` from a domain-separated SHAKE256 seed with rejection-mapped uniform coefficients. This fixes reproducibility and vector publication, but does not establish matrix quality, trapdoor absence, or security.

**Disposition:** matrix generation is closed for the experiment harness; security generation remains an external-review item.

### IR-003 — Sparse challenge set shape is enforced, but the family PARAMETERS are not

What `pqct.challenge` enforces, stated as the three rules it can check from the
object alone: the top slot is occupied (degree `n-1`); the metadata and the ring
element are the same object (`positions`/`coefficients` rebuilt must equal
`element`); and every coefficient shares ONE magnitude (write it `|c| = P`, a
single positive `P`). Positions are additionally unique, sorted, in range, and
at least one, and no coefficient may be zero.

WHAT IT DOES NOT ENFORCE, and cannot as written: the two numbers that index the
family `C_{w,p}`. `SparseChallenge` carries `element`, `positions` and
`coefficients` and has NO field naming `w` or `p`, so nothing binds a constructed
instance to a weight or to a magnitude. `|c| = P` for any `P` is accepted, and
so is any weight `>= 1`. MEASURED 2026-12-08 on DESKTOP-V52NF2O at blob
`b81f16bf`, n=8, q=12289, through the public constructor: `positions=(0,7)`,
`coefficients=(2,2)` is ACCEPTED, and it is not a member of `C_{w,5}` for any
`w` -- the sampler called with `coefficient_bound=5` never emits it. The
previous sentence here read "every nonzero coefficient of absolute value exactly
`p`", which was true of the SAMPLER and false of the class, and it said the
matter was closed.

THE SAMPLER IS WHERE BOTH PARAMETERS LIVE, and it does honour them: MEASURED
over n in {4, 8, 16}, every weight 1..n and bound 1..3 (84 constructions), the
top slot is always occupied and every magnitude is always the bound that was
passed. So this is not a sampler defect and not a live path: the one production
construction site in the tree is `sample_sparse_challenge` itself. It is a
MEMBERSHIP defect, and it is the same one this file already records for the
challenge-SPACE question in `tests/test_challenge_space_names_its_population.py`:
three surfaces in this tree define `C_{w,p}` three ways, and only one of them is
a set the shipped sampler can draw.

**Disposition:** the SHAPE rules the class can express are closed for vector
experiments, and pinned by `tests/test_ir_003_states_what_the_code_enforces.py`.
The magnitude and weight pins are SAMPLER properties, not membership properties,
and this file no longer says otherwise. Carrying `p` (and `w`) on `SparseChallenge`
so the constructor can enforce `|c| == p` is the named open piece, and it is a
real repair rather than a formality because `sampler_challenge_space_size` and
the published 168-bit gap both rest on `|c| = p`. It is not done here because it
changes a public dataclass's constructor for every caller. Paper-level
Fiat–Shamir reproduction remains open.

### IR-004 — Exact `D₁/D₂/D₃/S_B` samplers remain open

The rejection acceptance equation and a finite-support Gaussian-shaped reference distribution are exercised, but the paper's exact discrete distributions, smoothing parameters, majorants, statistical distance, and acceptance rate are not established.

**Disposition:** next blocker; no security claim.

### IR-005 — Binary transcript is shape-compatible, not proof-complete

The prover harness now rejects a mismatched public bit commitment at its API boundary by checking every `B_i = Com(b_i; r_b,i)` against the supplied witness. This closes the unchecked-witness path in the local harness and has regression coverage.

That check is not a zero-knowledge proof: the verifier cannot establish the relation from a proof alone because the full non-homomorphic Protocol 1 transcript, exact rejection sampling, and extraction argument are not implemented. `E/F/G` objects, response equations, and mutation checks exist; the full relaxed-opening extraction argument and all paper norm distributions remain unverified.

**Note, 2026-12-22.** The finding above describes `pqct/binary_hmc.py`, the
module in scope, and still holds for it. It is not an inventory of the
repository. Separate modules hold a ring-valued Protocol 1 whose verifier uses
public data only (`pqct/binary_protocol1_ring.py`), a prover with two rejection
stages (`pqct/protocol1_sampled.py`), and three-transcript extraction oracles
(`pqct/protocol1_extraction.py`, `pqct/three_transcript_extraction.py`). All but
the last were already in the first commit, outside this review's scope. The
verifier has refused caller-supplied challenges by default only since
2026-09-09.

**Still open:** the samplers are finite-support references, not the paper's
exact laws. The extraction oracles recover relaxed values on toy parameters and
are not a proof of knowledge soundness. "Not proof-complete" stands.

### IR-006 — No balance-recovery encryption

HMC hides a message under assumptions; it does not give the account owner a practical decryptable balance. Recovery encryption, key rotation, nonce/state semantics, and authorization remain outside this experiment.

**Note, 2026-12-22.** The absence recorded above is out of date. Reference code
now exists for recovery encryption (`pqct/recovery.py`, ML-KEM-768 with
ChaCha20-Poly1305, added 2026-12-06) and for spend authorization
(`pqct/authorization.py`, ML-DSA-65, added 2026-09-09). The single-process
`pqct/experimental_node.py` checks those signatures and refuses a repeated txid
or an already spent note.

**Still open:** no transaction or node code calls the recovery layer. Nothing
checks that the encrypted amount equals the committed amount, so a sender can
make them differ (`docs/BALANCE_RECOVERY.md`). Key rotation is unspecified. The
nonce is bound into the statement, but its uniqueness is enforced by nothing
(`docs/BINDING_SPEC.md`). None of this code was covered by this review.

### IR-007 — No production parameter estimate

The paper-reported profile is recorded as historical source data only. The local profiles are deliberately toy candidates. No estimator output has been used to label any profile 128-bit PQ.

### IR-008 — Independent oracle agrees only on arithmetic, not on security

`pqct.independent_oracle` implements separate tuple-based negacyclic multiplication, matrix commitment arithmetic, and bounded exhaustive relation checks. It agrees with the main arithmetic path on the tested domain. This is useful differential evidence, not a proof of the transcript or its security reduction.

## Launch decision

**Approved:** isolated, no-consensus, no-money research experiment with synthetic values only.

**Not approved:** production use, real wallet keys, real balances, DERO integration, consensus changes, or “128-bit PQ” marketing.

## Required evidence before university submission

- pinned source/PDF hashes;
- clean-checkout test command and output;
- parameter report;
- seeded matrix, sparse-challenge, and sampler vectors;
- exact sampler specification and empirical report;
- independent second full transcript implementation;
- mutation and bounded-exhaustive reports;
- unresolved-risk register;
- independently checked security argument.
