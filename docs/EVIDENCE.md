# Evidence for PROOF-READINESS-MAP.md

Fleet task pqct-proof-obligations-20261217. Reviewer: fleet agent "claude".
Date 2026-12-18. Repository chitin-pqct (this repository), read-only.

Nothing from the repository was executed. All commands below ran in the Linux
VM against the mounted folder. Git commands used
`git -c safe.directory=* --no-optional-locks`.

## Commands run

State:
- `git rev-parse --abbrev-ref HEAD` -> research/rust-vectors
- `git rev-parse HEAD` -> 9c6e824670de6b24474f539012df265ba24f93a4
- `git rev-parse 9c6e824` -> same sha
- `git merge-base --is-ancestor 9c6e824 HEAD` -> true (equal)
- `git status --porcelain` -> ` M uv.lock`
- `git show HEAD:uv.lock | diff - uv.lock` -> no output (byte-identical)
- `git log --oneline -12`, `git rev-list --count HEAD` -> 250
- `git branch -a` -> local: fix/pqct-boundary-03, licence-bsd3,
  research/rust-vectors; remotes: master, research/rust-vectors,
  fix/pqct-transaction-boundaries, feat/licence-and-vendor-cleanup
- `git ls-files` -> 456 tracked files
- `git log -1 --format=... -- docs/<file>` for the three documents
- `git merge-base --is-ancestor 01d6a9d HEAD` -> false

Incident: `git status --porcelain --ignored` followed by `git diff --stat`
(one shell call) left an empty `.git/index.lock`, because the mount does not
allow unlinking. Renamed with
`mv .git/index.lock .git/stale-index-lock-claude-20261218`. `.git/index`
mtime unchanged (2026-12-18 00:39:07 UTC). After that, only `log`, `show`,
`rev-parse` and `merge-base` were used.

Reading: `cat -n`, `sed -n`, `awk` line ranges, `grep -n`, `wc -l`, `ls`,
and one `python3 -c` that parsed logs/rust-vectors.json with the standard
library json module (keys, note, vector names only).

Files read in full: docs/BLOCKER_STATUS.md, INDEPENDENT_REVIEW.md,
TRANSACTION_BOUNDARIES_V2.md, HARD_BLOCKER_PROGRESS.md, SECURITY_GAMES.md,
SECURITY_FRAMEWORKS.md, THREAT_MODEL.md, LIMITATIONS.md, FINISH_STATUS.md,
REVIEW_PACKAGE.md, POC_READINESS.md, BINARY_RELATION.md, MSIS_HARDNESS.md,
HMC_BINDING_REDUCTION.md, STATISTICAL_DISTANCE.md, PARAMETERIZATION.md,
PROTOCOL5.md, estimate-evidence.txt, README.md, pyproject.toml,
requirements.txt, .github/workflows/ci.yml, .gitignore,
logs/chitin-current-02-gate.log.

Files read in part (docstrings, definitions, named line ranges): the pqct
modules listed in the anchors table, tools/stack_check.py,
tools/emit_rust_vectors.py, docs/FORMAL_SPEC.md, TRANSACTION_PROOF.md,
BALANCE_RECOVERY.md, TESTNET_SCOPE.md, challenge-vector.json, uv.lock.

Not read: the remaining ~40 docs and ~45 pqct modules, all test bodies, the
vendor Go code, the paper PDF, docs/ROADMAP.md (438 lines), `.scratch/`.

## Anchors table

Columns: anchor, what it shows, how established (R = read the lines,
G = grep hit only, I = inferred).

### Repository-level
| anchor | shows | how |
|---|---|---|
| docs/BLOCKER_STATUS.md:20-27 | six "remaining research gates" | R |
| docs/BLOCKER_STATUS.md last commit ac6cd04 2026-09-08 | never updated | R (git log) |
| docs/TRANSACTION_BOUNDARIES_V2.md:5 | defers to HARD_BLOCKER_PROGRESS | R |
| docs/INDEPENDENT_REVIEW.md:3, 7-18 | internal review; scope of 10 modules + spec | R |
| docs/HARD_BLOCKER_PROGRESS.md:138-215 | "Still open" list | R |
| README.md:20 | proofs absent, no certified level | R |

### Obligation 1 (Protocol 1 knowledge soundness)
| anchor | shows | how |
|---|---|---|
| docs/SECURITY_GAMES.md:22-28 | target game | R |
| pqct/binary_protocol1_ring.py:292-304 | zeta derived from bit commitments | R |
| pqct/binary_protocol1_ring.py:307-321 | x derived from E,F,G with zeta as prior | R |
| pqct/binary_protocol1_ring.py:443, 455-464, 504, 522 | verifier; Fiat-Shamir enforced by default | R/G |
| pqct/multiround_qrom.py:10-28, 32 | five-move, two-challenge structure; tree extraction | R |
| pqct/special_soundness.py:1-10 | sketch is for the one-round variant | R |
| pqct/special_soundness.py:48-60 | binaryness step and conclusion | R |
| pqct/special_soundness.py:81-98, 463-471 | honest limits; "NOT a formal proof" | R |
| pqct/protocol1_binary_relation.py:82-88, 117-128 | eq.(38)/(40) unbatching not implemented | R |
| pqct/protocol1_binary_relation.py:105-113 | zero-divisor gap not closed | R |
| docs/BINARY_RELATION.md:3, 32-38, 47-60 | partial; bounded oracle, not extractor | R |
| docs/HARD_BLOCKER_PROGRESS.md:41-44, 160-163, 173 | gap; not knowledge soundness; QROM open | R |
| pqct/fiat_shamir_framework.py:237-381 | eight obligations: 6 CODE_EVIDENCED, 2 COMPUTED, 0 OPEN | R |
| docs/SECURITY_FRAMEWORKS.md:6-10, 18, 22, 24 | frameworks not proofs; transfer unverified; NO CLAIM | R |
| pqct/nonadaptive_zeta.py:7-8, 46-55, 81 | variant exists as a module | G |
| no `import` of nonadaptive_zeta in pqct/*.py verifier path | variant not wired in | G, I |
| docs/REVIEW_PACKAGE.md:48-57 | open questions 1, 2, 5 | R |

### Obligation 2 (Protocol 5 and composition)
| anchor | shows | how |
|---|---|---|
| docs/PROTOCOL5.md:62-66 | Theorem 2 reduction unimplemented | R |
| docs/PROTOCOL5.md:35-50 | q=17 discrimination fixture | R |
| docs/TRANSACTION_PROOF.md:105-115 | no soundness/SHVZK/FS proof | R |
| pqct/protocol5.py:298-314 | verifier definition and docstring | R/G |
| pqct/protocol5.py:371-372, 390 | f_0 range gate; commitment equation | G |
| pqct/linear_equation_transcript.py:97 | integer f_0 reconstruction | G |
| pqct/transaction_proof.py:133 | verify_public_transaction | G |
| pqct/experimental_node.py:142-146 | node calls the public verifier | R |
| grep of extract/special-sound/knowledge in protocol5.py, linear_equation_transcript.py, PROTOCOL5.md, TRANSACTION_PROOF.md | no hits | G |
| pqct/fiat_shamir_framework.py:378 | only mention of protocol5 in the ledger | G |
| docs/THREAT_MODEL.md:42-43 | soundness requirement | R |

### Obligation 3 (zero knowledge and hiding)
| anchor | shows | how |
|---|---|---|
| docs/SECURITY_GAMES.md:6-14, 30-34 | hiding and ZK targets | R |
| pqct/shvzk_bound.py:30-62 | decomposition of the bound | R |
| pqct/shvzk_bound.py:64-73, 226-232 | remainder; "DISCHARGED as a computed bound" | R |
| pqct/shvzk_bound.py:208-219 | 6-sigma called the default | R |
| pqct/protocol1_sampling.py:469-494 | default tail is 13 sigma | G |
| pqct/simulator_rejection.py:36-41, 79, 100 | does not prove SHVZK; finite support | R/G |
| docs/STATISTICAL_DISTANCE.md:16-32 | not Gao's laws; rounding; joint rejection | R |
| pqct/fiat_shamir_framework.py:344-363 | SHVZK marked CODE_EVIDENCED | R |
| pqct/security_budget.py:37 vs 191-221 | stale docstring vs M-LWE component | R |
| pqct/mlwe_hardness.py:1-30 | M-LWE criterion | R |
| docs/LIMITATIONS.md:65, 68 | sampler not constant time; thread-local precision | R |
| docs/REVIEW_PACKAGE.md:52-55 | open questions 3, 4 | R |

### Fourth item (binding, parameters)
| anchor | shows | how |
|---|---|---|
| docs/HMC_BINDING_REDUCTION.md:26-29 | only collision step and Eq.(2) | R |
| docs/HARD_BLOCKER_PROGRESS.md:144-145 | general case open | R |
| docs/MSIS_HARDNESS.md:52-74, 76-92, 98-111 | criterion, model table, open items | R |
| pqct/mixed_bound_msis.py:30-59, 156-160 | scalar approximation; status OPEN | R |
| docs/estimate-evidence.txt:1-24 | estimator output | R |
| pqct/parameterization.py:33 | UNASSESSED_RESEARCH_CANDIDATE | G |

### Transaction boundary
| anchor | shows | how |
|---|---|---|
| pqct/public_transaction.py:22-24 | magic, 2 MiB, 32 amounts | G |
| pqct/public_transaction.py:71-109 | VerifierConfig, profile_id hash | R (100-109), G |
| pqct/public_transaction.py:120-124 | transaction_statement | R |
| pqct/public_transaction.py:146-148 | authorization payload | R |
| pqct/public_transaction.py:167-182 | encoder type and profile checks | R |
| pqct/public_transaction.py:226-262 | decoder checks | R |
| pqct/encoding.py:7-8 | degree 4096, 512-bit limit | G |
| pqct/experimental_node.py:73-180 | node init, _verify, validate, submit | R |
| pqct/experimental_node.py:192-204 | inclusion height = height + 1 | R |
| pqct/experimental_node.py:182, 235-238 | evict, seal_block | G |
| pqct/tx_envelope.py:84-107, 141-142 | envelope fields, is_expired | G |
| pqct/authorization.py:56-64 | ML-DSA-65 through pqcrypto | G |
| tests/test_transaction_boundaries.py | 11 test functions, names at 16-122 | G |
| docs/LIMITATIONS.md:34-58 | unbound fields; replay scope | R |

### Independent review items
| anchor | shows | how |
|---|---|---|
| pqct/matrix_generation.py:10, 27, 95-102 | SHAKE256 generation | G |
| pqct/challenge.py:21-33 | SparseChallenge has no w or p field | R |
| pqct/challenge.py:210 | only construction site in pqct/ | G |
| pqct/recovery.py:1-25, 282, 357 | recovery layer exists | R/G |
| docs/BALANCE_RECOVERY.md:1-20 | recovery spec | R |
| pqct/independent_oracle.py:14-56 | independent arithmetic | G |

### Artifacts
| anchor | shows | how |
|---|---|---|
| logs/rust-vectors.json | schema pqct-rust-vectors-v1; toy n=8, q=12289; 11 vectors | R (json parse) |
| tools/emit_rust_vectors.py:1-12 | vectors target an external Rust verifier | R |
| no *.rs or Cargo.toml in the tree | no Rust here | G |
| logs/chitin-current-02-gate.log:1, 14 | commit 01d6a9d, "672 passed" | R |
| .gitignore | `logs/` and `.scratch/` ignored | R |
| uv.lock | 8 lines, project only | R |
| requirements.txt:1 | pqcrypto>=1.0.0 | R |
| .github/workflows/ci.yml:25, 40 | Python 3.11/3.12; unpinned test deps | R |
| vendor/gao-2021-1674.pdf | 943,511 bytes | R (ls) |
| grep for PDF/source hashes in docs | only the requirement line, INDEPENDENT_REVIEW.md:109 | G |
| docs/BINARY_RELATION.md:70-71 | derivation cited outside the repo | R |
| static counts | tests/test_*.py files: 230; `def test_` lines: 1,201; pqct/*.py files: 72; tools/mutate_*.py files: 13 | G |

## Instructions found in observed content

None addressed to a reader or agent that I followed or needed to decline. The
documents contain project rules (for example "do not call Chitin secure");
this report is consistent with them but they were treated as data.
