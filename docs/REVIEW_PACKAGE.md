# Chitin Review Package

**Status:** research-only, no deployment, no wallet keys, no real balances,
no DERO integration, no consensus changes.

## Current verified state

- Repository: `https://github.com/liqdmetal/chitin-pqct` (private).
- Current local worktree must be checked before relying on this document.
- The executable Fiat–Shamir ledger tracks nine obligations: eight have
  executable evidence or computed bookkeeping, and one (Protocol 5 soundness
  and the transaction composition) is open. The full special-soundness
  reduction and theorem-hypothesis transfer remain externally unverified; this
  is **not a cryptographic proof** and does not justify a security claim.
- The project verdict remains `NO CLAIM`.
- The conservative two-round QROM residual is negative at the configured
  query budget; the statement-bound one-round variant is a research branch,
  not a production protocol.
- The toy ring, enumerated adversaries, estimator models, and cited Gao
  rejection constant do not transfer automatically to a concrete deployment.

## What is implemented evidence versus proof

| Area | Current evidence | Not established |
|---|---|---|
| Protocol 1 arithmetic | ring-valued reference path, canonical encoding, mutation tests | paper-complete security reduction |
| special soundness | executable three-transcript extractor and adversarial fixtures | a published, independently reviewed reduction for the full implementation |
| Fiat–Shamir/QROM | AFK'22/DFM'20 accounting wired into a framework | independent cryptanalytic confirmation that every theorem hypothesis transfers |
| SHVZK | finite-support bound and shipped 13-sigma sampler default | exact Gao distribution theorem and independently derived Lemma 6 constant |
| M-SIS/M-LWE | bounded estimator/model reports | certified concrete security, mixed-bound estimator, hybrid attacks |
| authorization/state | ML-DSA provenance and replay/double-spend toy node | production key lifecycle, recovery, side-channel and systems security |
| transaction composition | synthetic value-flow tests | confidential wallet/account semantics and deployment safety |

## Reproduce

Test dependencies are pinned with hashes, direct and transitive, in
`requirements-test.lock` (generated from `requirements-test.txt`; the command is
in the file header). From a fresh clone with full git history (the anchor census
walks the reachable commits), run:

```text
uv run --python 3.12 --no-project --with-requirements requirements-test.lock python -m pytest tests/ -q
uv run --python 3.12 --no-project --with-requirements requirements-test.lock python tools/stack_check.py
```

**Fresh-clone check (2026-12-22).** The pre-fix control sources are carried as
hash-checked snapshots under `tests/fixtures/prefix/` (see
`tests/prefix_snapshots.py`) and the untracked-prose control creates its own
gitignored probe, so the suite reads no commit or file that exists only in an
author's checkout. A `git clone --no-local` of the branch ran the test command
above to green with no skips; `docs/test-log-2026-12-22.txt` records the command,
environment and result counts of that run.

The stack check is an honesty gate: it rejects prohibited security language,
requires the paper-number reproduction, runs the synthetic testnet, and
requires the final verdict to remain non-claimable.

## Source pins

| material | identifier |
|---|---|
| Gao et al., ePrint 2021/1674, the PDF consulted (943,511 bytes) | sha256 71953d3c58be5432e5f48efa1772be1b4bb896d7a5b643645b821a3a3defb11e |
| text extraction of that PDF, with LF endings (126,963 bytes) | sha256 71a9b23ab725e7df9e9cc8e7108b9cb8126494dc039125f2607d7db1edda567d |
| GoldSaintEagle/RingCT_Implementation | upstream commit 4975ff403b33c1782df3e591403c8fbcf695235e, tree c75b7e1b80b7fb6ce6e75a49c2df0b3eb895f1ba |

The PDF hash identifies the copy used here; it has not been compared with the
file ePrint serves. A Windows checkout may rewrite the text file with CRLF
endings, which changes its hash. The copies may not be present in every branch.

## Questions for an external cryptographer

1. Does the exact Gao Protocol 1 transcript satisfy the cited multi-round
   Fiat–Shamir theorem hypotheses after canonical encoding and rejection?
2. Does the relaxed-opening extractor yield the required Module-SIS instance
   with the stated mixed bounds, including all ring embeddings?
3. Are the finite-support sampler and rejection wrapper statistically close
   to the paper's exact distributions at the shipped tail?
4. Is the M-LWE hiding estimate valid for the actual ternary secret/error
   distributions, or do hybrid/combinatorial attacks dominate?
5. Does the statement-bound one-round zeta variant preserve the paper's
   completeness, soundness, and simulation arguments?
6. Which concrete parameter set, if any, survives independent estimation at a
   defensible post-quantum security target?

## Exit gate

Do not call Chitin secure, production-ready, quantum-proof, or 128-bit PQ.
No production/testnet integration is approved until an independent
implementation and external cryptographic review resolve the listed questions.
