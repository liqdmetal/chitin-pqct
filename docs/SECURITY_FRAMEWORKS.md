# Security frameworks: current executable ledger

Modules: `pqct/fiat_shamir_framework.py`, `pqct/security_budget.py`.
Gate: `tools/stack_check.py`.

**These are frameworks, not proofs.** The executable ledger tracks nine named
obligations: eight carry code evidence or computed bookkeeping, and one is
OPEN — soundness of Protocol 5 and of the transaction composition, which has
no extractor, special-soundness argument or Fiat–Shamir argument. The
full special-soundness reduction and transfer of the DFM theorem hypotheses to
Chitin's ring protocol remain externally unverified; no certified Fiat–Shamir
security proof or concrete bit-security level exists.

## Current verified ledger

| term | current treatment |
|---|---|
| challenge-space soundness | 256-bit toy challenge-space scale |
| classical AFK'22 loss | 64 bits at `Q=2^64`, conditional on the interactive extractor |
| DFM'20 QROM loss estimate | 195 bits at `Q=2^64` under the modeled two-round abstraction; applicability to the full Chitin transcript and all theorem hypotheses remains unverified |
| SHVZK finite-support/truncation | computed from the shipped 13-sigma tail, for Protocol 1 responses only (Protocol 5 and composed-transaction SHVZK not established); exact Gao distribution theorem remains external |
| M-SIS | model-dependent ~92–117-bit range in current estimator interpretation |
| M-LWE | model-dependent ~94–119-bit range; no certified claim |
| Protocol 5 / composition soundness | **OPEN** — no extractor, special-soundness or FS argument for `verify_linear_equation` or `verify_public_transaction`; conservation rests on it (`docs/PROTOCOL5.md`, `docs/TRANSACTION_PROOF.md`) |
| final verdict | **NO CLAIM**; the modeled two-round ledger has a negative residual, conditional on the abstraction and unverified theorem transfer |

## Why the ledger status is not a security claim

Eight of the nine obligations are discharged and executable evidence gates, not
a theorem prover; the ninth (Protocol 5 and the composition) is open. The
remaining boundary is external: paper-faithful distributions, complete
reduction transfer, ring/mixed-bound lattice analysis, independent
implementation, side-channel/system review, and university-level cryptanalysis.

The statement-bound one-round zeta branch has a materially better generic QROM
ledger, but it is a research variant and is not a deployment recommendation.

## Reproduce

```text
cd <repo>
python -m pytest tests/ -v
python tools/stack_check.py
```

The claim audit must continue to reject `secure`, `production-ready`,
`quantum-proof`, and `128-bit PQ` claims. No production, testnet, wallet-key,
real-balance, DERO-integration, or consensus use is approved.
