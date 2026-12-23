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
| DFM'20 QROM loss estimate | 195 bits at `Q=2^64` beyond the 64 classical bits above (259 in total) under the modeled two-round abstraction; applicability to the full Chitin transcript and all theorem hypotheses remains unverified |
| SHVZK finite-support/truncation | computed from the shipped 13-sigma tail, for Protocol 1 responses only (Protocol 5 and composed-transaction SHVZK not established); exact Gao distribution theorem remains external |
| M-SIS | model-dependent ~92–117-bit range in current estimator interpretation |
| M-LWE | model-dependent ~94–119-bit range; no certified claim |
| Protocol 5 / composition soundness | **OPEN** — no extractor, special-soundness or FS argument for `verify_linear_equation` or `verify_public_transaction`; conservation rests on it (`docs/PROTOCOL5.md`, `docs/TRANSACTION_PROOF.md`) |
| final verdict | **NO CLAIM**; the modeled two-round ledger has a negative residual, conditional on the abstraction and unverified theorem transfer |

## Protocol 1 round structure: shipped and sketched

**Shipped:** two Fiat–Shamir challenges, `zeta` then `x`, as in Gao Protocol 1
(step 1 of the printed protocol is the verifier sending `zeta`). `zeta` hashes
the statement, the four keys and the bit commitments; `x` hashes those plus
`zeta`, `E`, `F` and `G`. Every transaction path proves one commitment at a time
(`S=1`), where `zeta^0 = 1`: `zeta` then enters the hash for `x` but no verifier
equation. That is an observation about the equations, not a soundness result.

No sketch below covers the whole shipped object. In particular, the
special-soundness evidence fixes `zeta` and varies only `x`.

| module | structure it addresses | matches what ships? | what is left |
|---|---|---|---|
| `pqct/binary_protocol1_ring.py` | the shipped prover and verifier: `zeta`, then `x`; ring taken from the caller or the wire | it is the shipped object | no single specification of it exists |
| `pqct/transaction_proof.py`, `pqct/balance_transcript.py` | the shipped callers, `S=1` per amount | they are the shipped configuration | an `S=2` argument addresses a configuration these paths never run |
| `pqct/special_soundness.py` | fixed `zeta` (= 1), `S=2`, three distinct `x`, Fiat–Shamir check off, toy ring, five enumerated adversaries | the `x` layer only | the `zeta` layer, zero divisors, arbitrary provers, a real ring |
| `pqct/three_transcript_extraction.py`, `pqct/protocol1_extraction.py` | three distinct `x` at one fixed `zeta` | the `x` layer only | transcripts from a Fiat–Shamir prover, binding, norm bounds, zero divisors |
| `pqct/protocol1_family.py` | the full tree, 2 `zeta` by 3 `x`, `S=2` only, by interactive rewinding | the paper's `S=2` tree; transactions ship `S=1` | binding, and extraction from a Fiat–Shamir prover |
| `pqct/protocol1_binary_relation.py` | the paper's `zeta`-aggregated equations, as an oracle over the true witness | the equations, but it is not an extractor | unbatching `zeta`; zero divisors |
| `pqct/relaxation_binding.py` | the `x`-difference relaxation factor only | the `x` layer only | whether the binding bound also covers a `zeta`-difference factor |
| `pqct/quantum_rewinding.py` | the DFM'20 Corollary 13 hypotheses at two rounds | the round count, yes; its interactive-soundness hypothesis (H6) rests on the fixed-`zeta` checks above | knowledge soundness of the two-challenge tree |
| `pqct/multiround_qrom.py`, `pqct/qrom_bound.py`, `pqct/forking_bound.py` | loss accounting for two rounds and a (2, 3) tree | the hash count, yes | whether `S=1` permits a smaller loss is an open question |
| `pqct/shvzk_bound.py` | simulation with both challenges fixed, at the paper profile with `S=2` | the structure, yes; not the `S=1` toy-ring configuration | see the SHVZK row of the ledger above |
| `pqct/nonadaptive_zeta.py` | a one-round variant with a statement-bound `zeta` | no: nothing in `pqct/` imports it | soundness of a statement-determined `zeta` |

So the two ledger entries named for three transcripts,
`special-soundness-3-transcripts` and `classical-rewinding-to-3-transcripts`,
carry evidence for the `x` layer. Their CODE_EVIDENCED status must not be read as
covering the two-challenge tree.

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
