# Blocker Status — Gao Linear-Equation Path

> **SUPERSEDED (note added 2026-12-22).** This is the status list from the
> repository's first commit (ac6cd04, 2026-09-08), kept unchanged below as a
> historical record. The maintained gate ledger is
> [`HARD_BLOCKER_PROGRESS.md`](HARD_BLOCKER_PROGRESS.md). Where the two differ,
> use that file. The dated note at the end says what became of each of the six
> gates. No gate has been closed by external review, and nothing here supports
> a security claim.

## Closed in the research harness

- PDF-level cycle-masking identity.
- Integer omitted-coordinate reconstruction.
- Exact relation checks before modular reduction.
- Domain-separated challenge transcript.
- Toy commitment response equation.
- Binary-mask coordinate identity:

```text
g_i(x - g_i) = x t_i(1 - 2b_i) - t_i²
```

- Partial-amortization homomorphic opening equation in toy arithmetic.
- Distribution-independent rejection-sampling acceptance equation.
- Public/private commitment separation in the batch-opening test path.

## Remaining research gates

1. Replace toy ring parameters with a reviewed concrete parameter set.
2. Implement exact `D_1`, `D_2`, `D_3` distributions and rejection calibration.
3. Independently re-derive special soundness and SHVZK.
4. Parameter-estimate Module-SIS hardness and completeness failure probability.
5. Add a second independent implementation and vector cross-check.
6. Add balance-recovery encryption, authorization, replay, and shadow-ledger semantics.

The HMC interface and Protocol-1-shaped `E/F/G` transcript now exist as reference components, but they are not claimed to reproduce the paper's full security proof or parameterization.

## Important boundary

The new modules are arithmetic/reference components. Passing tests show that the
implemented equations execute and reject selected mutations. They do not show
that the complete Gao construction is secure, post-quantum, or suitable for
consensus.

## Dated note, 2026-12-22: the six gates since the first commit

The numbered list under "Remaining research gates" is left as written. "In
code" below means a research reference exists, not that the gate is closed.

| gate | in code today | still open |
|---|---|---|
| 1. Reviewed concrete parameters | The paper profile is recorded in `pqct/parameters.py` as paper-reported, not independently confirmed. The toy candidates in `pqct/parameterization.py` are still labelled `UNASSESSED_RESEARCH_CANDIDATE`. | Open. No parameter set has been reviewed. |
| 2. Exact `D_1`, `D_2`, `D_3` and rejection calibration | Finite-support Gaussian references with two Protocol 1 rejection stages (`pqct/protocol1_sampling.py`) and further stages in `pqct/protocol5.py`. Toy Protocol 1 acceptance rates agree with the paper's formula at three settings (`docs/COMPLETENESS_ERROR.md`). | Open. The exact laws and their joint statistical distance are not established (`docs/STATISTICAL_DISTANCE.md`). |
| 3. Independent re-derivation of special soundness and SHVZK | Same-project arguments and toy checks for Protocol 1 (`pqct/special_soundness.py`, `pqct/shvzk_bound.py`). | Open. Neither is a written proof or an independent derivation, and Protocol 5 and the composition have no soundness argument. |
| 4. Module-SIS and completeness estimates | Model-dependent estimates (`docs/MSIS_HARDNESS.md`) and a completeness formula check (`docs/COMPLETENESS_ERROR.md`). | Partly done. The mixed-bound instance and the cost model are unsettled, and no bit level is certified. |
| 5. Second implementation and vector cross-check | Same-project Python oracles for the arithmetic and Protocol 1 equations, and 11 toy vectors for an external Rust verifier (`logs/rust-vectors.json`). | Open. No Rust code or cross-check result is in this repository. |
| 6. Recovery, authorization, replay, shadow ledger | `pqct/recovery.py`, `pqct/authorization.py` and the single-process, valueless `pqct/experimental_node.py`, which refuses a repeated txid and an already spent note. | Partly done. Recovery is not wired into transactions or the node, and nothing links the encrypted amount to the committed one (`docs/BALANCE_RECOVERY.md`). Nonce uniqueness is enforced by nothing (`docs/LIMITATIONS.md`). Key rotation is unspecified. |

`HARD_BLOCKER_PROGRESS.md` does not track gate 6, so the documents named in that
row, with `docs/TRANSACTION_BOUNDARIES_V2.md`, are the current reference for it.
