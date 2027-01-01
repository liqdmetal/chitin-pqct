# Protocol 5 end-to-end (linear-equation satisfiability)

`pqct.protocol5` implements Gao's Protocol 5 (body text "Protocol 2",
lines 966-1027) end-to-end at ring level: signed-amount conservation
as a commitment-level, rejection-gated, verifier-private protocol run.

## What it does

- `derive_ring_cycle_mask`: ring-valued telescoping mask
  d_j = d~_j - 2*d~_{j+1} (d~_0 = d~_k = 0), so sum_j 2^j d_j = 0
  COEFFICIENTWISE over Z. Generalizes Gao eq.(16) from integer scalars
  to full ring elements (the existing cycle_masking module is scalars
  only). Verified by ring_cycle_mask_weighted_sum_is_zero.
- `compute_t3` / `Protocol5Parameters`: T3 = max(sign sums)*p*sqrt(wk)
  per paper step 2; T2' = B*w*p*sqrt(3md); verifier f/z bounds are
  explicit RESEARCH bounds in the paper's 6*phi3*T3*sqrt(d) style,
  flagged as not independently re-derived.
- Per-profile Gaussian tails (~13*sigma each, the shipped ZK_TAIL_SIGMAS;
  6*sigma was the old shared default and a 2^-15 SHVZK leak) via
  _tail_for_sigma: kills the shared-tail footgun flagged in
  HARD_BLOCKER_PROGRESS.
  Also: FiniteDiscreteGaussian weights/total_weight are now cached at
  construction (perf fix -- a 512-attempt run with tail~940 was
  recomputing ~240k Decimal exp() calls per sample before this).
- `prove_linear_equation`: decompose amounts -> commit B_i = Com(b_i;
  r_b,i) with r_b,i from S_B^m -> c_j columns + r_c = sum lam_i r_b,i
  -> sample d~ (D_3,T_3 shape) -> D = Com(d; r_d) -> FS challenge x
  bound to statement + B_i's + D -> f_j = x*c_j + d_j for j>=1 (f_0
  OMITTED) -> Rej(phi3,T3) -> z = x*r_c + r_d -> Rej(phi2,T2') ->
  abort/retry with fresh attempt seeds -> self-verify before returning.
- `verify_linear_equation`: never sees c or r_c. Computes
  C = sum lam_i B_i locally (eq.11), reconstructs f_0 over UNREDUCED
  integers, gates: f_0 in R_q range (the overflow/soundness gate),
  f/z norms, x*C + D = Com((f_0,f_1..); z). Per-gate booleans exposed
  so failures are diagnosable, not just a bool.

## Verified discrimination (16 tests, `tests/test_protocol5.py`)

The soundness crux: a transaction that balances mod q but NOT over the
integers must be rejected. The original two halves were tested at DIFFERENT
moduli:

```text
honest  +10 +6 -16 = 0 over Z  (q=12289, k=5):
                                     conserved=True, prover accepts,
                                     all 4 verifier gates pass
cheat   +16 +16 -15 = 17 = q   (q=17, k=5; mod q == 0, over Z == 17):
                                     conserved=False, weighted_sum=17=q,
                                     prover REFUSES accepted proof
```

Correction (2026-12-22). This section used to place the honest case at q=17
and say the f_0 gate kills the cheat "deterministically". Neither holds end to
end. At q=17 the prover also exhausts its attempts on the HONEST transaction:
every transcript reaching the verifier fails the f_0 range gate, honest or
cheat alike, because the masked responses wrap mod 17 before f_0 is
reconstructed. So the q=17 refusal is not, by itself, evidence that the gate
tells a cheat from an honest transaction. The f_0 = -17*x algebra holds only
when responses do not wrap; that case is tested for the integer helper in
`pqct/linear_equation_transcript.py` (unit challenge, zero mask), where the
honest columns pass and the overflow cheat is caught.

Same-modulus discrimination now has a fixture (2026-12-23), at q=12289 and
k=14 (`Protocol5SameModulusDiscriminationTests`): the honest transaction
(+5+7-12) proves and passes all four verifier gates, while the mod-q cheat
(+8192+8192-4095) has weighted_sum = 12289 = q and the prover refuses it
within 32 attempts. A deterministic cheat transcript at that modulus fails
the f_0 range gate (`f0_in_range=False`) while its f and z norms pass; the
commitment equation is not evaluated because the gate refuses first. The
q=17 case above remains a prover-refusal check only and is not evidence of
discrimination.

The same gate refuses the second multiple of q (2027-01-01): +16383+16383-8188
has weighted_sum = 24578 = 2q, its deterministic transcript fails only the
f_0 range gate, and the prover refuses it within 32 attempts. At k=14 the full
bound omega_l1 * (2^k - 1) < q does not hold, and it is deliberately not
enforced: the f_0 gate is what refuses a weighted sum that is a nonzero
multiple of q, and enforcing the bound would refuse this very fixture. No
soundness theorem is claimed for such a profile beyond what the gate refuses.

Also tested: ring cycle-mask weighted-sum == 0, reproducibility from
seed, Fiat-Shamir challenge derivation when verifier gets no explicit x,
tampered response tail rejected, sign_max/T3 helpers.

## What it does NOT do

- Protocol 1 binary proofs (Pbin, steps 1/9) are NOT run here; this
  proves conservation given committed bits. `pqct/transaction_proof.py`
  now composes separate per-amount Protocol 1 proofs with this proof over
  shared commitments; it is not a single merged Protocol 5 run, and no
  soundness proof of the composition exists (`docs/TRANSACTION_PROOF.md`).
- No soundness/SHVZK claim: Theorem 2's reduction is unimplemented and
  needs external cryptanalysis. Rejection stages use finite-support
  reference Gaussians, not the paper's exact D_3.
- Toy parameters; verifier norm bounds are research placeholders, not
  certified.

## Boundary

Synthetic research only. No production, testnet, or mainnet use. See
docs/TESTNET_SCOPE.md for what a testnet would actually require.
