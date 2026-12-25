# Binary-relation extraction (Gao equations 38-45)

STATUS: partial, not complete.

## What's implemented

`pqct.protocol1_binary_relation.extract_binary_witness_row` derives a relaxed
bit `b_{i,j}` directly from two accepting transcripts' `g_{i,j}(x)` values.
`g_{i,j}(x) = x*b_{i,j} + t_{i,j}` is per-(i,j) in the public transcript --
unlike `z_b`, it is never zeta-aggregated (paper text lines 2163-2211),
so no unbatching step is required.

```text
y*b_{i,j} = g_{i,j}(x0) - g_{i,j}(x1),  y = x0 - x1
```

## What is implemented (equations 39, 41-45)

`pqct.protocol1_binary_relation.verify_binary_relation_equations_38_45`
mechanically checks the paper's downstream algebra given the TRUE
witness `b_{i,j}`, `t_{i,j}` and the extracted `e^_{i,j}`, `s^_{i,j}`
(caller-supplied, not derived from commitments):

- eq.(39)/(41): `y*h_{i,j} = x*e^_{i,j} + s^_{i,j}` mod q at 3 transcripts.
- eq.(42)-(44): the unreduced (over R, not R_q) integer system built from
  `g_{i,j} = x*b_{i,j} + t_{i,j}`, one row per transcript, with the
  common quadratic-in-x coefficient `u = b_hat*(Y - b_hat)`,
  `Y = y*y_zeta`, `b_hat = Y*b_{i,j}`, `t_hat = y_zeta*t_{i,j}`.
- eq.(45): `D*u = 0` in R, `D` the Vandermonde factor
  `(x0-x1)(x0-x2)(x1-x2)`, checked directly.

It is a BOUNDED ORACLE, not an extractor: it takes the true bit as
input and checks the paper's claimed identities hold (or, for a
non-binary bit, that eq.(41) at the third transcript and everything
downstream fails, matching the paper's soundness argument). It does
NOT derive `b_{i,j}` from ciphertexts/commitments -- see
`equation_38_40_note` in the module for what eq.(38)/(40)'s
zeta-unbatching step would additionally require.

The scaling `b_hat = y*y_zeta*b` (not `y_zeta*b`) was verified against
the paper's closing statement (line 2273) with an independent integer
script before being encoded; using the wrong scaling silently breaks
eq.(44) even for a genuinely binary witness. See
`docs/HARD_BLOCKER_PROGRESS.md` for what remains (the full-unbatching
extractor and the zero-divisor gap between "D*u=0 in R" and "u=0").

## What is still NOT implemented

The paper's equations (38)-(45) go further: they use THREE distinct x
challenges to build a linear system in the unreduced ring R (not R_q),
argue the Vandermonde determinant is nonzero, and derive
`b_{i,j}*(y_zeta^2 - b_{i,j}) = 0` as an INTEGER (not mod-q) equality,
which forces `b_{i,j} in {0, y_zeta^2}` since challenges are distinct.
This requires the first-layer (zeta-difference) relaxation, NOT just the
second-layer (x-difference) `y` this module computes, plus per-index
`t_{i,j}` unbatching machinery that does not currently exist in the
codebase, plus the existing `pqct.protocol1_integer_trace` unreduced
arithmetic to verify the equality at the integer level rather than mod q.
None of that is implemented yet. This module implements ONLY the
divided-difference part of the argument.

## Independent derivation

A delegated subagent independently derived the paper's symbol mapping
onto pqct's existing extraction primitives (SecondLayerExtraction /
FirstLayerExtraction / SecondLayerPairExtraction), confirmed the paper
overloads 'y' for two distinct relaxation factors (x-side and
zeta-side), and flagged the mod-q vs mod-R distinction as the main
remaining risk of a silent sign/scope error if implemented carelessly.
Full derivation:
`AppData\Local\hermes\cache\delegation\subagent-summary-0-20260908_025709_985013.txt`

## Boundary

Not a soundness proof. No production, testnet, or mainnet use.

## Measured defects in the oracle (2026-12-25; the eq.(44) sign was fixed the same day, the rest is unchanged)

Found by the mutation campaign on `pqct/protocol1_binary_relation.py` and
re-measured with an independent probe on the test rig. "What is implemented"
above says the oracle "checks the paper's claimed identities hold"; for the
eq.(42)-(44) rows that is NOT true in general:

- **FIXED 2026-12-25: the eq.(44) rows carried the constant term with the
  wrong sign.** With
  `y = y_zeta = 1` (so `b_hat = b`, `t_hat = t`), substituting
  `g = x*b + t` into `y*h - x*e^ - s^` with `h = g*(x - g)` gives
  `x^2*b*(1-b) + x*(t*(1-2b) - e^) - t^2 - s^`. The module negated the
  constant and then subtracted it, so it evaluated `... + t^2 + s^`. The two
  agree only when `y*t_hat^2 + s^ = 0`, which every honest binary witness
  satisfies (`s^ = -t^2`), so the honest tests could not see it. Measured
  before the fix: with `e^ + d` and `s^ - x0*d`, eq.(41) holds exactly at
  `x0` and the row at `x0` reported False; with `s^ + x0*d`, eq.(41) fails
  at `x0` and the row at `x0` reported True. The campaign's killer tests
  first pinned that sign as characterisation and said so. The fix adds the
  negated constant instead of subtracting it, so each row is
  `y*y_zeta^2*(y*h - x*e^ - s^)` over the integers: with
  `G = y*y_zeta*g = x*b_hat + y*t_hat`,
  `G*(x*Y - G) = x^2*b_hat*(Y - b_hat) + x*y*t_hat*(Y - 2*b_hat) - y^2*t_hat^2`
  and `G*(x*Y - G) = y*y_zeta^2*(y*h)`. On the same tampered witnesses the
  rows now read (True, False, False) and (False, False, False), matching
  eq.(41) transcript by transcript, and honest witnesses still pass every
  row. `tests/test_mutation_survivors_protocol1_binary_relation.py` pins the
  true identity (`RowsAreTheEq41Residual` checks every row flag against that
  residual computed from `g`, and its `reference` subtracts the constant)
  and fails against the old module; the mutant `constant_term_sign_kept` now
  re-creates the old sign and is killed.
- **The rows run on centred mod-q representatives.** When an honest
  witness's true integer values pass q/2 the centred values wrap, every row
  fails and `fully_consistent` is False although eq.(41) holds at all three
  transcripts (adversarial-review probe at q = 12289 with large challenge
  coefficients).
- **eq.(45) is not an independent check, and the zero-divisor caveat does
  not apply to this ring.** `ToyParameters` forces `n` to be a power of two,
  so `Z[X]/(X^n+1)` is an integral domain; for distinct challenges
  `D != 0`, so `D*u = 0` exactly when `u = 0`, and `equation_45_holds`
  always equals `quadratic_unknown_is_zero` (300 random non-binary cases, 0
  disagreements). So the "zero-divisor gap" named above is not a gap in R
  itself; what stays open is showing `D*u = 0` holds in R and not only in
  R_q (which does have zero divisors), i.e. that nothing wraps mod q, plus
  the unbatching: nothing here derives `b_{i,j}` from commitments.
- `y` is never checked to equal `x0 - x1`, a zero `y_zeta` is accepted (both
  witness flags are then True at once), and the extractor reads only the
  first two proofs.
