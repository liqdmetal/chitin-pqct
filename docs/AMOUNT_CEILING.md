# The testnet amount ceiling: 31, and which field states it

Status: **specification closed for the demo profile; one residual named.**
Measured 2026-11-28.

## Why this was the open item

`docs/ROADMAP.md` closed P1's "Define overflow and balance-range policy" with
one residual stated plainly:

> no numeric amount ceiling is fixed for the testnet. ... The amount ceiling
> remains OPEN and unowned.

A range policy that names `0 <= v < 2^k` has not fixed a ceiling until it says
what `k` is **for a named profile**. This document fixes it for the profile the
executable testnet actually runs, and records the one thing that still stops two
independent implementations agreeing.

## The ceiling for the shipped demo profile

`tools/run_testnet.py::demo_config()` builds the only profile the testnet uses:

| field | value | what it is |
|---|---|---|
| `key.params.k` | **1** | ring-parameter header field (see `RING_PARAMETER_K.md`) |
| `key.message_width` | **5** | amount bit width, carried in the HMC header |
| `p5.k` | **5** | amount bit width, checked equal to `message_width` |
| `key.params.n` | 8 | ring degree |
| `key.ring_rows` | 8 | matrix rows |

**The testnet amount ceiling is 31.** Stated precisely, because "31" alone is
not a specification:

    an amount is legal iff 0 <= v < 2^5, i.e. v in [0, 32), i.e. v <= 31.

That is an EXCLUSIVE bound at 32 = `2^5`. The derivation is `p5.k`, which
`public_transaction.py` requires to equal `key.message_width`; the two cannot
disagree, and the executable gate agrees with both: `relations.decompose_unsigned(31, 5)`
returns five bits and `decompose_unsigned(32, 5)` raises `ValueError: value
outside unsigned bit width`.

The testnet moves 16 (`SignedAmount(16, 1)` / `SignedAmount(16, -1)`), which is
inside the ceiling.

## The residual: `params.k` states a ceiling of 1

`key.params.k` is **1** for this profile. A peer that reads the ring-parameter
header and takes `k` as the amount width computes a ceiling of `2^1 = 2`, i.e. a
maximum legal amount of **1**. Measured consequence, amount by amount:

| amount | reader using `params.k` (=1) | reader using `p5.k` (=5) | |
|---|---|---|---|
| 2 | illegal | legal | **disagree** |
| 16 (the amount the testnet moves) | illegal | legal | **disagree** |
| 31 (the true ceiling) | illegal | legal | **disagree** |
| 32 | illegal | illegal | agree |

So the shipped profile is one whose header, read on its own, outlaws every
transaction it actually produces. This is the same defect `RING_PARAMETER_K.md`
records: `params.k` is unconstrained by `HMCKey`, is enforced as a *matrix order*
by `Matrix` and as a *length* by `Vector`, and is **not** the amount width — the
amount width is `message_width`. But the consequences differ by question asked.
`RING_PARAMETER_K.md` asks what shape a matrix is. This document asks how much
value an amount may carry, and for that question the answer is `p5.k` /
`message_width`, never `params.k`.

## The rule two implementations must both apply

1. **The amount width of a profile is `p5.k`.** It is cross-checked against
   `key.message_width` at `VerifierConfig` construction and cannot drift from it.
2. **The ceiling is the exclusive bound `2^p5.k`.** An amount is legal iff
   `0 <= v < 2^p5.k`. The largest legal amount is `2^p5.k - 1`.
3. **`params.k` is never the amount width.** It denotes a ring/matrix quantity
   (see `RING_PARAMETER_K.md`), it is unconstrained by `HMCKey`, and reading a
   value ceiling off it is a category error — one this profile's own header
   invites by carrying `k=1` beside a 5-bit amount field.
4. **`modulus_covers_amounts` is not the ceiling.** Whether `2^k <= q` decides
   whether two amounts can collide mod q; it does not decide what an amount may
   be. The paper profile legitimately fails coverage at 64-bit amounts against a
   49-bit q and is still a legal profile, so coverage can never be the gate
   (`docs/ROADMAP.md`, `pqct/range_policy.py`).

## What is NOT claimed or changed

- **No wire change.** `params.k` is left at 1. Removing it or correcting it
  changes serialized bytes and 67 `HMCKey(` construction sites, which is the
  deliberate API decision `RING_PARAMETER_K.md` already deferred — and this repo
  sits at the `research/rust-vectors` boundary where a wire change re-pins
  vectors. Fixing the header is a separate, larger item.
- **No production defect in the shipped paths.** Every production caller derives
  dimensions from the matrices and the amount width from `p5.k` /
  `message_width`; no live verifier reads `params.k` for a value bound. The
  exposure is a *definition* gap: a peer implementing this from the wire cannot
  agree with us on the ceiling without this rule.
- **No claim that 5 bits is a good width.** 5 bits is the demo profile's width
  and buys an anonymity/rejection profile appropriate to a valueless testnet.
  What width the *real* testnet should use is a parameter-selection question
  owned by the MSIS/MLWE estimates, not by this document.

## How this is pinned

`tests/test_amount_ceiling.py` pins the ceiling, the derivation and the
disagreement, and carries a control that proves the disagreement detector can
report agreement — so the pin is not merely failing to look. The control
constructs a profile where `params.k` and `p5.k` agree and asserts the detector
reports agreement for it.

## Residual, stated so it is not re-opened as a surprise

The ceiling is specified; the **header still disagrees with it**. Until
`params.k` is either removed from the wire or constrained to something it
actually means, a third-party implementation must be told rule 3 explicitly, and
no one may infer a value ceiling from the ring-parameter header. That is a
documentation dependency, not a code guarantee, and it is named here rather than
left implicit.
