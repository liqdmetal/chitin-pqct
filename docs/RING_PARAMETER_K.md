# `k` names three different quantities, and the wire publishes one of them

Status: **specification defect, pinned not fixed.** Measured 2026-11-27.

## Why this is a specification item and not a nit

The repo's own standard: a specification step is done when two independent
implementations would agree. Here they cannot, because the same field name `k`
denotes three different quantities, two of them are legal at every value in
`1..64`, and the wire header publishes one of them beside a second field that
can contradict it.

## The three quantities

| where | what `k` means | enforced there? |
|---|---|---|
| `ToyParameters.k` (`ring_commitment.py:24`) | serialized into the params header | bounded `1..MAX_RING_ROWS` (64) only |
| `Matrix` (`ring_commitment.py:141`) | the **square order**: the matrix must be k-by-k | yes — `wrong matrix dimensions` |
| `Vector` (`ring_commitment.py:104`) | the **length** | yes — `wrong vector length` |
| `HMCKey` (`hmc.py:78`) | **no geometric meaning** | no — it is only *published* by `encode()` (twice: directly, and inside `ring_parameters`) |
| `derive_ring_challenge` (`ring_challenge.py:58`) | framed verbatim into the challenge | n/a — consumed as bytes, so a change to it changes every challenge |
| `Protocol5Parameters.k` (`protocol5.py:153`) | the amount **bit width**, via `p5.k == key.message_width` | yes — `public_transaction.py:53` |

So `params.k` is *enforced* as a matrix order by `Matrix`, enforced as a length
by `Vector`, **unconstrained** by `HMCKey`, and *consumed as an opaque field* by
the ring challenge — while the amount bit width is a different object entirely.
All of them are spelled `k`, and all are bounded by the same ceiling, because
`MAX_RING_ROWS` and `MAX_BIT_WIDTH` are both `64`.

The challenge coupling makes this worse than a naming problem: because
`params.k` is hashed into `derive_ring_challenge`, any later decision about what
`k` means changes every challenge for a fixed statement, so it has to be decided
before more vectors are pinned, not after.

## The measured defect

`HMCKey` never compares `params.k` against the matrix it holds. Measured on the
default parameters:

```
ToyParameters()                    -> n=8, q=12289, k=2
HMCKey(((one,),), ((one,),), p)    -> ring_rows=1, message_width=1   params.k=2
generate_hmc_key(b"seed", p, randomness_width=3, message_width=14)
                                   -> ring_rows=8, randomness_width=3,
                                      message_width=14,               params.k=2
```

Both are accepted, and both publish `k=2`. The second is the production
generator with default parameters, because `matrix_generation.py:48` defaults
`ring_rows` to `params.n`, which is 8 — never equal to `params.k`, which
defaults to 2.

Decoding that key's own header by position gives:

```
k = 2   ring_rows = 8   randomness_width = 3   message_width = 14
```

The header states a 2-by-2 order and, in the same breath, an 8-row matrix. A
reader that takes `k` as the matrix order builds a 2x2 object; the truth is
8x3. Nothing in the header says which field is authoritative.

**RESOLVED 2026-11-28, and it was the reading half that was missing.**
`pqct.hmc.decode_header` now reads this header back. It does not pick a
field: it returns both and derives `consistent` from their equality, so the
disagreement is a value a caller branches on instead of a choice it makes by
accident. A peer reading our bytes gets `k=2`, `ring_rows=8`,
`consistent=False` and an `ambiguity` sentence naming both numbers. It
refuses a wrong magic, a truncated header or body, trailing bytes, a
noncanonical modulus, and a field outside the bounded encoding, and it
claims nothing about the matrices -- it checks the body LENGTH only.

What is STILL open, unchanged: the bytes themselves. `encode()` continues to
publish `params.k` beside `ring_rows`, so a reader that trusts `k` alone
still computes the wrong shape, and the constructor check that would forbid
the contradiction is still the 68-site wire change deferred below. The
decoder makes the contradiction OBSERVABLE, which is a different thing from
making it impossible.

## What is NOT claimed

- This is **not** a consensus or soundness defect in the shipped paths. Every
  production caller builds the key through `generate_hmc_key` or an explicit
  fixture and then *derives* the dimensions from the matrices themselves
  (`ring_rows`, `message_width`), so no live verifier reads `params.k` to learn
  a shape. The exposure is a *definition* gap: a peer implementing this spec
  from the wire cannot agree on what `k` denotes.
- The bit width is **not** missing from the wire. It is carried, spelled
  `message_width`, in the HMC header (`hmc.py:127`). The params header does not
  carry it, which is why the two headers taken alone give different answers
  about which number is the amount width.
- No claim of a collision attack. The defect is that two encodings of one fact
  can disagree and nothing reports it.

## What two implementations would have to agree on

1. `params.k` is the **square order** of the commitment matrices, or it is not
   published at all. It cannot be both published and unconstrained.
2. `ring_rows` and `randomness_width` describe rectangular matrices; the
   generator's `ring_rows=None -> params.n` default must not silently produce a
   key whose header contradicts its own `k`.
3. The amount bit width is `message_width`, never `params.k`, even though both
   sit in `1..64`.

## The fix that would close it, and why it is not made here

The narrowest honest fix is a constructor check: refuse an `HMCKey` whose
`params.k` is not equal to `ring_rows`, or stop publishing `params.k` in the
params header. Both change serialized bytes, because `HMCKey` is constructed at
**68 call sites** — 56 in `tests/`, 8 in `tools/`, 4 in `pqct/`, across 34
distinct files. That figure is a dated measurement, not a constant: this
section originally said "54 `HMCKey(` sites" and 54 was a true count of the
`tests/` + `pqct/` slice at `6f0bc05`, the commit that wrote it — but the
sentence named "the fixtures", which is `tests/` alone (50 then), and it said
nothing about the slice, so the number could not be re-checked against the
claim it was making. Re-measured 2026-11-29 over the whole tree, and the count
is now pinned by `tests/test_hmckey_site_count.py` rather than retyped here.
So it is a deliberate API decision rather than a cleanup — and
this repo is at the `research/rust-vectors` boundary where a wire change needs
its vectors re-pinned. It is recorded here rather than applied.

Pinned by `tests/test_ring_parameter_k.py`, which measures the contradiction and carries controls proving the harness detects disagreement rather than merely failing to look.

The decoder is pinned separately by `tests/test_hmc_header_decode.py`
(18 tests) with a NINE-MUTATION battery rather than a pre-fix tree: the
decoder is additive, so an arm calling it on the pre-fix tree fails by
`AttributeError` and bounds no behaviour. Each mutation makes exactly one
guard red and leaves all controls green. Measured: 9 of 9 caught, 0
survivors.
