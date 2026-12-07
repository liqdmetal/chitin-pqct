# Protocol 1 prove/verify benchmark

`tools/bench_protocol1.py` measures wall-clock prove/verify throughput and proof
size for the synthetic sampled Protocol 1 path (`prove_protocol1_ring_sampled` +
`verify_protocol1_ring`), across the two toy candidates in `candidate_set()`.

No PoW, no consensus, no mining. This is a research-only performance
measurement of the equation/rejection/sampling harness, not a security or
production benchmark.

## Usage

```text
python tools/bench_protocol1.py --vectors 2 --bit-width 4 --max-attempts 256 --repeats 5
```

## Measured result (toy-ntt-32, toy-ntt-64; vectors=2, bit_width=4)

```text
toy-ntt-32: accepted attempt 1/256, proof 1102 bytes,
            prove ~2.6/s, verify ~12.9/s (median of 5 repeats)
toy-ntt-64: accepted attempt 1/256, proof 2638 bytes,
            prove ~0.53/s, verify ~1.76/s (median of 5 repeats)
```

## When a figure is missing, the record says why

The JSON above is the artifact a reader quotes, so it may not report absence as
if it were a result. Every entry that carries no figures now carries a
`note_kind` naming the cause, and `attempts_last_accepted` is `null` rather than
`0` when nothing was accepted — a `0` reads as "attempted and rejected".

| `note_kind` | meaning | `attempts_per_run` |
|---|---|---|
| `nothing-dispatched` | no sample was ever attempted (`--repeats 0`, or `--max-attempts 0` so the prover was never entered). Every figure is absent, not measured. | `[]` for zero repeats, `[0]` for a zero budget |
| `exhausted` | a run spent its whole attempt budget and was rejected | one entry per run |

Until 2026-12-03 all three of these situations printed the single sentence
`no accepted sample within max_attempts across repeats` and `attempts_last_accepted: 0`,
so a run that dispatched nothing and a run that hit a real budget were the same
record. The `exhausted` cause is retained and structurally tested but is not
reachable through `run_one` today: measured over 144 combinations of candidate,
vector count, bit width and attempt budget, every run was accepted on attempt 1.

## Still not measured by this instrument

`--vectors` and `--bit-width` are echoed back in every record so a figure can be
audited against its invocation. Peak RAM and wire bandwidth — the other two
figures roadmap P3 asks for — are **not** measured here at all.

## Boundary

These numbers describe the CURRENT unoptimized Python reference implementation
only (Decimal-precision inverse-CDF sampling, no NTT, no constant-time
arithmetic). They say nothing about:

- concrete Module-SIS/Module-LWE security level of the toy dimensions;
- an optimized/production implementation's throughput;
- whether the sampled distributions match Gao's exact D1/D2/D3 law
  (see `docs/SHVZK_COMPARISON.md`);
- soundness, SHVZK, or Fiat-Shamir security.

Still NOT approved: production use, real wallet keys, real balances, DERO
integration, consensus changes, or any "128-bit PQ" claim.
