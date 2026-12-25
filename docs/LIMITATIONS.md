# Limitations register

Roadmap P5: *"Publish a security document and limitations."*

The limitations were already MEASURED and stated — in nine different documents,
each in its own vocabulary, none of them collectable. A reader asking the one
question that matters before any deployment —

> **what does this scheme NOT claim?**

— had to reconstruct the answer from `SECURITY_FRAMEWORKS.md`'s "frameworks, not
proofs", `SIX_FIELD_BINDING.md`'s six-row table, `CONSTANT_TIME_BOUNDARY.md`'s
"not verified by this repository", `GAUSSIAN_CALIBRATION.md`'s three disclaimers
and `BINDING_SPEC.md`'s two zero-caller notes.

This register consolidates them. It is a **register, not a re-statement**: every
row cites the document and line that owns the fact, and
`tests/test_limitations_register.py` fails if any cited sentence is edited or
removed without this file being updated. A register that can silently drift from
its sources is worse than none, because it would be read as current.

**Nothing here is new.** No limitation below was discovered by writing this file;
each was already recorded elsewhere and is quoted by its owning document.

## 1. What the whole scheme does not claim

| limitation | owner |
|---|---|
| The security arguments are **frameworks, not proofs**. | `docs/SECURITY_FRAMEWORKS.md` ("These are frameworks, not proofs.") |
| The ledger's status is **not a security claim** — eight of its nine obligations are executable evidence gates, not a theorem prover, and the ninth (soundness of Protocol 5 and of the transaction composition) is OPEN. | `docs/SECURITY_FRAMEWORKS.md` ("Why the ledger status is not a security claim") |
| The scheme is a **research variant and is not a deployment recommendation**. | `docs/SECURITY_FRAMEWORKS.md` ("not a deployment recommendation") |
| The security games are a **specification target, not a proof**. | `docs/SECURITY_GAMES.md` ("It is a specification target, not a proof.") |

## 2. Transaction binding — fields that are not bound

`docs/SIX_FIELD_BINDING.md` splits the six fields into four states because they
were never one thing. Three are NOT bound, and one of those cannot be:

| field | state | why |
|---|---|---|
| account | **NOT BOUND** | no account identifier exists; `account_count` is `len(config.signs)`, a count of +1/-1 role markers naming nobody |
| asset | **NOT BOUND** | neither word occurs in any module under `pqct/`; two assets over one ring share every commitment domain. Closing it is a wire and profile change across 75 construction sites |
| epoch | **NOT BOUND** | a transaction is epoch-free |
| next state | **NOT BOUND, and cannot be** | computed by the node AFTER acceptance, so a sender cannot bind a value that does not exist until after the event it describes |

Previous state and transaction ID ARE bound; txid binds one-directionally
(txid = H(payload)), and putting txid inside the statement would be circular.

## 3. Replay protection — stated, not enforced

| limitation | owner |
|---|---|
| `ReplayGuard.check_and_record()` has **ZERO production callers**, so nonce uniqueness is enforced by nothing. | `docs/ROADMAP.md`; `docs/BINDING_SPEC.md` |
| Two distinct valid transactions carrying the same nonce are both accepted. The node's replay key is `(chain_id, txid)` and its double-spend guard is the spent-note set. | `docs/ROADMAP.md` |
| `address_for` has **zero production callers** — a recipient is named only by full public key; the address is display/lookup only. | `docs/BINDING_SPEC.md` |

Until roadmap P1's nonce-shape decision (N1 remove / N2 scope to an account) is
made, **nothing may describe the envelope nonce as replay protection.**

## 4. Cryptographic implementations not verified here

| limitation | owner |
|---|---|
| The ML-KEM-768 and ML-DSA-65 implementations behind `pqcrypto` have constant-time properties that are **not verified by this repository** — `pqcrypto` is a compiled extension, so no instrument here can observe its timing. | `docs/CONSTANT_TIME_BOUNDARY.md` |
| The Gaussian reference sampler **is not constant-time** and **is not a production discrete-Gaussian sampler**. Quoted from the owner: "It is not constant-time." | `docs/GAUSSIAN_CALIBRATION.md` |
| The reported continuous tail bound **is not a proof of statistical distance**. | `docs/GAUSSIAN_CALIBRATION.md` |
| Toy parameters are used throughout the transcripts: **not a security claim**. | `docs/BALANCE_TRANSCRIPT.md` |
| The reference Gaussian sampler's correctness is **thread-local, not global**: `_uniform_unit` returns `1 - 2^-256`, which stays below 1.0 only at `decimal` precision >= 78 (`PRECISION_WHERE_UNIT_STAYS_BELOW_ONE`), and `decimal` contexts are THREAD-LOCAL — a pool worker starts at the default 28 digits, where the draw rounds to exactly 1.0 and the clamp fires (measured real +13 against mutant -13 at prec 28 and 60, silent at 78 and 80). A sampler that is correct in the thread that imported it and biased in a pool worker is a live hazard, not a curiosity. | `docs/ROADMAP.md` |
| The rejection loop in `_uniform_bounded` **loops rather than raises** on a degenerate stream: a source whose counter does not advance makes it redraw the same candidate forever, measured twice as a 600 s timeout. So the code's response to a degenerate stream is to LOOP rather than to raise, which is a fact about the shipped sampler and not only about the mutant, and a caller has no way to bound it. | `docs/ROADMAP.md` |
| The test surface is **not covered** in the sense a reader might assume from a campaign on every module: every module in `pqct/` now has a mutation campaign (the roadmap states the count), and a campaign on every module is not coverage of every behaviour. A closed campaign says its own hand-written mutants are killed; a defect nobody wrote down as a mutant is not measured by it. | `docs/ROADMAP.md` |
| A mutation score is **not a coverage claim**, and a score whose control failed is **void**: a campaign whose control fails reports a perfect score in exactly the direction that hides a stale instrument. The published scores (0.269, 0.381, 0.417, 0.588, 0.636) measure how much of each module is **undefended**, not how much is defended, and `protocol1_sampling`'s 0.269 is itself **stale** — taken over a slice that did not contain the pins added since. | `docs/ROADMAP.md` |

The secret-COMPARISON layer is the one part that is hardened here (both keypair
classes use `hmac.compare_digest` and hash only public key material), and that
hardening is pinned. It is stated here so a reader can see that one slice is
covered and the rest is not — not to imply the rest is.

## 5. Deployment

- **No hard-fork proposal before review approval** (roadmap P5). Nothing in this
  lab authorizes a fork, an activation height, or a migration.
- Independent cryptographic review is **not obtained** (roadmap P4).
- Migration and recovery semantics, and the treatment of legacy EC balances, are
  **not specified** (roadmap P5) — open items, not omissions.

## 6. How to keep this true

`tests/test_limitations_register.py` asserts that every quoted sentence in the
tables above still exists, verbatim, in the document that owns it. If a finding
is FIXED upstream, the owning document's sentence changes, the test fails, and
this register must be updated in the same commit. That is deliberate friction:
the failure mode of a limitations register is not being wrong on the day it is
written, it is quietly staying wrong afterwards.
