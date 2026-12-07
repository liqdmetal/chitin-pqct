# Message, nonce and address binding — specification and measured status

`docs/ROADMAP.md` P1 lists "Define message, nonce, and address binding" as one
item. It is really three, and they are in three different states: one is
specified and implemented, one is half-bound (carried and signed but not
enforced) and one is absent. This document states each precisely enough that two
independent implementations would agree, and records what the tree actually does
today, measured rather than asserted.

Every claim below was measured on 2026-11-24 at HEAD `25d96d4`.
THAT COMMIT IS NOT ON THIS BRANCH, and the correction is recorded rather than
the sentence quietly re-pointed. Measured 2026-12-22:
`git merge-base --is-ancestor 25d96d4 research/rust-vectors` exits **1**,
`git for-each-ref --contains 25d96d4` prints nothing, and a `--no-local` clone
of this repository does not contain the object at all -- the commit descends
from a side history whose merge base with this branch is `0bf3b6b` (6 commits
on its side, 149 on this one). The TREE the anchor names is still
materialisable and unambiguous: `98b4bfa` (2026-12-06, `feat(pqct): state the
overflow and balance-range policy as bounds`) carries the identical tree
`5271280b3c1e6e8ee825a7d9940b0d461fd6fa0c` on `research/rust-vectors`, so the
content these claims were measured against is on the branch even though the
sha is not. The claims never depended on the anchor --
`tests/test_binding_spec.py` executes them on every build -- but the
provenance line did, and it is withdrawn rather than restated: a reader told
to check out `25d96d4` arrives nowhere. The measurement script and its raw
output sit in a throwaway `chitin-binding-20261124/` artifact directory outside
the repository (research artifact, not in the repo; re-checked 2026-12-22, still
holding measure.txt, measure2.txt and sizes.txt).

Throughout: **pk** is the ML-DSA-65 public key (1,952 bytes), **sk** its secret
key (4,032 bytes), **sig** a signature (3,309 bytes), and **addr** =
`SHAKE256("CHITIN-ADDR-V1" || pk)[0:20]` (20 bytes).

---

## 1. Message binding — SPECIFIED, IMPLEMENTED

### Statement of the rule

A transaction is authorized by one ML-DSA-65 signature per consumed note, each
under that note's `owner` public key, over the byte string

```text
message = "CHITIN-TRANSACTION-AUTH-V2" || encode_transaction(tx, config, unsigned=True)
```

where `encode_transaction(..., unsigned=True)` is the canonical public encoding
with the signature list replaced by an empty list. The signature therefore
covers, and any change to any of them invalidates the signature:

- the profile id (verifier key, bounds, shape, input/output roles);
- **every** public proof byte;
- the envelope: chain id, previous state root, nonce, expiry height;
- every input note id, in order;
- every output note: commitment length and bytes, owner, creation context,
  index.

### Why the full encoding and not a digest of selected fields

The rule is deliberately "sign the whole canonical encoding" rather than "sign
a hash of the interesting fields". A field-selective signed statement is the
classic way an authorization layer comes to cover less than the transaction it
authorizes: the codec grows a field, the signer never learns about it, and the
signature silently does not cover it. Signing the encoder's own output means the
signed set and the transmitted set cannot drift, because they are produced by the
same function.

The weaker alternative exists in the tree: `authorization_message()` in
`pqct/authorization.py` hashes the statement plus the input and output note ids.
It is **not** the production path — it has zero callers outside its own module,
and `NoteRegistry.authorize_spend()` (its only caller) has zero callers outside
the test suite. It is superseded by `PublicTransaction.authorization_payload()`,
which the node uses at `pqct/experimental_node.py:129`.

### Measured

| Check | Result |
|---|---|
| signature verifies over the payload it was made for | `True` |
| same signature over a payload whose envelope has a different nonce | `False` |
| those two payloads differ | `True` |
| the envelope's encoded bytes appear verbatim in the signed payload | `True` |
| the 20-byte address appears in the signed payload | **`False`** |

So message binding holds, and it is the reason nonce 7 and nonce 8 cannot share
a signature. It does **not** bind an address, because no address is on the wire
(§3).

---

## 2. Nonce binding — BOUND INTO THE STATEMENT, NOT ENFORCED

### What is bound

The envelope carries `nonce` as a fixed-width `u64` (`pqct/tx_envelope.py:67-77`,
always 8 bytes, always present). It enters the Fiat-Shamir statement through
`TransactionEnvelope.statement()`, and the statement enters
`transaction_statement()` together with the profile id. Consequences, both
desirable and both measured: a proof made for nonce 7 does not verify under
nonce 8, and a signature made for nonce 7 does not verify under nonce 8.

### What is NOT enforced: uniqueness

Binding a value into a proof does not make it unique. Measured at the node:

```text
PROBE submit A (nonce 7): accepted txid=d5b4d7d04b0eb37d
PROBE submit B (nonce 7): accepted txid=927de5da233a4f5f
PROBE mempool size: 2
PROBE ReplayGuard.seen size: 0
```

Two distinct, individually valid transactions carrying the **same** nonce are
both accepted. The node's replay protection is `(chain_id, txid)`
(`pqct/experimental_node.py:118`), and its double-spend protection is spent-note
tracking. Neither is a nonce check.

`ReplayGuard.check_and_record()` — the only code that looks at the nonce for
uniqueness — has **zero production callers**. `ExperimentalNode` constructs a
`ReplayGuard` and then only copies one of its two stores around; it never calls
`check_and_record`, so the nonce namespace fills with nothing for the life of
the node.

The guard keeps **two stores, because the node writes one of them and nothing
writes the other**:

```text
seen        (chain_id, nonce)   the NONCE namespace. Nothing in the node
                                writes it, so it stays empty forever. Only
                                check_and_record writes here.
seen_txids  (chain_id, txid)    the NODE's own committed transaction markers.
                                Written by seal_block, never by the guard's
                                own check.
```

Before the split both populations were written into the single `.seen`
attribute, so "the node has recorded this transaction" and "the nonce namespace
has consumed 7" were one unlabelled set and no reader — human or test — could
say which question a member answered. Measured 2026-12-05 on the pre-split
tree: after one sealed block, `guard.seen` held exactly one member, a
`(chain_id, 32-byte txid)` pair, and zero members whose second element was an
integer. `check_and_record` on a fresh guard stored `(chain_id, 7)` with an
integer, so the two key spaces cannot intersect: `(chain, 7) == (chain, txid)`
is `False` for every txid. The consequence a reader could reach without the
split: seeding `seen` with the node's own marker left `check_and_record`
free to accept nonce 7 as fresh.

### Two defects in the guard, if it were wired up

The unused guard is not merely dormant; as written it would be wrong for this
model.

1. **Its key is chain-global.** `key = (envelope.chain_id, envelope.nonce)` — no
   account, no sender, no key. Measured: a first envelope with nonce 5 is
   accepted, and an unrelated second envelope with nonce 5 is rejected as a
   replay *even though it comes from a different spender*. On a note-based model
   with unrelated senders, a single global counter means one sender can consume
   names that another sender needs.
2. **It conflates "my nonce is used" with "someone's nonce is used".** Its
   docstring argues the key is right *because* chain id and nonce are bound into
   the statement, so "a duplicate pair cannot carry a different valid proof".
   That argument is unsound as phrased: the statement binds *each* transaction's
   own nonce, which prevents a proof from being relabelled, not two different
   transactions from sharing a nonce value. The measurements above are the
   counterexample.

`docs/TRANSACTION_BOUNDARIES_V2.md` already states the intended position:
"Replay uses canonical txids and spent notes, not a global nonce shared between
unrelated senders." Under that rule the guard is dead code and the envelope's
nonce is decorative — carried, signed, and enforced by nothing beyond its own
immutability.

### The decision this forces

Two coherent shapes; the tree currently implements neither completely.

**Option N1 — delete the nonce.** A note-based model needs no per-transaction
sequence number: uniqueness comes from txid, ordering from the state root, and
double-spend from the spent set. Removing the field removes a plausible-looking
replay guard that does nothing, which is the safer failure mode. Cost: a
breaking wire change (V3), and `ReplayGuard` goes with it.

**Option N2 — scope the nonce to an account and enforce it.** `key =
(chain_id, account_id, nonce)`, with `account_id` a field the envelope does not
currently have, checked by the ledger inside the same atomic transition that
consumes notes. This is the right choice only if a future account-based
statement (`docs/ACCOUNT_STATEMENT.md`) is adopted, because that statement
requires a sequence number per account.

Recommendation: **N1** for the note-based model that exists. N2 becomes correct
at the same moment the account-based statement replaces the note model, and not
before — the account identifier it needs does not exist yet.

Either way, the *current* state is the one thing that must not ship: a field
that is signed and provably immutable, and that reads like replay protection
while providing none.

---

## 3. Address binding — ABSENT

### What an address would be

`address_for(pk)` is a 20-byte `SHAKE256` digest of the public key
(`pqct/authorization.py:98-102`). Its only purpose in a wallet is to be the
short identifier a human or a UI handles in place of a 1,952-byte public key.
Collision resistance is 2^80 — adequate for a display identifier, not for
anything the consensus rules lean on.

### Measured: it is on no wire path at all

| Place an address might appear | Present? |
|---|---|
| the signed authorization payload | no |
| the Fiat-Shamir statement | no |
| the envelope encoding | no |
| the wire codec or public-transaction encoding | no (`0` occurrences of the token) |
| a `Note`'s owner field | no — it stores the full 1,952-byte **pk** |

And `address_for` has **zero production callers**: it is reachable only from
`Keypair.address`, which the test suite exercises and nothing else does.

### Consequence — and why this is not automatically a bug

Because notes store the full public key and signatures verify against the full
public key, ownership is bound to the *actual key*, which is strictly stronger
than binding to a digest of it. An attacker cannot substitute an address for a
key, because a key is what is checked. So the absence of address binding is not
a soundness hole in the current model.

What it is: **an undefined notion**. There is no agreement on whether a
transaction may name a recipient by address, and if so how the address is
reconciled to the key the note stores. Today the only legal recipient identifier
is the full public key, and nothing in the docs says so.

### Statement of the rule (this completes the item)

For the note-based model:

1. A transaction names a recipient **only** by the full ML-DSA-65 public key. A
   20-byte address is never accepted as a recipient identifier on the wire.
2. `addr` is a **display and lookup** identifier only. Resolution `addr -> pk`
   happens outside consensus, in the wallet, against a key set the wallet
   already trusts.
3. A wallet **must not** treat an address as proof of ownership, and must
   resolve it to a key before it can be spent. Under a 2^80 collision bound, an
   adversary who can grind 2^80 keys can produce a second key with the same
   address; that is out of reach today but it is not zero, which is why the
   address is never the thing consensus checks.
4. If a future profile wants address-level binding, it must add the address to
   the signed payload **and** state the resolution rule, in that order. Adding
   it to the payload without a resolution rule binds a value no verifier can
   relate to an owner.

---

## 4. Status summary

| Binding | Specify | Implement | Enforce | Evidence |
|---|---|---|---|---|
| message | yes | yes | yes | signature breaks on any byte change, incl. nonce |
| nonce | yes | partly | **no** | two txs, same nonce, both accepted; guard has 0 callers |
| address | yes (§3) | n/a | n/a | address on no wire path; notes carry the full key |

Message binding is done. Address binding is now defined by saying what it is
*not*. Nonce binding is the open one, and it is a decision (N1 vs N2) rather than
an implementation task.

`tests/test_binding_spec.py` pins every measured fact above, each with a control
that would fail if the fact became false.

## 5. Scope

This document does not make the underlying proofs sound, does not add an
account-based statement, and does not claim the nonce gap is a live vulnerability
on a valueless in-memory simulator whose only admission path also enforces the
state root and spent-note set. It states what is bound, what is not, and what
must be decided before any of it is called replay protection.
