# Six-field transaction binding — specification and measured status

`docs/ROADMAP.md` P2 lists "Bind account, asset, epoch, previous state, next
state, and transaction ID" as one item. Like the P1 item before it, it is not
one thing: the six fields are in four different states, and two of them do not
exist as fields at all. A single "bound / not bound" answer per field is not
precise enough for two independent implementations to agree, so each field is
stated here as three separate questions:

1. Does a field representing it **exist** anywhere in the transaction path?
2. Is it inside the **Fiat-Shamir statement** the proofs are generated and
   verified against?
3. Is it inside the **authorization payload** the notes' owners sign?

These are three different properties and none implies another. A field that is
signed but not in the statement can be rewritten around an otherwise valid
proof. A field in the statement but not signed can be changed by anyone who
replays bytes, because the statement is not what a signature covers. Only a
field in the statement is bound *to the proof*; only a field in the signed
payload is bound *to the owner's consent*. A field must be in both to be bound
in the sense this item means.

Every claim below is EXECUTED on every build by `tests/test_six_field_binding.py`
and `tests/test_six_field_binding_total.py`, which re-read the two hash-feeding
functions named in §7; no claim here rests on a source grep.

The six verdicts were first measured on 2026-11-28 at `49f733b`. THAT ANCHOR IS
NOT ON THIS BRANCH, and the correction is recorded rather than the sentence
quietly re-pointed. Measured 2026-12-07 at `6bb7a4d`: `git merge-base
--is-ancestor 49f733b research/rust-vectors` exits **1**, and
`git for-each-ref --contains 49f733b` prints nothing -- the commit descends from
a side history whose merge base with this branch is `0bf3b6b` (17 commits on its
side, 148 on this one). So a reader following the old sentence checked out
`research/rust-vectors`, asked for `49f733b`, and got a tree that does not
contain it. The verdicts themselves did not depend on that anchor -- the table
and the statements are pinned by the two files named above, and both pass at
HEAD -- but the provenance line did, and it is withdrawn rather than restated.

---

## 1. Summary table

| Field | Exists? | In statement | In signed payload | Verdict |
|---|---|---|---|---|
| previous state | yes (`prev_state_root`) | **YES** | YES | **BOUND** |
| account | **no** | no | no | **NOT BOUND** |
| asset | **no** | no | no | **NOT BOUND** |
| epoch | **no** | no | no | **NOT BOUND** |
| next state | derived after acceptance | no | no | **NOT BOUND, and cannot be** |
| transaction ID | yes (`txid`) | no | incidental | **BOUND one-directionally** |

Two of the six "not bound" verdicts are defects. Two are structural facts about
the scheme and are argued as such in §5 and §6 rather than listed as gaps to
close.

---

## 2. Previous state — BOUND

`prev_state_root` is a `TransactionEnvelope` dataclass field, it is written by
`TransactionEnvelope.encode()`, and it is a `hasher.update(...)` operand of
`TransactionEnvelope.statement()`.

```text
statement_inputs = SHAKE256(
    STATEMENT_DOMAIN
 || uint16(len(chain_id)) || chain_id
 || prev_state_root                # 32 bytes
 || uint64(nonce)
 || uint64(expiry_height)
 || uint32(bit_width)
 || uint32(account_count)
)
```

Consequence, stated so an implementer can test it: a transaction built against
state root `S` does not verify against a node whose current root is `S'`. The
node enforces this twice — `_verify` compares `envelope.prev_state_root` against
`self.state_root` and raises `stale state root`, and the statement the proof was
made against already committed to `S`, so a rewritten envelope fails
verification even if the root check were removed.

The four statement operands are `chain_id`, `prev_state_root`, `nonce` and
`expiry_height`, plus the two derived shape parameters. That is the complete
list; §7 gives the procedure that produces it.

---

## 3. Account — NOT BOUND, and the near-miss that matters

**There is no account identifier anywhere in this tree.** The word `account`
appears in the transaction path only as `account_count`, and that is not a
participant.

```text
transaction_statement():
    envelope.statement(bit_width=config.p5.k, account_count=len(config.signs))
```

`config.signs` is a tuple of `+1`/`-1` values marking which commitment positions
are inputs and which are outputs. `account_count` is therefore `len()` of a role
vector — a **shape parameter**, the number of accounts the relation is built
over. It names nobody. Two different spenders transacting under the same profile
produce the same `account_count` and therefore the same statement shape.

This distinction is load-bearing and easy to lose. A first pass of this
measurement tested whether the string `account` appeared inside the statement, it
did (inside `account_count`), and the honest answer for the field is still *not
bound*. Anyone verifying this document should check the operand, not the word.

What actually binds a spender today is `docs/BINDING_SPEC.md` §1: one ML-DSA-65
signature per consumed note, each under that note's `owner` public key, over

```text
"CHITIN-TRANSACTION-AUTH-V2" || encode_transaction(tx, config, unsigned=True)
```

So ownership binds to a **key**, per note, at signature level. That is a valid
and in some ways stronger binding than an account number — the recipient is named
by a full 1,952-byte public key, so no address can be substituted. But it is not
an *account* binding, and a scheme that later introduces accounts must not assume
`account_count` already provides one.

---

## 4. Asset — NOT BOUND

The word `asset` occurs in **zero** modules under `pqct/`. There is no asset
field, no asset identifier, and no per-asset commitment domain separation.

Measured consequence: a transaction is asset-blind. If one deployment carried two
assets over the same ring and the same profile, a proof and its commitments would
be equally valid under either — nothing in the statement, the payload, or the
commitment encoding distinguishes them. Note that `note_commitment` *is* domain
separated by `profile_id`, so two assets would be separated only if they were
given different profiles, which is a deployment convention rather than a stated
rule.

This is a real gap for P2 and it is recorded as open, not argued away. It is not
fixed here because a correct fix is a wire and profile change — an asset
identifier must enter both the statement and the commitment domain — and
`docs/RING_PARAMETER_K.md` records that this tree already has 75 construction
sites for one profile field. Editing that surface unreviewed, as a research
side-effect of a documentation run, is how a serialized-bytes change lands
without the analysis it needs.

---

## 5. Epoch — NOT BOUND, and it is structural

The word `epoch` occurs in **zero** modules under `pqct/`.

The nearest existing quantity is `expiry_height`, which *is* in the statement,
but it is not an epoch: it is the last height at which the transaction remains
valid, and it exists so a stuck transaction cannot be revived arbitrarily far in
the future. It bounds validity; it does not place the transaction in a round,
period, or generation.

Whether an epoch belongs in the statement at all depends on a decision this tree
has not made — whether amounts are denominated per epoch (as in a shielded pool
with per-period anonymity sets) or are epoch-free note values as they are today.
Under today's note model there is no epoch to bind. Recorded as open, dependent
on a scheme decision rather than an implementation task.

---

## 6. Next state — NOT BOUND, and binding it would be a category error

`next_state_root` exists, but it lives in the node, not the transaction:

```text
next_state_root(prev, txids) = SHAKE256(BLOCK_DOMAIN || prev || txids)
```

It is computed **after** a transaction is accepted, from the previous root and
the accepted txid list. A sender cannot put it in the statement for the same
reason nobody can sign a receipt for a payment they have not made: the value does
not exist until after the event it describes.

The correct statement of the requirement is therefore not "bind next state into
the transaction" but "the next state must be a deterministic function of the
previous state and the accepted set", which is what `next_state_root` is. What a
transaction CAN and DOES bind is its own contribution to that transition — its
`prev_state_root` (§2), its note ids (which are in the signed payload and
commitment-checked by the node), and its txid (which enters the next root).

An implementer must not look for a next-state field in a transaction and must not
add one.

---

## 7. Transaction ID — bound one-directionally, and why it must not be a statement operand

`txid` exists and is a payload identity:

```text
payload = MAGIC || profile_id || envelope.encode() || proof bytes || notes || signatures
txid    = SHAKE256(TXID_DOMAIN || uint64(len(payload)) || payload)
```

The payload **embeds the envelope**, and the statement is derived from that
envelope. So:

```text
envelope -> statement -> (proved against) -> payload -> txid
```

The dependency runs one way. `txid` commits to the statement transitively (it
hashes the payload, which contains the envelope the statement was built from),
and every byte of that payload is signed by each spender per
`docs/BINDING_SPEC.md` §1. That is a real commitment, and it is why a proof
cannot be lifted onto different bytes.

Putting `txid` **into** the statement would be circular: `txid` is a hash of a
payload which embeds a field whose value would have to be known before the
payload exists. So the rule for an implementer is:

> `txid` is never a statement operand. The P2 requirement "bind transaction ID"
> is satisfied by txid committing to the statement (through the payload), not by
> adding a field to the Fiat-Shamir hash.

There is one qualifier that must not be dropped, and `pqct/tx_envelope.py`'s own
docstring already records it: ML-DSA-65 signing is **randomized**, so an owner
who re-signs one logical spend produces a different payload and a different
txid. The txid is a **payload** identity, not a **transaction** identity. It is
therefore a commitment to bytes, not a unique name for a spend.

---

## 8. What a verifier should check, in the order the node does

1. `envelope.chain_id == node.chain_id`, else `wrong chain`.
2. `not envelope.is_expired(height)`, else `expired transaction`.
3. `(chain_id, txid)` unseen, else `replay: transaction already accepted`.
4. `envelope.prev_state_root == node.state_root`, else `stale state root`.
5. For a note transfer: no duplicate input id (output ids need no check: the codec
   hashes each output's position into its id, so they are always distinct); each input
   note's commitment equals `note_commitment(verifier, proof.bit_commitments[i])`;
   each input signature verifies under that note's `owner`; each output note's commitment equals the proved one, its id is new, and no unspent note already holds that commitment.
6. `verify_public_transaction(statement=transaction_statement(verifier, envelope), ...)`
   accepts.

Steps 1 and 4 are re-checks of fields already in the statement — belt and
braces, since a rewritten envelope would fail step 6 anyway. Step 3 is the only
check on `txid`. Step 5 is the note binding chain: the **commitment** ties a
proof to a note, and the **signature** ties a note to its owner.

Step 5 is worth stating separately because it is not a statement binding and an
implementer looking for it inside the Fiat-Shamir hash will not find it. Note ids
are signed but are not statement operands.

---

## 9. Open items, stated plainly

| Item | Blocks | Why not done |
|---|---|---|
| Asset identifier in statement and commitment domain | §4 | Wire + profile change across 75 construction sites; needs its own analysis |
| Epoch, if the scheme adopts one | §5 | Depends on an unmade scheme decision (per-epoch amounts vs epoch-free notes) |
| Account identifier, if the scheme adopts accounts | §3 | Depends on the same decision; `account_count` is not it |

Nothing in this document claims any of these three is "probably fine". Each is
either specified and tested (§2, §6, §7, §8) or listed above as open.
