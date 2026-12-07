"""THE SEVENTH MUTATION CAMPAIGN: `pqct/tx_envelope.py`, the replay/state binding layer.

WHY THIS MODULE, AND NOT A WIDER SLICE
--------------------------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as ONE open item
whose own text says it "is not one thing", and its denial list named four modules
with NO campaign at all -- `wire_codec`, `tx_envelope`, `balance_transcript` and
`parameters`. It calls them "the four whose failures would be silent in production
rather than loud in a test", which is the reason to campaign them at all.

`tx_envelope` is the layer between "a proof about numbers" and "a transaction a
network can accept twice-proof". Protocol 1 + Protocol 5 prove committed amounts
are bits and that they conserve; neither says WHICH chain, WHICH block or WHICH
spend. If the binding silently degrades, every proof still verifies and the
failure is a replay no test notices.

WHAT MAKES A CAMPAIGN TRUSTWORTHY, REUSED RATHER THAN RESTATED
--------------------------------------------------------------
The engine in `tools/mutate_range_policy.py` already encodes the three rules this
repository settled on, and this tool imports them instead of copying:

  1. an UNMUTATED control runs first, because a copy that cannot import would
     "kill" every mutant and report a perfect score for a broken instrument;
  2. every mutant is applied to a SCRATCH COPY of the tree, so a half-finished
     run leaves no mutation behind;
  3. NOT APPLICABLE is kept separate from KILLED, because a mutant whose anchor
     is absent or ambiguous was never applied, and folding it into the kill count
     is ABSENT != ZERO inflating the score exactly where a stale campaign hides.

WHAT IS SPECIFIC TO THIS MODULE
-------------------------------
The slice is discovered here but WITHOUT the range-policy survivors pin that the
engine appends unconditionally: that file defends a different module, and counting
it as coverage of this one would be the "file named after the module is not the
file that defends it" mistake in reverse.

The mutants below are NOT generic "flip an operator" mutations. Each one encodes a
claim the module's own docstring or a specification makes about this module, so a
survivor is a sentence in this repository that nothing enforces.

TWO CLAIMS ARE PINNED BY CONSTRUCTION RATHER THAN BY AN ASSERTION, and the mutants
for them are expected to be classified rather than counted as holes:
`compute_txid`'s length prefix and domain tag are redundant while every caller
hashes exactly one payload, and a survivor there is a defence-in-depth question,
not a live double-spend.

RUN:
    python tools/mutate_tx_envelope.py          # human report, exit 0 = measurable
    python tools/mutate_tx_envelope.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    _copy_tree,
    _apply,
    _run_slice,
    campaign as _campaign,
    discover_slice as _discover_slice,
    repo_root,
    structured,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/tx_envelope.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_TX_ENVELOPE = (
    "tests/test_txid_identity.py",
    "tests/test_cross_context_binding.py",
    "tests/test_envelope_decoder_refusals.py",
    "tests/test_nonce_is_not_described_as_replay_protection.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT the foreign survivors pin.

    The engine's own `discover_slice` unconditionally appends
    `tests/test_mutation_survivors_range_policy.py`. That file pins a DIFFERENT
    module's survivors; including it here would credit this campaign with coverage
    its subject never received. This wrapper calls the same scan and then drops
    those entries, so the slice is honest about what it measured.
    """
    found = _discover_slice(target)
    drop = {p for p in ALWAYS_INCLUDE}
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_TX_ENVELOPE


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    (
        "chain_id_empty_allowed",
        "        if not self.chain_id:",
        "        if False:",
        "the empty-chain_id refusal is gone, so an envelope carrying no domain "
        "separation is constructible and a testnet transaction binds to nothing "
        "distinguishing it from any other network",
    ),
    (
        "chain_id_ceiling_removed",
        "        if len(self.chain_id) > 64:",
        "        if False:",
        "the stated upper bound on chain_id is not enforced; the encoder writes "
        "the length in a 2-byte field, so any chain_id above 65,535 bytes "
        "produces an envelope that cannot be decoded back",
    ),
    (
        "prev_state_root_length_not_checked",
        "        if len(self.prev_state_root) != 32:",
        "        if False:",
        "a prev_state_root of any length is accepted, so the state root the "
        "transaction claims to be built against is not a 32-byte hash and two "
        "different roots can encode to the same statement",
    ),
    (
        "nonce_upper_bound_inclusive",
        "        if not 0 <= self.nonce < 2 ** 64:",
        "        if not 0 <= self.nonce <= 2 ** 64:",
        "the nonce range becomes inclusive, admitting exactly 2**64 which needs "
        "one more bit than the 8-byte field the encoder writes",
    ),
    (
        "expiry_expires_at_its_own_height",
        "        return current_height > self.expiry_height",
        "        return current_height >= self.expiry_height",
        "a transaction expires at its own expiry height instead of one block "
        "later, so the validity window the envelope states is off by one",
    ),
    (
        "statement_drops_chain_id",
        "        hasher.update(self.chain_id)\n"
        "        hasher.update(self.prev_state_root)",
        "        hasher.update(self.prev_state_root)",
        "chain_id is carried in the encoding but no longer part of the "
        "Fiat-Shamir statement, which is the exact defect the docstring names: "
        "a proof bound to one chain verifies on another",
    ),
    (
        "statement_drops_nonce",
        "        hasher.update(_put_uint(self.nonce, 8))\n"
        "        hasher.update(_put_uint(self.expiry_height, 8))",
        "        hasher.update(_put_uint(self.expiry_height, 8))",
        "the nonce remains in the encoding and leaves the statement, so it "
        "cannot be relabelled claim in the docstring is unenforced and every "
        "documented 'bound into the statement' word is false",
    ),
    (
        "statement_drops_shape_parameters",
        "        hasher.update(_put_uint(bit_width, 4))\n"
        "        hasher.update(_put_uint(account_count, 4))",
        "        pass",
        "bit_width and account_count are dropped from the statement, so a proof "
        "for one shape replays as a proof for another -- the reason the "
        "docstring says they are included at all",
    ),
    (
        "statement_domain_dropped",
        "        hasher.update(STATEMENT_DOMAIN)\n",
        "",
        "the statement's domain tag is dropped, so a statement hash and any "
        "other shake_256 digest over the same field encoding share a stream",
    ),
    (
        "chain_mismatch_allowed",
        "        if self.chain_id and envelope.chain_id != self.chain_id:",
        "        if False:",
        "the node accepts an envelope built for a different chain, which is the "
        "first guard in the replay check and the only one that reads chain_id at "
        "admission",
    ),
    (
        "replay_not_recorded",
        "        self.seen.add(key)",
        "        pass",
        "the guard checks the seen set and never records into it, so the FIRST "
        "duplicate passes the check and every duplicate after it too: 'replay: "
        "nonce already used' becomes unreachable",
    ),
    (
        "replay_check_removed",
        "        if key in self.seen:",
        "        if False:",
        "the seen-set lookup is removed, so a recorded (chain_id, nonce) pair is "
        "still accepted and the guard returns 'accepted' for a verbatim replay",
    ),
    (
        "txid_domain_dropped",
        "    hasher.update(TXID_DOMAIN)\n",
        "",
        "the txid's domain tag is dropped, so a payload can be crafted whose "
        "txid equals a statement digest over the same bytes (cross-protocol "
        "collision)",
    ),
    (
        "txid_length_prefix_dropped",
        "    hasher.update(_put_uint(len(payload), 8))\n",
        "",
        "the payload length prefix is dropped, so the txid commits to the bytes "
        "only and not to where the payload ends",
    ),
)


def campaign(target: str = TARGET, mutants=MUTANTS, slice_files=None) -> dict:
    """Run `mutants` against `target` through the engine's own campaign()."""
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)
    return _campaign(target=target, mutants=mutants, slice_files=slice_files)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--target", default=TARGET)
    args = parser.parse_args(argv)

    report = campaign(target=args.target)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"mutation campaign: {report['target']}")
        print(f"  slice ({len(report['slice'])} files): "
              + ", ".join(Path(p).name for p in report["slice"]))
        print(f"  control (unmutated copy passes): {report['control_passed']}")
        for row in report["results"]:
            print(f"  {row['outcome']:<14} {row['mutant']:<38} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    if not report["control_passed"]:
        print("  the unmutated copy failed its own slice: the instrument is "
              "broken, so no mutant outcome is meaningful", file=sys.stderr)
        return 2
    if report["not_applicable"]:
        print("  a mutant could not be applied (stale anchor): the campaign is "
              "incomplete, not clean", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
