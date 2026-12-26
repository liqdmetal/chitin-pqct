"""Mutation campaign for `pqct/experimental_node.py` (the single-process in-memory transaction experiment).

The module is an in-memory node for experiments: it admits canonical PQ-CT
transactions after its chain, expiry, replay, state-root, note, binding,
signature and proof checks, holds them in a mempool, drops stale entries
with everything after them, seals blocks that chain state roots, and
publishes a summary. This campaign asks whether a wrong root, gate, drop or
summary field is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_experimental_node.py          # human report, exit 0 = measurable
    python tools/mutate_experimental_node.py --json   # machine report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mutate_range_policy import (  # noqa: E402
    ALWAYS_INCLUDE,
    campaign as _campaign,
    campaign_exit,
    discover_slice as _discover_slice,
)

TARGET = "pqct/experimental_node.py"

FALLBACK_SLICE_EXPERIMENTAL_NODE = (
    "tests/test_experimental_node.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_EXPERIMENTAL_NODE


MUTANTS = (
    ("genesis_length_prefix_little_endian",
     'len(chain_id).to_bytes(2, "big") + chain_id',
     'len(chain_id).to_bytes(2, "little") + chain_id',
     "the genesis root encodes the chain-id length little-endian"),
    ("next_root_ignores_prev",
     "hasher = hashlib.shake_256(BLOCK_DOMAIN + prev)",
     "hasher = hashlib.shake_256(BLOCK_DOMAIN)",
     "the next state root no longer chains to the previous root"),
    ("next_root_count_width_8",
     'hasher.update(len(items).to_bytes(4, "big"))',
     'hasher.update(len(items).to_bytes(8, "big"))',
     "the txid count is hashed as eight bytes instead of four"),
    ("next_root_drops_txid_length",
     'hasher.update(len(txid).to_bytes(2, "big"))',
     "pass",
     "the per-txid length prefix is left out of the state root"),
    ("apply_inverted",
     "    if not transaction.proof_only:\n"
     "        registry.apply_spend(",
     "    if transaction.proof_only:\n"
     "        registry.apply_spend(",
     "authorized transfers never move notes and proof-only ones try to"),
    ("apply_drops_created_notes",
     "                             created_notes=transaction.created_notes)",
     "                             created_notes=())",
     "a spend consumes its inputs but never creates its output notes"),
    ("chain_id_type_gate_removed",
     "if type(self.chain_id) is not bytes or not 1 <= len(self.chain_id) <= 64:",
     "if not 1 <= len(self.chain_id) <= 64:",
     "a bytearray chain id is accepted"),
    ("chain_id_admits_empty",
     "not 1 <= len(self.chain_id) <= 64:",
     "not 0 <= len(self.chain_id) <= 64:",
     "an empty chain id is accepted"),
    ("chain_id_refuses_64",
     "not 1 <= len(self.chain_id) <= 64:",
     "not 1 <= len(self.chain_id) <= 63:",
     "a 64-byte chain id is refused"),
    ("chain_id_admits_65",
     "not 1 <= len(self.chain_id) <= 64:",
     "not 1 <= len(self.chain_id) <= 65:",
     "a 65-byte chain id is accepted"),
    ("verifier_type_gate_removed",
     "        if type(self.verifier) is not VerifierConfig:\n"
     "            raise NodeError",
     "        if False:\n"
     "            raise NodeError",
     "a verifier that is not a VerifierConfig passes the gate and fails later with an AttributeError instead of the pinned-configuration error"),
    ("genesis_prefix_without_profile",
     'prefix = b"CHITIN-NOTE-COMMITMENT-V2" + self.verifier.profile_id',
     'prefix = b"CHITIN-NOTE-COMMITMENT-V2"',
     "the genesis prefix check forgets the profile id, so a foreign-profile note is decoded"),
    ("genesis_trailing_bytes_not_refused",
     "if note_commitment(self.verifier, row) != note.commitment:",
     "if not note.commitment.startswith(note_commitment(self.verifier, row)):",
     "the re-encoding check compares only the decoded prefix, so a genesis commitment with trailing bytes is minted"),
    ("genesis_canonical_check_inverted",
     "if note_commitment(self.verifier, row) != note.commitment:",
     "if note_commitment(self.verifier, row) == note.commitment:",
     "every canonical genesis commitment is refused"),
    ("genesis_ids_unsorted",
     "genesis_ids = tuple(sorted(self.registry.unspent))",
     "genesis_ids = tuple(self.registry.unspent)",
     "the initial state root depends on the order genesis notes were listed"),
    ("genesis_root_drops_profile",
     "(self.verifier.profile_id,) + genesis_ids)",
     "genesis_ids)",
     "the initial state root no longer binds the verifier profile"),
    ("replay_gate_removed",
     "if (self.chain_id, txid) in seen:",
     "if (self.chain_id, txid) in ():",
     "a transaction already pending or committed is admitted again"),
    ("duplicate_input_gate_removed",
     "if len(set(inputs)) != len(inputs):",
     "if len(inputs) != len(inputs):",
     "a transaction listing one input twice is not refused as a duplicate"),
    ("input_zip_uses_output_positions",
     "inputs, self.verifier.input_positions, transaction.signatures):",
     "inputs, self.verifier.output_positions, transaction.signatures):",
     "the first input is compared against the output commitment position and the second input is never checked at all"),
    ("input_lookup_uses_committed_registry",
     "note = registry.get_unspent(note_id)",
     "note = self.registry.get_unspent(note_id)",
     "inputs reserved by a pending transaction can be spent again"),
    ("signature_check_removed",
     "if not verify_signature(note.owner, message, signature):",
     "if not verify_signature(note.owner, message, signature) and False:",
     "inputs signed by someone other than their owner are accepted"),
    ("output_commitment_check_inverted",
     "            for note, position in zip(outputs, self.verifier.output_positions):\n"
     "                if note.commitment != note_commitment(",
     "            for note, position in zip(outputs, self.verifier.output_positions):\n"
     "                if note.commitment == note_commitment(",
     "an output matching the proved commitment is refused, an unproved one passes"),
    ("output_exists_uses_committed_registry",
     "if note.note_id in registry.unspent or",
     "if note.note_id in self.registry.unspent or",
     "an output that a pending transaction already created is admitted again"),
    ("account_count_off_by_one",
     "return AcceptedTx(txid, envelope, len(proof.signs), proof.bit_width,",
     "return AcceptedTx(txid, envelope, len(proof.signs) - 1, proof.bit_width,",
     "the accepted record reports one account fewer than the proof has"),
    ("pending_txids_not_reserved",
     "            seen.add((self.chain_id, pending.txid))",
     "            pass",
     "a pending transaction is not counted as seen, so it can be admitted twice"),
    ("pending_spends_not_applied",
     "            _apply(registry, pending.transaction)\n"
     "            seen.add((self.chain_id, pending.txid))",
     "            pass\n"
     "            seen.add((self.chain_id, pending.txid))",
     "notes reserved by pending transfers can be spent again"),
    ("validate_judges_current_height",
     "                self._verify(payload, registry, seen,\n"
     "                             self._inclusion_height())",
     "                self._verify(payload, registry, seen,\n"
     "                             self.height)",
     "validate judges expiry at the current height, not the inclusion height"),
    ("validate_lets_value_errors_escape",
     '                return True, "valid"\n'
     "            except (ValueError, TypeError, OverflowError, AttributeError) as error:",
     '                return True, "valid"\n'
     "            except (TypeError, OverflowError, AttributeError) as error:",
     "validate raises a rejection instead of returning it"),
    ("submit_rejection_not_recorded",
     "                self.rejections.append(str(error))\n"
     "                return False, str(error)",
     "                pass\n"
     "                return False, str(error)",
     "a refused submission is not recorded in rejections"),
    ("submit_mode_inverted",
     'if accepted.transaction.proof_only else "authorized"',
     'if not accepted.transaction.proof_only else "authorized"',
     "proof-only and authorized submissions are labelled the wrong way round"),
    ("evict_drops_one_not_suffix",
     "                    del self.mempool[index:]",
     "                    del self.mempool[index]",
     "evicting an entry leaves the dependent entries after it pending"),
    ("inclusion_height_is_current",
     "        return self.height + 1",
     "        return self.height",
     "admission judges expiry at the current height, accepting work that can never be included"),
    ("inclusion_height_two_ahead",
     "        return self.height + 1",
     "        return self.height + 2",
     "admission refuses an envelope that expires exactly at the next block"),
    ("drop_uses_current_height",
     "        height = self._inclusion_height()",
     "        height = self.height",
     "an entry expiring at the current height is not dropped and halts sealing"),
    ("drop_count_ignores_index",
     "dropped = len(self.mempool) - index",
     "dropped = len(self.mempool)",
     "the drop message counts entries before the expired one as dropped"),
    ("drop_one_not_suffix",
     "            del self.mempool[index:]\n"
     "            return",
     "            del self.mempool[index]\n"
     "            return",
     "only the expired entry is dropped and its dependent suffix stays pending"),
    ("seal_revalidates_two_ahead",
     "accepted = self._verify(pending.payload, registry, seen, self.height + 1)",
     "accepted = self._verify(pending.payload, registry, seen, self.height + 2)",
     "sealing refuses an entry that expires exactly at the block being sealed"),
    ("seal_does_not_mark_seen",
     "seen.add((self.chain_id, accepted.txid))",
     "pass",
     "a sealed transaction leaves no replay marker"),
    ("block_root_ignores_txids",
     "next_state_root(self.state_root, txids), txids)",
     "next_state_root(self.state_root, ()), txids)",
     "the block state root does not commit to the block's txids"),
    ("summary_total_txs_counts_blocks",
     '"total_txs": sum(len(b.txids) for b in self.blocks),',
     '"total_txs": len(self.blocks),',
     "the summary reports the block count as the transaction count"),
    ("wrong_chain_gate_removed",
     "if envelope.chain_id != self.chain_id:",
     "if False:",
     "an envelope for another chain is not refused as wrong chain and reaches the later gates"),
    ("proof_verdict_ignored",
     "if not verification.accepted:",
     "if False:",
     "a transaction whose proof does not verify is admitted"),
    ("copy_registry_drops_spent",
     "set(registry.spent)",
     "set()",
     "every registry copy forgets the spent set, so a later seal publishes a registry without the notes spent in earlier blocks"),
    ("seal_forgets_committed_txids",
     "set(self.guard.seen_txids)\n"
     "            for pending in self.mempool:",
     "set()\n"
     "            for pending in self.mempool:",
     "sealing starts from an empty replay set, so each block drops the replay markers of every earlier block"),
    ("summary_chain_id_latin1",
     'self.chain_id.decode("ascii", "replace")',
     'self.chain_id.decode("latin-1")',
     "the summary decodes a non-ASCII chain id as Latin-1 instead of replacing the bytes with U+FFFD"),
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
            print(f"  {row['outcome']:<14} {row['mutant']:<44} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}  "
              f"not measured {report['not_measured']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
