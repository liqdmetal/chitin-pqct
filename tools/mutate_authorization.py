"""Mutation campaign for `pqct/authorization.py` (ownership and the spend registry).

The module is the spend-authorization layer: ML-DSA-65 keypairs, notes whose
id hashes every field, the message a spender signs, and a registry that
checks provenance, ownership and double-spends before it applies a spend.
This campaign asks whether a dropped binding or a silent gate is noticed.

Every mutant keeps the file's line count.

RUN:
    python tools/mutate_authorization.py          # human report, exit 0 = measurable
    python tools/mutate_authorization.py --json   # machine report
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

TARGET = "pqct/authorization.py"

FALLBACK_SLICE_AUTHORIZATION = (
    "tests/test_authorization.py",
    "tests/test_node_value.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_AUTHORIZATION


MUTANTS = (
    ("public_key_size_unchecked",
     "        if len(self.public) != PUBLIC_KEY_SIZE:",
     "        if False:",
     "a keypair takes a public key of any length"),
    ("secret_key_size_unchecked",
     "        if len(self.secret) != SECRET_KEY_SIZE:",
     "        if False:",
     "a keypair takes a secret key of any length"),
    ("eq_ignores_public",
     "        return self.public == other.public and hmac.compare_digest(",
     "        return True and hmac.compare_digest(",
     "two keypairs with different public keys compare equal"),
    ("eq_secret_compares_itself",
     "            self.secret, other.secret)",
     "            self.secret, self.secret)",
     "two keypairs with different secrets compare equal"),
    ("eq_or_instead_of_and",
     "        return self.public == other.public and hmac.compare_digest(",
     "        return self.public == other.public or hmac.compare_digest(",
     "equality needs only one of the two fields to match"),
    ("eq_foreign_type_is_false",
     "            return NotImplemented",
     "            return False",
     "comparison with another type does not defer to it"),
    ("hash_reads_the_secret",
     "        return hash((Keypair, self.public))",
     "        return hash((Keypair, self.public, self.secret))",
     "hashing a keypair reads its secret"),
    ("address_domain_changed",
     '    hasher.update(b"CHITIN-ADDR-V1")',
     '    hasher.update(b"CHITIN-ADDR-V2")',
     "the address is derived under another domain"),
    ("address_ignores_the_key",
     "    hasher.update(public_key)",
     '    hasher.update(b"")',
     "every public key has the same address"),
    ("address_length_changed",
     "    return hasher.digest(20)",
     "    return hasher.digest(32)",
     "the address is 32 bytes, not 20"),
    ("sign_secret_size_unchecked",
     "    if len(secret_key) != SECRET_KEY_SIZE:",
     "    if False:",
     "a malformed secret key reaches the signer"),
    ("sign_drops_the_domain",
     "    return bytes(ml_dsa_65.sign(secret_key, AUTH_DOMAIN + message))",
     "    return bytes(ml_dsa_65.sign(secret_key, message))",
     "signatures are made without the authorization domain"),
    ("verify_drops_the_domain",
     "        ml_dsa_65.verify(public_key, AUTH_DOMAIN + message, signature)",
     "        ml_dsa_65.verify(public_key, message, signature)",
     "signatures are checked without the authorization domain"),
    ("verify_failure_is_true",
     "    except Exception:  # noqa: BLE001 - any failure means invalid\n"
     "        return False",
     "    except Exception:  # noqa: BLE001 - any failure means invalid\n"
     "        return True",
     "a signature that fails verification is accepted"),
    ("verify_wrong_size_is_true",
     "    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:\n"
     "        return False",
     "    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:\n"
     "        return True",
     "a signature of the wrong length is accepted"),
    ("verify_success_is_false",
     "        return True\n"
     "    except Exception",
     "        return False\n"
     "    except Exception",
     "a valid signature is refused"),
    ("note_empty_commitment_allowed",
     "        if not self.commitment:",
     "        if False:",
     "a note with an empty commitment is built"),
    ("note_owner_size_unchecked",
     "        if len(self.owner) != PUBLIC_KEY_SIZE:",
     "        if False:",
     "a note is owned by bytes that are not a public key"),
    ("note_index_type_unchecked",
     "        if type(self.index) is not int or not 0 <= self.index < 2**32:",
     "        if not 0 <= self.index < 2**32:",
     "a bool is accepted as a note index"),
    ("note_index_upper_bound_off_by_one",
     "        if type(self.index) is not int or not 0 <= self.index < 2**32:",
     "        if type(self.index) is not int or not 0 <= self.index <= 2**32:",
     "index 2**32 is accepted"),
    ("note_index_negative_allowed",
     "        if type(self.index) is not int or not 0 <= self.index < 2**32:",
     "        if type(self.index) is not int or not -1 <= self.index < 2**32:",
     "index -1 is accepted"),
    ("note_id_drops_the_domain",
     "        hasher.update(NOTE_DOMAIN)",
     '        hasher.update(b"")',
     "the note id is hashed without its domain"),
    ("note_id_drops_created_by",
     "        for part in (self.commitment, self.owner, self.created_by):",
     "        for part in (self.commitment, self.owner):",
     "two notes from different transactions share an id"),
    ("note_id_drops_the_owner",
     "        for part in (self.commitment, self.owner, self.created_by):",
     "        for part in (self.commitment, self.created_by):",
     "a note can be re-pointed at another owner without changing its id"),
    ("note_id_drops_the_commitment",
     "        for part in (self.commitment, self.owner, self.created_by):",
     "        for part in (self.owner, self.created_by):",
     "a note can carry another amount without changing its id"),
    ("note_id_drops_length_prefixes",
     '            hasher.update(len(part).to_bytes(4, "big"))',
     '            hasher.update(b"")',
     "bytes can move between note fields without changing the id"),
    ("note_id_drops_the_index",
     '        hasher.update(self.index.to_bytes(4, "big"))',
     '        hasher.update(b"")',
     "two outputs of one transaction share an id"),
    ("message_drops_the_domain",
     "    hasher.update(AUTH_DOMAIN)",
     '    hasher.update(b"")',
     "the signed message is hashed without its domain"),
    ("message_drops_statement_length",
     '    hasher.update(len(statement).to_bytes(4, "big"))',
     '    hasher.update(b"")',
     "statement bytes can be re-grouped into the note sets"),
    ("message_drops_the_statement",
     "    hasher.update(statement)",
     '    hasher.update(b"")',
     "a signature carries to another statement of the same length"),
    ("message_sets_swapped",
     '    for label, ids in ((b"spend", spent_note_ids), (b"create", created_note_ids)):',
     '    for label, ids in ((b"spend", created_note_ids), (b"create", spent_note_ids)):',
     "inputs are hashed as outputs and outputs as inputs"),
    ("message_drops_the_labels",
     "        hasher.update(label)",
     '        hasher.update(b"")',
     "the two note sets are not labelled"),
    ("message_drops_the_counts",
     '        hasher.update(len(items).to_bytes(4, "big"))',
     '        hasher.update(b"")',
     "a note can move from the input set to the output set"),
    ("message_drops_id_lengths",
     '            hasher.update(len(note_id).to_bytes(2, "big"))',
     '            hasher.update(b"")',
     "note ids can be re-grouped"),
    ("message_drops_the_ids",
     "            hasher.update(note_id)",
     '            hasher.update(b"")',
     "a signature carries to other notes of the same count"),
    ("genesis_respend_allowed",
     "        if note_id in self.unspent or note_id in self.spent:\n"
     '            raise AuthorizationError("genesis note already exists")',
     "        if note_id in self.unspent:\n"
     '            raise AuthorizationError("genesis note already exists")',
     "a spent genesis note is minted again"),
    ("genesis_duplicate_allowed",
     "        if note_id in self.unspent or note_id in self.spent:\n"
     '            raise AuthorizationError("genesis note already exists")',
     "        if note_id in self.spent:\n"
     '            raise AuthorizationError("genesis note already exists")',
     "an unspent genesis note is minted twice without error"),
    ("create_respent_allowed",
     "        if note_id in self.unspent or note_id in self.spent:\n"
     '            raise AuthorizationError(f"note {',
     "        if note_id in self.unspent:\n"
     '            raise AuthorizationError(f"note {',
     "a spent note is created again"),
    ("create_duplicate_allowed",
     "        if note_id in self.unspent or note_id in self.spent:\n"
     '            raise AuthorizationError(f"note {',
     "        if note_id in self.spent:\n"
     '            raise AuthorizationError(f"note {',
     "an unspent note is created twice without error"),
    ("double_spend_reported_as_unknown",
     "            if note_id in self.spent:\n"
     "                raise",
     "            if False:\n"
     "                raise",
     "a double-spend is reported as a note that never existed"),
    ("mark_spent_not_recorded",
     "        self.spent.add(note_id)",
     "        pass",
     "a spent note is forgotten instead of recorded"),
    ("mark_spent_unknown_is_silent",
     '            raise AuthorizationError("cannot spend an unknown or spent note")',
     "            pass  # mutant: check removed",
     "spending an unknown note succeeds"),
    ("no_inputs_allowed",
     "        if not spent_ids:",
     "        if False:",
     "a spend with no inputs is authorized"),
    ("signature_count_unchecked",
     "        if len(sigs) != len(spent_ids):",
     "        if False:",
     "fewer signatures than inputs are accepted"),
    ("duplicate_input_allowed",
     "        if len(set(spent_ids)) != len(spent_ids):",
     "        if False:",
     "one note is listed as an input twice"),
    ("unknown_input_skipped",
     "                return False, str(error)",
     "                continue",
     "an input with no provenance is skipped instead of refused"),
    ("duplicate_output_allowed",
     "        if len(set(created_ids)) != len(created_ids):",
     "        if False:",
     "one note is listed as an output twice"),
    ("existing_output_allowed",
     "            if note_id in self.unspent or note_id in self.spent:\n"
     '                return False, f"output note',
     "            if False:\n"
     '                return False, f"output note',
     "an output that already exists is authorized"),
    ("spent_output_allowed",
     "            if note_id in self.unspent or note_id in self.spent:\n"
     '                return False, f"output note',
     "            if note_id in self.unspent:\n"
     '                return False, f"output note',
     "an output that was already spent is authorized"),
    ("signed_message_omits_the_statement",
     "            statement=statement,\n"
     "            spent_note_ids=spent_ids,",
     '            statement=b"",\n'
     "            spent_note_ids=spent_ids,",
     "a signature carries to another statement"),
    ("signed_message_omits_the_inputs",
     "            spent_note_ids=spent_ids,",
     "            spent_note_ids=(),",
     "a signature carries to another input note of the same owner"),
    ("signed_message_omits_the_outputs",
     "            created_note_ids=created_ids,\n"
     "        )",
     "            created_note_ids=(),\n"
     "        )",
     "the outputs of an authorized spend can be re-targeted"),
    ("signature_not_verified",
     "            if not verify_signature(note.owner, message, signature):",
     "            if False:",
     "any bytes are accepted as a signature"),
    ("apply_is_not_atomic",
     "        pending = NoteRegistry(dict(self.unspent), set(self.spent))",
     "        pending = self",
     "a failing apply leaves the registry half-updated"),
    ("apply_skips_the_spend",
     "            pending.mark_spent(note_id)",
     "            pass",
     "applied inputs stay unspent"),
    ("apply_skips_the_create",
     "            pending.create(note)",
     "            pass",
     "applied outputs never exist"),
    ("summary_counts_the_wrong_set",
     '            "unspent_notes": len(self.unspent),',
     '            "unspent_notes": len(self.spent),',
     "the summary reports spent notes as unspent"),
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
