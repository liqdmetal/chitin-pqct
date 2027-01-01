"""Mutation campaign for `pqct/recovery.py` (balance-recovery encryption).

`seal` encrypts an amount to a note's owner and `open_payload` recovers it. Both
sides share one derivation, so a change made to both still round-trips: an
honest seal-then-open cannot show that the note identity, the domain separation
or the associated data is there. This campaign asks what the slice defends about
those, the refusals on each side, and the keypair's handling of its secret.

Every mutant keeps the file's line count, because some pins cite line numbers in
this module and would otherwise kill a mutant for moving lines.

RUN:
    python tools/mutate_recovery.py          # human report, exit 0 = measurable
    python tools/mutate_recovery.py --json   # machine report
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

TARGET = "pqct/recovery.py"

FALLBACK_SLICE_RECOVERY = (
    "tests/test_recovery.py",
    "tests/test_recovery_derivation_framing_is_published.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file mentioning this module, WITHOUT the foreign survivors pin."""
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_RECOVERY


MUTANTS = (
    ("aad_ignored_on_both_sides",
     "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n",
     'from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305; _A = ChaCha20Poly1305; globals()["ChaCha20Poly1305"] = type("NoAad", (), {"__init__": lambda s, k: setattr(s, "a", _A(k)), "encrypt": lambda s, n, d, aad: s.a.encrypt(n, d, None), "decrypt": lambda s, n, d, aad: s.a.decrypt(n, d, None)})\n',
     "the note id is no longer authenticated, only hashed into the key"),
    ("kdf_omits_the_note_id",
     "    hasher.update(note_id)\n",
     "    hasher.update(b'')\n",
     "two notes sharing a KEM secret derive the same key"),
    ("kdf_omits_the_domain",
     "    hasher.update(domain)\n",
     "    hasher.update(b'')\n",
     "the key and the nonce come from one unseparated stream"),
    ("kdf_omits_the_secret_length",
     '    hasher.update(len(shared_secret).to_bytes(4, "big"))\n',
     "    hasher.update(b'')\n",
     "the published framing no longer rebuilds the key"),
    ("nonce_reuses_the_kdf_domain",
     "_derive(NONCE_DOMAIN, shared_secret,",
     "_derive(KDF_DOMAIN, shared_secret,",
     "the nonce is the first 12 bytes of the key"),
    ("nonce_is_constant",
     "return _derive(NONCE_DOMAIN, shared_secret, note_id, NONCE_SIZE)",
     "return bytes(NONCE_SIZE)",
     "the nonce is zero, not the published derivation"),
    ("seal_public_key_length_unchecked",
     "    if len(recipient_public_key) != PUBLIC_KEY_SIZE:",
     "    if False:",
     "a wrong-length key reaches the KEM library"),
    ("seal_note_id_type_unchecked",
     'f"got {len(recipient_public_key)}")\n'
     "    if not isinstance(note_id, (bytes, bytearray)):",
     'f"got {len(recipient_public_key)}")\n'
     "    if False:",
     "seal takes a note id that is not bytes"),
    ("seal_note_id_length_unchecked",
     'f"got {len(recipient_public_key)}")\n'
     "    if not isinstance(note_id, (bytes, bytearray)):\n"
     '        raise RecoveryError("note id must be bytes")\n'
     "    if len(note_id) != NOTE_ID_SIZE:",
     'f"got {len(recipient_public_key)}")\n'
     "    if not isinstance(note_id, (bytes, bytearray)):\n"
     '        raise RecoveryError("note id must be bytes")\n'
     "    if False:",
     "seal binds to a note id no note can have"),
    ("seal_width_unchecked",
     "    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:\n"
     '        raise RecoveryError(f"bit width must be within 1..{MAX_BIT_WIDTH}")\n'
     "    if not amount_fits",
     "    if False:\n"
     '        raise RecoveryError(f"bit width must be within 1..{MAX_BIT_WIDTH}")\n'
     "    if not amount_fits",
     "a bad width leaves seal as RangePolicyError"),
    ("seal_amount_unchecked",
     "    if not amount_fits(amount, bit_width):\n"
     "        raise RecoveryError(\n"
     '            f"amount must',
     "    if False:\n"
     "        raise RecoveryError(\n"
     '            f"amount must',
     "seal encrypts an amount past the stated width"),
    ("open_secret_key_length_unchecked",
     "    if len(secret_key) != SECRET_KEY_SIZE:",
     "    if False:",
     "a wrong-length secret reaches the KEM library"),
    ("open_note_id_type_unchecked",
     'f"got {len(secret_key)}")\n'
     "    if not isinstance(note_id, (bytes, bytearray)):",
     'f"got {len(secret_key)}")\n'
     "    if False:",
     "open takes a note id that is not bytes"),
    ("open_note_id_length_unchecked",
     'f"got {len(secret_key)}")\n'
     "    if not isinstance(note_id, (bytes, bytearray)):\n"
     '        raise RecoveryError("note id must be bytes")\n'
     "    if len(note_id) != NOTE_ID_SIZE:",
     'f"got {len(secret_key)}")\n'
     "    if not isinstance(note_id, (bytes, bytearray)):\n"
     '        raise RecoveryError("note id must be bytes")\n'
     "    if False:",
     "a malformed note id is reported as a failed authentication"),
    ("open_width_unchecked",
     "    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:\n"
     '        raise RecoveryError(f"bit width must be within 1..{MAX_BIT_WIDTH}")\n'
     "\n"
     "    try:\n"
     "        shared_secret",
     "    if False:\n"
     '        raise RecoveryError(f"bit width must be within 1..{MAX_BIT_WIDTH}")\n'
     "\n"
     "    try:\n"
     "        shared_secret",
     "a bad width leaves open as RangePolicyError"),
    ("open_amount_unchecked",
     "    if not amount_fits(amount, bit_width):\n"
     "        raise RecoveryError(\n"
     '            f"recovered',
     "    if False:\n"
     "        raise RecoveryError(\n"
     '            f"recovered',
     "open returns an amount past the stated width"),
    ("authentication_failure_untyped",
     "        raise AuthenticationFailed(\n",
     "        raise RecoveryError(\n",
     "a failed tag is indistinguishable from a malformed payload"),
    ("keypair_public_length_unchecked",
     "        if len(self.public) != PUBLIC_KEY_SIZE:",
     "        if False:",
     "a keypair holds a public key of any length"),
    ("keypair_secret_length_unchecked",
     "        if len(self.secret) != SECRET_KEY_SIZE:",
     "        if False:",
     "a keypair holds a secret of any length"),
    ("keypair_equality_ignores_public",
     "return self.public == other.public and hmac",
     "return hmac",
     "keypairs with different public keys compare equal"),
    ("keypair_equality_not_constant_time",
     "hmac.compare_digest(\n"
     "            self.secret, other.secret)",
     "(\n"
     "            self.secret == other.secret)",
     "the secret comparison stops at the first differing byte"),
    ("keypair_hash_reads_the_secret",
     "hash((RecoveryKeypair, self.public))",
     "hash((RecoveryKeypair, self.public, self.secret))",
     "hashing a keypair reads the secret"),
    ("secret_in_the_repr",
     "field(repr=False)",
     "field(repr=True)",
     "printing a keypair prints its secret"),
    ("payload_kem_length_unchecked",
     "        if len(self.kem_ciphertext) != KEM_CIPHERTEXT_SIZE:",
     "        if False:",
     "a payload holds a KEM ciphertext of any length"),
    ("payload_body_length_unchecked",
     "        if len(self.body) != AMOUNT_BYTES + TAG_SIZE:",
     "        if False:",
     "a payload holds a body of any length"),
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
