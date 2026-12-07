"""Adversarial mutation campaign #4: `pqct/public_transaction.py`.

WHY THIS MODULE, AND WHY IT IS THE ONE THAT MATTERS MOST NOW
-----------------------------------------------------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as one open item
whose own text says it is not one thing and names which modules have a campaign:
`range_policy` (10 mutants, 9 killed), `relations` (9 mutants, 9 killed) and
`balance_composition` (12 mutants, 12 killed). It lists the rest with none at all.

This is the wire codec. `encode_transaction` / `decode_transaction` are the only
code that stands between bytes arriving from a peer and a `PublicTransaction`
the node will act on, and they carry roughly forty rejection sites none of which
any campaign has ever tested. The other three modules decide whether a
transaction is ARITHMETICALLY sound; this one decides whether the bytes the node
read are the bytes the prover wrote.

Its own rejection messages are the standard this file holds it to. Every one of
them is a sentence a mutant can falsify:

    "unsupported transaction format"        the MAGIC tag was checked
    "unknown verifier profile"              the profile id was compared
    "transaction shape does not match profile"   mode/width/count were compared
    "noncanonical role"                     a role byte was range-checked
    "transaction roles differ from profile" signs were compared, not just parsed
    "input/output count differs from profile"    counts were compared
    "signature count differs from input count"   the signature count was derived
    "noncanonical transaction encoding"     the decode ROUND-TRIPPED

That last one deserves its own paragraph, because it is the strongest single
guard in the file and the easiest to lose: after decoding, `decode_transaction`
re-encodes and compares bytes. Any accepted-but-non-canonical encoding -- a
variable-length field written long, a value with two valid spellings -- is caught
there and nowhere else. A mutant that removes it is caught only by a test that
feeds a deliberately non-canonical payload, which is exactly the test a future
refactor deletes while every other arm stays green.

THE THREE RULES THIS ENGINE ENFORCES (inherited from the harness, not restated)
------------------------------------------------------------------------------
1. An UNMUTATED control runs first. A scratch copy that cannot import at all
   would "kill" every mutant and report a perfect score for a broken instrument.
2. No mutant ever touches the working tree; each is applied in a scratch copy.
3. NOT APPLICABLE is kept apart from KILLED. A mutant whose anchor text is absent
   or appears more than once was never applied, so folding it into the kill count
   is the ABSENT != ZERO trap and inflates the score in exactly the direction
   that hides a stale campaign.

THE SLICE IS DISCOVERED, FOREIGN SURVIVORS PINS DROPPED
-------------------------------------------------------
`tools/mutate_range_policy.py`'s `discover_slice` unconditionally appends its OWN
survivors pin. Every other campaign in this tree drops the foreign ones, because
a pin written to close another module's hole says nothing about this module. This
wrapper follows `mutate_balance_composition.py`: drop `ALWAYS_INCLUDE` and every
`test_mutation_survivors_<other>.py`, KEEP this module's own one if it exists.

    python -m tools.mutate_public_transaction
    python -m tools.mutate_public_transaction --json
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
    discover_slice as _discover_slice,
    repo_root,
)

#: The module under campaign, relative to the repository root.
TARGET = "pqct/public_transaction.py"

#: Used only when discovery finds nothing, so a broken discovery step cannot
#: silently produce an empty -- and therefore perfect -- slice.
FALLBACK_SLICE_PUBLIC_TX = (
    "tests/test_wire_vectors.py",
    "tests/test_decoder_negative_coverage.py",
    "tests/test_txid_identity.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, minus FOREIGN survivors pins.

    KBIT HERE. `test_mutation_survivors_public_transaction.py` does not exist
    yet; if a later run writes one, it is KEPT, because a campaign must not drop
    the pin that was written to close its own survivors. Every OTHER module's
    survivors pin is dropped: its green is evidence about that module.
    """
    subject = Path(target).stem
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    own = "test_mutation_survivors_%s.py" % subject
    kept = tuple(
        p for p in found
        if p not in drop
        and not ("test_mutation_survivors_" in Path(p).name
                 and Path(p).name != own)
    )
    return kept or FALLBACK_SLICE_PUBLIC_TX


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
#:
#: Read this table as the list of sentences the decode path makes about the bytes
#: it accepts, each paired with the edit that breaks exactly that sentence. A
#: mutant that survives is either a real hole or a claim the tree never actually
#: made, and the report makes the campaign name which rather than assuming.
MUTANTS = (
    (
        "magic_not_checked",
        "    if reader.take(len(MAGIC)) != MAGIC:",
        "    if False:",
        "a payload with any format tag decodes, so a foreign or truncated "
        "envelope is read as one of ours",
    ),
    (
        "profile_not_compared",
        "    if profile != config.profile_id:",
        "    if False:",
        "a transaction minted under another profile decodes under this one, so "
        "two profiles share an acceptance domain",
    ),
    (
        "shape_not_compared",
        "    if mode not in (0, 1) or bit_width != config.p5.k or "
        "count != len(config.signs):",
        "    if False:",
        "mode, bit width and account count are read but never compared to the "
        "profile, so a transaction of the wrong width is accepted",
    ),
    (
        "role_byte_not_ranged",
        "    if any(s not in (0, 1) for s in encoded_signs):",
        "    if False:",
        "a role byte outside {0,1} decodes to -1 by the ternary below, so an "
        "unchecked wire byte becomes a valid-looking role",
    ),
    (
        "roles_not_compared",
        "    if signs != config.signs:",
        "    if False:",
        "roles are parsed but never compared, so a transaction whose +/- pattern "
        "differs from the profile is accepted and conservation is evaluated "
        "over the wrong signs",
    ),
    (
        "input_count_not_compared",
        "    if inputs != (0 if mode else len(config.input_positions)):",
        "    if False:",
        "the declared input count is read but not compared to the profile, so a "
        "transaction may spend a different number of notes than it proves",
    ),
    (
        "output_count_not_compared",
        "    if outputs != (0 if mode else len(config.output_positions)):",
        "    if False:",
        "the declared output count is read but not compared, so a transaction "
        "may create a different number of notes than it proves",
    ),
    (
        "commitment_size_not_compared",
        "        if reader.uint(4) != commitment_size:",
        "        if False:",
        "the per-note commitment length prefix is read but not compared, so a "
        "truncated or oversized commitment silently shifts every following "
        "field",
    ),
    (
        "signature_count_not_derived",
        "    if signature_count != inputs:",
        "    if False:",
        "the signature count is read from the wire instead of being required to "
        "match the input count, so a transaction may carry a different number of "
        "signatures than it has inputs",
    ),
    (
        "note_id_length_not_checked",
        "        if type(note_id) is not bytes or len(note_id) != 32:",
        "        if False:",
        "an input note id of any length is encoded, so the spent-note key has a "
        "length the node never agreed to",
    ),
    (
        "responses_g_count_not_checked",
        "        if len(binary.responses_g) != 1:",
        "        if False:",
        "a binary proof with zero or several response vectors is encoded, so the "
        "one-response-per-amount invariant is unenforced on the wire",
    ),
    (
        "trailing_bytes_accepted",
        "    reader.finish()",
        "    pass",
        "bytes after a complete transaction are ignored, so a sender can append "
        "data that is covered by the txid but never parsed -- two different "
        "payloads with one accepted decoding",
    ),
    (
        "vector_count_not_compared",
        "    if reader.uint(4) != count:",
        "    if False:",
        "the vector length prefix is read but not compared, so a proof vector of "
        "the wrong length shifts every subsequent field",
    ),
    (
        "noncanonical_encoding_accepted",
        "    if encode_transaction(tx, config) != payload:",
        "    if False:",
        "the decode no longer round-trips, so any accepted-but-non-canonical "
        "encoding is admitted and one transaction can have two wire spellings "
        "with different txids",
    ),
)


def campaign(target: str = TARGET, mutants=MUTANTS, slice_files=None) -> dict:
    """Run `mutants` against `target` in an isolated copy of the tree."""
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)
    root = repo_root()
    if not (root / target).exists():
        return {"status": "target_absent", "target": target, "results": [],
                "mutants": 0, "applied": 0, "killed": 0, "survived": 0,
                "not_applicable": 0, "score": None, "control_passed": False,
                "slice": list(slice_files), "control_note": "target absent"}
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
            print(f"  {row['outcome']:<14} {row['mutant']:<32} {row['claim']}")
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
