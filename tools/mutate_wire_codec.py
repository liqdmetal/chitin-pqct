"""THE EIGHTH MUTATION CAMPAIGN: `pqct/wire_codec.py`, the byte format.

WHY THIS MODULE
---------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as ONE open item
whose own text says it "is not one thing", and its denial list names the modules
with NO campaign at all: `wire_codec`, `balance_transcript` and `parameters`. It
calls them "the three whose failures would be silent in production rather than
loud in a test", and `wire_codec` is the first of them.

`wire_codec` is where a transaction becomes bytes. Its docstring makes a claim no
test can make for it -- that the decoder "REJECTS anything it did not itself
produce", because "a codec that accepts two distinct byte strings for one
transaction hands an attacker a way to mutate a txid without changing the proof".
That sentence is the whole of the malleability defence at this layer, and until
this campaign existed nothing had asked which of its refusals are load-bearing.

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
engine appends unconditionally: that file defends a different module, and
counting it as coverage of this one would be the "file named after the module is
not the file that defends it" mistake in reverse.

The mutants below are NOT generic "flip an operator" mutations. Each one encodes
a claim the module's own docstring makes, so a survivor is a sentence in this
repository that nothing enforces.

ONE CLAIM IS EXPECTED TO BE CLASSIFIED RATHER THAN COUNTED: `MAGIC` is defined,
exported from `pqct/__init__.py` and re-exported by `tx_envelope`, but no
function in THIS module reads it -- version/domain separation is enforced by
`public_transaction.decode_transaction`, one layer up. A survivor on a MAGIC
mutant here would be a defence-in-depth question, not a live malleability hole,
and the campaign's job is to say which of the two it is.

RUN:
    python tools/mutate_wire_codec.py          # human report, exit 0 = measurable
    python tools/mutate_wire_codec.py --json   # machine report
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
TARGET = "pqct/wire_codec.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_WIRE_CODEC = (
    "tests/test_decoder_negative_coverage.py",
    "tests/test_envelope_decoder_refusals.py",
    "tests/test_parser_fuzz_boundaries.py",
    "tests/test_wire_and_envelope.py",
    "tests/test_wire_vectors.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT the foreign survivors pin.

    The census/document pins are deliberately KEPT. They go red the moment a
    campaign lands before `docs/ROADMAP.md` names it, which is what makes the
    unmutated control fail -- and the correct response is to name the campaign
    in the item, not to narrow the slice until the instrument agrees with
    itself. MEASURED 2026-12-01: the first run of this campaign reported 11 of
    11 killed WITH ITS CONTROL FAILED, because the census pins were red on the
    real tree; that 1.000 was VOID and was not recorded as a score.
    """
    found = _discover_slice(target)
    drop = {p for p in ALWAYS_INCLUDE}
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_WIRE_CODEC


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- the coefficient canonicality rule (docstring design rule 1) ----------
    (
        "decode_coefficient_above_q_accepted",
        "        if value >= params.q:",
        "        if False:",
        "design rule 1 is gone: a coefficient byte-group whose value is >= q is "
        "no longer refused, so c and c+q both decode to 'the same' element and "
        "the txid becomes malleable -- the exact sentence the docstring exists "
        "to deny",
    ),
    (
        "encode_coefficient_above_q_accepted",
        "        if not 0 <= value < q:",
        "        if False:",
        "the encoder stops refusing an unreduced coefficient, so a caller can "
        "produce bytes the decoder will reject: the two halves of rule 1 "
        "disagree about what a canonical encoding is",
    ),
    (
        "coefficient_width_one_byte_too_wide",
        "    return (q.bit_length() + 7) // 8",
        "    return (q.bit_length() + 8) // 8",
        "the coefficient width gains a byte, so every element encodes wider than "
        "the modulus needs and two byte strings that differ only in that padding "
        "decode alike -- a round-trip that still passes while the format is "
        "non-minimal",
    ),
    # ---- the trailing-data rule (design rule 2) ------------------------------
    (
        "trailing_bytes_accepted",
        "        if self.pos != len(self.data):",
        "        if False:",
        "design rule 2's 'no trailing-data tolerance' is gone: leftover bytes "
        "are silently ignored, so arbitrary data can be appended to a "
        "transaction without changing what it parses as",
    ),
    (
        "truncation_reported_as_zeros",
        "        if end > len(self.data):",
        "        if False:",
        "the bounds check on every read is removed, so a short buffer is read as "
        "zero-padded rather than refused: a truncated encoding decodes as a "
        "well-formed element built from invented bytes",
    ),
    # ---- the bounded-integer rules (design rule 3) ---------------------------
    (
        "bigint_modulus_bound_removed",
        "        if length > MAX_MODULUS_BITS // 8:",
        "        if False:",
        "the bounded-encoding ceiling is gone, so a length byte can demand a "
        "bigint of any size the buffer holds -- an unbounded read behind a "
        "one-byte field",
    ),
    (
        "bigint_leading_zero_accepted",
        "        if raw[0] == 0:",
        "        if False:",
        "a non-canonical bigint leading zero is accepted, so one modulus has two "
        "encodings that differ only in a leading 0x00 byte: precisely the "
        "malleability rule 3's 'bounded, minimal integer encoding' rules out",
    ),
    (
        "params_validity_removed",
        "    if n <= 0 or q <= 1 or k <= 0:",
        "    if False:",
        "the ring-parameter sanity check is removed, so a header declaring n=0 "
        "or q=1 is handed to the ring rather than refused here, and the error a "
        "caller sees names the ring instead of the bytes",
    ),
    # ---- the resource-bound rules (the two length caps) ----------------------
    (
        "vector_length_cap_removed",
        "    count = reader.uint(4)\n"
        "    if count > 1_000_000:\n"
        "        raise CodecError(\"implausible vector length\")",
        "    count = reader.uint(4)\n"
        "    if False:\n"
        "        raise CodecError(\"implausible vector length\")",
        "the vector length cap is gone, so a four-byte header field can demand "
        "up to 2**32 decodes from a 5-byte message -- a decompression bomb in "
        "the one field every variable-length run trusts",
    ),
    (
        "matrix_row_cap_removed",
        "    count = reader.uint(4)\n"
        "    if count > 1_000_000:\n"
        "        raise CodecError(\"implausible matrix row count\")",
        "    count = reader.uint(4)\n"
        "    if False:\n"
        "        raise CodecError(\"implausible matrix row count\")",
        "the matrix row cap is gone: the same four-byte bomb, one nesting level "
        "up, where each row recursively repeats the vector decode",
    ),
    # ---- the domain-separation header (design rule 4) -----------------------
    (
        "magic_version_string_changed",
        'MAGIC = b"CHITIN-TX-EXPERIMENTAL-V1"',
        'MAGIC = b"CHITIN-TX-EXPERIMENTAL-V0"',
        "design rule 4's versioned magic no longer names V1, so bytes from this "
        "module are indistinguishable from a previous format's at the header "
        "that exists to keep them apart. Expected to SURVIVE here and to be "
        "classified: nothing in THIS module reads MAGIC, so the refusal lives "
        "one layer up in public_transaction.decode_transaction",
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
            print(f"  {row['outcome']:<14} {row['mutant']:<40} {row['claim']}")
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
