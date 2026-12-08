"""Mutation campaign for ``pqct/hmc.py`` — the module every commitment comes out of.

    python tools/mutate_hmc.py          # human report
    python tools/mutate_hmc.py --json   # machine report

WHY THIS MODULE AND WHY IT IS LAST. It has been the last name on the mutation
item's denial list since the tenth campaign landed, and the item already said
why it deserved one: every commitment this repository produces comes out of
HMC, so a wrong shape or a dropped check there changes every commitment it
emits without failing any downstream check that reads one. It is also the
module``pqct/balance_transcript``, ``pqct/relations`` and the protocol1 family
all import for ``RingElement`` algebra, so a lie here travels.

THE CLAIMS THIS CAMPAIGN TESTS ARE THE MODULE'S OWN ``raise`` SITES AND ITS
TWO VERIFIERS. ``hmc.py`` publishes an acceptance boundary (``verify_opening``
and ``verify_relaxed_opening``) and a wire header (``decode_header``, which
"Refuses rather than guesses"). The mutants below encode those claims one at a
time, so a survivor means a refusal or a verdict the module states is not
actually defended by the suite.

THE ABSENT-AS-ZERO SHAPE IS DELIBERATELY INCLUDED, because this repository keeps
finding it: an EMPTY matrix, a ZERO-WIDTH row and a SHORT vector all make the
algebra produce an answer out of nothing, and the empty matrix case is the one
that yields a commitment over no generators at all. ``consistency_always_
reported`` and ``ambiguity_never_reported`` are the other half: the decoder
publishes ``consistent`` and ``ambiguity`` PRECISELY because two header fields
describe one object and nothing in the shipped constructors makes them agree,
so a header that always reads consistent is the disagreement silently resolved.

SCORES ARE MEASURED, NEVER ASSUMED. A control that fails makes the score VOID
rather than perfect — the eighth campaign printed 11/11 with its control failed
and that number was the pre-existing red, not the mutants — so ``campaign()``
reports ``control_passed`` beside every count and ``main()`` exits nonzero on a
void.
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

#: The module under campaign, relative to the repository root.
TARGET = "pqct/hmc.py"

#: A fallback used only when discovery finds nothing, so a broken discovery step
#: cannot silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_HMC = (
    "tests/test_hmc.py",
    "tests/test_binary_hmc.py",
    "tests/test_hmc_header_decode.py",
    "tests/test_census_denial_list_is_read_in_full.py",
    "tests/test_roadmap_campaign_count_matches_the_tree.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT the foreign survivors
    pin.

    The shared engine appends the range-policy survivors pin unconditionally;
    counting another module's file as coverage of this one would be the
    file-named-after-a-module mistake in reverse.
    """
    found = _discover_slice(target)
    drop = set(ALWAYS_INCLUDE)
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_HMC


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- the acceptance boundary: the two verifiers -------------------------
    (
        "verify_opening_accepts_any_commitment",
        "        return key.commit(message, randomness) == tuple(commitment)",
        "        return True",
        "verify_opening is THE acceptance boundary for a commitment; a version "
        "that returns True accepts a commitment the prover never made from "
        "these generators, and every caller reads that as a valid opening",
    ),
    (
        "verify_relaxed_accepts_any_scaling",
        "        return key.commit(message, randomness) == scaled",
        "        return True",
        "verify_relaxed_opening is the paper's relaxed opening (y*C = Com(m;r)); "
        "accepting unconditionally makes the relaxation a no-op that vouches "
        "for any (message, randomness) pair",
    ),
    (
        "relaxation_ignored_in_the_relaxed_check",
        "        scaled = tuple(relaxation.mul(element) for element in commitment)",
        "        scaled = tuple(commitment)",
        "the relaxation factor y is the whole difference between the strict and "
        "relaxed openings; dropping it makes verify_relaxed_opening silently "
        "the strict check, so a y that is not 1 is never actually tested",
    ),
    (
        "commitment_row_count_not_checked",
        "        if len(commitment) != key.ring_rows:\n            return False",
        "        if False:\n            return False",
        "a commitment is one ring element per generator row; a commitment of "
        "the wrong length cannot be the G_r r + G_m m this key produces, and "
        "the comparison downstream would otherwise be over different lengths",
    ),
    (
        "commitment_params_not_checked",
        "        if any(element.params != key.params for element in commitment):",
        "        if False:",
        "two ring elements over DIFFERENT moduli or degrees do not add; without "
        "this the commitment is compared against a sum built in another ring, "
        "which is a comparison between incomparable objects",
    ),
    # ---- the algebra: absent-as-zero on the matrix axis ---------------------
    (
        "zero_width_matrix_accepted",
        "    if not rows or not rows[0]:\n        raise HMCError(\"matrix must be nonempty\")",
        "    if not rows:\n        raise HMCError(\"matrix must be nonempty\")",
        "a matrix of rows with ZERO WIDTH commits to nothing: every row sums an "
        "empty product to the zero element, so a key with no generators still "
        "produces a well-formed commitment, which is the absent-as-zero shape "
        "this repository keeps finding",
    ),
    (
        "ragged_matrix_accepted",
        "    if any(len(row) != width for row in rows):\n        raise HMCError(\"matrix rows must have equal width\")",
        "    if False:\n        raise HMCError(\"matrix rows must have equal width\")",
        "G_r and G_m are matrices; a ragged one has no shape, and the widths the "
        "key reports below are read from row 0 alone",
    ),
    (
        "matrix_params_not_checked",
        "    if any(element.params != params for row in rows for element in row):\n        raise HMCError(\"matrix parameter mismatch\")",
        "    if False:\n        raise HMCError(\"matrix parameter mismatch\")",
        "generators over another modulus or degree cannot be multiplied with "
        "the message and randomness they are paired with",
    ),
    (
        "matvec_accepts_a_short_vector",
        "    if any(len(row) != len(vector) for row in matrix):\n        raise HMCError(\"matrix/vector dimensions differ\")",
        "    if False:\n        raise HMCError(\"matrix/vector dimensions differ\")",
        "zip() TRUNCATES, so a short vector silently contributes fewer terms to "
        "every row and the product is computed over the prefix that happens to "
        "be present — a commitment that ignores part of its own input",
    ),
    # ---- the key and the opening ------------------------------------------
    (
        "key_row_counts_need_not_agree",
        "        if len(gr) != len(gm):\n            raise HMCError(\"G_r and G_m must have equal row count\")",
        "        if False:\n            raise HMCError(\"G_r and G_m must have equal row count\")",
        "both matrices contribute to the SAME commitment vector, so unequal row "
        "counts mean one of them is added against a different number of "
        "outputs",
    ),
    (
        "message_width_not_checked",
        "        if len(message) != self.message_width:\n            raise HMCError(\"message width mismatch\")",
        "        if False:\n            raise HMCError(\"message width mismatch\")",
        "the message is what the commitment is OF; a message of the wrong width "
        "is either truncated by zip or leaves generators unused",
    ),
    (
        "randomness_width_not_checked",
        "        if len(randomness) != self.randomness_width:\n            raise HMCError(\"randomness width mismatch\")",
        "        if False:\n            raise HMCError(\"randomness width mismatch\")",
        "the randomness is the hiding term; a short one silently weakens the "
        "opening while the commitment still verifies",
    ),
    (
        "opening_params_not_checked",
        "        if any(value.params != self.params for value in (*message, *randomness)):\n            raise HMCError(\"opening parameter mismatch\")",
        "        if False:\n            raise HMCError(\"opening parameter mismatch\")",
        "message and randomness must live in the ring the key's generators are "
        "over; the elementwise checks inside _mat_vec only catch this for the "
        "multiplied positions",
    ),
    # ---- the wire header: refuses rather than guesses ----------------------
    (
        "header_magic_not_checked",
        "    if not data.startswith(HMC_HEADER_MAGIC):\n        raise HMCError(\"not an HMC header: bad magic\")",
        "    if False:\n        raise HMCError(\"not an HMC header: bad magic\")",
        "the magic is how a decoder knows these bytes are an HMC header at all; "
        "without it arbitrary bytes are parsed as dimensions",
    ),
    (
        "zero_length_modulus_accepted",
        "    if length == 0:\n        raise HMCError(\"HMC header states a zero-length modulus\")",
        "    if False:\n        raise HMCError(\"HMC header states a zero-length modulus\")",
        "a zero-length modulus reads as q = 0, and the coefficient width and "
        "body length derived from it collapse to zero — a header describing no "
        "elements at all",
    ),
    (
        "leading_zero_modulus_accepted",
        "    if raw_modulus[0] == 0:\n        raise HMCError(\"noncanonical HMC modulus: leading zero\")",
        "    if False:\n        raise HMCError(\"noncanonical HMC modulus: leading zero\")",
        "a noncanonical modulus admits TWO byte strings for one modulus, which "
        "is the txid-mutation degree of freedom the wire-codec campaign exists "
        "to close on the transaction axis",
    ),
    (
        "truncated_body_accepted",
        "    if len(data) < expected:",
        "    if False:",
        "the header states the body length its own dimensions need; accepting a "
        "shorter body means the decoder reports a description of bytes that are "
        "not there",
    ),
    (
        "trailing_bytes_accepted",
        "    if len(data) > expected:",
        "    if False:",
        "trailing bytes after the body are the classic second encoding of one "
        "document; this decoder's docstring says it refuses rather than guesses",
    ),
    (
        "consistency_always_reported",
        "        \"consistent\": k == ring_rows,",
        "        \"consistent\": True,",
        "k and ring_rows are two fields describing one object and NOTHING in "
        "the shipped constructors makes them agree — a generator with "
        "ring_rows=None defaults the row count to params.n, so the production "
        "key states k=2 beside ring_rows=8. Always reporting consistent is that "
        "disagreement silently resolved into the answer a peer will trust",
    ),
    (
        "ambiguity_never_reported",
        "        \"ambiguity\": None if k == ring_rows else (",
        "        \"ambiguity\": None if True else (",
        "the ambiguity STRING is what tells a peer which field to distrust; "
        "suppressing it leaves `consistent: False` with no statement of what is "
        "inconsistent",
    ),
    (
        "coefficient_width_not_checked",
        "    if len(values) != params.n:\n        raise HMCError(\"coefficient width mismatch\")",
        "    if False:\n        raise HMCError(\"coefficient width mismatch\")",
        "a ring element is exactly n coefficients; a shorter vector leaves the "
        "remaining positions unspecified and RingElement.from_coeffs would have "
        "to invent them",
    ),
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--target", default=TARGET)
    args = parser.parse_args(argv)
    report = _campaign(target=args.target, mutants=MUTANTS,
                       slice_files=discover_slice(args.target))
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "ok" else 1
    print("target            %s" % report["target"])
    print("slice             %d file(s)" % len(report.get("slice") or ()))
    print("control           %s" % ("GREEN" if report.get("control_passed")
                                    else "FAILED"))
    print("mutants           %s" % report.get("mutants"))
    print("applied           %s" % report.get("applied"))
    print("killed            %s" % report.get("killed"))
    print("survived          %s" % report.get("survived"))
    print("not applicable    %s" % report.get("not_applicable"))
    score = report.get("score")
    if score is None and not report.get("control_passed"):
        print("score             VOID (control failed)")
    else:
        print("score             %s" % score)
    for row in report.get("results") or ():
        print("  %-14s %s" % (row["outcome"], row["mutant"]))
    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
