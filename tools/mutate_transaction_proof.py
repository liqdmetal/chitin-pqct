"""THE LAST NAMED MUTATION GAP: `pqct/transaction_proof.py`.

WHY THIS MODULE, AND WHY IT IS THE HONEST NEXT ONE
--------------------------------------------------
`docs/ROADMAP.md` line 309 carries "Run adversarial mutation campaigns" as one
open item whose own text says it "is not one thing", and it ends with a sentence
that names the remaining hole exactly:

    "The remaining one -- `transaction_proof` -- has no campaign at all, so no
     surviving-mutant claim is made"

A module with no campaign has no measured claim either way. That is worse than a
low score, because a reader cannot tell a defended module from an undefended one.
`transaction_proof.py` is also the module the verifier runs: `verify_public_
transaction` is what an outside verifier executes, and its own docstring says so
("prove_transaction's own self-checks are not evidence of soundness, since a
dishonest prover controls them"). A guard there that nothing pins is the worst
place in this tree to leave unmeasured.

WHAT MAKES THIS CAMPAIGN TRUSTWORTHY -- REUSED, NOT RESTATED
------------------------------------------------------------
The engine in `tools/mutate_range_policy.py` already encodes the three rules this
repository settled on, and this tool IMPORTS them rather than copying them:

    1. an UNMUTATED control runs first, because a copy that cannot import would
       "kill" every mutant and report a perfect score for a broken instrument;
    2. every mutant is applied to a SCRATCH COPY of the tree, so a half-finished
       run leaves no mutation behind;
    3. NOT APPLICABLE is kept separate from KILLED, because a mutant whose anchor
       is absent or ambiguous was never applied, and folding it into the kill
       count is ABSENT != ZERO inflating the score exactly where a stale campaign
       hides.

THE MUTANTS ARE THE CHECKS THEMSELVES, EACH REMOVED OR INVERTED
---------------------------------------------------------------
`verify_public_transaction` is a conjunction of independent gates, so the useful
mutants are not arbitrary edits: each one deletes or inverts ONE gate and asks
whether any test notices that the verifier stopped checking that thing. A mutant
that survives is a gate with no test behind it -- an ASSURANCE the code states and
nothing defends.

WHAT THIS FILE DOES NOT CLAIM
-----------------------------
It does not claim the module is sound. It reports which of these twelve gates are
pinned by an assertion and which are not, and a surviving mutant is recorded as a
survivor rather than quietly repaired here: closing one is a separate change with
its own pin and its own negative control.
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
TARGET = "pqct/transaction_proof.py"

#: Used only when discovery finds nothing, so a broken discovery step cannot
#: silently produce an empty -- and therefore perfect -- slice.
FALLBACK_SLICE_TRANSACTION_PROOF = (
    "tests/test_transaction_proof.py",
    "tests/test_transaction_proof_adversarial.py",
)


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions this module, WITHOUT foreign survivor pins.

    The engine's own `discover_slice` unconditionally appends the range_policy
    survivors file. That file pins a DIFFERENT module's survivors; including it
    here would credit this campaign with coverage its subject never received.
    """
    found = _discover_slice(target)
    drop = {p for p in ALWAYS_INCLUDE}
    kept = tuple(p for p in found if p not in drop)
    return kept or FALLBACK_SLICE_TRANSACTION_PROOF


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- gate 1: dimensions -------------------------------------------------
    (
        "empty_commitments_accepted",
        "        bool(public)\n",
        "        True\n",
        "an EMPTY commitment list passes the dimension gate, so a proof carrying "
        "no amounts at all is dimension-valid",
    ),
    (
        "commitment_count_unchecked",
        "        and len(public) == len(proofs)\n",
        "        and True\n",
        "the number of binary proofs no longer has to match the number of "
        "commitments, so proofs and commitments may describe different amounts",
    ),
    (
        "sign_count_unchecked",
        "        and len(public) == len(sign_tuple)\n",
        "        and True\n",
        "the number of signs no longer has to match the number of commitments, "
        "so a conservation equation may be built from a different arity",
    ),
    (
        "row_count_unchecked",
        "        and all(len(row) == key.ring_rows for row in public)\n",
        "        and True\n",
        "a commitment with the wrong ring-row count is accepted, so the verifier "
        "no longer checks the commitments have the shape the key implies",
    ),
    (
        "message_width_unchecked",
        "        and bit_width == key.message_width\n",
        "        and True\n",
        "the proof's declared bit width no longer has to match the key's message "
        "width",
    ),
    (
        "conservation_width_unchecked",
        "        and bit_width == p5.k\n",
        "        and True\n",
        "the bit width no longer has to match the conservation parameters' k, so "
        "the two halves may disagree about how wide an amount is",
    ),
    # ---- gate 2: sign domain ----------------------------------------------
    (
        "sign_domain_unchecked",
        "    signs_consistent = all(type(value) is int and value in (-1, 1) for "
        "value in sign_tuple)\n",
        "    signs_consistent = True\n",
        "signs are no longer constrained to the domain {-1, +1}, so a lambda of "
        "2 or a bool would enter the conservation equation",
    ),
    # ---- gate 3: binary half ----------------------------------------------
    (
        "binary_ignores_dimensions",
        "    binary_ok = dimensions_ok and not binary_failures\n",
        "    binary_ok = not binary_failures\n",
        "the binary half reports success even when the dimension gate failed, so "
        "binary_ok is no longer a statement about a well-formed proof",
    ),
    (
        "binary_failures_blanked",
        "        binary_failures = list(range(len(proofs)))\n",
        "        binary_failures = []\n",
        "when dimensions fail every proof is reported as failing; blanking that "
        "list makes a malformed proof report NO binary failures",
    ),
    (
        "binary_failure_not_recorded",
        "                binary_failures.append(index)\n",
        "                pass\n",
        "an INDIVIDUAL Protocol 1 proof that fails verification is no longer "
        "recorded, so a bad proof among good ones passes the binary half",
    ),
    # ---- gate 4: conservation half ----------------------------------------
    (
        "conservation_ignores_dimensions",
        "    if dimensions_ok and signs_consistent:\n",
        "    if True:\n",
        "the conservation equation is evaluated even when the dimensions or signs "
        "are invalid, so a proof with the wrong arity still reaches Protocol 5",
    ),
    (
        "conservation_error_fails_open",
        "        except (Protocol5Error, TypeError, ValueError):\n"
        "            conservation_ok = False\n",
        "        except (Protocol5Error, TypeError, ValueError):\n"
        "            conservation_ok = True\n",
        "an exception from the conservation verifier is treated as ACCEPTANCE, "
        "so a malformed conservation proof that raises is certified as balanced",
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
            print(f"  {row['outcome']:<14} {row['mutant']:<34} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}")
        score = report["score"]
        print("  score %s (killed / applied)"
              % ("n/a" if score is None else f"{score:.3f}"))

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
