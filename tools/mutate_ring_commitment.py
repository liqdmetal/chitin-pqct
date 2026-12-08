"""Mutation campaign for ``pqct/ring_commitment.py`` — the algebra every
commitment is computed in.

    python tools/mutate_ring_commitment.py          # human report
    python tools/mutate_ring_commitment.py --json   # machine report

WHY THIS MODULE AND WHY IT IS LAST. It has been the one remaining name on the
mutation item's denial list since the eleventh campaign landed, and the item
already said why it deserved one: ``RingElement`` addition, multiplication and
the negacyclic reduction are what ``hmc``, ``relations``, ``balance_transcript``
and the whole protocol1 family call to compute a commitment. A wrong reduction
here changes every commitment the tree emits WITHOUT failing any downstream
check that reads one, because every consumer would be consistently wrong in the
same way.

THE CLAIMS THIS CAMPAIGN TESTS ARE THE MODULE'S OWN ``raise`` SITES AND ITS TWO
VERIFIERS. ``commit`` is C = A*r + g*m; ``verify_opening`` recomputes it and
compares. The mutants below encode those claims one at a time, so a survivor
means a refusal or a verdict the module states is not actually defended.

THE NEGACYCLIC REDUCTION GETS ITS OWN MUTANT BECAUSE IT IS THE QUIETEST.
``out[index - n] -= a * b`` is the whole of x^n = -1. Flipped to ``+=`` the ring
becomes Z_q[x]/(x^n - 1), the module still returns a well-formed ``RingElement``,
every ``encode`` still round-trips, and no shape check anywhere notices — the
commitment arithmetic simply means something else. That is the defect shape this
module is uniquely exposed to.

THE ABSENT-AS-ZERO SHAPE IS INCLUDED because this repository keeps finding it:
an EMPTY generator, a ZERO-WIDTH matrix and ``scalar_mul(0)`` all produce a
well-formed commitment over nothing, and ``zip`` silently truncating a product
drops terms without error.

SCORES ARE MEASURED, NEVER ASSUMED. A control that fails makes the score VOID
rather than perfect, so ``campaign()`` reports ``control_passed`` beside every
count and ``main()`` exits nonzero on a void.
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
TARGET = "pqct/ring_commitment.py"

#: Used only when discovery finds nothing, so a broken discovery step cannot
#: silently produce an empty (and therefore perfect) slice.
FALLBACK_SLICE_RING = (
    "tests/test_ring_commitment.py",
    "tests/test_ring_commitment_reference.py",
    "tests/test_hmc.py",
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
    return kept or FALLBACK_SLICE_RING


#: (name, old, new, claim). Each `old` must occur EXACTLY ONCE in the target;
#: `campaign()` reports NOT APPLICABLE otherwise rather than guessing the site.
MUTANTS = (
    # ---- the negacyclic reduction: x^n = -1 --------------------------------
    (
        "negacyclic_wrap_adds_instead_of_subtracts",
        "                out[index - self.params.n] -= a * b",
        "                out[index - self.params.n] += a * b",
        "x^n = -1 is the whole of the negacyclic quotient. Flipped to + this "
        "ring becomes Z_q[x]/(x^n - 1): every product is a different element, "
        "every commitment built from it commits to a different value, and "
        "nothing downstream can tell because each consumer is consistently "
        "wrong in the same way",
    ),
    # ---- the acceptance boundary -------------------------------------------
    (
        "verify_opening_accepts_any_commitment",
        "    return expected == commitment",
        "    return True",
        "verify_opening is THE acceptance boundary for a commitment; a version "
        "that returns True accepts a commitment the prover never made from "
        "these generators",
    ),
    (
        "verify_opening_fails_open_on_error",
        '    except (EncodingError, ValueError):\n        return False',
        '    except (EncodingError, ValueError):\n        return True',
        "the except branch is the refusal for a malformed opening; True there "
        "turns every encoding error into an accepted commitment",
    ),
    # ---- the commitment itself: C = A*r + g*m ------------------------------
    (
        "commitment_ignores_the_message",
        "Vector(tuple(g.scalar_mul(1).mul(message) for g in generator.elements),",
        "Vector(tuple(g.scalar_mul(0).mul(message) for g in generator.elements),",
        "scalar_mul(0) makes the generator term vanish, so C = A*r and the "
        "commitment binds only the randomness. It still returns a well-formed "
        "Vector, and verify_opening still agrees with itself",
    ),
    (
        "matrix_vector_product_drops_all_but_one_term",
        "            for coefficient, value in zip(row, vector.elements):",
        "            for coefficient, value in zip(row[:1], vector.elements):",
        "A*r sums over every row/coefficient pair. Truncating to the first "
        "pair drops the rest of the product silently -- zip never complains "
        "about a shorter iterable",
    ),
    # ---- canonical form: the two coefficient refusals ----------------------
    (
        "coefficient_count_not_checked",
        '        if len(self.coeffs) != self.params.n:\n'
        '            raise EncodingError("wrong coefficient count")',
        "        if False:\n"
        '            raise EncodingError("wrong coefficient count")',
        "a RingElement whose coefficient list is not length n cannot be "
        "reduced mod x^n+1 or encoded at a fixed width; the guard is what keeps "
        "the representation total",
    ),
    (
        "non_canonical_coefficients_accepted",
        "        if any(c < 0 or c >= self.params.q for c in self.coeffs):\n"
        '            raise EncodingError("coefficients are not canonical")',
        "        if False:\n"
        '            raise EncodingError("coefficients are not canonical")',
        "two distinct coefficient tuples that are congruent mod q would encode "
        "to two distinct byte strings and compare unequal, so canonicality is "
        "what makes the group law single-valued",
    ),
    (
        "from_coeffs_skips_the_modular_reduction",
        "        values = tuple(int(c) % params.q for c in coeffs)",
        "        values = tuple(int(c) for c in coeffs)",
        "from_coeffs is the only place a raw integer enters the ring; without "
        "the reduction an out-of-range scalar produces an element the "
        "constructor then rejects, or - with the guard above also relaxed - a "
        "non-canonical element that encodes differently from its reduction",
    ),
    # ---- parameter agreement: the three _same_params / mismatch checks -----
    (
        "ring_element_param_mismatch_accepted",
        '    def _same_params(self, other: "RingElement") -> None:\n'
        "        if self.params != other.params:",
        '    def _same_params(self, other: "RingElement") -> None:\n'
        "        if False:",
        "adding or multiplying elements from two different rings is meaningless "
        "-- two rings with different n are different algebras -- and a "
        "coefficient-wise add would silently succeed on them",
    ),
    (
        "matrix_vector_param_mismatch_accepted",
        "    def mul_vector(self, vector: Vector) -> Vector:\n"
        "        if vector.params != self.params:\n"
        '            raise ValueError("parameter mismatch")',
        "    def mul_vector(self, vector: Vector) -> Vector:\n"
        "        if False:\n"
        '            raise ValueError("parameter mismatch")',
        "A and r must live in the same ring or A*r is not a product at all; the "
        "check is the only thing tying a matrix to the vector it multiplies",
    ),
    (
        "vector_element_param_mismatch_accepted",
        "        if any(element.params != self.params for element in self.elements):\n"
        '            raise EncodingError("vector parameter mismatch")',
        "        if False:\n"
        '            raise EncodingError("vector parameter mismatch")',
        "a Vector whose elements come from different rings has no single "
        "parameter set, so every later product would mix two algebras",
    ),
    # ---- lengths: the two vector/matrix dimension refusals -----------------
    (
        "vector_length_not_checked",
        '        if len(self.elements) != self.params.k:\n'
        '            raise EncodingError("wrong vector length")',
        "        if False:\n"
        '            raise EncodingError("wrong vector length")',
        "a Vector of the wrong height breaks the k-by-k contract Matrix relies "
        "on; the product still returns something, of the wrong dimension",
    ),
    (
        "from_rows_length_not_checked",
        "        if len(rows) != params.k:",
        "        if False:",
        "from_rows is the constructor every fixture uses; without the count "
        "check a k-row contract silently accepts k-1 rows and the matrix "
        "multiplies a shorter vector",
    ),
    (
        "matrix_dimensions_not_checked",
        "        if len(self.rows) != self.params.k or any(\n"
        "            len(row) != self.params.k for row in self.rows\n"
        "        ):\n"
        '            raise EncodingError("wrong matrix dimensions")',
        "        if False:\n"
        '            raise EncodingError("wrong matrix dimensions")',
        "a ragged matrix is the absent-as-zero shape at the matrix layer: the "
        "product over a short row drops the missing terms and returns a "
        "well-formed Vector",
    ),
    # ---- the encode width --------------------------------------------------
    (
        "encode_width_collapses_to_one_byte",
        "        width = (self.params.q.bit_length() + 7) // 8",
        "        width = 1",
        "the fixed width is what makes a coefficient list a byte string; at "
        "width 1 every coefficient above 255 raises OverflowError inside "
        "to_bytes, and any that do not encode to the SAME byte as their "
        "reduction",
    ),
    # ---- domain separation in the transcript hash -------------------------
    (
        "transcript_domain_length_not_checked",
        "    if not domain or len(domain) > 255:",
        "    if False:",
        "the 1..255 bound is what lets the length byte be unambiguous; an "
        "empty domain silently shares a prefix with every other empty-domain "
        "caller",
    ),
    (
        "transcript_domain_not_mixed_in",
        "    digest.update(domain)",
        "    pass",
        "the domain is the only separator between two transcripts that "
        "otherwise carry identical parts; dropping it makes them hash equal",
    ),
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = _campaign(target=TARGET, mutants=MUTANTS, slice_files=discover_slice())

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"mutation campaign: {report['target']}")
        print(f"  slice ({len(report['slice'])} files): "
              + ", ".join(Path(p).name for p in report["slice"]))
        print(f"  control (unmutated copy passes): {report['control_passed']}")
        for row in report["results"]:
            print(f"  {row['outcome']:<14} {row['mutant']:<46} {row['claim'][:60]}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}  "
              f"not measured {report['not_measured']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    # `return 0 if report["status"] == "ok" else 1` answered a campaign whose
    # mutant slices never ran with rc 1 -- which in this engine already means "a
    # mutant survived", a finding about the module. Deciding it in one place
    # keeps an unmeasured run (rc 2) apart from a real finding (rc 1).
    return campaign_exit(report)


if __name__ == "__main__":
    raise SystemExit(main())
