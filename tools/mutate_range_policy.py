"""Run an adversarial mutation campaign against one module's test slice.

WHY THIS EXISTS
---------------
`docs/ROADMAP.md` P4 carries "Run adversarial mutation campaigns" as an OPEN item,
and the lane's standing rule is that a claim is something to measure rather than
something to trust. Every other guard in this tree asserts that a DEFECT is
rejected. A mutation campaign asks the reverse question, and it is the only
instrument that can:

    if I break the code on purpose, does any test notice?

A test suite can be 100% green while pinning nothing. Coverage tools measure
whether a LINE was executed; they do not measure whether an ASSERTION would
object if that line changed. This tool changes the line.

WHY `range_policy` FIRST
------------------------
It is the module every conservation and range claim in this tree rests on, it is
pure (no third-party imports, 160 lines, six functions), and its slice runs in
about two seconds -- so a campaign costs seconds and can be re-run instead of
believed. Coverage of the other policy-critical modules is a separate run and
this file says so rather than implying it has been done.

HOW A MUTANT IS APPLIED AND JUDGED
----------------------------------
For each mutant a COPY of the tree is made, the mutant's `old` text is replaced
with `new` in the copy's `pqct/range_policy.py`, and the focused test slice runs
inside the copy. The real tree is never touched: a campaign that edited the
working tree would be a destructive instrument, and one that failed halfway would
leave a mutation behind.

Three outcomes, and keeping them apart is the whole point:

    KILLED         the slice failed -> some assertion objected to the change
    SURVIVED       the slice passed -> NO test noticed, and that is a coverage hole
    NOT APPLICABLE the `old` text is absent or ambiguous in the module, so the
                   mutant was never applied -- an instrument failure, NOT a kill

`NOT APPLICABLE` is the ABSENT != ZERO rule applied to mutants. A mutant whose
anchor text disappeared (because the module was edited) would otherwise be
reported as killed by the inability to run it, and the score would look perfect
while nothing had been tested. The exit code separates the two: 0 means the
campaign ran, 2 means it could not be trusted.

EXIT CODE
---------
0  every mutant was applied, and the report says how many were killed. Survivors
   are DATA, not a crash: the campaign's job is to report them, and a separate
   pin decides whether the committed suite may have any.
2  the campaign could not measure -- a stale or ambiguous mutant, or an
   environment that could not run the slice. Reported as NOT APPLICABLE.

    python -m tools.mutate_range_policy           # human table
    python -m tools.mutate_range_policy --json    # machine-readable
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

#: The module under campaign, relative to the repository root.
TARGET = "pqct/range_policy.py"

#: A FALLBACK slice, used only when discovery finds nothing.
#:
#: THIS WAS THE DEFAULT AND THAT WAS A TRAP. Scoped to the four files named after
#: the module, the campaign reported 5 of 10 killed; the slice the roadmap cites
#: is the set of test files that actually IMPORT the module, where the score is 9
#: of 10. Two mutants survive the module's own test file and are killed only by
#: `tests/test_bound3_coverage_is_reported.py`, so a hardcoded narrow default made
#: a re-run of this instrument disagree with the number written down -- and the
#: repo's own rule is to re-run the instrument rather than trust the sentence. A
#: reader would have concluded the fixes had regressed.
FALLBACK_SLICE = (
    "tests/test_range_policy.py",
    "tests/test_overflow_rejection.py",
    "tests/test_amount_ceiling.py",
    "tests/test_amount_ceiling_rule3.py",
)

#: Extra files added to any discovered slice regardless of import: the survivors'
#: pin names the module only inside strings, so an import scan alone would miss
#: the very file that closes the holes this campaign found.
ALWAYS_INCLUDE = ("tests/test_mutation_survivors_range_policy.py",)


#: Kept as an alias so callers that imported the old name still resolve.
SLICE = FALLBACK_SLICE


def discover_slice(target: str = TARGET) -> tuple[str, ...]:
    """Every test file that mentions the target module, plus the survivors' pin.

    DISCOVERED RATHER THAN HARDCODED, for two reasons. A hardcoded list goes stale
    the moment someone adds the test that kills a mutant -- which is exactly the
    file this campaign's own findings produced. And the interesting question is
    not "which file is named after the module" but "which assertions actually
    read this code", which only a scan answers.
    """
    module = Path(target).stem
    root = repo_root()
    found = []
    tests = root / "tests"
    if tests.is_dir():
        for path in sorted(tests.glob("test_*.py")):
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if module in text:
                found.append(path.relative_to(root).as_posix())
    for extra in ALWAYS_INCLUDE:
        if extra not in found and (root / extra).exists():
            found.append(extra)
    return tuple(found) or FALLBACK_SLICE

#: Directories that must not be copied into the scratch tree.
SKIP = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules"}

#: (name, old, new, what the mutant claims). Each `old` must occur EXACTLY ONCE
#: in the target; `campaign()` reports NOT APPLICABLE otherwise rather than
#: guessing which occurrence was meant.
MUTANTS = (
    (
        "bound_off_by_one",
        "return 1 << bit_width",
        "return (1 << bit_width) - 1",
        "amount_upper_bound is inclusive, admitting a value that needs one more bit",
    ),
    (
        "width_64_rejected",
        "if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:",
        "if not MIN_BIT_WIDTH <= bit_width < MAX_BIT_WIDTH:",
        "the stated MAX_BIT_WIDTH of 64 is itself refused as out of range",
    ),
    (
        "fits_inclusive",
        "return value < amount_upper_bound(bit_width)",
        "return value <= amount_upper_bound(bit_width)",
        "amount_fits admits exactly 2^k, the classic off-by-one overflow",
    ),
    (
        "negative_admitted",
        "    if value < 0:\n        return False\n",
        "    if value < -1:\n        return False\n",
        "a negative amount is treated as in range",
    ),
    (
        "coverage_strict",
        "return amount_upper_bound(bit_width) <= q",
        "return amount_upper_bound(bit_width) < q",
        "modulus_covers_amounts demands slack, so 2^k == q is misreported",
    ),
    (
        "modulus_two_allowed",
        "q <= 2",
        "q <= 0",
        "a modulus of 2 or less is accepted, where every amount collides",
    ),
    (
        "conservation_mod_q",
        "    return True\n",
        "    return False\n",
        "the exact-over-Z flag reads False, i.e. the counterfeiting case is unowned",
    ),
    (
        "witness_always_nonzero",
        "small = 1 if amount_fits(1 + q, bit_width) else 0",
        "small = 1",
        "the collision witness stops falling back to 0 when 1+q is out of range",
    ),
    (
        "collision_flag_constant",
        "'collision_exists': not covers",
        "'collision_exists': False",
        "the record claims no collision while coverage is known to fail",
    ),
    (
        "witness_equal_guard",
        "if small == large:",
        "if False:",
        "the distinctness invariant on the witness is removed",
    ),
)


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _copy_tree(dest: Path) -> None:
    def ignore(directory, names):
        return [n for n in names if n in SKIP or n.endswith(".pyc")]

    shutil.copytree(repo_root(), dest, ignore=ignore, dirs_exist_ok=True)


def _apply(source: str, old: str, new: str) -> str | None:
    """Return the mutated source, or None when the anchor is absent/ambiguous."""
    if source.count(old) != 1:
        return None
    return source.replace(old, new, 1)


#: The real repository root, resolved once so a scratch copy can still answer
#: `git cat-file`. MEASURED 2026-12-08: `_copy_tree` skips `.git`, so any pin that
#: materialises a pre-fix blob by sha died with "exit status 128" inside the copy
#: and the CONTROL reported "the unmutated copy failed its own slice" -- an
#: instrument failure reported as if the code were broken. The chitin tree has
#: such a pin (tests/test_roadmap_campaign_count_matches_the_tree.py reads a
#: pre-fix ROADMAP blob), so the campaign could not run at all.
#:
#: WHY THE ENV VAR AND NOT A `git clone`: the copy must be MUTATED freely, and it
#: must not gain a HEAD of its own -- a pin that reads "the commit under test"
#: has to keep reading the real one. GIT_DIR points every git call at the real
#: object store while the working tree stays the scratch copy.
_REAL_GIT_DIR = str((Path(__file__).resolve().parents[1] / ".git"))


def _run_slice(tree: Path, slice_files=None) -> tuple[bool, str]:
    """Run the focused slice inside `tree`. True means the tests PASSED."""
    files = tuple(slice_files) if slice_files else FALLBACK_SLICE
    env = dict(os.environ)
    # Only fill in when the caller has not stated one: an explicit GIT_DIR wins.
    if (tree / ".git").exists() is False and Path(_REAL_GIT_DIR).is_dir():
        env.setdefault("GIT_DIR", _REAL_GIT_DIR)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", *files, "-q", "-p", "no:cacheprovider"],
        cwd=str(tree), capture_output=True, text=True, timeout=600, env=env,
    )
    tail = (result.stdout or "") + (result.stderr or "")
    return result.returncode == 0, tail.strip().splitlines()[-1] if tail.strip() else ""


def campaign(target: str = TARGET, mutants=MUTANTS, verbose: bool = False,
             slice_files=None) -> dict:
    """Apply each mutant in an isolated copy and record whether any test objected."""
    root = repo_root()
    target_path = root / target
    if not target_path.exists():
        return {"status": "target_absent", "target": target, "results": []}
    pristine = target_path.read_text(encoding="utf-8")
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)

    scratch = Path(tempfile.mkdtemp(prefix="pqct-mut-"))
    try:
        _copy_tree(scratch)
        copy_path = scratch / target

        # A CONTROL, run before any mutant: the unmutated copy must PASS. Without
        # it, a copy that could not import at all would kill every mutant and the
        # campaign would report a perfect score for a broken instrument.
        clean_passed, clean_note = _run_slice(scratch, slice_files)

        results = []
        for name, old, new, claim in mutants:
            mutated = _apply(pristine, old, new)
            if mutated is None:
                results.append(structured(name, claim, "NOT APPLICABLE",
                                          "anchor text absent or ambiguous"))
                continue
            copy_path.write_text(mutated, encoding="utf-8", newline="\n")
            try:
                passed, note = _run_slice(scratch, slice_files)
            finally:
                copy_path.write_text(pristine, encoding="utf-8", newline="\n")
            results.append(structured(name, claim,
                                      "SURVIVED" if passed else "KILLED", note))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    killed = sum(1 for r in results if r["outcome"] == "KILLED")
    survived = sum(1 for r in results if r["outcome"] == "SURVIVED")
    inapplicable = sum(1 for r in results if r["outcome"] == "NOT APPLICABLE")
    applied = killed + survived
    return {
        "status": "ok" if clean_passed else "control_failed",
        "target": target,
        "slice": list(slice_files),
        "control_passed": clean_passed,
        "control_note": clean_note,
        "mutants": len(results),
        "applied": applied,
        "killed": killed,
        "survived": survived,
        "not_applicable": inapplicable,
        # The score is over APPLIED mutants only. A mutant that could not be
        # applied is not evidence of coverage, and folding it in would inflate
        # the figure in exactly the direction that hides a stale campaign.
        "score": (killed / applied) if applied else None,
        "results": results,
    }


def structured(name, claim, outcome, note) -> dict:
    return {"mutant": name, "outcome": outcome, "claim": claim, "note": note}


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
            print(f"  {row['outcome']:<14} {row['mutant']:<24} {row['claim']}")
        print()
        print(f"  mutants {report['mutants']}  applied {report['applied']}  "
              f"killed {report['killed']}  survived {report['survived']}  "
              f"n/a {report['not_applicable']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    if not report["control_passed"]:
        print("  the unmutated copy failed its own slice: the instrument is broken, "
              "so no mutant outcome is meaningful", file=sys.stderr)
        return 2
    if report["not_applicable"]:
        print("  a mutant could not be applied (stale anchor): the campaign is "
              "incomplete, not clean", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
