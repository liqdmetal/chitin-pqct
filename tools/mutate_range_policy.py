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


def slice_readers(slice_files, target: str, root: Path) -> tuple[int, list[str]]:
    """How many of this slice's files actually mention the target module.

    Returns (readers, blind) where `blind` names the files that do NOT.

    A SLICE THAT MENTIONS NEITHER THE MODULE NOR ITS BEHAVIOUR MEASURES
    NOTHING, and this engine published such a run as a measurement. MEASURED
    2026-12-07 on DESKTOP-V52NF2O with a target no test names
    (`tools/emit_rust_vectors.py`): `discover_slice` returned the single
    ALWAYS_INCLUDE pin, the CONTROL passed (7 passed in 0.52 s -- it is a real
    slice, just not about this module), one mutant applied, and the campaign
    reported

        status ok | applied 1 | killed 0 | survived 1 | score 0.0

    "SURVIVED" is a claim that the tests LOOKED and did not object. Here no test
    looked at all: the slice's one file is the range_policy survivors' pin, kept
    for a different module. The score 0.0 is not a weak measurement, it is a
    fabricated one, and its remedy (add tests that read this module) is the
    opposite of a survivor's (tighten the code).

    The rule is "at least one", not "all": ALWAYS_INCLUDE is deliberately kept
    in every slice, so a module with one blind file and sixty-nine readers stays
    a good slice. Measured that way, `pqct/hmc.py` reads readers=69 blind=1 and
    must stay admissible.
    """
    module = Path(target).stem
    readers = 0
    blind: list[str] = []
    for rel in slice_files:
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            blind.append(rel)
            continue
        if module in text:
            readers += 1
        else:
            blind.append(rel)
    return readers, blind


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
        "    return conservation_probe(bit_width, q)['exact']\n",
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


#: The pytest exit codes that mean the slice RAN and its assertions decided the
#: outcome: 0 = every test passed, 1 = at least one test failed. Every other
#: code is pytest declining to run the suite -- 2 collection error or interrupt,
#: 3 internal error, 4 usage error, 5 nothing collected -- so no assertion was
#: ever evaluated.
_SLICE_RAN_CODES = (0, 1)

#: The third outcome, and the whole point of `_slice_verdict`. A mutant whose
#: slice never ran is evidence in NEITHER direction: it is not a kill, because no
#: test objected to the change, and it is not a survivor, because the tests were
#: never given the chance to look.
NOT_MEASURED = "NOT MEASURED"


def _slice_verdict(tree: Path, slice_files=None) -> tuple[str, str]:
    """(verdict, note) where verdict is "PASSED", "FAILED" or NOT_MEASURED.

    `_run_slice` answers a boolean, which is all the CONTROL needs: the
    unmutated copy either passes or the instrument is broken. A MUTANT needs a
    third answer, because "the tests objected" and "the tests could not run"
    arrive as the same nonzero exit code and only one of them is coverage.

    MEASURED 2026-12-12 on a copy of this tree, target `pqct/range_policy.py`:

        clean            rc=0 | 165 passed, 12 subtests passed in 8.89s
        unimportable     rc=2 | 14 errors in 0.85s
        import raises    rc=2 | 14 errors in 0.48s

    A module with a syntax error, or one that raises at import, made
    `_run_slice` return False and `campaign` record KILLED -- a perfect score
    for a module that cannot be imported at all. So rc==1 additionally requires
    the summary to name a failure: a run that both errors and fails is still a
    kill, and a run that only errored is not a measurement of the mutant.

    MEASURED, and it is why this is latent rather than a live inflation: every
    mutant in all 13 campaigns was applied to its target and the module imported,
    and ZERO made it unimportable. No shipped score is wrong today; this closes
    the branch before one can be.
    """
    files = tuple(slice_files) if slice_files else FALLBACK_SLICE
    env = dict(os.environ)
    if (tree / ".git").exists() is False and Path(_REAL_GIT_DIR).is_dir():
        env.setdefault("GIT_DIR", _REAL_GIT_DIR)
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", *files, "-q", "-p", "no:cacheprovider"],
            cwd=str(tree), capture_output=True, text=True, timeout=600, env=env,
        )
    except subprocess.TimeoutExpired:
        # A hung slice measured nothing. The engine already has this precedent:
        # protocol1_sampling's XOF-counter mutant loops forever rather than
        # failing, and it was recorded UNMEASURED, not killed.
        return NOT_MEASURED, "slice timed out"
    tail = (result.stdout or "") + (result.stderr or "")
    note = tail.strip().splitlines()[-1] if tail.strip() else ""
    code = result.returncode
    if code == 0:
        return "PASSED", note
    if code == 1 and "failed" in tail:
        return "FAILED", note
    return NOT_MEASURED, note or ("pytest exit %d" % code)


def campaign(target: str = TARGET, mutants=MUTANTS, verbose: bool = False,
             slice_files=None) -> dict:
    """Apply each mutant in an isolated copy and record whether any test objected."""
    root = repo_root()
    target_path = root / target
    if not target_path.exists():
        # THE ABSENT TARGET IS ANSWERED IN THE SAME SHAPE AS A RUN, because the
        # caller reads the shape and not the status. MEASURED 2026-12-07 at blob
        # d094a7e7 on DESKTOP-V52NF2O, driving the CLI as a CI job would:
        #
        #     --target pqct/no_such_module.py          KeyError: 'slice'
        #     --target pqct/no_such_module.py --json   KeyError: 'control_passed'
        #
        # both rc 1 WITH NO REPORT: the three-key dict above omitted `slice`
        # and `control_passed`, and `main()` prints the first and branches on
        # the second, so a mis-typed target died in the report renderer after
        # the campaign had already decided there was nothing to measure. A
        # traceback is not a verdict, and rc 1 is the code this engine uses for
        # "a mutant survived" -- so an invocation error arrived looking like a
        # finding about the module.
        #
        # `control_passed` is False rather than absent for the reason the three
        # sibling campaigns already encode: no control RAN, so nothing can be
        # said to have passed it, and `main()`'s existing refusal then answers
        # this case with a sentence and rc 2 instead of a traceback.
        return {"status": "target_absent", "target": target, "results": [],
                "mutants": 0, "applied": 0, "killed": 0, "survived": 0,
                "not_applicable": 0, "not_measured": 0, "score": None,
                "control_passed": False, "slice": [],
                "control_note": "target absent"}
    pristine = target_path.read_text(encoding="utf-8")
    slice_files = tuple(slice_files) if slice_files else discover_slice(target)

    # A BLIND SLICE IS NOT A SURVIVOR. Refused BEFORE the control runs, so the
    # cause can never be confused with a broken instrument: the control would
    # pass, every mutant would "survive", and the score would be a measurement
    # of nothing. Reported in the same full shape as a run, because `main()`
    # reads the shape.
    readers, blind = slice_readers(slice_files, target, root)
    if readers == 0:
        return {"status": "slice_blind", "target": target, "results": [],
                "mutants": len(mutants), "applied": 0, "killed": 0,
                "survived": 0, "not_applicable": 0, "not_measured": 0,
                "score": None, "control_passed": False,
                "slice": list(slice_files), "slice_readers": 0,
                "slice_blind_files": list(blind),
                "control_note": "no slice file mentions the target module"}

    scratch = Path(tempfile.mkdtemp(prefix="pqct-mut-"))
    try:
        _copy_tree(scratch)
        copy_path = scratch / target

        # A CONTROL, run before any mutant: the unmutated copy must PASS. Without
        # it, a copy that could not import at all would kill every mutant and the
        # campaign would report a perfect score for a broken instrument.
        control_verdict, clean_note = _slice_verdict(scratch, slice_files)
        clean_passed = control_verdict == "PASSED"

        results = []
        for name, old, new, claim in mutants:
            mutated = _apply(pristine, old, new)
            if mutated is None:
                results.append(structured(name, claim, "NOT APPLICABLE",
                                          "anchor text absent or ambiguous"))
                continue
            copy_path.write_text(mutated, encoding="utf-8", newline="\n")
            try:
                verdict, note = _slice_verdict(scratch, slice_files)
            finally:
                copy_path.write_text(pristine, encoding="utf-8", newline="\n")
            if verdict == NOT_MEASURED:
                results.append(structured(name, claim, NOT_MEASURED, note))
            else:
                results.append(structured(name, claim,
                                          "SURVIVED" if verdict == "PASSED"
                                          else "KILLED", note))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    killed = sum(1 for r in results if r["outcome"] == "KILLED")
    survived = sum(1 for r in results if r["outcome"] == "SURVIVED")
    inapplicable = sum(1 for r in results if r["outcome"] == "NOT APPLICABLE")
    # A slice that never ran is counted apart from both killed and survived. It
    # is not folded into `applied` to lift the score, and it is not dropped to
    # lift it either: the campaign is stated as incomplete, which is what it is.
    not_measured = sum(1 for r in results if r["outcome"] == NOT_MEASURED)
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
        "not_measured": not_measured,
        # The score is over APPLIED mutants only. A mutant that could not be
        # applied is not evidence of coverage, and folding it in would inflate
        # the figure in exactly the direction that hides a stale campaign.
        #
        # A FAILED CONTROL IS A THIRD NOTHING-WAS-MEASURED STATE, and it
        # published a score until this line changed. MEASURED 2026-12-08 on
        # DESKTOP-V52NF2O, forcing the engine's own `_slice_verdict` to answer
        # FAILED for the control and then driving each wrapper's real `main()`:
        #
        #     mutants "die"   ->  killed 27 survived  0   score 1.000
        #     mutants "live"  ->  killed  0 survived 27   score 0.000
        #
        # with rc 2 and the stderr sentence on the side in both cases. The
        # stdout that a human or a CI job reads first said a perfect campaign
        # and a maximally bad campaign, and neither number described anything:
        # the unmutated copy could not pass its own slice, so no outcome was
        # meaningful. A VOID 1.000 IS THE DANGEROUS DIRECTION -- it is the
        # exact shape this item's own record names three times, where a
        # campaign reported 20/20, 11/11 and 1.000 with its control failed.
        #
        # `None` is the answer the engine already gives for its other two
        # nothing-was-measured states (`slice_blind`, `target_absent`), and all
        # eleven wrappers render it as "n/a" rather than as a number, so the
        # three causes now read alike on the line that matters.
        "score": (killed / applied) if applied and clean_passed else None,
        "results": results,
    }


def campaign_exit(report: dict) -> int:
    """The exit code a campaign report earns, and the sentence explaining it.

    ONE place decides this, because it was decided thirteen times and twelve of
    them got it wrong.

    MEASURED 2026-12-07 on DESKTOP-V52NF2O, forcing `_slice_verdict` to answer
    NOT_MEASURED -- a collection error, so no assertion was ever evaluated --
    and driving each CLI's own `main([])`:

        tool                          rc   tally
        mutate_relations               0   mutants 9  applied 0  killed 0  survived 0
        mutate_wire_codec              0   mutants 11 applied 0  killed 0  survived 0
        mutate_transaction_proof       0   mutants 12 applied 0  killed 0  survived 0
        mutate_balance_transcript      0   mutants 12 applied 0  killed 0  survived 0
        mutate_balance_composition     0   mutants 12 applied 0  killed 0  survived 0
        mutate_range_policy            2   refused, "not measured 9"
        mutate_tx_envelope             2   refused, but for a stale anchor, not this

    A SECOND shape -- `return 0 if report["status"] == "ok" else 1` in
    `mutate_hmc`, `mutate_parameters` and `mutate_ring_commitment`, plus an
    unconditional `return 0` in `mutate_protocol1_sampling` -- answers this
    with rc 1, which in this engine already means "a mutant survived": a
    finding about the module, not a failure of the instrument.

    So `not_measured` was counted by every campaign and read by exactly one CLI.
    A campaign that examined nothing was indistinguishable, at the exit code and
    at the count line, from a campaign that killed nothing because nothing
    survived. That is this repository's standing defect class: a tool reporting
    0 total has measured nothing, and 0 is not data.

    rc 2 for every way a campaign fails to measure -- absent target, blind
    slice, failed control, stale anchor, a slice that never ran. rc 1 stays free
    for a real finding. rc 0 only when the campaign is complete.
    """
    status = report.get("status")
    if status == "target_absent":
        print("  target %r does not exist, so no mutant was applied and "
              "nothing was measured: check the --target path"
              % report.get("target"), file=sys.stderr)
        return 2
    if status == "slice_blind":
        print("  no file in this target's slice mentions %r, so no test can "
              "object to a mutation and every outcome would be a fabricated "
              "survivor" % report.get("target"), file=sys.stderr)
        return 2
    if not report.get("control_passed"):
        print("  the unmutated copy failed its own slice: the instrument is "
              "broken, so no mutant outcome is meaningful", file=sys.stderr)
        return 2
    if report.get("not_measured"):
        print("  %d mutant slice(s) NOT MEASURED (collection error, import "
              "raise or timeout): no assertion ever ran, so that outcome is "
              "not a kill. The campaign is incomplete, not clean."
              % report["not_measured"], file=sys.stderr)
        return 2
    if report.get("not_applicable"):
        print("  a mutant could not be applied (stale anchor): the campaign is "
              "incomplete, not clean", file=sys.stderr)
        return 2
    return 0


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
              f"n/a {report['not_applicable']}  "
              f"not measured {report['not_measured']}")
        score = report["score"]
        print("  score %s (killed / applied)" %
              ("n/a" if score is None else f"{score:.3f}"))

    if report["status"] == "slice_blind":
        # Named apart from an absent target and from a failed control: all three
        # mean "nothing was measured", but the remedies are three different
        # jobs (fix the path you typed / write a test that reads this module /
        # fix a checkout that cannot run its own tests). rc 2, never rc 1 --
        # rc 1 in this engine means a mutant survived, which is a finding.
        print(f"  no file in this target's slice ({len(report['slice'])}) "
              f"mentions {report['target']!r}, so no test can object to a "
              f"mutation and every outcome would be a fabricated survivor: "
              f"add a test that reads this module, or pass --slice explicitly",
              file=sys.stderr)
        if report.get("slice_blind_files"):
            print("  blind files: " + ", ".join(report["slice_blind_files"]),
                  file=sys.stderr)
        return 2
    if report["status"] == "target_absent":
        # Named apart from a failed control because the remedies are opposite:
        # fix the path you typed, versus fix a checkout that cannot run its own
        # tests. Both exit 2 -- neither is a finding about a module.
        print(f"  target {report['target']!r} does not exist, so no mutant was "
              f"applied and nothing was measured: check the --target path",
              file=sys.stderr)
        return 2
    if not report["control_passed"]:
        print("  the unmutated copy failed its own slice: the instrument is broken, "
              "so no mutant outcome is meaningful", file=sys.stderr)
        return 2
    if report["not_measured"]:
        print("  %d mutant slice(s) NOT MEASURED (collection error, import raise or "
              "timeout): no assertion ever ran, so that outcome is not a kill. "
              "The campaign is incomplete, not clean." % report["not_measured"],
              file=sys.stderr)
        return 2
    if report["not_applicable"]:
        print("  a mutant could not be applied (stale anchor): the campaign is "
              "incomplete, not clean", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
