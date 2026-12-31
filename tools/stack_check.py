"""Full-stack gate: run this after every change. One command, honest verdict.

    python tools/stack_check.py

Runs, in order, and reports a single PASS/FAIL:

  1. pytest            -- the whole unit/adversarial suite
  2. compileall        -- syntax across pqct/, tests/, tools/
  3. paper reproduction-- Gao's printed 2*gamma_bin and Eq.(2) RHS
  4. M-SIS criterion   -- Eq.(2) holds; delta agrees with lattice-estimator
  5. testnet           -- mine blocks, run attacks, require 0 successes
  6. claim audit       -- grep the tree for forbidden security claims

Step 6 exists because the most dangerous regression in this repo is not a
broken test, it is a sentence: any drift toward "secure", "128-bit", or
"production-ready" is a bigger problem than a failing assert.

The sandboxed Sage estimator is NOT run here (it needs WSL and ~1 min);
run tools/sage_sis_estimate.py under `wsl -u pqct` separately.
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PY = sys.executable


class Step:
    def __init__(self, name: str):
        self.name = name
        self.ok = False
        self.detail = ""
        self.seconds = 0.0


def run(cmd: list[str], timeout: int = 900) -> tuple[int, str]:
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, f"TIMEOUT after {time.perf_counter()-started:.0f}s"


def step_pytest(step: Step) -> None:
    code, out = run([PY, "-m", "pytest", "-q"])
    match = re.search(r"(\d+) passed", out)
    count = match.group(1) if match else "?"
    failed = re.search(r"(\d+) failed", out)
    step.ok = code == 0 and not failed
    step.detail = f"{count} passed" + (f", {failed.group(1)} FAILED" if failed else "")
    # Name what failed: a bare count left an intermittent failure unidentified.
    names = re.findall(r"^(?:FAILED|ERROR) (\S+)", out, flags=re.M)
    if names:
        step.detail += "; " + ", ".join(names[:5])
    elif not step.ok:
        step.detail += f"; exit code {code}; " + " | ".join(out.strip().splitlines()[-3:])[:300]


def step_compile(step: Step) -> None:
    code, out = run([PY, "-m", "compileall", "-q", "pqct", "tests", "tools"])
    step.ok = code == 0
    step.detail = "clean" if code == 0 else out.strip().splitlines()[-1][:120]


def step_paper_reproduction(step: Step) -> None:
    """Gao's published numbers must still reproduce to the printed digits."""
    from pqct.paper_bounds import eq2_rhs, gamma_bin_reduced

    gb = gamma_bin_reduced(8, 64, 56, 64, 2, Decimal(15), Decimal(15), 1, 60)
    two_gb = float(2 * gb)
    rhs = float(eq2_rhs(29, 64, 2 ** 49 - 2 ** 18 + 2 ** 9 + 1, Decimal("1.0045")))
    ok_gb = abs(two_gb - 2.86e14) / 2.86e14 < 0.01
    ok_rhs = abs(rhs - 4.10e14) / 4.10e14 < 0.02
    step.ok = ok_gb and ok_rhs
    step.detail = (
        f"2*gamma_bin={two_gb:.3e} (paper 2.86e14) {'OK' if ok_gb else 'DRIFT'}; "
        f"Eq2 RHS={rhs:.3e} (paper 4.10e14) {'OK' if ok_rhs else 'DRIFT'}"
    )


def step_msis_criterion(step: Step) -> None:
    """Eq.(2) must hold, and our delta must match lattice-estimator's."""
    from pqct.msis_hardness import analyze_msis
    from pqct.paper_bounds import gamma_bin_reduced

    gb = gamma_bin_reduced(8, 64, 56, 64, 2, Decimal(15), Decimal(15), 1, 60)
    report = analyze_msis(
        n_module=29, d=64, q=2 ** 49 - 2 ** 18 + 2 ** 9 + 1, beta=float(2 * gb)
    )
    estimator_delta = 1.0042178225657392  # measured by the real tool
    agrees = abs(report.required_delta - estimator_delta) < 3e-4
    step.ok = report.eq2_holds_at_paper_delta and agrees and report.beta_lt_q
    step.detail = (
        f"Eq2 holds={report.eq2_holds_at_paper_delta}; "
        f"delta={report.required_delta:.7f} vs estimator {estimator_delta:.7f} "
        f"({'agree' if agrees else 'DIVERGE'}); "
        f"BKZ k={report.required_blocksize:.0f}; "
        f"bits={report.min_cost_bits:.0f}-{max(v for v in report.costs_bits.values() if v):.0f}"
    )


def step_testnet(step: Step) -> None:
    code, out = run([PY, "tools/run_testnet.py"])
    succeeded = re.search(r"attacks that succeeded:\s*(\d+)", out)
    blocks = re.search(r"blocks\s*:\s*(\d+)", out)
    bad = int(succeeded.group(1)) if succeeded else -1
    step.ok = code == 0 and bad == 0
    step.detail = (
        f"blocks={blocks.group(1) if blocks else '?'}, "
        f"attacks_succeeded={bad if bad >= 0 else 'UNKNOWN'}"
    )


FORBIDDEN = (
    # (regex, why it is forbidden)
    (r"\bis\s+(?:cryptographically\s+)?secure\b", "unqualified security claim"),
    (r"\bproduction[- ]ready\b", "production-readiness claim"),
    (r"\bquantum[- ]proof\b", "absolute quantum claim (use post-quantum resistant)"),
    (r"\b128[- ]bit\s+secure\b", "uncertified bit-security claim"),
    (r"\bproven\s+secure\b", "no soundness/SHVZK/FS proof exists"),
)

# A forbidden phrase is FINE when it appears inside a NEGATING CLAUSE, and only
# then. The rule that used to live here had two defects, both measured
# 2026-12-05 by driving `audit_text` on one sentence at a time:
#
#   1. the cue list mixed NEGATIONS with TOPICS. "claim", "claims", "audit",
#      "grep", "regex", "pattern" and "would be" name the subject of a sentence
#      or hedge it; not one of them negates anything. So any overclaim that
#      merely MENTIONED claims or auditing was forgiven by its own subject --
#      measured: nine such sentences, every one of them missed, and a tree
#      carrying all nine reported "no forbidden claims".
#   2. a cue ANYWHERE before the match governed it, across clause boundaries: a
#      "not" about the constructor forgave a claim about the scheme in the next
#      clause of the same sentence.
#
# The rule is now: a negation cue governs a claim only when it PRECEDES the
# claim and no clause break sits between them. "no doubt X" ASSERTS X, so the
# "no " inside it is not a negation.
NEGATION_CUES = (
    "not", "never", "no ", "cannot", "can't", "nothing", "neither", "nor",
    "without", "lacks", "lacking", "absent", "unproven", "un-audited",
    "unaudited", "forbidden", "refuse", "reject", "must not", "may not",
)

#: A negation does not reach past a clause boundary.
_CLAUSE_BREAK = re.compile(r"[.;:!?]")

#: "no doubt X" asserts X.
_ASSERTIVE_NO = re.compile(r"no\s+doubt")


def _is_negated(line: str, match: re.Match) -> bool:
    """True when a negating cue governs this match.

    The cue must PRECEDE the claim (a negation governs what follows it, e.g.
    "do not show that X is <the forbidden word>") and must share its clause: a
    negation in an earlier clause says nothing about this claim.

    Topics are not negations. `claim`, `audit`, `grep`, `regex` and `pattern`
    used to sit in this list, which let any overclaim that mentioned auditing
    through, and `would be` did the same for a hedged one.
    """
    head = line[: match.start()].lower()
    for cue in NEGATION_CUES:
        at = head.rfind(cue)
        while at >= 0:
            end = at + len(cue)
            assertive = cue == "no " and _ASSERTIVE_NO.match(head, at) is not None
            if not assertive and not _CLAUSE_BREAK.search(head[end:]):
                return True
            at = head.rfind(cue, 0, at) if at > 0 else -1
    return False


def step_security_frameworks(step: Step) -> None:
    """Fiat-Shamir and bit-security frameworks must stay HONEST.

    This step does not check a security level -- there isn't one. It checks
    that the frameworks still REFUSE to claim one while obligations are
    open. A regression here would mean the repo started overstating itself,
    which is the failure mode that matters most.
    """
    from pqct.fiat_shamir_framework import paper_framework
    from pqct.security_budget import paper_budget

    framework = paper_framework()
    budget = paper_budget()

    fs_open = len(framework.open_obligations)
    # HONESTY GATE, revised. The old check required fs_open > 0 -- i.e. it
    # asserted the framework could never finish. That was wrong: obligations
    # CAN be discharged (eight of the nine are; 1/9 open is the Protocol 5 and
    # composition entry), and the honest gate is that the framework's status
    # still reflects the residual truthfully. A negative residual must read as
    # no claim; a positive one may not be called a security level without
    # external review.
    status = framework.overall_status
    if fs_open > 0:
        ok_fs = "OPEN" in status
    else:
        ok_fs = ("no Fiat-Shamir security claim" in status
                 or "external review" in status)
    ok_budget = (not budget.claimable) and "NO CLAIM" in budget.verdict
    # The M-SIS range must still match the hardness module.
    ok_msis = 85.0 <= budget.minimum_low <= 120.0
    # M-LWE must now be ANALYSED (it was the last uncertified component).
    ok_mlwe = not budget.uncertified_components

    step.ok = ok_fs and ok_budget and ok_msis and ok_mlwe
    step.detail = (
        f"FS: {fs_open}/{len(framework.open_obligations) + len(framework.discharged_obligations)}"
        f" open, soundness {framework.soundness_bits:.0f}b - forking "
        f"{framework.forking_loss:.0f}b - qrom {framework.qrom_loss:.0f}b "
        f"= {framework.residual_bits_optimistic:.0f}b; "
        f"budget capped by {budget.binding_component.name} "
        f"({budget.minimum_low:.0f}-{budget.minimum_high:.0f}b), "
        f"uncertified={len(budget.uncertified_components)}, "
        f"claimable={budget.claimable}"
    )


def audit_text(text: str) -> list[tuple[int, str]]:
    """Return [(line_no, why)] for forbidden claims in `text`.

    Shared by the stack-check step and its tests so the two can never drift
    apart. Uses a two-line window because negations wrap across line breaks.
    """
    hits = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        for pattern, why in FORBIDDEN:
            match = re.search(pattern, line, re.IGNORECASE)
            if not match or _is_negated(line, match):
                continue
            if index > 0:
                joined = lines[index - 1].rstrip() + " " + line
                joined_match = re.search(pattern, joined, re.IGNORECASE)
                if joined_match and _is_negated(joined, joined_match):
                    continue
            hits.append((index + 1, why))
    return hits


# The claim audit reads ITSELF. This is the one file that MUST be able to
# discuss the forbidden vocabulary, because its own docstring explains why the
# step exists. That used to be handled by dropping the whole file from the
# audit set, which meant any claim planted here was invisible -- measured
# 2026-12-03: appending "THIS TREE IS PRODUCTION-READY AND 128-BIT SECURE" to
# this docstring left step.ok True and the detail "no forbidden claims".
#
# So the exemption is now per LINE and must be EXACT: a hit survives only when
# the whole stripped line equals one of these strings. Any other hit in this
# file is a real hit, and an entry here that matches nothing is itself a
# failure -- an allowance that no longer names a live line is a blanket pass
# waiting to happen.
SELF_AUDIT_FILE = "stack_check.py"
SELF_AUDIT_ALLOWANCE = (
    '"production-ready" is a bigger problem than a failing assert.',
    '# 2026-12-03: appending "THIS TREE IS PRODUCTION-READY AND 128-BIT SECURE" to',
    'quoted fixture strings ("This scheme is secure against all known',
)

#: A line of SELF_AUDIT_ALLOWANCE has to QUOTE the claim it exempts, so the
#: table needs an entry for each of its own lines -- a regress that only
#: grows. The block is therefore exempt as a BLOCK, and only for lines that
#: are well-formed ENTRIES: a claim planted in it as prose is still a hit.
_ALLOWANCE_ENTRY = re.compile(r'^\s*[\'"].*[\'"],\s*$')


def _allowance_span(lines: list):
    """1-based (open, close) line numbers of the SELF_AUDIT_ALLOWANCE block."""
    for index, line in enumerate(lines):
        if line.strip().startswith("SELF_AUDIT_ALLOWANCE = ("):
            for end in range(index + 1, len(lines)):
                if lines[end].strip() == ")":
                    return index + 1, end + 1
            return None
    return None


#: Every glob the claim audit must read something under. A pattern that
#: yields NO file is a whole scope that went unread, and it is invisible in
#: a file count alone: measured 2026-12-08, dropping docs/*.md from the set
#: still rendered "no forbidden claims in 106 file(s) read" and PASSED.
AUDIT_SCOPES = ("pqct/*.py", "tools/*.py", "docs/*.md")

#: Named files the audit must read that no glob above reaches. A missing
#: one is named UNREADABLE by audit_tree, not filtered away.
AUDIT_FILES = ("README.md",)


def audit_paths() -> list:
    """Every file the claim audit reads.

    `stack_check.py` is INCLUDED and exempted line-by-line via
    SELF_AUDIT_ALLOWANCE. tests/ is deliberately out of scope: it holds
    quoted fixture strings ("This scheme is secure against all known
    attacks.") whose whole purpose is to be caught by `audit_text` directly,
    so scanning it would report the harness as a violation. That exclusion is
    stated here rather than implied by a glob.

    EVERY candidate is RETURNED, whether or not it resolves. This used to end
    with `if p.exists()`, which turned "a file in the audit set is not there"
    into "a file outside the audit set" -- the one thing a caller cannot tell
    apart from good news. A missing path now reaches `audit_tree`, which names
    it UNREADABLE; the filter was the whole difference between a silent drop
    and a stated one (measured 2026-12-08 at blob 7fce8f07).
    """
    paths = []
    for pattern in AUDIT_SCOPES:
        paths.extend(sorted(ROOT.glob(pattern)))
    paths.extend(ROOT / name for name in AUDIT_FILES)
    return paths


def audit_tree() -> tuple[list[str], int, list[str]]:
    """The claim audit over the whole tree. Returns (problems, files_read, allowed).

    ONE implementation, called by `step_claim_audit` and by
    `tests/test_claim_audit.py`. That test used to re-implement this loop, and
    when the scope rule changed here the copy kept the old rule -- a test and a
    gate that disagree about what "clean" means is the same defect class as a
    surface that reports a number it never measured.

    SEEN vs CLEAN. An unreadable file is a named problem, never a skip, and the
    returned `files_read` is what lets a caller say how much it looked at. The
    count alone is not coverage: a zero is named as a problem, and so is any
    scope in AUDIT_SCOPES that matched no file, because reading 106 files says
    nothing about the scope that silently left the set.

    `allowed` holds the self-audit allowance entries that were actually USED;
    the caller compares it to SELF_AUDIT_ALLOWANCE so an entry that no longer
    names a live line is a failure rather than a blanket pass.
    """
    problems: list[str] = []
    allowed: list[str] = []
    files_read = 0
    # A verdict over an empty set is not a clean tree, it is an unread one.
    # A scope that matched nothing is that same defect one level down, and a
    # file count cannot see it -- reading 106 files answers nothing about the
    # scope that silently left the set. Both are named HERE, so the gate and
    # the tests cannot disagree about what clean means. Measured 2026-12-08
    # at blob 7fce8f07: with audit_paths() returning [], the gate set ok=True
    # and rendered "no forbidden claims in 0 file(s) read".
    for pattern in AUDIT_SCOPES:
        if not any(True for _ in ROOT.glob(pattern)):
            problems.append(
                "SCOPE " + pattern + " matched no file: everything under it "
                "went unread, so no claim there was examined"
            )
    for path in audit_paths():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as error:
            # Not "clean": nothing was seen in this file.
            problems.append(
                f"UNREADABLE {path.relative_to(ROOT)}: {type(error).__name__}")
            continue
        files_read += 1
        lines = text.splitlines()
        span = (_allowance_span(lines)
                if path.name == SELF_AUDIT_FILE else None)
        for line_no, why in audit_text(text):
            line = lines[line_no - 1].strip()
            if (span and span[0] < line_no < span[1]
                    and _ALLOWANCE_ENTRY.match(lines[line_no - 1])):
                allowed.append(line)
                continue
            if path.name == SELF_AUDIT_FILE and line in SELF_AUDIT_ALLOWANCE:
                allowed.append(line)
                continue
            problems.append(f"{path.relative_to(ROOT)}:{line_no}: {why}")
    if files_read == 0:
        # INSERTED, not appended: `step_claim_audit` renders only the first
        # three problems, and this is the one that changes what the whole
        # verdict means, so it must not be crowded out by the scope lines.
        problems.insert(0, (
            "NOTHING READ: the claim audit opened no file at all, so "
            '"no forbidden claims" would be a verdict over an empty set'
        ))
    for stale in sorted(set(SELF_AUDIT_ALLOWANCE) - set(allowed)):
        problems.append(
            f"stale self-audit allowance, no line carries it: {stale!r}")
    return problems, files_read, allowed


def step_claim_audit(step: Step) -> None:
    """Fail on drift toward claims the crypto does not support.

    The work is in `audit_tree()`; this only renders its verdict.

    Two ways this step used to report "no forbidden claims" for a tree it had
    not read (both measured 2026-12-03):

    1. `stack_check.py` was dropped from `audit_paths()` wholesale, so every
       claim in it was invisible. A planted claim left `step.ok` True with the
       detail "no forbidden claims".
    2. a file that could not be READ was skipped by `except OSError: continue`,
       so a tree of unreadable files also passed.

    `detail` now always carries the number of files read, so "clean" states its
    own coverage.
    """
    problems, files_read, allowed = audit_tree()
    step.ok = not problems
    if problems:
        step.detail = (
            f"{len(problems)} problem(s) over {files_read} file(s) read: "
            + "; ".join(problems[:3])
        )
    else:
        step.detail = (
            f"no forbidden claims in {files_read} file(s) read; "
            f"{len(allowed)} line(s) allowed by name in this file"
        )


def main() -> int:
    print("=" * 74)
    print("CHITIN FULL-STACK CHECK")
    print("=" * 74)

    steps = [
        (Step("unit + adversarial tests"), step_pytest),
        (Step("compileall"), step_compile),
        (Step("paper number reproduction"), step_paper_reproduction),
        (Step("M-SIS Eq.(2) criterion"), step_msis_criterion),
        (Step("experimental testnet"), step_testnet),
        (Step("security frameworks stay honest"), step_security_frameworks),
        (Step("claim audit"), step_claim_audit),
    ]

    for step, fn in steps:
        started = time.perf_counter()
        try:
            fn(step)
        except Exception as error:  # noqa: BLE001 - a crash is a failure
            step.ok = False
            step.detail = f"{type(error).__name__}: {str(error)[:110]}"
        step.seconds = time.perf_counter() - started
        mark = "PASS" if step.ok else "FAIL"
        print(f"\n[{mark}] {step.name}  ({step.seconds:.1f}s)")
        print(f"       {step.detail}")

    failures = [s for s, _ in steps if not s.ok]
    print()
    print("=" * 74)
    if failures:
        print(f"STACK CHECK FAILED -- {len(failures)} step(s): "
              + ", ".join(s.name for s in failures))
        return 1
    print(f"STACK CHECK PASSED -- all {len(steps)} steps green")
    print("Standing caveat: plumbing is tested; the underlying proofs are")
    print("UNPROVEN research crypto. No bit-security level is certified.")
    print("=" * 74)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
