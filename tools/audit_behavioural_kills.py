"""Re-check campaign kills against BEHAVIOUR, not source text.

A campaign rewrites the module on disk, so a test that reads that file as text
can fail on the edit itself and score a kill nobody earned. This runs the same
mutants with the file left pristine: the mutated source is served only when
Python imports the module. A mutant that survives here is caught by no test that
runs the code.

RUN:
    python tools/audit_behavioural_kills.py wire_codec
    python tools/audit_behavioural_kills.py wire_codec --mutant NAME --workers 2

LIMIT: a test that builds its own copy of the module by reading the file sees the
pristine text, so a survivor here is a question to look into, not a verdict.
"""
from __future__ import annotations

import argparse
import importlib
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.mutate_range_policy import _apply  # noqa: E402

HOOK = '''
import os
from importlib.machinery import SourceFileLoader as L
_n = lambda p: os.path.normcase(os.path.realpath(p))
_t, _s, _o = _n(os.environ["MUT_TARGET"]), os.environ["MUT_SOURCE"], L.get_code
def get_code(self, fullname):
    if _n(self.path) != _t:
        return _o(self, fullname)
    with open(_s, encoding="utf-8") as f:
        source = f.read()
    open(_s + ".used", "w").close()
    return compile(source, self.path, "exec", dont_inherit=True)
L.get_code = get_code
'''


def run(target: str, source: str, files) -> tuple[str, str]:
    """(outcome, last summary line) for `source` served in place of `target`."""
    with tempfile.TemporaryDirectory(prefix="pqct-audit-") as scratch:
        served = Path(scratch) / "mutated.txt"
        served.write_text(source, encoding="utf-8", newline="\n")
        (Path(scratch) / "sitecustomize.py").write_text(HOOK, encoding="utf-8")
        env = {**os.environ, "PYTHONPATH": scratch,
               "MUT_TARGET": str(ROOT / target), "MUT_SOURCE": str(served)}
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
             *files], cwd=ROOT, env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace")
        lines = (done.stdout + done.stderr).splitlines()
        note = next((x for x in reversed(lines)
                     if re.search(r"\d+ (passed|failed|error)", x)), "no summary")
        if not Path(str(served) + ".used").exists():
            return "NOT MEASURED", "the module was never imported"
        if done.returncode == 0:
            return "SURVIVED", note
        return ("KILLED" if done.returncode == 1 else "NOT MEASURED"), note


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", help="module name, e.g. wire_codec")
    parser.add_argument("--mutant", action="append")
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args(argv)
    module = importlib.import_module("tools.mutate_" + args.campaign)
    source = (ROOT / module.TARGET).read_text(encoding="utf-8")
    files = module.discover_slice()
    rows = [m for m in module.MUTANTS if not args.mutant or m[0] in args.mutant]
    if not rows:
        parser.error("no such mutant in this campaign")
    outcome, note = run(module.TARGET, source, files)
    print("control (unmutated source through the hook):", outcome, note, flush=True)
    if outcome != "SURVIVED":
        return 2

    def one(row):
        mutated = _apply(source, row[1], row[2])
        result = (("NOT APPLICABLE", "stale anchor") if mutated is None
                  else run(module.TARGET, mutated, files))
        print("  %-14s %-44s %s" % (result[0], row[0], result[1]), flush=True)
        return result[0]

    with ThreadPoolExecutor(args.workers) as pool:
        outcomes = list(pool.map(one, rows))
    print("mutants %d  killed %d  survived %d" % (
        len(outcomes), outcomes.count("KILLED"), outcomes.count("SURVIVED")))
    if any(o not in ("KILLED", "SURVIVED") for o in outcomes):
        return 2
    return 1 if "SURVIVED" in outcomes else 0


if __name__ == "__main__":
    raise SystemExit(main())
