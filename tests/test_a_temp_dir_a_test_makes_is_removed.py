"""A temporary directory made by a test or a tool is removed by the code that made it.

Several pre-fix loaders wrote a pinned source into ``tempfile.mkdtemp()`` and
never removed the directory, on the belief that the OS cleans its temp dir. It
does not on the rigs this suite runs on: every full run left about twenty
directories behind, and one shared box had collected close to nine thousand.

The rule checked here is structural and deliberately narrow: every function in
``tests/`` or ``tools/`` that calls ``mkdtemp`` must also, in the same function,
remove it or hand it to something that will (``rmtree``, ``addCleanup``,
``addClassCleanup`` or ``atexit.register``). A removal on only one path of the
function still satisfies it, so the behavioural arm below runs one loader and
looks at the temp dir afterwards.
"""
from __future__ import annotations

import ast
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCANNED = ("tests", "tools")
REMOVERS = {"rmtree", "addCleanup", "addClassCleanup"}


def _called_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _is_atexit_register(node: ast.Call) -> bool:
    func = node.func
    return (isinstance(func, ast.Attribute) and func.attr == "register"
            and isinstance(func.value, ast.Name) and func.value.id == "atexit")


def leaking_functions(source: str) -> list[tuple[str, int]]:
    """(function name, line) for every function that makes a temp dir and never removes it."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
        makes = [c for c in calls if _called_name(c) == "mkdtemp"]
        if not makes:
            continue
        removes = any(_called_name(c) in REMOVERS or _is_atexit_register(c)
                      for c in calls)
        if not removes:
            found.append((node.name, makes[0].lineno))
    return found


def _scanned_files():
    for folder in SCANNED:
        yield from sorted((ROOT / folder).glob("*.py"))


def _makers():
    """Every scanned file that calls mkdtemp at all: the population the rule reads."""
    return [p for p in _scanned_files()
            if "mkdtemp(" in p.read_text(encoding="utf-8")]


# ------------------------------------------------------------------ guard ---

def test_no_function_in_tests_or_tools_leaves_a_temp_dir_behind():
    offenders = []
    for path in _scanned_files():
        for name, line in leaking_functions(path.read_text(encoding="utf-8")):
            offenders.append("%s:%d %s" % (path.relative_to(ROOT).as_posix(), line, name))
    assert offenders == [], (
        "these functions make a temp dir with mkdtemp and never remove it; wrap "
        "the use in try/finally with shutil.rmtree, or register a cleanup:\n  "
        + "\n  ".join(offenders))


# ---------------------------------------------------------------- controls ---

LEAKING = '''
import tempfile
def load():
    tmp = tempfile.mkdtemp(prefix="x-")
    return tmp
'''

REMOVED = '''
import shutil, tempfile
def load():
    tmp = tempfile.mkdtemp(prefix="x-")
    try:
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
'''

CLEANUP = '''
import shutil, tempfile
class T:
    def test_it(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
'''

AT_EXIT = '''
import atexit, shutil, tempfile
def load():
    tmp = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, tmp, ignore_errors=True)
'''


def test_control_the_pattern_that_leaked_is_caught():
    assert leaking_functions(LEAKING) == [("load", 4)]


def test_control_each_way_of_removing_the_dir_is_accepted():
    for source in (REMOVED, CLEANUP, AT_EXIT):
        assert leaking_functions(source) == [], source


def test_control_the_population_is_not_empty():
    """Without this the guard passes on a tree it could not read."""
    names = {p.name for p in _makers()}
    assert "test_amount_timing_measures_the_shipped_width.py" in names, sorted(names)
    assert "mutate_range_policy.py" in names, sorted(names)
    # This file names mkdtemp only inside string controls, never as a call.
    assert leaking_functions(Path(__file__).read_text(encoding="utf-8")) == []


# -------------------------------------------------------------- behaviour ---

def test_a_fixed_loader_leaves_its_temp_dir_empty(tmp_path, monkeypatch):
    """Run one loader against a private temp root and look at what is left."""
    from tests import test_amount_timing_measures_the_shipped_width as width

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    name = "temp_cleanup_probe_module"
    try:
        module = width._load_from_source("VALUE = 7\n", name)
    finally:
        sys.modules.pop(name, None)
    assert module.VALUE == 7
    assert list(tmp_path.iterdir()) == [], (
        "the loader left %r behind" % sorted(p.name for p in tmp_path.iterdir()))
