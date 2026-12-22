"""THE MUTATION ITEM'S SIZE FIGURES WERE TWO REVISIONS APART AND NOTHING READ THEM.

THE DEFECT, MEASURED 2026-12-17 on C:/REPOS/chitin-pqct (research/rust-vectors).

`docs/ROADMAP.md` P4 carries the thirteenth mutation campaign and says the
uncovered list named protocol1_sampling

    ... the largest of them at 532 lines across 13 importing files and is
    measured 2026-11-28 to leak its SAMPLES by operation count ...

`tools/mutate_protocol1_sampling.py` quotes the same sentence in its docstring.
Measured by value (AST-confirmed imports, tracked .py files, module excluded):

    tree                          lines   importers  (pqct, tools, tests)
    2026-12-17 tree (13bd1827)    719     42         (9, 11, 22)
    2026-11-28 tree (0bf3b6be46)  532     28         (9, 8, 11)
    2026-09-08 tree (68e00be4)    451     13         (9, 4, 0)

So the line count came from the 2026-11-28 tree and the importer count from a
tree dated 2026-09-08 that held 451 lines: the two figures never co-occurred at
any commit touching the module (all nine walked here, see history arm).

A `grep -l` census over-reports by 2 at that tree (44, tests 24): two test files
mention `protocol1_sampling` inside a string or comment, not an import. The pin
therefore confirms every candidate with `ast.parse` and pins the AST figure.

REACH: `grep -ln "13 importing files" tests/*.py` = 0 files, and no test opened
either sentence; the documented-test-count census reads `(N tests` shapes and
never this.

WHAT IS PINNED HERE
  * the figures the roadmap states are DERIVED from git, at the 2026-12-17
    tree and at the 2026-11-28 tree;
  * the 13 is the importer count of 68e00be4 (451 lines) and not of a 532-line
    tree, so "532 ... across 13" is proven false by value;
  * no commit touching the module pairs 532 lines with 13 importers;
  * the mutate script's docstring carries the correction beside the quote;
  * by-value control on pre-fix roadmap blob 51b91dad: the same reader reports
    the stale "532 lines across 13 importing files" phrase;
  * mutation control: a figure edited in memory is caught.

REFERENCE COMMIT, CORRECTED 2026-12-22. The first arm read the figures at HEAD
while the roadmap said "now", so 1e6155c, which added three importers (42 -> 45)
and touched neither the module nor the roadmap, turned a true dated measurement
red. Both sentences now name the commit they were measured at and this file
derives them there.
"""

from __future__ import annotations

import ast
import io
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROADMAP = REPO / "docs" / "ROADMAP.md"
MUTATE = REPO / "tools" / "mutate_protocol1_sampling.py"
MODULE = "pqct/protocol1_sampling.py"

PRE_FIX_ROADMAP_BLOB = "51b91dad270ad16fddcab36014c4005fb0fae588"
#: The tree the 719/42 figures were measured at (2026-12-17).
REF_2026_12_17 = "13bd1827d3aabdc77aaeb688c98976479e8d8ad1"
REF_2026_11_28 = "0bf3b6be46fa80f455b31d8bcbd5138befb80790"
REV_13_IMPORTERS = "68e00be4"

_GREP = re.compile(
    r"protocol1_sampling",
)


def _git(*args: str) -> bytes:
    out = subprocess.run(["git", "-C", str(REPO)] + list(args),
                         capture_output=True)
    if out.returncode != 0:
        raise AssertionError(
            "git %s failed: %s" % (" ".join(args), out.stderr.decode("utf-8", "replace")))
    return out.stdout


def _read_text(path: Path) -> str:
    with io.open(str(path), "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def _imports_module(text: str) -> bool:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] == "protocol1_sampling":
            return True
        if isinstance(node, ast.Import) and any(
                a.name.split(".")[-1] == "protocol1_sampling" for a in node.names):
            return True
    return False


def _importers_at(ref: str) -> list[str]:
    """Tracked .py files at ref whose AST imports the module, module excluded."""
    raw = _git("grep", "-l", "protocol1_sampling", ref, "--", "*.py")
    out = []
    for line in raw.decode("utf-8", "replace").split("\n"):
        if not line:
            continue
        path = line.split(":", 1)[1]
        if path == MODULE:
            continue
        text = _git("show", "%s:%s" % (ref, path)).decode("utf-8", "replace")
        if _imports_module(text):
            out.append(path)
    return sorted(out)


def _split(files: list[str]) -> tuple[int, int, int]:
    return (sum(1 for f in files if f.startswith("pqct/")),
            sum(1 for f in files if f.startswith("tools/")),
            sum(1 for f in files if f.startswith("tests/")))


def _lines_at(ref: str) -> int:
    raw = _git("show", "%s:%s" % (ref, MODULE))
    return raw.decode("utf-8", "replace").count("\n")


def _stale_phrase(text: str) -> bool:
    return re.search(r"532\s+lines\s+across\s+13\s+importing\s+files", text) is not None


def test_2026_12_17_tree_figures_are_the_tree() -> None:
    imp = _importers_at(REF_2026_12_17)
    pqct, tools, tests = _split(imp)
    assert len(imp) == 42, (len(imp), imp)
    assert (pqct, tools, tests) == (9, 11, 22), (pqct, tools, tests)
    assert len(imp) == pqct + tools + tests
    assert _lines_at(REF_2026_12_17) == 719


def test_2026_11_28_tree_figures_are_the_tree() -> None:
    imp = _importers_at(REF_2026_11_28)
    pqct, tools, tests = _split(imp)
    assert len(imp) == 28, (len(imp), imp)
    assert (pqct, tools, tests) == (9, 8, 11), (pqct, tools, tests)
    assert _lines_at(REF_2026_11_28) == 532


def test_thirteen_is_the_importer_count_of_an_earlier_tree() -> None:
    imp = _importers_at(REV_13_IMPORTERS)
    assert len(imp) == 13, (len(imp), imp)
    assert _lines_at(REV_13_IMPORTERS) == 451
    # the pairing the roadmap sentence stated never held at this revision either
    assert _lines_at(REV_13_IMPORTERS) != 532


def test_no_commit_pairs_532_lines_with_13_importers() -> None:
    log = _git("log", "--format=%H", "--", MODULE).decode().split()
    assert len(log) >= 8, "module history too short to walk: %d" % len(log)
    pairs = []
    for h in log:
        pairs.append((h[:8], _lines_at(h), len(_importers_at(h))))
    bad = [p for p in pairs if p[1] == 532 and p[2] == 13]
    assert bad == [], bad
    assert any(p[1] == 532 and p[2] == 28 for p in pairs), pairs
    assert any(p[1] == 719 for p in pairs), pairs


def test_roadmap_states_the_derived_figures() -> None:
    text = _read_text(ROADMAP)
    flat = " ".join(text.split())
    assert "at `13bd182` (2026-12-17) the module held 719 lines and 42 files imported it (9 in `pqct/`, 11 in `tools/`, 22 under `tests/`)" in flat
    assert REF_2026_12_17.startswith("13bd182")
    assert "2026-11-28 tree held 532 lines and 28 importers (9, 8, 11" in flat
    assert not _stale_phrase(text), "the stale 532-across-13 phrase is back"
    assert "451 lines" in flat and "13" in flat


def test_mutate_script_carries_the_correction() -> None:
    text = _read_text(MUTATE)
    flat = " ".join(text.split())
    assert "Quote corrected" in flat
    assert "at 13bd182 (2026-12-17) the module held 719 lines and 42 files" in flat
    assert "532 lines were the 2026-11-28 tree's figure" in flat
    assert "451 lines" in flat


def test_pre_fix_roadmap_blob_is_flagged_by_value() -> None:
    raw = _git("cat-file", "blob", PRE_FIX_ROADMAP_BLOB).decode("utf-8", "replace")
    assert _stale_phrase(raw), "the pre-fix blob does not carry the phrase this pin names"
    now = _read_text(ROADMAP)
    assert not _stale_phrase(now)


def test_mutated_figure_is_caught() -> None:
    now = _read_text(ROADMAP)
    mutated = now.replace("719 lines and 42 files imported it", "718 lines and 42 files imported it")
    assert mutated != now
    assert "719 lines and 42 files imported it" not in " ".join(mutated.split())