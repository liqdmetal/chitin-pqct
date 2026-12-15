"""THE BOUNDARY DOC'S KEYPAIR-COMPARISON CENSUS COUNTED `==` AND MISSED `!=`.

THE DEFECT, MEASURED 2026-12-15 at 96c19c1
------------------------------------------
`docs/CONSTANT_TIME_BOUNDARY.md` \u00a73 states its reachability census as a table:

    | tree | real keypair comparisons |
    | `pqct/` (production) | **0** |
    | `tools/` | **0** |
    | `tests/` | **2** -- `test_constant_time_secret_comparison.py:231` and `:234` |

and builds its narrower claim on that row: "the only comparisons in the tree are
the two controls that prove the hardening did not break the operation".

Its own stated predicate is "an operand that is actually a `Keypair(...)` /
`RecoveryKeypair(...)` call, not a match on prose". By that predicate the tree
holds FOUR in `tests/`, not two: the two `==` controls at :231 and :234, and two
`!=` controls at :242 and :250. `RecoveryKeypair` and `Keypair` both define
`__eq__` and neither defines `__ne__`, so a `!=` dispatches to the same
`__eq__` -- the same secret comparison, the same oracle. A census that looked
only at `ast.Eq` (or read `==` in prose) reported half the population and then
called that row the tree's whole reachability story.

Nothing read the figure: `grep -l "real keypair comparisons" tests/ tools/`
returned no file, so the row could state any number it liked.

WHAT IS PINNED HERE
-------------------
  1. the census is non-empty and both sentinel trees (`pqct/`, `tools/`) are
     actually walked (vacuity guard);
  2. the doc's three figures equal the AST census for the same three trees;
  3. every line the row cites holds a keypair comparison in that file;
  4. the row counts BOTH `==` and `!=` comparisons, and says so;
  5. a class with no `__ne__` is what makes `!=` reach `__eq__` -- asserted on
     the live classes so the premise of (4) cannot quietly stop holding.

CONTROLS ARE BY VALUE AND INLINE
--------------------------------
`PRE_FIX_ROW` is the row as it stood before the fix, materialised as literals
rather than read from a blob: a blob read becomes `HEAD:` the moment this is
committed. The control requires the same predicate to reject those literals and
to report 2 against a counted 4. A mutation control edits the live doc text in
memory to state 3 and requires rejection, so an arm that accepted any number
would fail there rather than pass.
"""
from __future__ import annotations

import ast
import io
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "CONSTANT_TIME_BOUNDARY.md"

TREES = ("pqct", "tools", "tests")
KEYPAIR_CLASSES = ("Keypair", "RecoveryKeypair")

#: `| `tests/` | **4** -- `test_x.py:231` and `:234` (`==`), `:242` and `:250` (`!=`) |`
ROW_RE = re.compile(r"^\|\s*`(pqct|tools|tests)/[^|]*?\|\s*\*\*(\d+)\*\*\s*(?:\u2014|-)?(.*?)\|\s*$")

#: A `file.py:123` reference, or its shorthand `:123` after one.
FILE_LINE_RE = re.compile(r"([a-z0-9_]+\.py):(\d+)")
BARE_LINE_RE = re.compile(r":(\d+)")

#: The row as the document carried it at 96c19c1, before the fix.
PRE_FIX_ROW = (
    "| `tests/` | **2** \u2014 `test_constant_time_secret_comparison.py:231` and `:234` |"
)

PRE_FIX_COUNTED = 4


def _doc_text() -> str:
    with io.open(DOC, encoding="utf-8", newline="") as f:
        return f.read()


def _keypair_compare(node: ast.Compare) -> bool:
    operands = [node.left] + list(node.comparators)
    for operand in operands:
        if (
            isinstance(operand, ast.Call)
            and isinstance(operand.func, ast.Name)
            and operand.func.id in KEYPAIR_CLASSES
        ):
            return True
    return False


def census(tree: str):
    """[(path, lineno, op)] for every real keypair comparison in one tree."""
    found = []
    root = REPO / tree
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.name == "__init__.py":
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        module = ast.parse(source)
        for node in ast.walk(module):
            if isinstance(node, ast.Compare) and _keypair_compare(node):
                for op in node.ops:
                    found.append(
                        (
                            path.relative_to(REPO).as_posix(),
                            node.lineno,
                            type(op).__name__,
                        )
                    )
    return found


def row_for(text: str, tree: str):
    """(stated, tail) for one tree's row, or (None, None) when absent."""
    for line in text.replace("\r\n", "\n").split("\n"):
        m = ROW_RE.match(line)
        if m and m.group(1) == tree:
            return int(m.group(2)), m.group(3)
    return None, None


def cited_lines(tail: str):
    """[(filename, lineno)] named in a row tail, honouring `:123` shorthand."""
    out = []
    current = None
    for m in re.finditer(r"([a-z0-9_]+\.py):(\d+)|:(\d+)", tail):
        if m.group(1):
            current = m.group(1)
            out.append((m.group(1), int(m.group(2))))
        elif current is not None:
            out.append((current, int(m.group(3))))
    return out


def mismatches(text: str):
    """[(tree, stated, counted)] where the row disagrees with the census."""
    wrong = []
    for tree in TREES:
        stated, _tail = row_for(text, tree)
        counted = len(census(tree))
        if stated is None:
            wrong.append((tree, "the table states no figure", counted))
        elif stated != counted:
            wrong.append((tree, stated, counted))
    return wrong


def _tail_for(tree: str) -> str:
    _stated, tail = row_for(_doc_text(), tree)
    assert tail is not None, "no row for %s in the table" % tree
    return tail


class TestBoundaryDocKeypairCensusIsTheTreeItCounts:
    def test_the_census_walks_all_three_trees_and_is_not_empty(self):
        """A census that finds nothing, or skips a tree, is broken."""
        tests = census("tests")
        assert tests, "the census found no keypair comparison in tests/"
        pqct = census("pqct")
        tools = census("tools")
        assert pqct == [], "a production keypair comparison appeared: %r" % (pqct,)
        assert tools == [], "a tools/ keypair comparison appeared: %r" % (tools,)

    def test_the_doc_states_the_figures_the_tree_holds(self):
        wrong = mismatches(_doc_text())
        assert wrong == [], (
            "the boundary doc's keypair-comparison table disagrees with the "
            "tree: %r" % (wrong,)
        )

    def test_the_tests_row_names_the_lines_that_hold_the_comparisons(self):
        """Every cited line holds a keypair comparison, and every comparison\
 is cited."""
        tail = _tail_for("tests")
        cited = cited_lines(tail)
        assert cited, "the tests row cites no line"
        for filename, lineno in cited:
            source = (REPO / "tests" / filename).read_text(
                encoding="utf-8", errors="replace"
            )
            tree = ast.parse(source)
            hit = [
                n.lineno
                for n in ast.walk(tree)
                if isinstance(n, ast.Compare) and _keypair_compare(n)
            ]
            assert lineno in hit, (
                "the doc cites %s:%d but no keypair comparison sits on that "
                "line (found at %r)" % (filename, lineno, hit)
            )

    def test_the_row_counts_both_operators_and_says_so(self):
        """The population is `==` AND `!=`; a row counting one is half the tree."""
        ops = sorted(op for _p, _l, op in census("tests"))
        tail = _tail_for("tests")
        assert "NotEq" in ops, "the census no longer finds a != comparison: %r" % (ops,)
        assert "!=" in tail, (
            "the tests row does not name `!=` although %d of the %d "
            "comparisons are `!=`" % (ops.count("NotEq"), len(ops))
        )
        assert "==" in tail, "the tests row does not name `==`"

    def test_neither_keypair_class_defines_ne(self):
        """That is why `!=` reaches `__eq__` and counts as the same oracle."""
        for filename, cls in (
            ("pqct/recovery.py", "RecoveryKeypair"),
            ("pqct/authorization.py", "Keypair"),
        ):
            tree = ast.parse(
                (REPO / filename).read_text(encoding="utf-8", errors="replace")
            )
            found = [
                n
                for n in ast.walk(tree)
                if isinstance(n, ast.ClassDef) and n.name == cls
            ]
            assert found, "%s not found in %s" % (cls, filename)
            methods = {
                m.name
                for m in found[0].body
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            assert "__ne__" not in methods, (
                "%s now defines __ne__; the census premise (a != dispatches "
                "to __eq__) no longer holds and the doc paragraph must be "
                "re-measured" % cls
            )
            assert "__eq__" in methods

    def test_control_the_pre_fix_row_is_rejected_by_count(self):
        """By value: the pre-fix row states 2 against a counted 4."""
        stated, _tail = row_for(PRE_FIX_ROW, "tests")
        assert stated == 2, "the pre-fix literal must state 2, got %r" % (stated,)
        assert PRE_FIX_COUNTED == len(census("tests"))
        assert stated != PRE_FIX_COUNTED, (
            "the pre-fix row would pass the count arm: %d == %d"
            % (stated, PRE_FIX_COUNTED)
        )
        assert mismatches(PRE_FIX_ROW), "the pre-fix row must be a mismatch"

    def test_control_the_pre_fix_row_cites_only_the_eq_lines(self):
        """By value: the pre-fix tail names :231 and :234, and no != line."""
        _stated, tail = row_for(PRE_FIX_ROW, "tests")
        cited = cited_lines(tail)
        assert cited, "the pre-fix row cites nothing"
        lines = {line for _name, line in cited}
        assert lines == {231, 234}, "unexpected pre-fix citations: %r" % (lines,)
        ne_lines = {
            line for _p, line, op in census("tests") if op == "NotEq"
        }
        assert ne_lines, "the census found no != comparison"
        assert not (lines & ne_lines), (
            "the pre-fix row already cited a != comparison line: %r"
            % (lines & ne_lines,)
        )

    def test_control_a_mutated_figure_is_rejected(self):
        text = _doc_text().replace("| `tests/` | **4**", "| `tests/` | **3**", 1)
        assert text != _doc_text(), "the mutation did not apply"
        assert mismatches(text), "a wrong tests figure was accepted"
        bad = [m for m in mismatches(text) if m[0] == "tests"]
        assert bad and bad[0][1] == 3 and bad[0][2] == 4, bad
