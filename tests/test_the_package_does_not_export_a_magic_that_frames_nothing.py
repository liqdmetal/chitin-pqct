"""The package exported a MAGIC that frames nothing, and it was not the wire's.

MEASURED 2026-12-22 at ed3c6955 / d4f24bf on DESKTOP-V52NF2O. Two constants in
this tree are named like the transaction frame and only one of them is one:

    pqct/wire_codec.py:37        MAGIC = b"CHITIN-TX-EXPERIMENTAL-V1"         (25 B)
    pqct/public_transaction.py:22 MAGIC = b"CHITIN-PUBLIC-TX-EXPERIMENTAL-V2" (32 B)

`encode_transaction` frames with the SECOND, and the two share only a 7-character
prefix. The first was re-exported at the package root, so `pqct.MAGIC` named the
constant that is NOT on the wire, and driving the real decoder with a payload
framed by it gave:

    decode_transaction(pqct.MAGIC + ...)  ->  CodecError: unsupported transaction format

That refusal is correct and blames the wrong thing: the caller used the name the
package published and was told their format was unsupported, when what happened
is that they used a reserved tag instead of the frame.

THE DOCSTRING MADE THE SAME CLAIM. Rule 4 read "the magic string carries a
version and the word EXPERIMENTAL, so these bytes can never be confused with a
production format", and MEASURED by AST at ed3c6955 NO FUNCTION in
`wire_codec.py` binds `MAGIC` at all -- zero `Name` nodes inside every
`FunctionDef` -- so no byte any encoder there returns starts with it. Rule 4
described a guarantee over bytes that never carry the tag. The module's own test
already recorded half of this (`tests/test_wire_vectors.py` asserts
`encode_params()` does NOT start with `MAGIC`), which is why the defect was a
prose-and-export problem rather than a codec one.

This is the same class this roadmap records repeatedly: a name that reads like a
guarantee and provides none. The nonce item on the same page is the other
instance -- a field bound into the proof that is called replay protection.

WHAT CHANGED, and why each part is the smallest honest repair
-------------------------------------------------------------
- `wire_codec.py` rule 4 now states that `MAGIC` is a RESERVED TAG this module
  does not write, and names the constant that is on the wire. The constant
  itself STAYS: `tests/test_wire_vectors.py` pins its literal value as a
  documented tag, and deleting it would break a vector rather than fix a claim.
- `tx_envelope.py` imported `MAGIC` and never read it (zero `Name` nodes). The
  dead import is gone.
- `pqct/__init__.py` no longer re-exports it. MEASURED at d4f24bf: zero imports
  of the package-root name anywhere under `pqct/`, `tests/`, `tools/` or
  `scripts/`, and it was never in `__all__` (8 entries, `MAGIC` not among them),
  so no documented API is removed.

WHAT THIS PIN DOES NOT CLAIM. It does not make the two magics equal or merge
them -- they are different frames for different layers, and a future port may
legitimately want both. It pins only that the package stops publishing the
non-wire one under a bare name, and that the tag stays findable from the format
module it belongs to.
"""
import ast
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]

# The literal blob this lane measured the export defect at. Pinned as a full
# blob sha, never `HEAD~1`: a revision expression re-resolves as commits land.
PINNED_PRE_FIX_INIT_BLOB = "d4f24bf248995579e58d94608d4a553dea7d1a5d"


def _read_raw(path):
    """Read without newline translation.

    `Path.read_text()` does NOT accept `newline=` in Python 3.12 -- it raises
    TypeError -- so this uses the open(...).read() form my notes prescribe. A
    pin that died of a TypeError would have measured nothing.
    """
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def _names_bound_in_functions(path):
    """Every line where a Name node `MAGIC` is bound inside a function body."""
    tree = ast.parse(_read_raw(path))
    hits = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        hits += [n.lineno for n in ast.walk(fn)
                 if isinstance(n, ast.Name) and n.id == "MAGIC"]
    return hits


def _probe(code):
    """Run a snippet in a FRESH interpreter and return its stdout.

    This file used to import `pqct` in-process and then delete `pqct.*` from
    `sys.modules`. That is a side effect on a shared global: a later test that
    lazily imported a name (e.g. `pqct.zeta_grinding.GrindingError`) got a
    freshly exec'd module whose class OBJECT differed from the one the module
    already holding it had captured, so `pytest.raises` missed it. Measured
    2026-12-22: the suite went from 2037 passed to 2042 passed + 1 failed, and
    the failure was in a file that does not mention MAGIC at all. A pin must not
    edit the interpreter other tests run in; a subprocess has its own.
    """
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT),
                          capture_output=True, text=True)
    assert proc.returncode == 0, (
        "probe failed rc=%d\nstdout:\n%s\nstderr:\n%s"
        % (proc.returncode, proc.stdout, proc.stderr))
    return proc.stdout.strip()


def test_the_package_does_not_export_the_non_wire_magic():
    """GUARD: `pqct.MAGIC` must not name the constant that frames nothing."""
    out = _probe("import pqct; print(hasattr(pqct, 'MAGIC'))")
    assert out == "False", (
        "pqct.MAGIC is exported again; it is wire_codec.MAGIC, a reserved tag "
        "no encoder emits, while the wire frame is "
        "public_transaction.MAGIC")


def test_the_two_magics_are_different_constants():
    """GUARD: the premise. If they ever become equal this pin stops meaning it."""
    out = _probe(
        "import pqct.wire_codec as wc, pqct.public_transaction as pt;"
        " print(wc.MAGIC); print(pt.MAGIC); print(wc.MAGIC == pt.MAGIC)")
    tag, wire, same = out.splitlines()
    assert same == "False", (
        "the two magics are now equal, so the export defect cannot be "
        "reproduced and this pin measures nothing")
    assert tag == "b'CHITIN-TX-EXPERIMENTAL-V1'", tag
    assert wire == "b'CHITIN-PUBLIC-TX-EXPERIMENTAL-V2'", wire


def test_the_reserved_tag_is_emitted_by_no_encoder_in_its_own_module():
    """GUARD: the docstring half -- rule 4 must not claim a frame nothing writes.

    Measured, not asserted from prose: the tag has zero read-sites inside every
    function of `wire_codec.py`. That is what makes "reserved tag" the true
    description and "these bytes carry a version" the false one.
    """
    hits = _names_bound_in_functions(ROOT / "pqct" / "wire_codec.py")
    assert hits == [], (
        "wire_codec.py now READS MAGIC inside a function at line(s) %r, so the "
        "module may have become a framer; rule 4's text must be re-measured "
        "rather than assumed" % (hits,))


def test_no_module_imports_the_tag_from_the_package_root():
    """GUARD: nothing may reach the reserved tag by the bare package name."""
    offenders = []
    for pkg in ("pqct", "tests", "tools", "scripts"):
        d = ROOT / pkg
        if not d.is_dir():
            continue
        for path in sorted(d.glob("*.py")):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.ImportFrom):
                    continue
                if node.level == 0 and node.module == "pqct":
                    if any(a.name == "MAGIC" for a in node.names):
                        offenders.append("%s:%d" % (path, node.lineno))
    assert offenders == [], (
        "these sites still import MAGIC from the package root, which no longer "
        "exports it: %r" % (offenders,))


def test_the_envelope_module_does_not_import_a_constant_it_never_reads():
    """GUARD: the dead import, measured rather than trusted to stay dead."""
    path = ROOT / "pqct" / "tx_envelope.py"
    binds = _names_bound_in_functions(path)
    assert binds == [], (
        "tx_envelope.py now READS MAGIC at line(s) %r, so the import would be "
        "live and this arm must be re-read" % (binds,))
    src = _read_raw(path)
    assert "    MAGIC,\n" not in src, (
        "tx_envelope.py imports MAGIC again while reading it nowhere")


def test_control_the_pinned_blob_exported_the_non_wire_magic(tmp_path):
    """CONTROL BY VALUE: the pinned pre-fix blob must EXPORT the wrong constant.

    Absence of an export today is not evidence of the defect -- a package that
    failed to import would also lack it. This materialises the pinned blob,
    asserts it re-exported `MAGIC` from `wire_codec`, and asserts that constant
    is NOT the frame `public_transaction` encodes with. Both halves are the
    defect: published under a bare name, and not the wire's.
    """
    try:
        src = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "blob",
             PINNED_PRE_FIX_INIT_BLOB],
            capture_output=True, check=True).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError) as exc:
        pytest.fail("cannot materialise the pinned blob %s: %s"
                    % (PINNED_PRE_FIX_INIT_BLOB, exc))

    # The pin must genuinely predate the fix, or this control measures the fix.
    assert "from .wire_codec import CodecError, MAGIC" in src, (
        "the pinned blob no longer re-exports MAGIC, so this control measures "
        "nothing")
    assert "deliberately NOT re-exported" not in src, (
        "the pinned blob already carries the fix's note, so it is not pre-fix")

    sys.path.insert(0, str(ROOT))
    try:
        import pqct.public_transaction as pt
        on_wire = pt.MAGIC
    finally:
        pass

    tree = ast.parse(src)
    exported = None
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "wire_codec":
            for a in node.names:
                if a.name == "MAGIC":
                    exported = a.name
    assert exported == "MAGIC", (
        "the pinned blob does not re-export MAGIC from wire_codec, so the "
        "by-value half of this control is not measuring the defect")
    assert on_wire == b"CHITIN-PUBLIC-TX-EXPERIMENTAL-V2", (
        "the on-wire frame changed; re-measure before trusting this control")
    assert on_wire != b"CHITIN-TX-EXPERIMENTAL-V1", (
        "the exported name and the wire frame are the same value now, so the "
        "defect this control reproduces does not exist")
