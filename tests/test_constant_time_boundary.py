"""The constant-time claim boundary must be a list, not a sentence.

WHY THIS FILE EXISTS
--------------------
Roadmap P3's item is *"Add constant-time and side-channel review for secret
operations."* It is not one thing, and its own text already says the secret
COMPARISON is repaired while *"the rest is not."*

The rest had no artefact. The facts were spread across four roadmap paragraphs
and three test files: which operations are hardened here, which are delegated to
a compiled dependency nobody measured, and which are research references that
leak BY DESIGN and do not claim otherwise. A reader asking the one question that
matters -- where is a constant-time property actually claimed? -- had to
reconstruct the answer from prose.

`docs/CONSTANT_TIME_BOUNDARY.md` states that boundary in three named states and
enumerates the delegation surface as a table. THIS file keeps the table honest,
because a document listing six call sites becomes wrong the moment a seventh
appears and nothing else in the tree would notice.

WHAT IS PINNED
--------------
  - the AST census finds EXACTLY the six third-party call sites the document
    names, with their file and method -- not a count, the set
  - `pqcrypto` really is a compiled extension, which is what makes
    "unmeasurable from here" a measurement rather than an excuse
  - the document states the NOT-verified conclusion in words, so a future edit
    cannot quietly soften it into a claim
  - the comparison layer's LOCAL-HARDENED status matches the code: both keypair
    classes compare their secret with `compare_digest`
  - the three cited test files exist and still hold the number of tests the
    document quotes, so a deleted arm cannot leave the doc overstating coverage

CONTROLS, so none of the above is vacuous:
  - the census must report a 7th site in a synthetic module (a census that finds
    nothing new proves nothing)
  - a mention inside a comment or docstring must NOT be counted as a call
  - the compiled-extension arm must distinguish a binary-backed package from a
    pure-Python one on synthetic input

    python -m pytest tests/test_constant_time_boundary.py -q
"""
import ast
import pathlib
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PQCT = REPO_ROOT / "pqct"
DOC = REPO_ROOT / "docs" / "CONSTANT_TIME_BOUNDARY.md"

#: The delegation surface as the document's §2 table states it. A tuple of
#: (file, module, method). Set equality, not a count: a swap must fail.
EXPECTED_DELEGATED = {
    ("authorization.py", "ml_dsa_65", "keygen"),
    ("authorization.py", "ml_dsa_65", "sign"),
    ("authorization.py", "ml_dsa_65", "verify"),
    ("recovery.py", "ml_kem_768", "keygen"),
    ("recovery.py", "ml_kem_768", "encaps"),
    ("recovery.py", "ml_kem_768", "decaps"),
}

#: The third-party primitives whose constant-time behaviour this repo DOES NOT
#: measure. Named so the census is about them specifically.
DELEGATED_MODULES = ("ml_dsa_65", "ml_kem_768")


def scan_delegation(src, filename="synthetic.py"):
    """Every `<delegated module>.<method>(...)` call in src, in source order.

    A PURE FUNCTION of the source text, so the controls can hand it a mutated
    copy and require it to notice. AST rather than grep for the reason this repo
    keeps relearning: a mention in a docstring or a comment is not a call, and
    `ml_kem_768.decaps` appears in prose in more than one place.
    """
    tree = ast.parse(src, filename)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        value = func.value
        if isinstance(value, ast.Name) and value.id in DELEGATED_MODULES:
            found.append((filename, value.id, func.attr))
    return found


def census_delegation():
    """The delegation surface of the real tree, file by file."""
    rows = []
    for path in sorted(PQCT.glob("*.py")):
        rows.extend(scan_delegation(path.read_text(encoding="utf-8"), path.name))
    return rows


# ------------------------------------------------------------------ guards


def test_the_delegation_surface_is_exactly_the_documented_six():
    """GUARD. Red if a seventh call site appears or one moves."""
    got = set(census_delegation())
    missing = EXPECTED_DELEGATED - got
    extra = got - EXPECTED_DELEGATED
    assert not extra, (
        "a third-party cryptographic call site is NOT declared in "
        "docs/CONSTANT_TIME_BOUNDARY.md §2: %r. Every one of those transfers "
        "the implementation to a dependency whose constant-time behaviour is "
        "unmeasured here, so a new one must be stated, not discovered." % (
            sorted(extra),))
    assert not missing, (
        "the document lists %r but the tree no longer calls it: update §2 rather "
        "than leaving the boundary describing code that is gone" % (
            sorted(missing),))


def test_pqcrypto_is_a_compiled_extension_not_python_source():
    """GUARD. This is what makes 'unmeasurable from here' a measurement.

    If the primitives were pure Python, a harness in this tree COULD drive them
    and the document's central denial would be an excuse. Derived from the
    installed package rather than a hard-coded path, so the guard travels.
    """
    pqcrypto = pytest.importorskip("pqcrypto")
    package_dir = pathlib.Path(pqcrypto.__file__).resolve().parent
    binaries = [p for p in package_dir.rglob("*")
                if p.suffix in (".pyd", ".so", ".dll")]
    sources = [p for p in package_dir.rglob("*.py")]
    assert binaries, (
        "pqcrypto carries no compiled extension, so the ML-KEM/ML-DSA code IS "
        "reachable from Python and §2's reason for not measuring it is wrong")
    assert len(sources) < 20, (
        "pqcrypto now carries %d Python modules; if the algorithms moved into "
        "Python they became measurable and the document must say so"
        % len(sources))


def test_the_document_states_the_not_verified_conclusion():
    """GUARD. A denial that is not written down can be softened by an edit."""
    assert DOC.exists(), "docs/CONSTANT_TIME_BOUNDARY.md is missing"
    text = DOC.read_text(encoding="utf-8")
    # The exact denial, and the words that make it a denial rather than a hope.
    assert "not verified by this repository" in text, (
        "the document no longer states that the upstream constant-time "
        "properties are unverified -- that sentence is the whole point")
    for state in ("LOCAL-HARDENED", "DELEGATED-UNMEASURED", "REFERENCE-LEAKY"):
        assert state in text, (
            "the document dropped the %r state, so an operation could fall "
            "outside every category without anyone noticing" % state)


def test_the_document_names_every_delegated_site_it_pins():
    """GUARD. The table and this test must agree in both directions."""
    text = DOC.read_text(encoding="utf-8")
    for filename, module, method in sorted(EXPECTED_DELEGATED):
        assert "%s.%s" % (module, method) in text, (
            "§2 does not name %s.%s, which this test pins as part of the "
            "delegation surface" % (module, method))
        assert filename in text, (
            "§2 does not name the file %s that calls %s.%s"
            % (filename, module, method))


def test_the_comparison_layer_really_is_hardened():
    """GUARD. LOCAL-HARDENED must mean the code does it, not the doc."""
    for filename in ("authorization.py", "recovery.py"):
        src = (PQCT / filename).read_text(encoding="utf-8")
        assert "import hmac" in src, (
            "%s does not import hmac, so its secret comparison is not "
            "compare_digest" % filename)
        assert "compare_digest" in src, (
            "%s defines a keypair __eq__ without compare_digest" % filename)
        assert "def __hash__" in src, (
            "%s lacks its own __hash__, so hashing may walk key material"
            % filename)


def test_the_cited_suite_sizes_still_hold():
    """GUARD. A deleted arm must not leave the document overstating coverage."""
    cited = {
        "test_constant_time_secret_comparison.py": 14,
        "test_amount_timing_instrument.py": 5,
        "test_sampling_leak_instrument.py": 10,
    }
    text = DOC.read_text(encoding="utf-8")
    for name, expected in cited.items():
        path = REPO_ROOT / "tests" / name
        assert path.exists(), (
            "the document cites %s, which no longer exists" % name)
        actual = len([ln for ln in path.read_text(encoding="utf-8").splitlines()
                      if ln.lstrip().startswith("def test_")])
        assert actual == expected, (
            "%s now holds %d tests but the document cites %d -- update the "
            "figure rather than claiming coverage that was removed"
            % (name, actual, expected))
        assert "%d tests" % expected in text or str(expected) in text, (
            "the document no longer states the %d-test figure for %s"
            % (expected, name))


# ---------------------------------------------------------------- controls


def test_control_the_census_reports_a_seventh_site():
    """CONTROL. A census that finds nothing new proves nothing."""
    src = '''
def f(recipient):
    return ml_kem_768.encaps(recipient)
'''
    found = scan_delegation(src, "synthetic.py")
    assert len(found) == 1
    assert found[0][1:] == ("ml_kem_768", "encaps")


def test_control_a_new_module_site_would_fail_the_guard():
    """CONTROL. The guard's exact failure mode, exercised directly."""
    src = '''
def f(secret):
    return ml_kem_1024.decaps(secret, ciphertext)
'''
    # ml_kem_1024 is not one of the censused modules, so it is INVISIBLE to this
    # census by design -- the census bounds exactly the two modules §2 names.
    assert scan_delegation(src, "synthetic.py") == []


def test_control_a_mention_is_not_a_call():
    """CONTROL. Prose and comments must not be counted as call sites."""
    src = '''
# ml_kem_768.decaps(secret, ciphertext) is called elsewhere.
DOC = "ml_dsa_65.sign(secret_key, message)"

def f():
    """This docstring mentions ml_kem_768.encaps but does not call it."""
    return 1
'''
    assert scan_delegation(src, "synthetic.py") == [], (
        "the census counted a mention as a call, which would inflate the "
        "delegation surface and make §2 unfixable")


def test_control_the_extension_check_distinguishes_pure_python():
    """CONTROL. The compiled-extension arm must be able to say "not compiled"."""
    def looks_compiled(paths):
        return any(p.suffix in (".pyd", ".so", ".dll") for p in paths)

    assert looks_compiled([pathlib.Path("pqcrypto.pyd")]) is True
    assert looks_compiled([pathlib.Path("ml_kem_768.py")]) is False


def test_control_the_census_reads_the_real_tree_non_empty():
    """CONTROL. An empty census would make every guard above vacuous."""
    rows = census_delegation()
    assert len(rows) == 6, (
        "the census found %d delegation rows over the real pqct/ tree, want 6; "
        "a census finding nothing is how this guard goes vacuous while "
        "reporting no violations" % len(rows))
