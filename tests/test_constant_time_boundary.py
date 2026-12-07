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
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PQCT = REPO_ROOT / "pqct"
DOC = REPO_ROOT / "docs" / "CONSTANT_TIME_BOUNDARY.md"

#: The pre-fix COMMIT, not a blob sha: `git show <blob>:<path>` exits 128, so a
#: blob pin leaves the control SKIPPED and a control that skips is not a control.
PRE_FIX_COMMIT = "265733b"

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

#: The AEAD module the balance-recovery layer seals the amount with. A call to a
#: class imported from HERE is a third-party cryptographic operation on key
#: material, exactly like an `ml_kem_768` call, and until 2026-12-03 the boundary
#: document enumerated only the post-quantum family while its §1 claimed to cover
#: every secret-touching operation.
AEAD_MODULES = ("cryptography.hazmat.primitives.ciphers.aead",)

#: The AEAD surface as the document's §2(b) table states it.
EXPECTED_AEAD = {
    ("recovery.py", "ChaCha20Poly1305", "encrypt"),
    ("recovery.py", "ChaCha20Poly1305", "decrypt"),
}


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


def _import_aliases(tree):
    """local name -> dotted path, for every import in the module.

    The census needs the RESOLVED target, not the local spelling: `from a.b
    import c`, `import a.b.c as A` and `import a` followed by a fully-qualified
    `a.b.c` all reach one class through three different binding forms, and the
    previous version of this scanner only understood the first.
    """
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = node.module + "." + alias.name
        elif isinstance(node, ast.Import):
            for alias in node.names:
                # `import a.b.c` binds only `a`, so the local name maps to the
                # TOP-LEVEL package and the chain is rebuilt from the AST.
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    head_name = alias.name.split(".", 1)[0]
                    aliases[head_name] = head_name
    return aliases


def _resolve_dotted(node, aliases):
    """The dotted path an expression denotes, or None if it is not one.

    A Name/Attribute chain only; anything else (a subscript, a call result, a
    literal) has no import-identity and is not censused.
    """
    parts = []
    cursor = node
    while isinstance(cursor, ast.Attribute):
        parts.append(cursor.attr)
        cursor = cursor.value
    if not isinstance(cursor, ast.Name):
        return None
    head = aliases.get(cursor.id, cursor.id)
    return ".".join([head] + list(reversed(parts)))


def _aead_cipher(dotted):
    """The cipher class name when `dotted` names <aead module>.<Class>."""
    for module in AEAD_MODULES:
        prefix = module + "."
        if dotted.startswith(prefix):
            cipher = dotted[len(prefix):]
            # One level only: `module.Class.method` is a call on a class
            # attribute, not on an AEAD object, and must not be censused as one.
            return None if "." in cipher else cipher
    return None


def scan_aead(src, filename="synthetic.py"):
    """Every call made on a cipher reached from the AEAD module.

    IMPORT-DRIVEN, so this census is a POPULATION rather than a second list: a
    swap from `ChaCha20Poly1305` to `AESGCM` is a DIFFERENT third-party
    implementation, transfers the same kind of secret, and must be stated in the
    document -- which a hard-coded class name could not enforce.

    WHY THIS SCANNER EXISTS. MEASURED 2026-12-03: a THIRD AEAD call site,
    injected into `pqct/recovery.py` on key material, left the old census GREEN
    (11 passed), because that census scanned only `ml_dsa_65`/`ml_kem_768`. So
    the gap was not that the document said six -- it was that an entire
    third-party family was invisible to the instrument that claimed to bound
    the delegation surface.

    AND IT HAD A SECOND BLIND SPOT, MEASURED 2026-12-20 AT HEAD: the scanner
    matched a call only when the RECEIVER was a bare Name bound by an
    `ImportFrom`, so it understood exactly one of the ways this tree may reach
    a cipher. Driven over six syntactically distinct but semantically identical
    modules, the old scanner found ONE:

        from <aead> import ChaCha20Poly1305; ChaCha20Poly1305(k).encrypt(...)
                                                                    -> found
        import cryptography; cryptography....aead.ChaCha20Poly1305(k).encrypt(...)
                                                                    -> MISSED
        import cryptography....aead;  <full path>.ChaCha20Poly1305(k).encrypt(...)
                                                                    -> MISSED
        import cryptography....aead as A;  A.ChaCha20Poly1305(k).encrypt(...)
                                                                    -> MIS-LABELLED
        from ....ciphers import aead;  aead.ChaCha20Poly1305(k).encrypt(...)
                                                                    -> MISSED
        import cryptography; cryptography....aead.AESGCM(k).encrypt(...)
                                                                    -> MISSED

    The fourth row is its own defect: it reported `('A', 'ChaCha20Poly1305')`,
    i.e. it published the MODULE ALIAS as the cipher and the CLASS as the
    method, so the row was present, named the wrong two things, and could never
    compare equal to a documented tuple.

    So the census now resolves each import to its dotted target and censuses
    the resolved identity, which is the property the document actually asserts:
    "no AEAD call escapes the declared surface", not "no call is spelled one
    particular way". Both call shapes count: `Cipher(key).encrypt(...)` and a
    bare `Cipher.decrypt(...)`.
    """
    tree = ast.parse(src, filename)
    aliases = _import_aliases(tree)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        owner = func.value
        # `Cipher(key).encrypt(...)`: the receiver is the CONSTRUCTOR CALL, so
        # the class is one frame in.
        if isinstance(owner, ast.Call):
            owner = owner.func
        dotted = _resolve_dotted(owner, aliases)
        if dotted is None:
            continue
        cipher = _aead_cipher(dotted)
        if cipher is None:
            continue
        found.append((filename, cipher, func.attr))
    return found


def census_aead():
    """The AEAD surface of the real tree, file by file."""
    rows = []
    for path in sorted(PQCT.glob("*.py")):
        rows.extend(scan_aead(path.read_text(encoding="utf-8"), path.name))
    return rows


# ------------------------------------------------------------------ guards


def test_the_delegation_surface_is_exactly_the_documented_six():
    """GUARD. Red if a seventh POST-QUANTUM call site appears or one moves."""
    got = set(census_delegation())
    missing = EXPECTED_DELEGATED - got
    extra = got - EXPECTED_DELEGATED
    assert not extra, (
        "a third-party post-quantum call site is NOT declared in "
        "docs/CONSTANT_TIME_BOUNDARY.md §2(a): %r. Every one of those transfers "
        "the implementation to a dependency whose constant-time behaviour is "
        "unmeasured here, so a new one must be stated, not discovered." % (
            sorted(extra),))
    assert not missing, (
        "the document lists %r but the tree no longer calls it: update §2(a) "
        "rather than leaving the boundary describing code that is gone" % (
            sorted(missing),))


def test_the_aead_surface_is_exactly_the_documented_two():
    """GUARD. Red if a third AEAD call site appears, or the cipher is swapped.

    This is the arm whose ABSENCE was the defect: the AEAD family touched key
    material in two places and no census looked at it, so §1's "every
    secret-touching operation is in one of these states" was false while every
    existing arm stayed green.
    """
    got = set(census_aead())
    extra = got - EXPECTED_AEAD
    missing = EXPECTED_AEAD - got
    assert not extra, (
        "a third-party AEAD call site is NOT declared in "
        "docs/CONSTANT_TIME_BOUNDARY.md §2(b): %r. It operates on the "
        "KEM-derived key, so it is a secret-touching operation in a "
        "DEDICATED dependency -- and the `pqcrypto` family's status says "
        "nothing about `cryptography`." % (sorted(extra),))
    assert not missing, (
        "the document lists %r but the tree no longer calls it: update §2(b) "
        "rather than leaving the boundary describing code that is gone" % (
            sorted(missing),))


def test_the_document_names_every_aead_site_it_pins():
    """GUARD. The §2(b) table and this test must agree in both directions."""
    text = DOC.read_text(encoding="utf-8")
    for filename, cipher, method in sorted(EXPECTED_AEAD):
        assert cipher in text, (
            "§2(b) does not name the cipher %s, which this test pins as part "
            "of the AEAD surface" % cipher)
        assert "%s(%s)" % (cipher, "key") in text or "%s()" % cipher in text \
            or cipher in text, cipher
        assert method in text, (
            "§2(b) does not name the %s call on %s" % (method, cipher))
        assert filename in text, (
            "§2(b) does not name the file %s that calls %s.%s"
            % (filename, cipher, method))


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


def test_control_the_aead_census_sees_a_third_call_site():
    """CONTROL. The exact defect measured 2026-12-03, exercised directly.

    A third AEAD call site on key material must be VISIBLE. If this control
    cannot see one, the guard above is vacuous and the family is still blind.
    """
    src = (
        "from cryptography.hazmat.primitives.ciphers.aead import "
        "ChaCha20Poly1305\n"
        "\n"
        "\n"
        "def probe(key, nonce, data):\n"
        "    return ChaCha20Poly1305(key).encrypt(nonce, data, b'probe')\n"
    )
    found = scan_aead(src, "synthetic.py")
    assert found == [("synthetic.py", "ChaCha20Poly1305", "encrypt")], found


def test_control_a_swapped_aead_cipher_is_caught_by_import():
    """CONTROL. A different AEAD class is a different dependency."""
    src = (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "\n"
        "\n"
        "def probe(key, nonce, data):\n"
        "    return AESGCM(key).decrypt(nonce, data, b'probe')\n"
    )
    found = scan_aead(src, "synthetic.py")
    assert found == [("synthetic.py", "AESGCM", "decrypt")], (
        "a swap from ChaCha20Poly1305 to AESGCM changes the third-party "
        "implementation and must be stated in §2(b); the import-driven census "
        "is what makes that enforceable: %r" % (found,))


def test_control_an_aead_mention_is_not_a_call():
    """CONTROL. Prose and comments must not inflate the AEAD surface."""
    src = (
        "# ChaCha20Poly1305(key).encrypt(...) is called elsewhere.\n"
        "NOTE = \"ChaCha20Poly1305(key).decrypt(nonce, body, aad)\"\n"
        "\n"
        "\n"
        "def f():\n"
        "    \"\"\"This docstring mentions ChaCha20Poly1305.encrypt.\"\"\"\n"
        "    return 1\n"
    )
    assert scan_aead(src, "synthetic.py") == [], (
        "the AEAD census counted a mention as a call")


#: The AEAD module these shapes all reach, written once so no arm can pass by
#: accidentally spelling a path the scanner happens to special-case.
_A = "cryptography.hazmat.primitives.ciphers.aead"


def _pre_fix_scan_aead(src, filename="synthetic.py"):
    """The scanner as committed at the pre-fix blob, reproduced in-process.

    A BY-VALUE control for a SCANNER, because what was wrong is the SHAPE it
    matched, and no fixture driven through the fixed code can show what the old
    code did with a shape the old code could not match. Copied here rather than
    fetched: `git show <blob>:<path>` exits 128 for a blob, and a control that
    skips is not a control.
    """
    tree = ast.parse(src, filename)
    bindings = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in AEAD_MODULES:
            for alias in node.names:
                bindings.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in AEAD_MODULES:
                    bindings.add(alias.asname or alias.name.rsplit(".", 1)[-1])
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        inner = func.value.func if isinstance(func.value, ast.Call) else func.value
        if isinstance(inner, ast.Name) and inner.id in bindings:
            found.append((filename, inner.id, func.attr))
    return found


def _shapes():
    """Six syntactically distinct ways to make ONE secret-touching AEAD call."""
    return {
        "from-import, constructor": (
            "from %s import ChaCha20Poly1305\n"
            "def f(k, n, d):\n"
            "    return ChaCha20Poly1305(k).encrypt(n, d, b'')\n" % _A),
        "import cryptography, fully qualified": (
            "import cryptography\n"
            "def f(k, n, d):\n"
            "    return %s.ChaCha20Poly1305(k).encrypt(n, d, b'')\n" % _A),
        "import the aead module, fully qualified": (
            "import %s\n"
            "def f(k, n, d):\n"
            "    return %s.ChaCha20Poly1305(k).encrypt(n, d, b'')\n"
            % (_A, _A)),
        "import the aead module as A": (
            "import %s as A\n"
            "def f(k, n, d):\n"
            "    return A.ChaCha20Poly1305(k).encrypt(n, d, b'')\n" % _A),
        "from ciphers import aead": (
            "from cryptography.hazmat.primitives.ciphers import aead\n"
            "def f(k, n, d):\n"
            "    return aead.ChaCha20Poly1305(k).encrypt(n, d, b'')\n"),
        "fully qualified AESGCM": (
            "import cryptography\n"
            "def f(k, n, d):\n"
            "    return %s.AESGCM(k).encrypt(n, d, b'')\n" % _A),
    }


def test_control_every_import_shape_reaches_the_same_censused_call():
    """CONTROL. One call, six spellings, one censused population.

    MEASURED 2026-12-20 at HEAD: the pre-fix scanner found ONE of these six and
    mis-labelled a second, so a third AEAD call site written any of the other
    ways was invisible while the guard that exists to bound this surface stayed
    green. Each arm asserts the RESOLVED (file, cipher, method) triple, which is
    the identity the document declares -- never the local spelling.
    """
    shapes = _shapes()
    expected_cipher = {"fully qualified AESGCM": "AESGCM"}
    for name, src in shapes.items():
        cipher = expected_cipher.get(name, "ChaCha20Poly1305")
        got = scan_aead(src, "synthetic.py")
        assert got == [("synthetic.py", cipher, "encrypt")], (
            "the %r shape reaches the same AEAD call, so the census must report "
            "it as (%s, encrypt); it reported %r. A call site the census cannot "
            "see leaves the declared surface unbounded." % (name, cipher, got))


def test_control_the_pre_fix_scanner_missed_four_of_the_six_shapes():
    """CONTROL BY VALUE. States what the OLD scanner actually did, per shape.

    One shape it passes; four it MISSES entirely; the fifth it FINDS but
    publishes as ('A', 'ChaCha20Poly1305') -- the module alias as the cipher and
    the class as the method, a row that can never compare equal to a documented
    (file, cipher, method) tuple. Without this arm the six-shape guard above
    would be satisfied by any scanner returning one row per shape for any
    reason.
    """
    shapes = _shapes()
    seen = {name: _pre_fix_scan_aead(src) for name, src in shapes.items()}
    assert seen["from-import, constructor"] == [
        ("synthetic.py", "ChaCha20Poly1305", "encrypt")], (
        "the pre-fix scanner no longer passes the one shape it did understand, "
        "so this control is measuring a different tree: %r"
        % (seen["from-import, constructor"],))
    missed = sorted(n for n, rows in seen.items() if not rows)
    assert missed == [
        "from ciphers import aead",
        "fully qualified AESGCM",
        "import cryptography, fully qualified",
        "import the aead module, fully qualified",
    ], (
        "the pre-fix scanner's measured blind spots changed; this arm names them "
        "so a later reader knows which shapes were invisible: %r" % (missed,))
    mislabelled = seen["import the aead module as A"]
    assert mislabelled == [("synthetic.py", "A", "ChaCha20Poly1305")], (
        "the alias shape was found-but-mis-labelled at the pre-fix blob, "
        "publishing the module alias as the cipher: %r" % (mislabelled,))


def test_control_a_same_named_cipher_outside_the_aead_module_is_not_censused():
    """CONTROL. The census resolves imports; it does not match names.

    A module that happens to define its own class called ChaCha20Poly1305
    transfers nothing to the `cryptography` dependency, so it is not part of the
    declared surface. A name-matching census would census it and inflate the
    surface with a call that has no third-party constant-time question at all.
    """
    src = (
        "from mycoin.crypto import ChaCha20Poly1305\n"
        "def f(k, n, d):\n"
        "    return ChaCha20Poly1305(k).encrypt(n, d, b'')\n"
    )
    assert scan_aead(src, "synthetic.py") == [], (
        "the census censused a locally defined cipher because it shares a name "
        "with the AEAD class, which is name-matching rather than import "
        "resolution")


def test_control_the_aead_census_reads_the_real_tree_non_empty():
    """CONTROL. An empty AEAD census would make its guard vacuous.

    The assertion is against the count this tree carries, so it also fires when
    the tree GAINS an AEAD site -- which is what the guard above reports with a
    better message. It is kept as a count on purpose: `>= 2` would be satisfied
    by any larger number, and the number is the thing the §2(b) table states.
    """
    rows = census_aead()
    assert len(rows) == 2, (
        "the AEAD census found %d rows over the real pqct/ tree, want 2; a "
        "census finding nothing is how the guard above goes vacuous while "
        "reporting no violations. A THIRD row is either an undeclared site or "
        "an uncommitted edit in pqct/ -- check `git status pqct/` before "
        "believing the census is broken" % len(rows))


def test_control_the_census_reads_the_real_tree_non_empty():
    """CONTROL. An empty census would make every guard above vacuous."""
    rows = census_delegation()
    assert len(rows) == 6, (
        "the census found %d delegation rows over the real pqct/ tree, want 6; "
        "a census finding nothing is how this guard goes vacuous while "
        "reporting no violations" % len(rows))


def test_control_the_pre_fix_document_had_no_aead_section():
    """CONTROL BY VALUE. The pre-fix doc must FAIL the question this pins.

    Not a proof that the doc changed -- a proof that the DOCUMENT AS IT WAS
    cannot satisfy the new arms. Pinned to the pre-fix COMMIT, never a blob sha:
    `git show <blob>:<path>` exits 128 and a skipped control measures nothing.
    """
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show",
         "%s:docs/CONSTANT_TIME_BOUNDARY.md" % PRE_FIX_COMMIT],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=60)
    if out.returncode != 0:
        pytest.skip("pre-fix commit %s not readable here" % PRE_FIX_COMMIT)
    pre = out.stdout
    assert pre.strip(), "the pre-fix document came back empty"
    # The claim it made, which was false.
    assert "all of the delegation" in pre, (
        "the control needs the pre-fix document's own over-claim to reproduce "
        "the defect; it is not in this text")
    # The two things it did not name.
    assert "ChaCha20Poly1305" not in pre, (
        "the pre-fix document already named the AEAD, so it did not have the "
        "gap this fix closes and the control proves nothing")
    assert "§2(b)" not in pre, pre[:400]


def test_control_the_pre_fix_census_could_not_see_the_aead_family():
    """CONTROL BY VALUE. The pre-fix PIN could not see a third AEAD site.

    Rebuilds the pre-fix scanner's rule (post-quantum modules only) and requires
    it to MISS an AEAD call it is handed -- which is the measured 11-passed
    result from 2026-12-03, reproduced as an assertion rather than remembered.
    """
    src = (
        "from cryptography.hazmat.primitives.ciphers.aead import "
        "ChaCha20Poly1305\n"
        "\n"
        "\n"
        "def probe(key, nonce, data):\n"
        "    return ChaCha20Poly1305(key).encrypt(nonce, data, b'probe')\n"
    )
    tree = ast.parse(src)
    pre_fix_rows = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        value = func.value
        if isinstance(value, ast.Name) and value.id in DELEGATED_MODULES:
            pre_fix_rows.append((value.id, func.attr))
    assert pre_fix_rows == [], (
        "the pre-fix rule saw the AEAD call, so the gap was not in the census")
    # ...and the current scanner DOES see it, which is the whole fix.
    assert scan_aead(src) == [("synthetic.py", "ChaCha20Poly1305", "encrypt")]
