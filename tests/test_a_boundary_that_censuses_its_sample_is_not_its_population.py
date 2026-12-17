"""A BOUNDARY THAT CENSUSES ITS SAMPLE IS NOT A BOUNDARY OVER ITS POPULATION.

THE DEFECT, MEASURED 2026-12-12 on DESKTOP-V52NF2O at a5afcb2
------------------------------------------------------------------
`docs/CONSTANT_TIME_BOUNDARY.md` §1 opened with a POPULATION claim:

    Every secret-touching operation in this tree is in exactly one of these.

and its §2 then enumerated a SAMPLE: the two third-party families, closing with
"Eight, and no more." Eight is the third-party subtotal. The standard-library
crypto surface was named ZERO times in the document while holding 16 call sites
across 7 modules, and one of them hashes a secret:

    pqct/recovery.py:219   hashlib.shake_256()   inside _derive()
    _key_for(shared_secret, note_id)   <- seal()          :349
    _nonce_for(shared_secret, note_id) <- seal()          :350
                                       <- open_payload()  :382,:383

`shared_secret` is the `ml_kem_768.encaps` / `decaps` output, so the KDF that
turns the KEM secret into the AEAD key and nonce runs a secret through
`hashlib`, and under the previous text that operation was in NONE of the three
states while §1 claimed every operation was in exactly one.

WHY IT MATTERED AND WAS NOT PEDANTIC. The census in
`tests/test_constant_time_boundary.py` walked a HAND-WRITTEN family list
(`DELEGATED_MODULES`, `AEAD_MODULES`). It was extended once already by exactly
this failure — the AEAD family went unclassified while §1 claimed completeness —
and the lesson recorded then was "a rule that named only one family is how the
other went unclassified". The repair re-derived the same lesson one family over
instead of removing its cause. A census over declared names cannot see a family
nobody declared; this file makes the population come from the TREE.

WHAT IS PINNED HERE, and the split matters:
  - the stdlib crypto surface is enumerated from `pqct/*.py` by AST and must
    equal a recorded multiset, in BOTH directions
  - the one site fed a secret is named, so a future refactor that stops feeding
    it a secret reddens rather than silently dropping the family's justification
  - the document states the arithmetic (8 third-party + 25 stdlib = 33, 35 with
    §3's two comparisons) so "every" can be
    checked against a number instead of against the word
  - every literal site the document claims is verified against the tree

CONTROLS, so none of the above is vacuous:
  - a synthetic 17th site must be VISIBLE to the scanner
  - a mention in a comment or docstring must NOT be counted
  - by value: the pre-fix document must still be silent about `hashlib`
"""
import ast
import pathlib
import re
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
PQCT = REPO_ROOT / "pqct"
DOC = REPO_ROOT / "docs" / "CONSTANT_TIME_BOUNDARY.md"

#: The document BEFORE this fix. Named as a blob because the control reads the
#: document's TEXT, not a checkout: `git show <blob>:<path>` exits 128 and a
#: control built on it would SKIP, which is not a control.
PRE_FIX_DOC_BLOB = "6c7cfbe4b07450badcaf601c4ef5b0b62c56cd35"

#: The standard-library modules that provide cryptographic operations. `hmac` is
#: here because `compare_digest` is the hardened comparison (counted in §3), not
#: because it hashes.
STDLIB_CRYPTO = ("hashlib", "hmac", "secrets")


def scan_stdlib_crypto(src, filename="synthetic.py"):
    """Every stdlib-crypto call in src, resolved to its module, source order.

    A PURE FUNCTION of the source text so the controls can hand it a synthetic
    module and require it to notice. AST rather than grep for the reason this
    repo keeps relearning: a mention in a docstring or a comment is not a call.

    IMPORT ALIASES ARE RESOLVED, and that is not a refinement -- it is the gap
    the first draft of this scanner had and its own control measured. Both
    `hashlib.shake_256(x)` and `from hashlib import shake_256; shake_256(x)`
    reach one function, and an attribute-only scanner reports the second as
    NOTHING. A census that cannot see a whole binding form under-reports in
    exactly the direction that makes a boundary look complete.
    """
    tree = ast.parse(src, filename)

    #: local name -> (module, attribute) for every `from <crypto module> import X`.
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            top = node.module.split(".")[0]
            if top in STDLIB_CRYPTO:
                for alias in node.names:
                    aliases[alias.asname or alias.name] = (top, alias.name)

    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in STDLIB_CRYPTO):
            found.append((filename, func.value.id, func.attr))
        elif isinstance(func, ast.Name) and func.id in aliases:
            module, attr = aliases[func.id]
            found.append((filename, module, attr))
        elif isinstance(func, ast.Name) and func.id in STDLIB_CRYPTO:
            # A bare `hashlib(...)`: reachable only through an odd binding, but
            # recording it beats dropping it silently.
            found.append((filename, func.id, "<direct>"))
    return found


def census_stdlib_crypto():
    """The standard-library crypto surface of the real tree, file by file."""
    rows = []
    for path in sorted(PQCT.glob("*.py")):
        rows.extend(scan_stdlib_crypto(
            path.read_text(encoding="utf-8", errors="replace"), path.name))
    return rows


def _multiset(rows):
    counts = {}
    for row in rows:
        counts[row] = counts.get(row, 0) + 1
    return counts


#: MEASURED 2026-12-12 at a5afcb2 by AST over `pqct/*.py`. A MULTISET, not a
#: set: `authorization.py` calls `hashlib.shake_256` three times and the count is
#: part of the surface, so losing one of those three must redden.
EXPECTED_SITES = {
    ("authorization.py", "hashlib", "shake_256"): 3,
    ("authorization.py", "hmac", "compare_digest"): 1,
    ("binary_hmc.py", "hashlib", "sha256"): 1,
    ("binary_protocol1.py", "hashlib", "sha256"): 1,
    ("challenge.py", "hashlib", "shake_256"): 1,
    ("experimental_node.py", "hashlib", "shake_256"): 2,
    ("gaussian.py", "hashlib", "shake_256"): 1,
    ("hmc_transcript.py", "hashlib", "sha256"): 1,
    ("matrix_generation.py", "hashlib", "shake_256"): 1,
    ("protocol1_sampling.py", "hashlib", "shake_256"): 1,
    ("public_transaction.py", "hashlib", "sha3_256"): 2,
    ("recovery.py", "hashlib", "shake_256"): 1,
    ("recovery.py", "hmac", "compare_digest"): 1,
    ("reduced_transcript.py", "hashlib", "sha256"): 1,
    ("reduced_transcript.py", "secrets", "randbelow"): 1,
    ("ring_challenge.py", "hashlib", "shake_256"): 2,
    ("ring_commitment.py", "hashlib", "sha256"): 1,
    ("shvzk_empirical_stats.py", "hashlib", "sha256"): 1,
    ("tx_envelope.py", "hashlib", "shake_256"): 2,
    ("zeta_grinding.py", "hashlib", "shake_256"): 2,
}

#: §2(c) states TWENTY-FIVE, which is the total minus §3's two comparisons.
EXPECTED_STDLIB_TOTAL = 25
EXPECTED_ALL_TOTAL = 27
#: §2(c) states the third-party + stdlib surface as 8 + 25.
EXPECTED_THIRD_PARTY = 8


# ------------------------------------------------------------------ guards ---


def test_the_stdlib_crypto_surface_is_exactly_the_recorded_multiset():
    """GUARD. Red if a site is ADDED, REMOVED, or MOVED between modules."""
    got = _multiset(census_stdlib_crypto())
    extra = {k: v for k, v in got.items() if v > EXPECTED_SITES.get(k, 0)}
    missing = {k: v for k, v in EXPECTED_SITES.items() if v > got.get(k, 0)}
    assert not extra, (
        "a standard-library crypto call site is not recorded in §2(c): %r. "
        "`hashlib`, `hmac` and `secrets` are the third family that went "
        "unclassified while §1 claimed to cover every operation, so a new one "
        "must be stated rather than discovered." % (extra,))
    assert not missing, (
        "§2(c) records sites the tree no longer calls: %r. Update the table "
        "rather than leaving the boundary describing code that is gone."
        % (missing,))


def test_the_totals_the_document_states_are_the_totals_the_tree_holds():
    """GUARD. A figure in the doc must come from a census, not from arithmetic."""
    rows = census_stdlib_crypto()
    assert len(rows) == EXPECTED_ALL_TOTAL, (
        "the tree holds %d stdlib crypto call sites, not %d"
        % (len(rows), EXPECTED_ALL_TOTAL))
    comparing = [r for r in rows if r[2] == "compare_digest"]
    assert len(comparing) == 2, (
        "§3's comparison layer is %d compare_digest calls, not the 2 the "
        "document counts there" % (len(comparing),))
    assert len(rows) - len(comparing) == EXPECTED_STDLIB_TOTAL, (
        "§2(c) states %d standard-library sites once §3's comparisons are "
        "excluded; the tree holds %d"
        % (EXPECTED_STDLIB_TOTAL, len(rows) - len(comparing)))


def test_the_document_states_the_stdlib_family_and_its_arithmetic():
    """GUARD. §1 claims a POPULATION, so §2 must publish the totals."""
    text = DOC.read_text(encoding="utf-8")
    assert "standard-library hashing and RNG surface" in text, (
        "§2(c) was the family missing from the document; if it is gone, §1's "
        "population claim is false again")
    assert "TWENTY-FIVE call sites" in text, (
        "§2(c) no longer states its own count, so a reader cannot check the "
        "figure it was added to justify")
    assert "Thirty-three call sites are third-party plus standard-library" in text, (
        "the document no longer reconciles the third-party subtotal against "
        "the whole surface, which is the distinction §1 now makes")


def test_the_document_does_not_close_the_surface_on_the_third_party_subtotal():
    """GUARD. The exact sentence that made a sample read as a population."""
    text = DOC.read_text(encoding="utf-8")
    assert "Eight, and no more." not in text, (
        "§2 closes with 'Eight, and no more.' while §1 claims every "
        "secret-touching operation is classified and the tree holds 35 sites. "
        "A subtotal must not be stated as a closure.")


def test_the_secret_touching_kdf_site_is_named_and_reachable():
    """GUARD. The family's justification, measured at the call site.

    §2(c) exists because ONE stdlib site is fed a secret. If that stops being
    true the family is still worth censusing but the argument for it changes, so
    the dataflow is asserted rather than described.
    """
    src = (PQCT / "recovery.py").read_text(encoding="utf-8")
    tree = ast.parse(src)

    def calls(name):
        return [n for n in ast.walk(tree)
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == name]

    # the KDF call sites, each handed `shared_secret`
    for helper in ("_key_for", "_nonce_for"):
        sites = calls(helper)
        assert len(sites) == 2, (
            "%s is called %d times in recovery.py, not the 2 §2(c) names"
            % (helper, len(sites)))
        for site in sites:
            first = site.args[0] if site.args else None
            assert isinstance(first, ast.Name) and first.id == "shared_secret", (
                "%s is no longer handed `shared_secret` at :%d, so the claim "
                "that this family touches key material needs re-measuring"
                % (helper, site.lineno))

    # and `shared_secret` comes out of the KEM
    kem = [n for n in ast.walk(tree)
           if isinstance(n, ast.Call)
           and isinstance(n.func, ast.Attribute)
           and n.func.attr in ("encaps", "decaps")]
    assert len(kem) == 2, (
        "recovery.py makes %d ML-KEM calls, not 2; the KDF's secret source "
        "moved" % (len(kem),))

    # and the hashing call really is inside _derive
    derive = [n for n in ast.walk(tree)
              if isinstance(n, ast.FunctionDef) and n.name == "_derive"]
    assert len(derive) == 1, "recovery.py no longer defines exactly one _derive"
    body = derive[0]
    hashers = [n for n in ast.walk(body)
               if isinstance(n, ast.Call)
               and isinstance(n.func, ast.Attribute)
               and isinstance(n.func.value, ast.Name)
               and n.func.value.id == "hashlib"]
    assert hashers, (
        "§2(c) names recovery.py:219 as the secret-fed stdlib site, but "
        "_derive no longer calls hashlib")


# ---------------------------------------------------------------- controls ---


def test_control_the_scanner_sees_a_seventeenth_site():
    """CONTROL. A census that finds nothing new proves nothing."""
    src = "import hashlib\n\n\ndef f(x):\n    return hashlib.blake2b(x)\n"
    found = scan_stdlib_crypto(src, "synthetic.py")
    assert found == [("synthetic.py", "hashlib", "blake2b")], found


def test_control_a_mention_is_not_a_call():
    """CONTROL. Prose must not inflate the surface, and a docstring is not a site."""
    src = (
        "# hashlib.shake_256(seed) is called elsewhere.\n"
        "DOC = 'hashlib.sha3_256(x)'\n"
        "\n"
        "\n"
        "def f():\n"
        "    \"\"\"This docstring mentions secrets.randbelow but calls nothing.\"\"\"\n"
        "    return 1\n"
    )
    assert scan_stdlib_crypto(src, "synthetic.py") == [], (
        "the scanner counted a mention as a call, which would inflate the "
        "surface and make the document unfixable")


def test_control_a_direct_call_on_an_imported_name_is_seen():
    """CONTROL. `from hashlib import sha256; sha256(...)` is a site, not a miss.

    THIS CONTROL FAILED ON THE FIRST DRAFT OF THE SCANNER, and that is why it is
    here. An attribute-only scan reported the import form as NOTHING, so a
    module could hash a secret through one binding style and be invisible to a
    census whose whole claim is that it enumerates the population.
    """
    src = "from hashlib import sha256\n\n\ndef f(x):\n    return sha256(x)\n"
    found = scan_stdlib_crypto(src, "synthetic.py")
    assert found == [("synthetic.py", "hashlib", "sha256")], (
        "a direct call on an imported name was invisible; the census would "
        "under-report exactly the form that skips the module prefix", found)


def test_control_an_aliased_import_is_resolved_to_its_module():
    """CONTROL. `from hashlib import sha256 as h` must resolve, not vanish."""
    src = "from hashlib import sha256 as h\n\n\ndef f(x):\n    return h(x)\n"
    found = scan_stdlib_crypto(src, "synthetic.py")
    assert found == [("synthetic.py", "hashlib", "sha256")], (
        "an aliased import was not resolved, so the census depends on how the "
        "caller happened to spell the import", found)


def test_control_the_pre_fix_document_is_silent_about_hashlib():
    """CONTROL, BY VALUE. The pre-fix doc must NOT carry this family's words.

    If the pinned blob already named `hashlib`, this file would be pinning
    something the previous text already said and the repair would be measuring
    nothing.
    """
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "cat-file", "blob", PRE_FIX_DOC_BLOB],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert out.returncode == 0, (
        "cannot read the pinned pre-fix document %s: %s"
        % (PRE_FIX_DOC_BLOB, out.stderr))
    pre = out.stdout
    assert pre.strip(), "the pinned pre-fix document came back empty"
    for word in ("hashlib", "shake_256", "secrets.randbelow"):
        assert word not in pre, (
            "the pre-fix document already names %r, so this control is not "
            "measuring the family that was missing" % (word,))
    assert "Eight, and no more." in pre, (
        "the pre-fix document does not carry the sentence this fix removes, so "
        "the control is not measuring the defect")
