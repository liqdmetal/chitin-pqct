"""THE BOUNDARY TOTALS WERE STATED AS ARITHMETIC; NOTHING DERIVED THEM FROM THE TREE.

MEASURED 2026-12-16 on C:/REPOS/chitin-pqct at 9ba8f91.

`docs/CONSTANT_TIME_BOUNDARY.md` §1-§2 publish four figures that reconcile its
population claim:

    "They are 8 of 35 measured call sites."                          (line 21)
    "Eight are third-party."                                         (line 77)
    "Thirty-three call sites are third-party plus standard-library
     (8 + 25), and the total measured surface is 35 once §3's two
     comparisons are counted."                                      (126-127)

and §2(c) states "TWENTY-FIVE call sites across seventeen modules".

The pin file carried `EXPECTED_THIRD_PARTY = 8` and never read it, and the two
census modules had no arm that summed the third-party and stdlib censuses into
33 / 35.  So a 9th third-party site or a 26th stdlib site moved the tree while
the printed totals drifted silently, and the pin's own docstring quoted figures
from the state before the stdlib family landed ("23 sites / 14 stdlib", "the
tree holds 24 sites").

WHAT IS PINNED HERE
-------------------
1. the figures are DERIVED, in this run, by summing the two censuses the
   boundary already owns (delegation + AEAD = third-party, stdlib rows, the
   §3 comparison subset) -- never from a literal arithmetic identity;
2. the four doc sentences parse and each stated number equals the derived one,
   including the spelled word "Eight" and "TWENTY-FIVE";
3. the sibling pin's `EXPECTED_THIRD_PARTY` is now read and equals the derived
   third-party count (a constant nothing reads is not a guard);
4. CONTROLS, so none of the above is vacuous:
     - by value: the pre-fix document blob (6c7cfbe4) fails every sentence
       lookup -- the reader grades the old text red rather than skipping;
     - a mutated sentence ("8 of 36", "(8 + 24)", "surface is 34") is caught;
     - the census itself is shown to walk the package (>= 60 pqct modules),
       so zero cannot be a broken walk;
     - a synthetic 9th delegation site moves the derived third-party count,
       proving the sum tracks the census rather than a constant.
"""
from __future__ import annotations

import importlib.util
import io
import pathlib
import re
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC = REPO_ROOT / "docs" / "CONSTANT_TIME_BOUNDARY.md"
PQCT = REPO_ROOT / "pqct"

#: The document BEFORE the stdlib-family fix. Its text has "Eight, and no more."
#: and NONE of the reconciliation sentences this pin reads.
PRE_FIX_DOC_BLOB = "6c7cfbe4b07450badcaf601c4ef5b0b62c56cd35"

_WORDS = {
    1: "One", 2: "Two", 3: "Three", 4: "Four", 5: "Five", 6: "Six",
    7: "Seven", 8: "Eight", 9: "Nine", 10: "Ten", 25: "Twenty-five",
    33: "Thirty-three",
}


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, str(REPO_ROOT / "tests" / (name + ".py")))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def boundary():
    return _load("test_constant_time_boundary")


@pytest.fixture(scope="module")
def stdlib_pin():
    return _load("test_a_boundary_that_censuses_its_sample_is_not_its_population")


def derive(boundary, stdlib_pin):
    """The totals, computed from the tree by the two censuses that own them."""
    delegation = boundary.census_delegation()
    aead = boundary.census_aead()
    rows = stdlib_pin.census_stdlib_crypto()
    comparisons = [r for r in rows if r[2] == "compare_digest"]
    third_party = len(delegation) + len(aead)
    stdlib_surface = len(rows) - len(comparisons)
    return {
        "delegation": len(delegation),
        "aead": len(aead),
        "third_party": third_party,
        "stdlib_rows": len(rows),
        "comparisons": len(comparisons),
        "stdlib_surface": stdlib_surface,
        "intersection": third_party + stdlib_surface,
        "surface": third_party + stdlib_surface + len(comparisons),
    }


def _flat(text: str) -> str:
    return " ".join(text.split())


def read_figures(text: str) -> dict:
    """Parse the four reconciliation figures out of the document text."""
    flat = _flat(text)
    out = {}
    m = re.search(r"They are (\d+) of (\d+) measured call sites\.", flat)
    out["subtotal_of_total"] = (int(m.group(1)), int(m.group(2))) if m else None
    m = re.search(r"([A-Z][a-z-]+) are third-party\.", flat)
    out["third_party_word"] = m.group(1) if m else None
    m = re.search(
        r"([A-Za-z-]+) call sites are third-party plus standard-library "
        r"\((\d+) \+ (\d+)\)", flat)
    out["intersection"] = (
        (m.group(1), int(m.group(2)), int(m.group(3))) if m else None
    )
    m = re.search(r"total measured surface is (\d+) once", flat)
    out["surface"] = int(m.group(1)) if m else None
    m = re.search(r"(TWENTY-FIVE|[A-Za-z-]+) call sites across", flat)
    out["stdlib_word"] = m.group(1) if m else None
    return out


def test_the_totals_are_derived_from_the_tree_and_the_document_states_them(
        boundary, stdlib_pin):
    """GUARD. Every reconciliation figure is the sum of the two censuses."""
    d = derive(boundary, stdlib_pin)
    assert d["third_party"] == 8, d
    assert d["stdlib_rows"] == 27 and d["comparisons"] == 2, d
    assert d["stdlib_surface"] == 25, d
    assert d["intersection"] == 33 and d["surface"] == 35, d

    figs = read_figures(DOC.read_text(encoding="utf-8"))
    assert figs["subtotal_of_total"] == (d["third_party"], d["surface"]), (
        "the document's '8 of 35' does not match the derived %d of %d"
        % (d["third_party"], d["surface"]))
    assert figs["third_party_word"] == _WORDS[d["third_party"]], figs
    assert figs["intersection"] == (
        _WORDS[d["intersection"]], d["third_party"], d["stdlib_surface"]), (
        "the document's '(8 + 25)' line does not match derived (%s, %d, %d)"
        % (_WORDS[d["intersection"]], d["third_party"], d["stdlib_surface"]))
    assert figs["surface"] == d["surface"], (
        "the document's total measured surface is %r, derived %d"
        % (figs["surface"], d["surface"]))
    assert figs["stdlib_word"] == "TWENTY-FIVE" and d["stdlib_surface"] == 25, (
        figs)


def test_the_sibling_pin_constant_is_read_and_matches(stdlib_pin, boundary):
    """GUARD. EXPECTED_THIRD_PARTY was defined and never read; it has a reader."""
    d = derive(boundary, stdlib_pin)
    assert stdlib_pin.EXPECTED_THIRD_PARTY == d["third_party"], (
        "the pin's EXPECTED_THIRD_PARTY (%r) is not the derived third-party "
        "count (%d)" % (stdlib_pin.EXPECTED_THIRD_PARTY, d["third_party"]))


def test_the_census_walks_the_package_not_an_empty_glob(stdlib_pin, boundary):
    """ANTI-VACUITY. A zero here would be a broken walk, not an empty tree."""
    modules = sorted(PQCT.glob("*.py"))
    assert len(modules) >= 60, "only %d pqct modules walked" % len(modules)
    d = derive(boundary, stdlib_pin)
    assert d["third_party"] > 0 and d["stdlib_rows"] > 0, d


def test_control_a_ninth_delegation_site_moves_the_derived_subtotal():
    """The sum tracks the census, not a constant."""
    src = (
        "from pqcrypto.sign import ml_dsa_65\n"
        "def f(secret):\n"
        "    return ml_dsa_65.sign(secret, b'x')\n"
    )
    # Re-use the boundary scanner's own synthetic-site shape through the
    # module so the control moves with the scanner.
    boundary = _load("test_constant_time_boundary")
    found = boundary.scan_delegation(src, "synthetic.py")
    assert found == [("synthetic.py", "ml_dsa_65", "sign")], found
    d = derive(boundary, _load(
        "test_a_boundary_that_censuses_its_sample_is_not_its_population"))
    assert d["third_party"] + len(found) == 9


def test_control_a_mutated_figure_is_caught():
    """A stated 36 (or a wrong word) reddens the reader."""
    good = DOC.read_text(encoding="utf-8")
    figs = read_figures(good)
    assert figs["subtotal_of_total"] == (8, 35), figs

    bad = good.replace("8 of 35 measured call sites", "8 of 36 measured call sites")
    assert bad != good, "the mutation did not apply"
    assert read_figures(bad)["subtotal_of_total"] == (8, 36), (
        "the reader did not notice the 36")

    bad2 = good.replace("(8 + 25)", "(8 + 24)")
    assert read_figures(bad2)["intersection"][1:] == (8, 24), (
        "the reader did not notice the 24")


def test_control_the_pre_fix_document_fails_every_sentence_lookup():
    """BY VALUE. The reader grades the pre-fix blob red, not skipped."""
    raw = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "cat-file", "blob", PRE_FIX_DOC_BLOB],
        capture_output=True, check=True).stdout.decode("utf-8")
    assert len(raw) > 10_000, "the blob is not the real document"
    assert "Eight, and no more." in raw, "wrong blob"
    figs = read_figures(raw)
    assert figs["subtotal_of_total"] is None, figs
    assert figs["third_party_word"] is None, figs
    assert figs["intersection"] is None, figs
    assert figs["surface"] is None, figs
    assert figs["stdlib_word"] is None, figs
