"""The census sentence must state the basis for a figure its own command contradicts.

THE DEFECT
----------
MEASURED 2026-12-10 at `a6fb53e7`. `docs/ROADMAP.md` states, in the mutation item:

    MEASURED 2026-12-10 against this tree: `pqct/` holds **71** modules and
    `tools/` holds **13** `mutate_*.py` files, so **58** modules have no
    campaign -- the four named above and **54** more that this sentence does
    not name.

Run the obvious command and it returns 72:

    git ls-files -- 'pqct/*.py'        72
    (that listing, minus pqct/__init__.py)  71
    git ls-files -- 'tools/mutate_*.py' 13
    modules with no campaign            58  = 71 - 13

Every figure in the sentence is CORRECT. What the sentence omits is the slice
that makes them correct: `pqct/__init__.py` is not a module with or without a
campaign, so the population drops it and the raw listing is one larger. The
numbers reconciled only inside the pin, which computes its population with the
exclusion in `module_population()`; the DOCUMENT a reader opens carried the
figure without the exclusion, so a reader re-deriving 71 got 72 and then
72 - 13 = 59, and had no way to tell which of the document and the command was
wrong.

WHY THIS IS THIS REPOSITORY'S OWN STANDING CLASS
------------------------------------------------
The repo's recurring defect is a document that states its SAMPLE and calls it
its POPULATION. This is that shape at the census line itself: 71 is the
population the pin measures, quoted as though it were the output of the command
printed beside it. The same defect was already fixed one layer down at `bc8bb24`
for the pin's own reproduction block -- which now states both the raw 72 and the
exclusion -- and the fix did not reach the sentence in the roadmap.

That is the load-bearing point: the instrument was repaired and the surface a
human reads was not, so the pin has been green throughout while the document
stayed unverifiable by the command it invites.

WHAT IS PINNED
--------------
1. THE GUARD: the roadmap's population sentence states the exclusion AND the raw
   count it explains, and the arithmetic between them is the tree's.
2. THE PREMISE: the raw listing really is one larger than the population, so the
   exclusion is the whole difference and not a detail covering for a stale
   figure.
3. A CONTROL BY VALUE on the pre-fix blob `a6fb53e7`: it states the three figures
   and NOT the basis, so this arm fails on the document that had the defect and
   cannot be satisfied by a document that merely repeats numbers.
4. A CONTROL THAT THE FIGURES DID NOT MOVE: the fix explains 71, it does not
   change it. A patch that "fixed" the mismatch by restating 72 would fail arm 1.
"""

import os
import re
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROADMAP = ROOT + "/docs/ROADMAP.md"

#: The roadmap as it stood with the defect present. Not `HEAD:` -- once this
#: lands, HEAD IS the fix, and a control that reads HEAD would be measuring the
#: repaired document.
PRE_FIX_BLOB = "a6fb53e7d4f57af60c7b1b89d96efcc449849eee"

MODULE_GLOB = "pqct"
CAMPAIGN_GLOB = "tools/mutate_*.py"


def blob(sha):
    out = subprocess.run(
        ["git", "-C", ROOT, "cat-file", "blob", sha],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
    assert out.strip(), "blob %s read as empty, so this control proves nothing" % sha
    return out


def read(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def git_ls(pattern):
    out = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "--", pattern],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
    return [l for l in out.split("\n") if l.strip()]


def item_line(doc):
    """The P4 mutation item, which is the line carrying the census."""
    for line in doc.split("\n"):
        if line.startswith("- [") and "Run adversarial mutation campaigns" in line:
            return line
    raise AssertionError(
        "the roadmap no longer carries the mutation item, so this pin measures nothing")


#: The three figures, exactly as the sentence states them.
FIGURES_RE = re.compile(
    r"`pqct/` holds \*\*(?P<modules>\d+)\*\* modules and `tools/` holds "
    r"\*\*(?P<campaigns>\d+)\*\* `mutate_\*\.py` files, so "
    r"\*\*(?P<uncampaigned>\d+)\*\* modules have no campaign")


def stated_figures(line):
    m = FIGURES_RE.search(line)
    return None if not m else {k: int(v) for k, v in m.groupdict().items()}


def stated_basis(line):
    """Whether the sentence states WHY its figure is one less than the listing.

    Requires the exclusion BY NAME and the raw count it explains. A basis that
    names neither is a sentence asking to be trusted rather than checked, which
    is what the defect was.
    """
    m = FIGURES_RE.search(line)
    if not m:
        return None
    tail = line[m.end():m.end() + 700]
    names_exclusion = "__init__.py" in tail
    names_raw = bool(re.search(r"\b72\b", tail))
    return {"names_exclusion": names_exclusion, "names_raw": names_raw}


def measure():
    raw = len(git_ls(MODULE_GLOB + "/*.py"))
    mods = [r.rsplit("/", 1)[-1][:-3] for r in git_ls(MODULE_GLOB + "/*.py")
            if r.rsplit("/", 1)[-1] != "__init__.py"]
    camps = [r.rsplit("/", 1)[-1][len("mutate_"):-len(".py")]
             for r in git_ls(CAMPAIGN_GLOB)]
    un = sorted(set(mods) - set(camps))
    return {"raw": raw, "modules": len(mods), "campaigns": len(camps),
            "uncampaigned": len(un), "names": un}


# ---------------------------------------------------------------- the guards

def test_the_sentence_states_the_basis_for_its_own_figure():
    """THE GUARD. 71 is the population; the listing is 72; the sentence says so."""
    line = item_line(read(ROADMAP))
    basis = stated_basis(line)
    assert basis is not None, (
        "the census figures are gone from the mutation item, so a reader is back "
        "to no number at all")
    assert basis["names_exclusion"], (
        "the sentence states a module count but not that the population drops "
        "pqct/__init__.py, so a reader running the obvious command gets one more "
        "than the figure and cannot tell which is wrong")
    assert basis["names_raw"], (
        "the sentence names the exclusion but not the raw count it explains, so "
        "the reader still has to run the command to discover the difference")


def test_the_exclusion_is_the_whole_difference():
    """THE PREMISE. If the raw listing were two larger, the basis would be incomplete."""
    m = measure()
    assert m["raw"] - m["modules"] == 1, (
        "the raw listing is %d and the population is %d, a difference of %d -- so "
        "the stated exclusion is not the whole difference and the sentence's basis "
        "is now incomplete" % (m["raw"], m["modules"], m["raw"] - m["modules"]))


def test_the_stated_figures_are_the_measured_ones():
    """The fix explains 71; it must not have quietly restated it as 72."""
    stated = stated_figures(item_line(read(ROADMAP)))
    m = measure()
    assert stated == {"modules": m["modules"], "campaigns": m["campaigns"],
                      "uncampaigned": m["uncampaigned"]}, (
        "the item states %r and the tree measures modules=%d campaigns=%d "
        "uncampaigned=%d" % (stated, m["modules"], m["campaigns"], m["uncampaigned"]))


def test_the_arithmetic_holds_at_the_raw_count_too():
    """72 - 13 = 59, which is why the unstated exclusion produced a wrong figure."""
    m = measure()
    assert m["raw"] - m["campaigns"] == m["uncampaigned"] + 1, (
        "the raw listing minus campaigns is %d and the stated population is %d, so "
        "the off-by-one the basis explains has moved"
        % (m["raw"] - m["campaigns"], m["uncampaigned"]))


def test_the_denial_was_retired_with_the_population_at_zero():
    """The denial list must not have been edited into agreement with the figures.

    Since 2026-12-25 every module has a campaign and the item denies none, so
    the arm checks the state that replaced the denial: the measured population
    of un-campaigned modules is empty, the item states 0, and the two modules
    the last denial named are among the campaigns rather than quietly dropped.
    """
    m = measure()
    assert m["names"] == [], (
        "the tree has un-campaigned modules %r, but the item no longer names any"
        % (m["names"],))
    stated = stated_figures(item_line(read(ROADMAP)))
    assert stated is not None and stated["uncampaigned"] == 0, (
        "the item states %r, not a population of zero" % (stated,))
    for name in ("protocol1_rejection_audit", "protocol1_sampled"):
        assert os.path.isfile(os.path.join(ROOT, "tools", "mutate_%s.py" % name)), (
            "%s was the last module the denial named and it has no campaign, so "
            "the denial was retired while still true" % name)


# ---------------------------------------------------------------- the controls

def test_control_the_pre_fix_sentence_states_no_basis():
    """BY VALUE on a6fb53e7. The document that had the defect fails this arm."""
    line = item_line(blob(PRE_FIX_BLOB))
    stated = stated_figures(line)
    assert stated is not None, (
        "the pre-fix blob does not carry the census figures, so this control is "
        "measuring the wrong document and proves nothing")
    assert stated == {"modules": 71, "campaigns": 13, "uncampaigned": 58}, (
        "the pre-fix blob states %r, so it is not the document this pin was "
        "written against" % (stated,))
    basis = stated_basis(line)
    assert basis is not None, "the pre-fix blob carries no census sentence"
    assert not basis["names_exclusion"], (
        "the pre-fix blob already names the exclusion, so the guard above would "
        "have passed on the defective document and is vacuous")
    assert not basis["names_raw"], (
        "the pre-fix blob already states the raw count, so the guard above would "
        "have passed on the defective document and is vacuous")


def test_control_the_pre_fix_sentence_cannot_be_reconciled_with_its_command():
    """The defect as a reader met it: the figure and the command disagree.

    This measures the FAILURE MODE rather than the presence of a word. The
    pre-fix sentence's 71 is correct for the population, and its raw command
    returns one more, with nothing on the page saying why.
    """
    line = item_line(blob(PRE_FIX_BLOB))
    stated = stated_figures(line)
    assert stated["modules"] == 71
    m = measure()
    assert stated["modules"] != m["raw"], (
        "the pre-fix figure equals the raw listing, so there was no mismatch for "
        "the basis to explain and this control proves nothing")
    assert m["raw"] - stated["modules"] == 1, (
        "the pre-fix figure differs from the raw listing by %d, not the single "
        "excluded file this pin records"
        % (m["raw"] - stated["modules"]))


def test_control_a_restated_figure_fails_the_guard():
    """A patch that 'fixed' the mismatch by printing 72 instead of explaining it.

    Driven on a synthetic line rather than the file, so this arm measures the
    guard's discrimination and never edits the roadmap.
    """
    honest = (
        "`pqct/` holds **71** modules and `tools/` holds **13** `mutate_*.py` "
        "files, so **58** modules have no campaign (re-derived: "
        "`git ls-files -- 'pqct/*.py'` returns 72, and the population drops "
        "`pqct/__init__.py`)")
    restated = (
        "`pqct/` holds **72** modules and `tools/` holds **13** `mutate_*.py` "
        "files, so **59** modules have no campaign")
    assert stated_basis(honest)["names_exclusion"] is True
    assert stated_basis(honest)["names_raw"] is True
    assert stated_basis(restated) is not None, (
        "the restated line no longer parses, so this control is not measuring the "
        "same shape the guard reads")
    assert stated_basis(restated)["names_exclusion"] is False, (
        "a line that restates 72 without the exclusion passes the guard, so the "
        "guard is measuring the number and not the basis")
