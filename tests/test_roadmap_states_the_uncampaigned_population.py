"""THE DENIAL LIST NAMED FOUR MODULES AND THE TREE HAS FIFTY-EIGHT.

THE DEFECT, MEASURED 2026-12-09 at `ff5efdc`
---------------------------------------------
`docs/ROADMAP.md`'s P4 mutation item carries a denial list. It opened:

    The modules with no campaign at all remain numerous and are named here so
    the denial stays checkable: `challenge`, `encoding`, `gaussian` and
    `matrix_generation` have no campaign at all.

Both halves of that sentence are about a POPULATION, and only one of them is a
claim an instrument can check:

  * "have no campaign at all" is checkable per NAME, and
    `test_every_module_called_uncampaigned_still_is` does check it -- four names,
    four disk checks, both directions. It passed the whole time.
  * "remain numerous and are named here" is a claim about how many there ARE,
    and nothing read it. Measured off the tree. The exclusion is part of the
    measurement and not a detail of it: `pqct/__init__.py` is not a module with
    or without a campaign, so the population drops it and the raw listing is one
    larger. BOTH numbers are stated, because the one-file difference is exactly
    this file's own defect -- a figure that agrees with one unstated slice and
    disagrees with the command printed beside it:

        git ls-files -- pqct/*.py                     72
        (that listing, excluding pqct/__init__.py)    71
        git ls-files -- tools/mutate_*.py             71
        modules with no campaign                       0   = 71 - 71

    So the item names FOUR of the FIFTY-EIGHT modules it denies a campaign, and
    the word standing in for the other fifty-four is "numerous". A reader asking
    "is module X measured?" gets an answer from this item for 17 of 71 modules
    and no answer for the rest -- and the sentence says the opposite, that the
    denial is CHECKABLE.

WHY THE EXISTING ARMS COULD NOT SEE IT
--------------------------------------
The stale-denial arm is written over `denied_campaigns(line)`, which returns
what the document STATES. A document that states four names truthfully satisfies
it completely, because the arm's question is "is every stated denial still true"
and never "is every un-campaigned module stated". That is the population-versus-
sample shape this repository keeps finding: the instrument checked its own
subject and reported the count of what it had already been handed.

This is NOT the same defect the same item already records twice (`6ee9aa6`,
`79a756b`). Those were a stale DENIAL and a stale ORDINAL -- both wrong about a
name the document had written down. This one is a claim the document made by
OMISSION, which no name-based arm can reach.

WHAT IS PINNED
--------------
1. The three numbers in the population sentence equal what the tree measures
   NOW, computed from `git ls-files`, never recited from the sentence. A
   campaign landing without the sentence moving reddens this arm.
2. The arithmetic: un-campaigned == modules - campaigns, and the four named
   modules are a STRICT SUBSET of that population. If a named module ever gains
   a campaign, arm 2 reddens before the stale-denial arm has to.
3. (Superseded 2026-12-25, see THE END STATE.) The named four still had no
   campaign file -- the kept arm, so the fix could not have made the denial
   list stop being true.
4. CONTROL BY VALUE: the pre-fix blob `2d134a80` is materialised and the same
   extractor is run over it. It must state NO population at all, and its
   denial clause must not answer "how many modules are un-campaigned". A control
   that merely asserted a missing string would pass if the string changed for an
   unrelated reason; this one asserts the MEASUREMENT is absent, which is the
   property the defect is about.

THE END STATE, 2026-12-25
-------------------------
The last two denied modules (`protocol1_rejection_audit`, `protocol1_sampled`)
gained campaigns, so the population is ZERO and the item denies nothing. The
pins above were written while the denial list was a strict SAMPLE of a larger
population; that premise no longer holds of the current document, and asserting
it would fail on the very state the campaigns were working toward. So:

  * the population sentence is still read and still recomputed (71, 71, 0);
  * the sample-versus-population pins now run on LAST_DENIAL_BLOB, the last
    roadmap that carried a denial (five un-campaigned, two named), so the
    property they measure is still measured on a real document;
  * the current item must name no module, and every name the last list carried
    must now have a campaign, so the list cannot have been retired while true;
  * the anti-vacuity pin branches: a non-zero population must exceed the names,
    a zero population must come with no names and an empty measured set.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

ROADMAP = os.path.join(ROOT, "docs", "ROADMAP.md")

#: The document exactly before the population sentence was added. A LITERAL
#: blob, never `HEAD:` -- once this lands, HEAD IS the fix.
PRE_FIX_BLOB = "2d134a800a72f4a5601bb31fb246a3eeeb8cbb8f"

#: THIS file before the reproduction-block fix, as a literal blob sha like
#: PRE_FIX_BLOB rather than `HEAD:` -- once this lands, HEAD IS the fix. The
#: control reads it through `git cat-file`, so the past state is re-derivable
#: from the repository instead of from a snapshot pasted into a test.
PRE_FIX_SELF = "755307a7e5b2951162cde9da3ba52cbb88b37dc8"

MODULE_GLOB = "pqct"
CAMPAIGN_GLOB = "tools/mutate_*.py"


# ------------------------------------------------------------ the measurement

def _git_ls_files(pattern):
    """Repo-relative files matching a git pathspec.

    `git ls-files` rather than a filesystem glob: the population a reader gets is
    the set git is willing to hand over, and an untracked scratch module is not
    part of a document's claim about the tree.
    """
    out = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "--", pattern],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
    return [l for l in out.split("\n") if l.strip()]


def module_population():
    """Every `pqct/<module>.py`, as bare module names."""
    names = []
    for rel in _git_ls_files("pqct/*.py"):
        base = rel.rsplit("/", 1)[-1]
        if base == "__init__.py":
            continue
        names.append(base[:-3])
    return sorted(names)


def campaigns_on_disk():
    """Every `tools/mutate_<module>.py`, as bare module names."""
    return sorted(
        rel.rsplit("/", 1)[-1][len("mutate_"):-len(".py")]
        for rel in _git_ls_files(CAMPAIGN_GLOB)
    )


def uncampaigned():
    return sorted(set(module_population()) - set(campaigns_on_disk()))


# --------------------------------------------------------------- the document

def read(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def pre_fix_doc():
    out = subprocess.run(
        ["git", "-C", ROOT, "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
    assert "THESE FOUR ARE NOT THE POPULATION" not in out, (
        "the pinned blob already carries the population sentence, so the control "
        "is measuring the fixed document and proves nothing")
    return out


def item_line(doc):
    """The roadmap line carrying the P4 mutation item."""
    for line in doc.split("\n"):
        if line.startswith("- [") and "Run adversarial mutation campaigns." in line:
            return line
    raise AssertionError(
        "the roadmap no longer carries the mutation item, so this pin is "
        "measuring nothing")


#: The population sentence, as this pin reads it back. Each figure must be
#: present as a number and must equal the measurement -- a sentence stating a
#: different number is the drift this arm exists to catch.
POPULATION_RE = re.compile(
    r"`pqct/` holds \*\*(?P<modules>\d+)\*\* modules and `tools/` holds "
    r"\*\*(?P<campaigns>\d+)\*\* `mutate_\*\.py` files, so "
    r"\*\*(?P<uncampaigned>\d+)\*\* modules have no campaign")


def stated_population(line):
    """The three figures the item states, or None when it states none."""
    m = POPULATION_RE.search(line)
    if not m:
        return None
    return {k: int(v) for k, v in m.groupdict().items()}


#: The names the LAST denial list carried (LAST_DENIAL_BLOB). A snapshot, not a
#: derived count, so a parser that under-reads cannot satisfy it by agreeing
#: with itself.
NAMED = ["protocol1_rejection_audit", "protocol1_sampled"]

#: The last roadmap that carried a denial list, as a literal blob.
LAST_DENIAL_BLOB = "548eb76d6037f30a47377be46125efe7b97e3d1d"


def last_denial_doc():
    return subprocess.run(
        ["git", "-C", ROOT, "cat-file", "blob", LAST_DENIAL_BLOB],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
PRE_FIX_NAMED = ["challenge", "encoding", "gaussian", "matrix_generation"]


def denied_names(line):
    """Modules the item calls un-campaigned, as bare names."""
    m = re.search(
        r"((?:`[A-Za-z0-9_]+`(?:\s*(?:,\s*and|,|and)\s+|\s*,\s*|\s+)){1,8})"
        r"(?:--|—)?\s*ha(?:ve|s) no campaign at all", line)
    if not m:
        return []
    return sorted(re.findall(r"`([A-Za-z0-9_]+)`", m.group(1)))


# ---------------------------------------------------------------- the guards

def test_the_stated_population_is_the_measured_one():
    """THE GUARD. Every figure the item states, recomputed from the tree.

    This is the arm the defect needed: the four names were true and the sentence
    was still false, because the sentence made a claim about a COUNT and nothing
    read it.
    """
    stated = stated_population(item_line(read(ROADMAP)))
    assert stated is not None, (
        "the mutation item no longer states how many modules it denies a "
        "campaign, so a reader is back to reading a word like 'numerous' as if "
        "it were a figure")
    measured = {
        "modules": len(module_population()),
        "campaigns": len(campaigns_on_disk()),
        "uncampaigned": len(uncampaigned()),
    }
    assert stated == measured, (
        "the item states %r and the tree measures %r. A campaign landing, a "
        "module being added, or a module being removed each move the population, "
        "and the sentence is the only thing that tells a reader how big it is: "
        "%r" % (stated, measured, (stated, measured)))


def test_the_arithmetic_holds_and_the_named_are_a_subset():
    """The population is a set the names sit INSIDE, not the set itself.

    If the item ever names a module that is NOT un-campaigned, or claims a
    population smaller than its own denial list, this reddens before the
    stale-denial arm is asked to notice.
    """
    pop = uncampaigned()
    stated = stated_population(item_line(read(ROADMAP)))
    assert stated is not None, "no stated population to check the arithmetic of"

    assert stated["modules"] - stated["campaigns"] == stated["uncampaigned"], (
        "the item's own three figures do not agree with each other: %d - %d "
        "!= %d" % (stated["modules"], stated["campaigns"],
                   stated["uncampaigned"]))
    assert stated["uncampaigned"] == len(pop), (
        "the item says %d modules have no campaign; the tree measures %d"
        % (stated["uncampaigned"], len(pop)))

    named = denied_names(item_line(read(ROADMAP)))
    extra = [n for n in named if n not in pop]
    assert extra == [], (
        "the item calls %r un-campaigned and the tree disagrees -- that is the "
        "stale-denial defect, and it belongs to the arm written for it, not to "
        "this one" % (extra,))

    # The sample-versus-population premise, on the last document that had a
    # sample: its names sit strictly inside its own stated population.
    last = item_line(last_denial_doc())
    last_named = denied_names(last)
    last_stated = stated_population(last)
    assert last_named == NAMED, (
        "the last denial list reads %r, not the names this pin snapshots"
        % (last_named,))
    assert last_stated is not None and len(last_named) < last_stated["uncampaigned"], (
        "the last denial document named %r against a stated population of %r, "
        "so it was not a sample" % (last_named, last_stated))


def test_the_last_named_modules_were_retired_with_campaigns():
    """The kept arm, at the end state: the list was retired, not left stale.

    Until 2026-12-25 this asserted the named modules had no campaign. Both
    gained one, so the arm now asserts what that retirement requires: the
    current item names none of them, and each has a campaign file.
    """
    on_disk = set(campaigns_on_disk())
    missing = [n for n in NAMED if n not in on_disk]
    assert missing == [], (
        "%r was retired from the denial list but has no campaign, so the list "
        "was dropped while still true" % (missing,))
    still = denied_names(item_line(read(ROADMAP)))
    assert still == [], (
        "the item still denies %r a campaign; every one of them has a "
        "campaign file" % (still,))


def test_the_population_is_not_silently_the_four_names():
    """Anti-vacuity for the sentence itself.

    A population sentence that reported 4 would satisfy the regex and be the
    defect restated in digits. The stated population must be strictly larger
    than the denial list, measured rather than asserted against a constant.
    """
    line = item_line(read(ROADMAP))
    stated = stated_population(line)
    assert stated is not None, "no stated population"
    named = denied_names(line)
    if stated["uncampaigned"]:
        assert stated["uncampaigned"] > len(named), (
            "the item states %d un-campaigned modules while naming %d -- a "
            "population equal to its own sample is the original sentence "
            "wearing digits" % (stated["uncampaigned"], len(named)))
    else:
        assert named == [] and uncampaigned() == [], (
            "the item states a population of zero while naming %r and the tree "
            "measures %r un-campaigned" % (named, uncampaigned()))


# ------------------------------------------------------------------ controls

def test_control_the_pre_fix_item_states_no_population():
    """CONTROL BY VALUE. The pre-fix blob cannot answer the question this pins.

    It must fail for the reason the defect gives -- the measurement is ABSENT --
    and not because a string moved.
    """
    line = item_line(pre_fix_doc())
    assert stated_population(line) is None, (
        "the pre-fix document states a population, so the control is measuring "
        "a document that already had the fix and proves nothing")

    # And the absence is load-bearing: the pre-fix sentence still reads as if
    # its four names WERE the population.
    assert "remain numerous" in line, (
        "the pre-fix item no longer carries the word this defect turns on, so "
        "the control is not measuring the defect")
    named = denied_names(line)
    assert named == PRE_FIX_NAMED, (
        "the pre-fix item named %r, so the control is not measuring the same "
        "denial list" % (named,))
    # On TODAY's tree every module the pre-fix document denies has a campaign,
    # and it states no population a reader could check that against.
    stale = [n for n in named if n in set(campaigns_on_disk())]
    assert stale == named, (
        "on today's tree the pre-fix document's denials %r are not all stale: "
        "%r" % (named, stale))


def test_control_the_two_documents_would_disagree_by_value():
    """The control and the guard read the SAME question off different bytes.

    Stated as its own arm so a future edit that makes `stated_population` return
    a truthy value for both documents cannot pass silently.
    """
    current = stated_population(item_line(read(ROADMAP)))
    pre = stated_population(item_line(pre_fix_doc()))
    assert current is not None and pre is None, (
        "the extractor does not separate the two documents: current=%r pre=%r"
        % (current, pre))
    # The collapse check, where a list still exists to collapse onto: the last
    # denial document's population must not equal its own named sample.
    last = stated_population(item_line(last_denial_doc()))
    assert last is not None and last["uncampaigned"] != len(NAMED), (
        "the last denial document's stated population %r collapsed onto its "
        "own denial list, which is the defect expressed in digits" % (last,))

# ------------------------------------------------- the reproduction block

#: The docstring's own reproduction block, as this pin reads it back. The fixed
#: form states the RAW listing count AND the exclusion that closes the gap, so
#: the command a reader retypes and the figure beside it cannot disagree.
BLOCK_RE = re.compile(
    r"git ls-files -- pqct/\*\.py\s+(?P<raw>\d+)\s*\n\s*"
    r"\(that listing, excluding pqct/__init__\.py\)\s+(?P<mods>\d+)\s*\n\s*"
    r"git ls-files -- tools/mutate_\*\.py\s+(?P<camps>\d+)\s*\n\s*"
    r"modules with no campaign\s+(?P<uncamp>\d+)")


def reproduction_block(doc):
    """The four figures the docstring's reproduction block states, or None."""
    m = BLOCK_RE.search(doc)
    if not m:
        return None
    return {k: int(v) for k, v in m.groupdict().items()}


def test_the_reproduction_block_reproduces_its_own_figures():
    """THE DEFECT THIS FIXES: the block printed a command that disagrees.

    MEASURED 2026-12-10 at 891c8e7. The docstring introduced its figures with
    "Measured off the tree:" and then printed:

        git ls-files -- pqct/*.py           71

    Run verbatim, that command returns 72. The figure 71 is correct for the
    population the CENSUS builds -- `module_population()` drops `__init__.py` --
    but the block never said so, so a reader re-deriving the number got 72, and
    72 - 13 is 59 un-campaigned, not the 58 stated. Every figure in the sentence
    was right and the sentence could not be checked.

    This is this module's own defect one layer down: its prose warns that a
    number agreeing with one unstated slice is not a measurement a second
    implementation can act on, and then states two such numbers. The pin asserts
    the RAW count the command returns AND the exclusion that explains it, so
    neither half can drift alone.
    """
    stated = reproduction_block(read(os.path.abspath(__file__)))
    assert stated is not None, (
        "the reproduction block is gone or no longer states both the raw "
        "listing count and the exclusion, so a reader is back to a command "
        "whose output does not match the figure beside it")
    measured = {
        "raw": len(_git_ls_files(MODULE_GLOB + "/*.py")),
        "mods": len(module_population()),
        "camps": len(campaigns_on_disk()),
        "uncamp": len(uncampaigned()),
    }
    assert stated == measured, (
        "the reproduction block states %r and the tree measures %r -- the block "
        "prints the command, so its numbers must be that command's output"
        % (stated, measured))
    assert stated["raw"] - stated["mods"] == 1, (
        "the raw listing and the module population differ by %d, so the stated "
        "exclusion is not the whole difference"
        % (stated["raw"] - stated["mods"],))


def test_control_the_pre_fix_block_cannot_reproduce_its_figure():
    """CONTROL BY VALUE, over the pre-fix blob rather than a frozen literal.

    The blob is the file at HEAD before this fix, materialised through
    `git cat-file` exactly as `pre_fix_doc` does for the roadmap, so the control
    is re-derivable from the repository instead of relying on a snapshot pasted
    into a test. It must fail for the defect's own reason: the block's figure is
    the RAW listing count minus nothing, i.e. it disagrees with the command it
    prints.
    """
    blob = subprocess.run(
        ["git", "-C", ROOT, "rev-parse", PRE_FIX_SELF],
        capture_output=True, check=True,
    ).stdout.decode().strip()
    assert len(blob) == 40, "PRE_FIX_SELF is not a blob sha: %r" % (blob,)
    old = subprocess.run(
        ["git", "-C", ROOT, "cat-file", "blob", PRE_FIX_SELF],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
    assert "excluding pqct/__init__.py" not in old, (
        "the pinned pre-fix blob already carries the exclusion, so the control "
        "is measuring the fixed document and proves nothing")

    m = re.search(
        r"git ls-files -- pqct/\*\.py\s+(?P<mods>\d+)\s*\n\s*"
        r"git ls-files -- tools/mutate_\*\.py\s+(?P<camps>\d+)\s*\n\s*"
        r"modules with no campaign\s+(?P<uncamp>\d+)", old)
    assert m is not None, (
        "the pre-fix block is not parseable, so this control is not measuring "
        "the defect")
    pre = {k: int(v) for k, v in m.groupdict().items()}

    raw_today = len(_git_ls_files(MODULE_GLOB + "/*.py"))
    assert pre["mods"] != raw_today, (
        "the pre-fix figure %d equals the raw listing count %d, so the pre-fix "
        "block WAS reproducible and there was no defect to fix"
        % (pre["mods"], raw_today))
    # AND THE FIGURES THEMSELVES WERE CORRECT, which is what makes this a
    # reproduction defect rather than an arithmetic one. The population really
    # was 71 and 71 - 13 really was 58; only the command printed beside them
    # disagreed. An earlier draft of this control asserted the ARITHMETIC was
    # wrong, and it failed on its own premise -- exactly the shape the module's
    # own prose warns about, a control that measures the wrong thing.
    assert pre["mods"] - pre["camps"] == pre["uncamp"], (
        "the pre-fix ARITHMETIC does not reconcile its own stated figures "
        "(%d - %d vs %d), so this control is measuring a different defect "
        "than the unreproducible-command one it names"
        % (pre["mods"], pre["camps"], pre["uncamp"]))
