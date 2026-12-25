"""THE P4 MUTATION LINE DESCRIBED ONE CAMPAIGN WHILE THE TREE HELD TWO.

THE DEFECT, MEASURED 2026-12-08 AT bcbd16c
-------------------------------------------
`bcbd16c` added `tools/mutate_relations.py` and its survivors pin. The roadmap's
P4 mutation item was not touched, so it kept saying

    **STARTED, one module covered, ...**
    ... only `range_policy` has been campaigned, and the modules that carry the
    cryptographic surface -- `relations`, `protocol5`, ... -- have no campaign
    at all

while `tools/` held `mutate_range_policy.py` and `mutate_relations.py`. Two
sentences, both false in the direction that matters: a reader would conclude
`relations` was unmeasured and re-run work that already existed, and would
under-count the campaign surface by half. This is the same stale-item defect the
P4 ticks were corrected for at `6ee9aa6` -- a tick that outlived its evidence, and
evidence that outlived its tick -- and the same reason it keeps happening: the
document is prose and nothing read it.

So this file reads it. It does not check that the prose is NICELY WORDED; it
checks that the four things the prose asserts are still true of the tree, and it
fails in BOTH directions:

  1. every `tools/mutate_*.py` on disk is named by the item   (no silent extra)
  2. every `tools/mutate_*.py` the item names exists on disk   (no phantom)
  3. the stated count word equals the number of campaigns      (no drift)
  4. every module the item calls un-campaigned still is        (no stale denial)

Arm 4 is the one that would have caught this: the doc denied `relations` had a
campaign while its campaign file sat on disk.

WHY THE CONTROL RUNS ON A PINNED BLOB
------------------------------------
The pre-fix document is materialised from literal blob `b798bc2e`, never `HEAD:`
-- that becomes the fix the moment this is committed. The control asserts the SAME
four predicates against the OLD document and requires three of them to fail BY
VALUE (wrong count, missing campaign name, stale denial). A control that merely
asserted an old string would pass if the string changed for an unrelated reason.

It also asserts the pre-fix document's own parse still yields a count word, so a
control that failed because the parser could not read it -- failing by ABSENCE --
is caught instead of being counted as a demonstration.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROADMAP = REPO / "docs" / "ROADMAP.md"

#: `docs/ROADMAP.md` at bcbd16c, before this correction. LITERAL, never `HEAD:`.
PRE_FIX_ROADMAP_BLOB = "b798bc2e6fb6d66e7752bc4694f40f8af07cf1e8"

#: The mutation item, as the document starts the line.
ITEM_PREFIX = "Run adversarial mutation campaigns."

#: Count words the item may use. Deliberately small: if a third campaign lands and
#: nobody writes "THREE", the count arm fails and a human decides the wording
#: rather than the parser guessing at "a few".
COUNT_WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4,
    "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17,
    "eighteen": 18, "nineteen": 19, "twenty": 20, "twenty-one": 21, "twenty-two": 22, "twenty-three": 23, "twenty-four": 24, "twenty-five": 25, "twenty-six": 26, "twenty-seven": 27, "twenty-eight": 28, "twenty-nine": 29, "thirty": 30, "thirty-one": 31, "thirty-two": 32, "thirty-three": 33, "thirty-four": 34, "thirty-five": 35, "thirty-six": 36, "thirty-seven": 37, "thirty-eight": 38, "thirty-nine": 39, "forty": 40, "forty-one": 41, "forty-two": 42, "forty-three": 43, "forty-four": 44, "forty-five": 45, "forty-six": 46, "forty-seven": 47, "forty-eight": 48, "forty-nine": 49, "fifty": 50, "fifty-one": 51, "fifty-two": 52, "fifty-three": 53, "fifty-four": 54, "fifty-five": 55, "fifty-six": 56, "fifty-seven": 57, "fifty-eight": 58, "fifty-nine": 59, "sixty": 60, "sixty-one": 61, "sixty-two": 62, "sixty-three": 63, "sixty-four": 64, "sixty-five": 65, "sixty-six": 66, "sixty-seven": 67, "sixty-eight": 68, "sixty-nine": 69, "seventy": 70, "seventy-one": 71,
}

COUNT_RE = re.compile(r"STARTED,\s*([A-Za-z]+(?:-[A-Za-z]+)?)\s+modules?\s+covered")
TOOL_RE = re.compile(r"tools/(mutate_[A-Za-z0-9_]+\.py)")
#: "— `a`, `b`, `c`, `d` — have no campaign at all"
#: "— `a`, `b` — have no campaign at all" AND "— `a` — has no campaign at all".
#:
#: THE SINGULAR IS NOT A LOOPHOLE, IT IS GRAMMAR. When the un-campaigned list
#: shrinks to one module, "The remaining one — `x` — have no campaign" is wrong
#: English and the honest sentence uses "has". The first version of this regex
#: accepted only "have", so the arm went red the moment a fifth campaign landed
#: and left exactly one module behind -- and the failure message claimed "the
#: item no longer names any un-campaigned module" while the item named one
#: plainly. The check itself is unchanged: the captured name is still resolved
#: against `tools/mutate_<module>.py`, so a module that DOES have a campaign is
#: still caught however the sentence is worded.
#: THE SEPARATOR BETWEEN THE LAST TWO NAMES IS " and ", AND `[,\s]+` CANNOT SPAN
#: IT. MEASURED 2026-12-08 at 093afc6: the item names FOUR un-campaigned modules
#:
#:     ... `wire_codec`, `tx_envelope`, `balance_transcript` and `parameters`
#:         have no campaign at all
#:
#: and denied_campaigns() returned ['parameters'] -- ONE of four. The class was
#: `(?:`name`[,\s]+){1,8}?` with a LAZY quantifier, so it matched the shortest run
#: that could reach the phrase, which is the single final name. Arm 4 below
#: therefore checked one module and read as if it had checked the list: three
#: stale denials (wire_codec, tx_envelope, balance_transcript) were invisible, and
#: the day one of those gained a campaign the arm would still have passed.
#:
#: The fix names the separators instead of guessing at whitespace: a comma, a
#: comma-and, or a bare "and", each with optional surrounding space. The capture is
#: GREEDY so it takes the whole run, and the quantifier is bounded so a malformed
#: item cannot run away.
NO_CAMPAIGN_RE = re.compile(
    r"((?:`[A-Za-z0-9_]+`(?:\s*(?:,\s*and|,|and)\s+|\s*,\s*|\s+)){1,8})"
    r"(?:--|—)?\s*ha(?:ve|s) no campaign at all")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def item_line(doc: str) -> str:
    """The roadmap line carrying the mutation item, whatever its checkbox state."""
    for line in doc.split("\n"):
        if line.startswith("- [") and ITEM_PREFIX in line:
            return line
    raise AssertionError(
        "the roadmap no longer carries a %r line, so this pin is measuring "
        "nothing" % ITEM_PREFIX)


def campaigns_on_disk() -> list[str]:
    """Every `tools/mutate_*.py`, repo-relative and sorted."""
    return sorted(p.relative_to(REPO).as_posix()
                  for p in (REPO / "tools").glob("mutate_*.py"))


def cited_campaigns(line: str) -> list[str]:
    """Every `tools/mutate_*.py` path the item names, repo-relative and deduped.

    THE PREFIX GOES BACK ON. My first version returned the regex capture alone,
    which is the BASENAME (`mutate_range_policy.py`), while `campaigns_on_disk()`
    returns repo-relative paths (`tools/mutate_range_policy.py`) -- so three arms
    compared two different spellings of the same file and failed with
    `['mutate_range_policy.py'] != ['tools/mutate_range_policy.py']`. Nothing was
    wrong with the document; the instrument disagreed with itself about how to
    name a file. One spelling is now used on both sides.
    """
    return sorted({("tools/" + m) for m in TOOL_RE.findall(line)})


def stated_count(line: str) -> int:
    """The count word the item puts in front of 'modules covered'."""
    m = COUNT_RE.search(line)
    assert m, (
        "the mutation item no longer states a count as '<WORD> module(s) "
        "covered'; the count arm cannot read a number, which is not the same as "
        "the number being right: %r" % (line[:160],))
    word = m.group(1).lower()
    assert word in COUNT_WORDS, (
        "the item states the count as %r, which this pin cannot convert to a "
        "number; use a digit-free count word it knows (%s)"
        % (word, ", ".join(sorted(COUNT_WORDS))))
    return COUNT_WORDS[word]


def denied_campaigns(line: str) -> list[str]:
    """Modules the item calls un-campaigned, as bare module names."""
    m = NO_CAMPAIGN_RE.search(line)
    if not m:
        return []
    return sorted(re.findall(r"`([A-Za-z0-9_]+)`", m.group(1)))


def has_campaign(module: str) -> bool:
    return (REPO / "tools" / ("mutate_%s.py" % module)).is_file()


def pre_fix_doc() -> str:
    """`docs/ROADMAP.md` at the pinned blob, as text."""
    out = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", PRE_FIX_ROADMAP_BLOB],
        capture_output=True, check=True)
    doc = out.stdout.decode("utf-8")
    assert "TWO modules covered" not in doc, (
        "the pinned blob already carries this correction, so the control is "
        "measuring the fixed document and proves nothing")
    return doc


# -------------------------------------------------------------------- the arms


def test_every_campaign_on_disk_is_named_by_the_item():
    """Direction 1: a campaign the document does not name is invisible to readers."""
    line = item_line(read(ROADMAP))
    on_disk = campaigns_on_disk()
    assert on_disk, "no tools/mutate_*.py found, so this arm would pass vacuously"
    cited = cited_campaigns(line)
    missing = [p for p in on_disk if p not in cited]
    assert not missing, (
        "these campaigns exist and the roadmap's mutation item never names them, "
        "so a reader concludes the module is unmeasured: %s" % (missing,))


def test_every_campaign_the_item_names_exists_on_disk():
    """Direction 2: a cited path that does not exist is a phantom claim."""
    line = item_line(read(ROADMAP))
    phantom = [p for p in cited_campaigns(line) if not (REPO / p).is_file()]
    assert not phantom, (
        "the roadmap cites campaign files that do not exist: %s" % (phantom,))


def test_the_stated_count_matches_the_number_of_campaigns():
    """Arm 3: the count word is a claim, and it drifted by exactly one."""
    line = item_line(read(ROADMAP))
    got = stated_count(line)
    want = len(campaigns_on_disk())
    assert got == want, (
        "the item says %d module(s) are covered and %d campaign(s) exist: %s"
        % (got, want, campaigns_on_disk()))


def module_population() -> list[str]:
    """Every `pqct/<module>.py` except `__init__.py`, as bare module names."""
    return sorted(p.stem for p in (REPO / "pqct").glob("*.py")
                  if p.name != "__init__.py")


def test_every_module_called_uncampaigned_still_is():
    """Arm 4: the stale denial -- this is the arm the real defect tripped.

    TWO BRANCHES, AND NEITHER MAY PASS BY MEASURING NOTHING. While the item
    denies a campaign to some module, every denied module is resolved against
    `tools/mutate_<module>.py`. Since 2026-12-25 every module has a campaign and
    the item denies none, so the arm checks the claim that replaced the denial:
    the population is complete. Before that date this arm asserted the denial
    list was non-empty, which was right while there was something to deny and
    would now fail on the very state the campaigns were working toward.
    """
    line = item_line(read(ROADMAP))
    denied = denied_campaigns(line)
    if denied:
        wrong = [m for m in denied if has_campaign(m)]
        assert not wrong, (
            "the item says these modules have no campaign at all, and each has "
            "a tools/mutate_<module>.py: %s" % (wrong,))
        return
    population = module_population()
    assert population, "no pqct/*.py found, so this branch would pass vacuously"
    missing = [m for m in population if not has_campaign(m)]
    assert not missing, (
        "the item denies no module a campaign, so it reads as if every module "
        "has one, and these modules have no tools/mutate_<module>.py: %s"
        % (missing,))


# ----------------------------------------------------------------- the control


def test_control_the_pre_fix_document_fails_these_arms_by_value():
    """THE NEGATIVE CONTROL: the old document, the same four predicates.

    It must fail by VALUE and not by breakage: the parse has to succeed first, so
    an unreadable old document cannot be mistaken for a discredited one.
    """
    line = item_line(pre_fix_doc())

    # The instrument works on the old text: it reads a count and a name.
    assert stated_count(line) == 1, (
        "the pre-fix document did not state 'one module covered', so this "
        "control is not measuring the defect it was written for")
    assert cited_campaigns(line) == ["tools/mutate_range_policy.py"], (
        "the pre-fix document cited a different set of campaigns than expected: %s"
        % (cited_campaigns(line),))

    # ...and the same predicates the guard uses now fail, by value.
    on_disk = campaigns_on_disk()
    uncited = [p for p in on_disk if p not in cited_campaigns(line)]
    assert uncited, (
        "the pre-fix document already named every campaign on disk, so the "
        "correction this file exists for was not needed")
    assert stated_count(line) != len(on_disk), (
        "the pre-fix count already matched the tree; the defect was not a count")

    stale = [m for m in denied_campaigns(line) if has_campaign(m)]
    assert stale, (
        "the pre-fix document did not deny any module that has a campaign, so "
        "the stale-denial arm was never exercised by the control")
    assert "relations" in stale, (
        "the pre-fix document's stale denial did not include relations, which is "
        "the exact sentence bcbd16c falsified: %s" % (stale,))
