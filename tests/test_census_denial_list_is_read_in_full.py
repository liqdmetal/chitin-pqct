"""The census arm that claimed to check a LIST read only its LAST name.

THE MEASURED DEFECT
-------------------
MEASURED 2026-12-08 at 093afc6. `docs/ROADMAP.md` names FOUR modules with no
mutation campaign at all:

    The modules with no campaign at all remain numerous and are named here so
    the denial stays checkable: `wire_codec`, `tx_envelope`,
    `balance_transcript` and `parameters` have no campaign at all

and `denied_campaigns()` returned

    ['parameters']

-- ONE of four. The class was

    ((?:`[A-Za-z0-9_]+`[,\\s]+){1,8}?)

with a LAZY quantifier, so it matched the shortest run of backticked names that
could reach the phrase. The separator between the last two names is the word
" and ", which `[,\\s]+` cannot span, so the only run that reaches
"have no campaign at all" is `parameters` alone.

WHY IT MATTERS, AND WHY IT IS THIS REPO'S STANDING CLASS
--------------------------------------------------------
`test_every_module_called_uncampaigned_still_is` exists to catch a STALE DENIAL:
a module the item calls un-campaigned that has since gained a
`tools/mutate_<module>.py`. It asserts over `denied_campaigns()`, so with three
of four names dropped it checked `parameters` and read as if it had checked the
list. The day `tx_envelope`, `wire_codec` or `balance_transcript` gained a
campaign, that arm would still have passed while the roadmap went on telling a
reader the module is unmeasured.

This is the instrument-disagrees-with-itself shape the same file already records
twice in its own comments (the basename-vs-path spelling, and the singular
"has" vs plural "have"). Both of those were fixed; the lazy quantifier was not,
because both arms happened to read correctly when the list had ONE name and the
defect only became visible when the list grew.

THE FIX NAMES THE SEPARATORS
----------------------------
    ((?:`name`(?:\\s*(?:,\\s*and|,|and)\\s+|\\s*,\\s*|\\s+)){1,8})
    (?:--|\\u2014)?\\s*ha(?:ve|s) no campaign at all

A comma, a comma-and, or a bare "and", each with optional surrounding space; the
capture GREEDY so it takes the whole run; bounded so a malformed item cannot run
away; and the optional dash retained because the PRE-FIX document separates its
list with an em-dash before "have" and the control must be able to read it.

MEASURED after the fix, both documents:

    CURRENT doc  -> ['balance_transcript', 'parameters', 'tx_envelope', 'wire_codec']
    PRE-FIX doc  -> ['balance_composition', 'protocol5', 'public_transaction',
                     'relations', 'transaction_proof']
"""

import re
import subprocess
import types
from pathlib import Path

import pytest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import tests.test_roadmap_campaign_count_matches_the_tree as C  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

#: The pre-fix census source, pinned as a LITERAL blob sha. Never `HEAD:` -- once
#: this commit lands, HEAD IS the fix and the control measures nothing.
PRE_FIX_BLOB = "3aeb62e5b78b5e442d85063a2db2d50abcf3d523"

NAME = r"`([A-Za-z0-9_]+)`"


#: THE LAST ROADMAP THAT CARRIED A DENIAL LIST, as a literal blob. On 2026-12-25
#: the last two denied modules gained campaigns, so the current item denies
#: none and its parser has nothing to under-read. The parser guards below keep
#: measuring a real two-name comma-and list by reading it from this document,
#: which names `protocol1_rejection_audit` and `protocol1_sampled`; the current
#: item is checked separately to deny nothing (`test_the_current_item_denies_
#: nothing_and_cites_where_the_list_went`).
LAST_DENIAL_BLOB = "548eb76d6037f30a47377be46125efe7b97e3d1d"
LAST_DENIED = ["protocol1_rejection_audit", "protocol1_sampled"]


def _current_line():
    return C.item_line(C.read(C.ROADMAP))


def _last_denial_line():
    out = subprocess.run(["git", "cat-file", "blob", LAST_DENIAL_BLOB],
                         cwd=str(ROOT), capture_output=True)
    if out.returncode != 0:
        pytest.skip("not a git checkout, cannot read %s" % LAST_DENIAL_BLOB)
    return C.item_line(out.stdout.decode("utf-8"))


# --------------------------------------------------------------- the guards


def test_the_denial_list_is_read_in_full():
    """THE GUARD. Every name the item states, every name out of the parser.

    WAS FOUR, then three, then two, then one, then five, then two — and the count
    moving is not the guard weakening. `tx_envelope`, `wire_codec`,
    `balance_transcript`, `parameters`, `hmc` and then `ring_commitment` each
    gained a campaign, so the item stopped denying them; what remains is the
    modules with no campaign file at all. The arm still asserts the parser reads
    EVERY name the item states, which is the property that was broken, and the
    list stays a snapshot rather than a derived count so a parser that
    under-reads cannot satisfy it by agreeing with itself. Since 2026-12-25 the
    current item denies nothing, so the list is read from LAST_DENIAL_BLOB, the
    last document that carried one.
    """
    line = _last_denial_line()
    names = C.denied_campaigns(line)
    assert names == LAST_DENIED, (
        "the last denial item names two un-campaigned modules and the parser read %r. A "
        "parser that reads fewer names than the item states makes the stale-"
        "denial arm check fewer modules while claiming to check the list."
        % (names,))


def test_the_arm_would_catch_a_stale_denial_on_the_second_name():
    """The failure mode the defect hid, asserted directly.

    `tx_envelope` WAS the second of four names and the pre-fix parser could not
    read it. The predicate must notice a campaign arriving for ANY named module,
    not only for the last one the pre-fix parser happened to read, so it is
    evaluated over the whole parsed list.
    """
    line = _last_denial_line()
    denied = C.denied_campaigns(line)
    assert "protocol1_sampled" in denied, (
        "protocol1_sampled is the LAST name the item states and the parser did "
        "not read it, so a campaign appearing for it could not turn the arm red")
    assert len(denied) == 2, (
        "the parser read %r, so a campaign on any unread name would be "
        "invisible to this arm" % (denied,))
    # The arm's own predicate, evaluated the way the arm evaluates it. Both
    # names gained campaigns on 2026-12-25, so over this list the arm flags
    # BOTH -- had the item kept the list, that is the stale denial the arm
    # exists to catch, and it is why the list was retired rather than kept.
    would_flag = [m for m in denied if C.has_campaign(m)]
    assert would_flag == LAST_DENIED, (
        "both denied modules now have a campaign, so the arm should flag both: "
        "%r" % (would_flag,))


def test_both_separator_forms_parse():
    """A comma-and list and a dash list are both real sentences in this item."""
    comma_and = "the modules `a`, `b`, `c` and `d` have no campaign at all"
    dash = "the modules — `a`, `b`, `c` — have no campaign at all"
    for text, want in ((comma_and, ["a", "b", "c", "d"]),
                       (dash, ["a", "b", "c"])):
        m = C.NO_CAMPAIGN_RE.search(text)
        assert m, "the parser does not match: %r" % (text,)
        got = sorted(re.findall(NAME, m.group(1)))
        assert got == want, "read %r from %r, wanted %r" % (got, text, want)


def test_the_singular_form_still_parses():
    """One remaining module reads "has no campaign at all", and must be caught."""
    m = C.NO_CAMPAIGN_RE.search("the modules `wire_codec` has no campaign at all")
    assert m, "the singular phrasing no longer matches, so a one-module denial is "
    "invisible"
    assert re.findall(NAME, m.group(1)) == ["wire_codec"]


def test_a_plain_comma_list_still_parses():
    """The pre-fix form with no conjunction at all must not regress."""
    m = C.NO_CAMPAIGN_RE.search("the modules `a`, `b`, `c` have no campaign at all")
    assert m, "a bare comma list no longer matches"
    assert sorted(re.findall(NAME, m.group(1))) == ["a", "b", "c"]


def test_the_quantifier_stays_bounded():
    """A malformed item must not let the capture run away across the document."""
    many = " ".join("`m%d`," % i for i in range(40)) + " have no campaign at all"
    m = C.NO_CAMPAIGN_RE.search(many)
    assert m is not None, "the bounded quantifier found no run at all"
    got = re.findall(NAME, m.group(1))
    assert len(got) <= 8, (
        "the capture took %d names, past the {1,8} bound, so a long line could "
        "swallow unrelated backticked text" % len(got))


# ------------------------------------------- negative control, by value


def _pre_fix_module():
    """Materialise the pre-fix census source as its own module and EXECUTE it.

    By value, not by string: the control must be able to be handed the same two
    documents the fixed parser is handed and return its own wrong answer.
    """
    out = subprocess.run(["git", "cat-file", "blob", PRE_FIX_BLOB],
                         cwd=str(ROOT), capture_output=True)
    if out.returncode != 0:
        pytest.skip("not a git checkout, cannot read %s" % PRE_FIX_BLOB)
    module = types.ModuleType("census_pre_fix")
    # `__file__` MUST LOOK LIKE A REAL PATH UNDER tests/. The census module derives
    # its document location from `Path(__file__).resolve().parent.parent`, so a
    # synthetic name like "<pre-fix blob 3aeb62e5>" resolves relative to the CWD and
    # the control fails with FileNotFoundError on `C:\REPOS\docs\ROADMAP.md`.
    # Measured here 2026-12-08: that is exactly what my first version did, and the
    # arm went red for the fixture rather than for the defect. The path need not
    # exist as a file; the parent chain is all that is read.
    module.__file__ = str(ROOT / "tests" / "_census_pre_fix.py")
    exec(compile(out.stdout.decode("utf-8"), module.__file__, "exec"),
         module.__dict__)
    return module


def test_negative_control_the_pre_fix_parser_under_reads_both_documents():
    """CONTROL: the pre-fix parser truncates a comma-and list and reads a dash list.

    The comma-and list is the one the last denial document carried
    (LAST_DENIAL_BLOB); the dash list is the pinned pre-fix roadmap's. The
    defect is the " and " separator, so the first is cut to its last name and
    the second is read in full, as the fixed parser reads both.
    """
    pre = _pre_fix_module()

    current = pre.denied_campaigns(_last_denial_line())
    # The last denial document carries a two-name comma-and list, so the
    # pre-fix parser's truncation to the LAST name is visible on it.
    assert current == ["protocol1_sampled"], (
        "the pre-fix parser read %r from the last denial item; it was expected to "
        "read only the LAST name in a comma-and list, which is the defect this "
        "change fixes. If it read both, this control is not measuring the "
        "pre-fix behaviour. The name moved from `protocol1_sampling` to "
        "`matrix_generation` only because that module gained a campaign: the "
        "property under test -- one name out of a comma-and list -- is the same."
        % (current,))

    # The defect is specific to the " and " separator. `pre.read(pre.ROADMAP)`
    # resolves to the CURRENT roadmap (the materialised module's path points at
    # this tree), so until 2026-12-25 this arm was reading the current comma-and
    # list a second time under the name "PRE-FIX document"; with no list left
    # there it read nothing. MEASURED 2026-12-25: on the pinned pre-fix roadmap,
    # whose list is dash-separated, the pre-fix parser reads all five names,
    # exactly as the fixed parser does. So the control states both halves: it
    # truncates a comma-and list and reads a dash list in full.
    dash_doc = C.item_line(C.pre_fix_doc())
    on_dash = pre.denied_campaigns(dash_doc)
    assert on_dash == C.denied_campaigns(dash_doc), (
        "the pre-fix parser read %r from the dash-separated pre-fix document, "
        "not the five the fixed parser reads, so the defect is not the "
        "comma-and truncation this control measures" % (on_dash,))

    # ...and the fixed parser, same documents, reads them in full.
    assert len(C.denied_campaigns(_last_denial_line())) == 2
    assert len(C.denied_campaigns(C.item_line(C.pre_fix_doc()))) == 5


def test_negative_control_is_measuring_pre_fix_code():
    """ARM: the control must not be quietly calling the shipping parser."""
    pre = _pre_fix_module()
    assert pre.denied_campaigns is not C.denied_campaigns, (
        "the control is bound to the fixed function, so it proves nothing")
    assert pre.NO_CAMPAIGN_RE.pattern != C.NO_CAMPAIGN_RE.pattern, (
        "the pre-fix and shipping patterns are identical, so the change is a "
        "no-op and the guards above assert nothing new")


def test_negative_control_is_not_vacuous():
    assert PRE_FIX_BLOB != "", "a placeholder blob would make the control vacuous"
    assert C.denied_campaigns(_last_denial_line()), (
        "the shipping parser reads no names, so the arm in the census file passes "
        "by measuring nothing")


def test_the_current_item_denies_nothing_and_cites_where_the_list_went():
    """THE END STATE, checked rather than assumed.

    The current item must deny no module (every module has a campaign, which
    arm 4 of the census file checks against the tree), and it must cite the
    blob these guards now read, so a reader can find the last list it carried.
    """
    line = _current_line()
    assert C.denied_campaigns(line) == [], (
        "the current item denies a campaign to %r, so the denial list is back "
        "and the guards above should read the CURRENT document again"
        % (C.denied_campaigns(line),))
    assert LAST_DENIAL_BLOB in line, (
        "the item no longer cites the blob the parser guards read, so a reader "
        "cannot find the last denial list it carried")
    assert all(C.has_campaign(m) for m in LAST_DENIED), (
        "a module the last list denied has no campaign, so the list was retired "
        "while still true")
