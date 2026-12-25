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


def _current_line():
    return C.item_line(C.read(C.ROADMAP))


# --------------------------------------------------------------- the guards


def test_the_denial_list_is_read_in_full():
    """THE GUARD. Every name the item states, every name out of the parser.

    WAS FOUR, then three, then two, then one, and now FIVE — and the count
    moving is not the guard weakening. `tx_envelope`, `wire_codec`,
    `balance_transcript`, `parameters`, `hmc` and then `ring_commitment` each
    gained a campaign, so the item stopped denying them; what remains is the
    modules with no campaign file at all. The arm still asserts the parser reads
    EVERY name the item states, which is the property that was broken, and the
    list stays a snapshot rather than a derived count so a parser that
    under-reads cannot satisfy it by agreeing with itself.
    """
    line = _current_line()
    names = C.denied_campaigns(line)
    assert names == ["truncation_distance", "two_transcript_extraction"], (
        "the item names four un-campaigned modules and the parser read %r. A "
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
    line = _current_line()
    denied = C.denied_campaigns(line)
    assert "two_transcript_extraction" in denied, (
        "two_transcript_extraction is the LAST name the item states and the parser did "
        "not read it, so a campaign appearing for it could not turn the arm red")
    assert len(denied) == 2, (
        "the parser read %r, so a campaign on any unread name would be "
        "invisible to this arm" % (denied,))
    # The arm's own predicate, evaluated the way the arm evaluates it.
    would_flag = [m for m in denied if C.has_campaign(m)]
    assert would_flag == [], (
        "the tree currently has no campaign for any denied module, so the arm "
        "should flag none: %r" % (would_flag,))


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
    """CONTROL: on the pre-fix source the list is truncated, on BOTH documents."""
    pre = _pre_fix_module()

    current = pre.denied_campaigns(_current_line())
    # Two names again (2026-12-23), so the pre-fix parser's truncation to the
    # LAST name of a comma-and list is visible on the current document too.
    assert current == ["two_transcript_extraction"], (
        "the pre-fix parser read %r from the current item; it was expected to "
        "read only the LAST name in a comma-and list, which is the defect this "
        "change fixes. If it read all four, this control is not measuring the "
        "pre-fix behaviour. The name moved from `protocol1_sampling` to "
        "`matrix_generation` only because that module gained a campaign: the "
        "property under test -- one name out of a comma-and list -- is the same."
        % (current,))

    pre_doc = pre.item_line(pre.read(pre.ROADMAP))
    on_pre = pre.denied_campaigns(pre_doc)
    assert len(on_pre) == 1, (
        "the pre-fix parser read %r from the PRE-FIX document; it should have "
        "truncated to one there too" % (on_pre,))

    # ...and the fixed parser, same documents, reads them in full.
    assert len(C.denied_campaigns(_current_line())) == 2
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
    assert C.denied_campaigns(_current_line()), (
        "the shipping parser reads no names, so the arm in the census file passes "
        "by measuring nothing")
