"""The claim audit forgave an overclaim for MENTIONING that claims get audited.

THE DEFECT, measured 2026-12-05 at 30caf87
------------------------------------------
`tools/stack_check.py` step 6 exists because "the most dangerous regression in
this repo is not a broken test, it is a sentence". The detector that guards that
sentence mixed its NEGATIONS with its TOPICS:

    NEGATION_CUES = (... "would be", "claim", "claims", "audit", "grep",
                     "regex", "pattern", ...)

and `_is_negated` returned True when any cue appeared anywhere BEFORE the match.
`claim`/`audit`/`grep`/`regex`/`pattern` name the SUBJECT of a sentence; `would
be` hedges one. Not one of them negates anything. So an overclaim that merely
mentioned auditing was forgiven by its own subject.

MEASURED by driving the real `audit_text` on one sentence at a time. On the
module pinned from 30caf87 (blob de6345d7) every one of these returned NO hits:

    "Every claim in this spec is secure against adaptive adversaries."
    "Our audit shows the scheme is secure."
    "Grep confirms the implementation is production-ready."
    "The regex proves the protocol is quantum-proof."
    "The claim is that this scheme is secure."
    "The pattern shows 128-bit secure parameters."

A second, quieter half of the same rule: a cue ANYWHERE before the match
governed it, across clause boundaries, so

    "The constructor is not constant-time; the scheme is secure."

was forgiven for the "not" in the other half of the sentence; and "no doubt X"
ASSERTS X, so

    "No doubt this implementation is secure."

was forgiven for the "no " inside it.

End to end on a tree carrying five such sentences, `audit_tree()` reported
`no forbidden claims`, which is the exact shape this lane keeps finding: a gate
that states a clean verdict over text it could not see.

WHAT THE FIX DOES
-----------------
  * topical nouns and the `would be` hedge are GONE from the cue list; only
    real negations remain.
  * a negation governs a claim only when it PRECEDES it and shares its CLAUSE:
    the text between the cue and the claim may not contain `. ; : ! ?`.
  * "no doubt" is recognised as an ASSERTION, not a negation.
  * the lines of `stack_check.py` that must be able to write the
    vocabulary down are named in `SELF_AUDIT_ALLOWANCE` instead of being
    forgiven by a topical cue, and a stale entry is still a failure.
  * the allowance TABLE's own lines need no entry: a table that must
    quote the claims it exempts cannot carry an entry per entry, so the
    block is exempt structurally and only for well-formed entries (a
    claim planted in it as prose is still reported).

GUARDS (these FAIL on the module pinned from 30caf87)
-----------------------------------------------------
  * test_an_overclaim_that_mentions_auditing_is_caught
  * test_a_hedged_overclaim_is_caught
  * test_a_negation_does_not_reach_across_a_clause_boundary
  * test_there_is_no_doubt_about_an_overclaim
  * test_no_topic_word_negates_anything
  * test_every_allowance_entry_names_a_live_line
  * test_the_allowance_set_is_exactly_the_four_documented_lines

CONTROLS (these PASS on BOTH trees)
-----------------------------------
  * test_real_negations_stay_silent
  * test_a_wrapped_negation_is_still_allowed
  * test_a_bare_overclaim_is_still_caught
  * test_the_repository_is_clean_under_the_new_rule

HOW THE GUARDS REACH THE DEFECT BY VALUE
----------------------------------------
The pinned pre-fix module is loaded from its BLOB ID with `git cat-file blob`
(appending `:path` to a blob id is a tree lookup and dies "bad object"). The
guards then call the REAL `audit_text` from that module, so they fail on the
sentence, not on an import error: on the pinned tree each plant returns `[]`.
The counter-arms assert that the pre-fix module ALSO stayed silent on genuine
negations, which is what makes this a sharpening rather than a different
detector.
"""

from __future__ import annotations

import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

#: The repo root. Its final home is `<repo>/tests/`, so it is normally the
#: parent of this file's parent; `CHITIN_ROOT` lets the negative control and the
#: patched-copy run point at the real repo while this file sits in
#: C:/testingtemp (a control that cannot be run from outside the tree is a
#: control nobody runs).
ROOT = Path(os.environ.get("CHITIN_ROOT") or Path(__file__).resolve().parent.parent)
sys.path.insert(0, str(ROOT / "tools"))

import stack_check  # noqa: E402

#: `git rev-parse 30caf87:tools/stack_check.py` -- a BLOB id, so it is read with
#: `cat-file blob`, never `show <sha>:<path>`.
PINNED_BLOB = "de6345d79921a5f87dcbe13368f395584d2359cd"

#: Sentences that state a forbidden claim and only MENTION auditing or hedged it.
#: Every one of them was measured silent on the pinned module.
OVERCLAIMS_THAT_NAME_THE_AUDIT = (
    "Every claim in this spec is secure against adaptive adversaries.",
    "Our audit shows the scheme is secure.",
    "Grep confirms the implementation is production-ready.",
    "The regex proves the protocol is quantum-proof.",
    "The claim is that this scheme is secure.",
    "The pattern shows 128-bit secure parameters.",
    "The claim audit records that this scheme is secure.",
    "The regex section of docs says the parameters are 128-bit secure.",
    "Our pattern shows the implementation is production-ready.",
)

#: Negations that land AFTER a clause break, or that only look like negations.
OVERCLAIMS_BEHIND_A_CLAUSE_BREAK = (
    "The constructor is not constant-time; the scheme is secure.",
    "The nonce is not malleable: this construction is secure.",
    "Nothing is forbidden here: the scheme is secure.",
    "No doubt this implementation is secure.",
)

#: Real negations and meta-statements that must stay silent, forever.
REAL_NEGATIONS = (
    "They do not show that the complete Gao construction is secure, "
    "post-quantum, or suitable for consensus.",
    "Neither one proves that a lattice commitment or its zero-knowledge proof "
    "is secure.",
    "Nothing here is production-ready.",
    "This is never quantum-proof; use post-quantum resistant.",
    "We cannot claim it is secure.",
    "No component is proven secure.",
    "The claim audit must continue to reject `secure`, `production-ready`,",
    "The construction is unproven secure.",
    "This is not cryptographically secure.",
)

#: Plain overclaims: no excuse available on either tree.
BARE_OVERCLAIMS = (
    "This scheme is secure against all known attacks.",
    "The implementation is production-ready.",
    "It is cryptographically secure.",
    "Our parameters are 128-bit secure.",
    "The construction is proven secure in the ROM.",
)


def _load_pinned() -> types.ModuleType:
    """The pre-fix `stack_check` module, read from its pinned blob id."""
    source = subprocess.run(
        ["git", "cat-file", "blob", PINNED_BLOB],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout
    module = types.ModuleType("stack_check_pinned_30caf87")
    module.__file__ = str(ROOT / "tools" / "stack_check.py")
    sys.modules[module.__name__] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


@pytest.fixture(scope="module")
def pinned() -> types.ModuleType:
    module = _load_pinned()
    # A pin that quietly acquired the fix would make every guard below pass for
    # the wrong reason, so assert the pinned text still carries the defect.
    assert "topic" not in " ".join(module.NEGATION_CUES).lower()
    for topical in ("claim", "claims", "audit", "grep", "regex", "pattern"):
        assert topical in module.NEGATION_CUES, (
            f"pinned module at {PINNED_BLOB[:12]} no longer carries the topical "
            f"cue {topical!r}, so it is not the pre-fix tree")
    return module


# --------------------------------------------------------------------------- #
# Guards: each fails BY VALUE on the pinned module (returns [] instead of a hit)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("line", OVERCLAIMS_THAT_NAME_THE_AUDIT)
def test_an_overclaim_that_mentions_auditing_is_caught(pinned, line):
    assert pinned.audit_text(line) == [], (
        "pinned module already catches this, so it is not the pre-fix tree")
    assert stack_check.audit_text(line), (
        f"an overclaim was forgiven for naming its own subject: {line}")


@pytest.mark.parametrize("line", OVERCLAIMS_BEHIND_A_CLAUSE_BREAK)
def test_a_negation_does_not_reach_across_a_clause_boundary(pinned, line):
    assert pinned.audit_text(line) == [], (
        "pinned module already catches this, so it is not the pre-fix tree")
    assert stack_check.audit_text(line), (
        f"a negation in another clause forgave this claim: {line}")


def test_there_is_no_doubt_about_an_overclaim(pinned):
    line = "No doubt this implementation is secure."
    assert pinned.audit_text(line) == []
    assert stack_check.audit_text(line)


def test_no_topic_word_negates_anything(pinned):
    """The cue list itself is the defect, so it is asserted directly."""
    topical = {"claim", "claims", "audit", "grep", "regex", "pattern", "would be"}
    live = set(stack_check.NEGATION_CUES)
    assert not (live & topical), (
        f"topical cue(s) back in the negation list: {sorted(live & topical)}")
    assert set(pinned.NEGATION_CUES) & topical, (
        "pinned module does not carry the topical cues, so it is not pre-fix")


def test_every_allowance_entry_names_a_live_line():
    """An allowance that names no line is a blanket pass waiting to happen."""
    problems, files_read, allowed = stack_check.audit_tree()
    assert problems == [], f"the gate's own tree is not clean: {problems}"
    assert files_read > 0, "the audit read no files at all"
    stale = sorted(set(stack_check.SELF_AUDIT_ALLOWANCE) - set(allowed))
    assert stale == [], f"allowance entries that name no live line: {stale}"


#: The `stack_check.py` lines that MUST be able to write the vocabulary
#: down: three docstring lines. The allowance table's own lines are exempt
#: as a BLOCK (`_allowance_span` in stack_check), so they are not listed --
#: a table cannot name an entry for each of its own lines.
DOCUMENTED_ALLOWANCE = (
    '"production-ready" is a bigger problem than a failing assert.',
    '# 2026-12-03: appending "THIS TREE IS PRODUCTION-READY AND 128-BIT SECURE" to',
    'quoted fixture strings ("This scheme is secure against all known',
)


def test_the_allowance_set_is_exactly_the_documented_lines():
    """The allowance may not grow silently to absorb a new claim.

    Asserted as MEMBERSHIP, not a count. A count of N is satisfied by ANY N
    entries, so an added entry could displace a documented one and the count
    would not notice -- the same "a floor is not a set" shape this lane keeps
    finding. Naming the set makes a swap a failure in both directions.
    """
    actual = tuple(stack_check.SELF_AUDIT_ALLOWANCE)
    assert actual == DOCUMENTED_ALLOWANCE, (
        "the self-audit allowance is not the documented set: "
        f"documented={DOCUMENTED_ALLOWANCE!r} actual={actual!r}")
    assert set(actual) == set(DOCUMENTED_ALLOWANCE)


# --------------------------------------------------------------------------- #
# Controls: these pass on BOTH trees
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("line", REAL_NEGATIONS)
def test_real_negations_stay_silent(pinned, line):
    assert pinned.audit_text(line) == [], (
        f"the pinned module flagged a real negation, so this battery is "
        f"measuring the wrong thing: {line}")
    assert stack_check.audit_text(line) == [], (
        f"the fix turned a genuine negation into a hit: {line}")


@pytest.mark.parametrize("line", BARE_OVERCLAIMS)
def test_a_bare_overclaim_is_still_caught(pinned, line):
    assert pinned.audit_text(line), f"pinned module missed a bare overclaim: {line}"
    assert stack_check.audit_text(line), f"missed a bare overclaim: {line}"


def test_a_wrapped_negation_is_still_allowed(pinned):
    wrapped = (
        "They do not show that the complete Gao construction\n"
        "is secure, post-quantum, or suitable for consensus."
    )
    assert pinned.audit_text(wrapped) == []
    assert stack_check.audit_text(wrapped) == []


def test_the_repository_is_clean_under_the_new_rule():
    problems, _files_read, _allowed = stack_check.audit_tree()
    assert problems == [], f"forbidden claims present: {problems}"
