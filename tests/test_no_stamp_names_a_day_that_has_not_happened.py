"""NO STAMP IN THIS TREE MAY NAME A DAY THAT HAS NOT HAPPENED YET.

MEASURED 2026-12-16 on DESKTOP-V52NF2O, box clock agreeing to the second with
Google's HTTPS Date header (`Wed, 16 Dec 2026 08:25:17 GMT`):

    tracked files                                   450
    ISO dates (YYYY-MM-DD) inside them              339
    of those, a date AFTER today (2026-12-16)         8   in 7 files

The eight sat in comments and docstrings as provenance ("measured ...",
"fixed on ...", "moved N -> M on ...", "the suite went from ... on ..."). Each
was introduced by a commit dated 2026-12-06 or 2026-12-07 and named a day two
weeks ahead of its own commit -- a measurement stamp that postdates the tree
that made the measurement, so no reader could reproduce the reading on the day
it claimed.

A commit 96c19c1 had already swept 113 such stamps; these eight were introduced
or left behind afterwards -- and nothing in the tree scanned dates, so they
could stay indefinitely. The one in `pqct/tx_envelope.py` even dated the accept
half of the replay reason to a day it was never repaired on (git blame puts
those lines in 9c63fcb, 2026-12-06).

WHAT THIS PINS
--------------
1. every tracked file is scanned; no ISO date in it may be later than the
   box's local today (`time.strftime` via `time.localtime`, never a literal);
2. anti-vacuity: the scanner sees a real population (>= 200 dates today, 339
   measured) -- a scan that suddenly finds zero dates is a broken scanner, not
   a clean tree;
3. BY VALUE: the seven pre-fix blobs (the files as they stood at HEAD before
   the fix) each carry at least one future stamp, 8 in total -- the defect is
   measured on the bytes, not described;
4. mutation control: the scanner run over a copy of the CURRENT text with one
   real date replaced in memory catches it, and over the real text catches
   nothing -- so the arm cannot pass on a scanner that returns an empty list
   for every input.
"""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: A calendar date as the docs and comments spell it.
ISO_DATE = re.compile(r"\b20\d{2}-\d{2}-\d{2}\b")

#: Pre-fix blobs, literal object ids, one per file that carried a future stamp.
PRE_FIX_BLOBS = {
    "pqct/tx_envelope.py":
        "02bf5cc81edc344a621a6514d9ca69f4dda15d6d",
    "tests/test_a_document_anchor_names_a_reachable_tree.py":
        "25c1863a00baafd5b0bab832c90649dd6af19b81",
    "tests/test_challenge_weight_n_is_drawn.py":
        "b6b6daeddb7128b2f6c08fead5990f85df4c9334",
    "tests/test_ec_pq_representation.py":
        "3dee7cb36643f9f0fca62cf1a90fc13ad25fb5c5",
    "tests/test_no_production_caller_claims.py":
        "838f5b0643e3f35e5731a1af90a2a8d3770771c3",
    "tests/test_published_figures_do_not_depend_on_the_caller.py":
        "cf6a357e0562e4691524a406836dbc0cc4b0a4a1",
    "tests/test_the_package_does_not_export_a_magic_that_frames_nothing.py":
        "aacfb34542f85e367ed2f4ed9b48536915542ed6",
}


def today() -> str:
    """The box's local date. Never a literal: a pinned date grades itself."""
    return time.strftime("%Y-%m-%d", time.localtime())


def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(ROOT), capture_output=True,
        text=True, encoding="utf-8", errors="replace",
    )
    assert proc.returncode == 0, (
        f"git {' '.join(args)} failed: {proc.stderr[-300:]}"
    )
    return proc.stdout


def tracked_files() -> list[str]:
    names = [n for n in _git("ls-files").splitlines() if n.strip()]
    assert names, "git ls-files returned no files; the scanner has nothing to read"
    return names


def count_dates(text: str) -> int:
    return sum(1 for _ in ISO_DATE.finditer(text))


def future_stamps(text: str, today_str: str) -> list[tuple[int, str]]:
    """(line number, date) for every ISO date in one text that is after today."""
    found: list[tuple[int, str]] = []
    for i, line in enumerate(text.splitlines(), 1):
        for m in ISO_DATE.finditer(line):
            if m.group(0) > today_str:
                found.append((i, m.group(0)))
    return found


def blob(sha: str) -> str:
    return _git("cat-file", "blob", sha)


def test_no_tracked_file_states_a_date_that_has_not_happened(today_str=None):
    """GUARD. No ISO date in a tracked file is later than the box's local today."""
    day = today_str or today()
    offenders: list[str] = []
    scanned = 0
    dates = 0
    for name in tracked_files():
        path = ROOT / name
        if not path.exists() or path.is_dir():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        scanned += 1
        dates += count_dates(text)
        for line, date in future_stamps(text, day):
            offenders.append(f"{name}:{line} names {date} (today is {day})")
    # Anti-vacuity: a scan that sees zero dates is a broken scan, not a clean tree.
    assert dates >= 200, (
        f"the date scanner saw only {dates} ISO dates across {scanned} files; "
        "the tree carried 339 when this pin was written, so a collapse here "
        "means the scanner stopped reading, not that the dates went away"
    )
    assert not offenders, "stamps that postdate the day they were measured:\n  " + "\n  ".join(offenders)


#: The day the pre-fix blobs were measured against (the pin's own MEASURED date).
#: A fixed reference day, not today(): the blobs are frozen bytes, so a control
#: that compares them to the passing day rots as the calendar moves past their
#: stamps (measured 2026-12-20: 7 of 8 left, tests/test_challenge_weight_n_is_drawn).
PRE_FIX_REFERENCE_DAY = "2026-12-16"


def test_control_the_pre_fix_blobs_carry_the_future_stamps_by_value():
    """BY VALUE. Each pre-fix blob carries at least one stamp after today."""
    day = PRE_FIX_REFERENCE_DAY
    total = 0
    for name, sha in PRE_FIX_BLOBS.items():
        found = future_stamps(blob(sha), day)
        assert found, f"pre-fix blob of {name} ({sha[:8]}) carries no future stamp"
        total += len(found)
    assert total == 8, (
        f"the seven pre-fix blobs carry {total} future stamps, not the 8 measured"
    )


def test_control_a_mutated_date_in_the_current_text_is_caught():
    """MUTATION. Replace one real date in the CURRENT text and require a hit."""
    day = today()
    text = (ROOT / "pqct/tx_envelope.py").read_text(encoding="utf-8")
    assert future_stamps(text, day) == [], (
        "the current tx_envelope.py already carries a future stamp; "
        "this control assumes it is clean"
    )
    dates = ISO_DATE.findall(text)
    assert dates, "tx_envelope.py carries no ISO date; the mutation has nothing to replace"
    original = dates[0]
    # Built, never written as a literal: this file is tracked, so a literal
    # future date here would be caught by the guard above (it grades itself).
    # The last day of this century, because the scanner reads no later one: a
    # fixed number of years from today left its range when the year turned.
    injected = "%s%s" % (day[:2], "99-12-31")
    mutated = text.replace(original, injected, 1)
    hits = future_stamps(mutated, day)
    assert hits, (
        f"the scanner failed to catch an injected {injected} replacing {original}"
    )
