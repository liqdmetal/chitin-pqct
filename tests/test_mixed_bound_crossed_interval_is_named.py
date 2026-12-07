"""An inverted bracket was published as a between-ness, and the other case blamed
the bound's magnitude instead of the crossing.

THE DEFECT, MEASURED 2026-12-20 on DESKTOP-V52NF2O at blob 2d824b69
-------------------------------------------------------------------
``analyze_mixed_bounds`` has two extremes, ``tight`` and ``relaxed``, and
``interval_description`` publishes them as an ORDER:

    "the true instance sits between a uniform bound of {tight} (overstates
     security: ...) and {relaxed} (understates: ...)"

That sentence is only meaningful when ``tight`` is the SMALLER of the two.
Nothing checked it, and ``tight`` is ``max(b.bound for b in blocks)`` -- a
function of the block tuple alone, unrelated to what the caller passes as
``relaxed_bound``.

Driven with the paper's own block shape (4096 bit columns at bound 1.0, 3840
randomness columns at bound 2.0) at n_module=64, d=8, q=12289:

    relaxed_bound=1.5  -> NO ERROR
        interval: "the true instance sits between a uniform bound of 2
        (overstates security: ...) and 1.500e+00 (understates: ...)"
        A crossed interval, published as a between-ness, with 2 above 1.5 in
        its own sentence.

    relaxed_bound=1.0  -> HardnessError('log2(beta) must be positive')
        Raised from required_root_hermite's DOMAIN check. It names the bound's
        magnitude and never says the two extremes have crossed -- so an
        operator reading it raises the bound to 1.5 and lands in the silent
        crossed case above.

Two failure shapes, one wrong answer and one right complaint about the wrong
subject: the class this lab keeps removing.
"""
import ast
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqct.mixed_bound_msis import ColumnBlock, analyze_mixed_bounds  # noqa: E402
from pqct.msis_hardness import HardnessError  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

#: The pre-fix blob of pqct/mixed_bound_msis.py, pinned as a literal. Never
#: `HEAD:` -- once this pin is committed, HEAD resolves to the FIX and the
#: by-value arm would compare the fix against itself.
PRE_FIX_BLOB = "2d824b69bbf138e512d5770be24eeefbf04cb146"

PAPER_BLOCKS = (
    ColumnBlock(name="message (dm)", columns=4096, bound=1.0, rationale="bits"),
    ColumnBlock(name="randomness (dr)", columns=3840, bound=2.0, rationale="B=1"),
)
RING = dict(n_module=64, d=8, q=12289)


def test_a_crossed_bracket_is_refused_by_name():
    """MEASURED DEFECT: relaxed=1.5 was accepted and published as a between-ness."""
    with pytest.raises(HardnessError) as caught:
        analyze_mixed_bounds(blocks=PAPER_BLOCKS, relaxed_bound=1.5, **RING)
    message = str(caught.value)
    assert "below the tight uniform bound" in message, message
    assert "1.5" in message and "2" in message, (
        "the refusal does not name both extremes: %r" % (message,))


def test_the_refusal_names_the_crossing_not_the_magnitude():
    """The old complaint for relaxed=1.0 was about log2(beta), not the crossing.

    That message sends an operator to raise the bound, straight into the silent
    crossed case. The refusal must name the order, which is the fact at issue.
    """
    with pytest.raises(HardnessError) as caught:
        analyze_mixed_bounds(blocks=PAPER_BLOCKS, relaxed_bound=1.0, **RING)
    message = str(caught.value)
    assert "log2(beta)" not in message, (
        "still blaming the bound's magnitude instead of the crossing: %r"
        % (message,))
    assert "cross" in message or "between them" in message, (
        "the refusal does not state that the two extremes have crossed: %r"
        % (message,))


def test_equal_extremes_are_a_point_interval_not_a_crossing():
    """The guard must refuse a CROSSING, not a degenerate bracket.

    paper_mixed_bounds() legitimately reaches tight == relaxed when the caller
    supplies the same bound the blocks already carry. Clamping or refusing that
    would outlaw a caller who is being explicit, so equality stays accepted.
    """
    report = analyze_mixed_bounds(blocks=PAPER_BLOCKS, relaxed_bound=2.0, **RING)
    assert report.tight_bound == report.relaxed_bound == 2.0
    assert "sits between" in report.interval_description


def test_the_paper_profile_still_analyzes():
    """The shipped entry point must be unaffected: its bracket is not crossed."""
    from pqct.mixed_bound_msis import paper_mixed_bounds

    report = paper_mixed_bounds()
    assert report.relaxed_bound > report.tight_bound, (
        "the paper profile's own bracket is crossed, so this guard would "
        "outlaw the source profile: tight=%r relaxed=%r"
        % (report.tight_bound, report.relaxed_bound))
    assert report.summary()["total_columns"] == 64 * 64 + 60 * 64


def _pre_fix_module():
    """The pinned pre-fix source, exec'd as a real member of the pqct package.

    `__package__` must be set before exec or `from .msis_hardness import ...`
    raises ImportError and the control dies of the import rather than measuring
    the defect.
    """
    blob = subprocess.run(
        ["git", "cat-file", "blob", PRE_FIX_BLOB],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
    )
    assert blob.returncode == 0, blob.stderr
    source = blob.stdout
    assert "below the tight uniform bound" not in source, (
        "the pinned 'pre-fix' blob already carries the refusal, so this control "
        "would compare the fix against itself")
    assert "def analyze_mixed_bounds" in source, (
        "the pinned blob does not contain the function this pin is about")
    module = types.ModuleType("_mixed_bound_prefix_under_test")
    module.__package__ = "pqct"
    module.__file__ = str(ROOT / "pqct" / "mixed_bound_msis.py")
    sys.modules[module.__name__] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


def test_control_the_pre_fix_module_publishes_the_crossed_interval():
    """NEGATIVE CONTROL BY VALUE on pre-fix blob 2d824b69.

    The pre-fix module must ACCEPT relaxed_bound=1.5 and publish an interval
    whose own sentence puts the tight bound ABOVE the relaxed one. If it refuses
    instead, this pin bounds nothing and the arm fails.
    """
    module = _pre_fix_module()
    blocks = (
        module.ColumnBlock("message (dm)", 4096, 1.0, "bits"),
        module.ColumnBlock("randomness (dr)", 3840, 2.0, "B=1"),
    )
    report = module.analyze_mixed_bounds(
        blocks=blocks, relaxed_bound=1.5, **RING)
    assert report.tight_bound > report.relaxed_bound, (
        "the pre-fix module did not produce a crossed bracket: tight=%r "
        "relaxed=%r" % (report.tight_bound, report.relaxed_bound))
    description = report.interval_description
    assert "sits between" in description, (
        "the pre-fix module did not publish the between-ness it is accused of "
        "publishing: %r" % (description[:200],))
