"""The soundness report published one figure for two sets 168 bits apart, and
no field said which.

WHY THIS EXISTS -- the consumer half of the previous run's finding
------------------------------------------------------------------
``pqct/fiat_shamir_framework.py`` was corrected at ``f1ec3fb`` to NAME both
definitions of the challenge set: ``challenge_space_size`` (the paper's
``C_{w,p}``) and ``sampler_challenge_space_size`` (what
``pqct/challenge.sample_sparse_challenge`` can actually draw). The arithmetic
was never in doubt; the gap is exact and 168.19 bits wide on the paper profile.

That fix stopped one layer too low. The report every consumer reads is
``pqct/forking_bound.forking_report()``, and at ``f1ec3fb`` its output carried
the challenge sizes as BARE INTEGERS inside ``TreeShape``. MEASURED 2026-12-13
by building both shapes directly:

    field                          paper set      sampler set
    soundness_bits                   254.458          86.266
    classical_fs_bits                190.458          22.266
    qrom_fs_bits                      -4.542        -172.734

``forking_report()`` published 254.458 and matched the paper set. Nothing in the
returned object -- ``ForkingReport`` fields ``shape, queries, soundness_bits,
classical_fs_bits, qrom_fs_bits, placeholder_residual_bits``, or ``TreeShape``
fields ``branching, challenge_sizes`` -- could distinguish that report from the
86.266-bit one. Two reports differing by 168 bits of soundness were the same
object shape, so a caller holding one could not check which question it had
asked.

And ``challenge_space_gap_bits``, the function ``f1ec3fb`` added to report the
difference, had **zero** production callers: its only non-test references are
its own definition and a docstring. A gap nobody computes is not a published
gap.

WHY IT MATTERS
--------------
``security_budget.challenge_soundness_component`` publishes 256.04 bits at
``Certification.COMPUTED_EXACT``, and ``security_budget.default_losses`` --
plus ``quantum_rewinding.check_h4_additive_error()`` -- both derive their
verdicts from ``forking_report()``. So the tree's headline soundness number was
resting on the paper's set while the only sampler in the tree draws from the
smaller one, with nothing in the report to say so. That is this repository's
standing defect class exactly: a published figure exact about a population, with
the population unnamed.

THE SHAPE OF THE FIX
--------------------
The denominator travels WITH the shape. ``TreeShape`` gains a ``population``
field (``"paper"`` default, ``"sampler"`` the other), validated against
``CHALLENGE_POPULATIONS`` so an unrecognised label is refused rather than
silently reading as one of the two. ``chitin_tree(population=...)`` builds it
from the matching function, and ``forking_report`` passes it through and
publishes in ``summary()["tree"]`` both ``challenge_population`` and
``log2_challenge_sizes``, plus a ``population_note`` naming what the label
commits the reader to.

DEFAULT PRESERVED, DELIBERATELY. ``population="paper"`` keeps every
pre-existing figure byte for byte -- 254.458 bits -- so no current caller's
number moves. What changes is that a caller can now ASK the other question and
can TELL which answer it got. Choosing which population the scheme should be
argued over is a specification decision (`docs/ROADMAP.md` P1), not an edit
here; the paper's own definition permits magnitudes 1..p and lands at 255.850
bits, so it is the SAMPLER that is stricter than the paper.

Arms
----
  1. the two populations are reachable and produce different figures
  2. the default is still the paper population and its number is unchanged
  3. ``summary()`` names the population beside the figures derived from it
  4. ``summary()`` publishes the sizes in bits, so the population is checkable
  5. an unknown population label is refused by ``chitin_tree``
  6. an unknown ``TreeShape.population`` is refused at construction
  7. the measured gap between the two reports equals the published gap exactly

Controls, because a guard with no failing control may be vacuous: the pre-fix
source at ``f1ec3fb`` is materialised BY VALUE and must produce a report that
cannot be told from the other population's AND must lack ``population``,
``challenge_population`` and ``population_note`` entirely.
"""
import importlib.util
import math
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from pqct import forking_bound as fb  # noqa: E402
from pqct import fiat_shamir_framework as fs  # noqa: E402

PREFIX_FILE = "pqct/forking_bound.py"

#: The pre-fix COMMIT, never a blob sha: ``git show <blob>:<path>`` exits 128,
#: so a blob pin leaves the control SKIPPED and a control that skips is not a
#: control. ``f1ec3fb`` is HEAD before this fix.
PRE_FIX_COMMIT = "f1ec3fb"

PAPER_BITS = 254.45844770660392      # forking_report().soundness_bits, unchanged
SAMPLER_BITS = 86.26565165675421     # the same report over the reachable set


# ---------------------------------------------------------------------------
# 1. Both populations are reachable, and they are different answers.
# ---------------------------------------------------------------------------
def test_both_populations_are_reachable():
    paper = fb.forking_report()
    sampler = fb.forking_report(population="sampler")
    assert paper.shape.population == "paper"
    assert sampler.shape.population == "sampler"
    assert paper.soundness_bits != sampler.soundness_bits, (
        "the two populations still report one figure: %r"
        % (paper.soundness_bits,))


def test_the_gap_between_the_reports_is_the_published_gap():
    """Arm 7, kept next to arm 1 so the size of the disagreement is on record."""
    paper = fb.forking_report()
    sampler = fb.forking_report(population="sampler")
    measured = paper.soundness_bits - sampler.soundness_bits
    published = fs.challenge_space_gap_bits(56, 8, 64)
    assert abs(measured - published) < 1e-9, (
        "the two reports are %.3f bits apart but the published gap is %.3f"
        % (measured, published))
    # The figure is worth stating, so it is asserted rather than described.
    assert 168.0 < published < 168.5, published


# ---------------------------------------------------------------------------
# 2. No existing figure moves.
# ---------------------------------------------------------------------------
def test_the_default_is_still_the_paper_population():
    report = fb.forking_report()
    assert report.shape.population == "paper"
    assert abs(report.soundness_bits - PAPER_BITS) < 1e-9, (
        "the default figure moved from %.3f to %.3f"
        % (PAPER_BITS, report.soundness_bits))


def test_the_sampler_report_matches_the_sampler_arithmetic():
    report = fb.forking_report(population="sampler")
    expected = math.log2(fs.sampler_challenge_space_size(56, 8, 64))
    # soundness_bits is -log2(kappa); with k_i-1 << |C_i|, kappa ~ (leaves-1)/|C|
    # so the report sits just under log2|C|. Assert the ORDER, not the identity.
    assert report.soundness_bits < expected, (
        "the sampler report exceeds the size of the set it counts: %r > %r"
        % (report.soundness_bits, expected))
    # The shortfall is the first-order term and nothing else. MEASURED: the
    # delta is 1.585 bits = log2(3) = log2(sum_i (k_i - 1)) = log2((2-1)+(3-1)),
    # which is kappa's leading term for this tree. My first draft called 1.585
    # "more than the first-order term explains" -- it IS the first-order term,
    # and the arm was asserting against an exponent I had guessed rather than
    # measured.
    assert abs((expected - report.soundness_bits) - math.log2(3)) < 1e-9, (
        "the sampler report is %.6f bits below its own set; kappa's leading "
        "term for this (2,3) tree is log2(3) = %.6f"
        % (expected - report.soundness_bits, math.log2(3)))


# ---------------------------------------------------------------------------
# 3-4. The published summary names the denominator.
# ---------------------------------------------------------------------------
def test_the_summary_names_the_population():
    tree = fb.forking_report().summary()["tree"]
    assert tree.get("challenge_population") == "paper", (
        "the summary publishes soundness figures without naming the set they "
        "count: %r" % (tree,))


def test_the_summary_publishes_the_sizes_in_bits():
    tree = fb.forking_report().summary()["tree"]
    sizes = tree.get("log2_challenge_sizes")
    assert sizes is not None, "the summary does not publish the sizes it counted"
    assert len(sizes) == len(fb.chitin_tree().challenge_sizes)
    paper = round(math.log2(fs.challenge_space_size(56, 8, 64)), 3)
    for value in sizes:
        assert abs(value - paper) < 1e-9, (
            "a published size of %r is not the paper set's %r" % (value, paper))


def test_the_summary_states_what_the_label_commits_to():
    note = fb.forking_report().summary().get("population_note")
    assert note, "the population label is published as decoration"
    assert "sampler" in note.lower(), (
        "the note does not mention the set this figure is NOT about: %r" % (note,))
    other = fb.forking_report(population="sampler").summary()
    assert other["population_note"] != note, (
        "both populations carry the same note, so the note names neither")


def test_the_two_summaries_are_distinguishable():
    """The defect restated as the assertion that would have caught it."""
    paper = fb.forking_report().summary()
    sampler = fb.forking_report(population="sampler").summary()
    assert paper["tree"]["challenge_population"] != \
        sampler["tree"]["challenge_population"]
    assert paper["interactive_soundness_bits"] != \
        sampler["interactive_soundness_bits"]


# ---------------------------------------------------------------------------
# 5-6. An unknown label is refused, not silently read as one of the two.
# ---------------------------------------------------------------------------
def test_an_unknown_population_is_refused_by_the_builder():
    with pytest.raises(fb.ForkingError, match="population must be one of"):
        fb.chitin_tree("paper-ish")


def test_an_unknown_population_is_refused_at_construction():
    with pytest.raises(fb.ForkingError, match="population must be one of"):
        fb.TreeShape(branching=(2, 3), challenge_sizes=(2 ** 256, 2 ** 256),
                     population="whichever")


def test_the_shipped_population_labels_are_exactly_the_two():
    """A third label appearing must be a decision, not a typo that reads as one."""
    assert fb.CHALLENGE_POPULATIONS == ("paper", "sampler"), \
        fb.CHALLENGE_POPULATIONS


# ---------------------------------------------------------------------------
# By-value negative control on the pre-fix source.
# ---------------------------------------------------------------------------
def _pre_fix_source():
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "show",
             "%s:%s" % (PRE_FIX_COMMIT, PREFIX_FILE)],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0 or not out.stdout.strip():
        return None
    return out.stdout


def _load_pre_fix():
    source = _pre_fix_source()
    if source is None:
        return None
    spec = importlib.util.spec_from_loader("_forking_pre_fix", loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(ROOT / PREFIX_FILE)
    module.__package__ = "pqct"
    # THE MODULE MUST BE IN sys.modules BEFORE THE DATACLASSES RUN: dataclasses
    # resolves a string annotation's module by name through sys.modules, and a
    # module that was exec'd from a source string but never registered is not
    # there, so `TreeShape`'s own annotation lookup dies with
    # "AttributeError: 'NoneType' object has no attribute '__dict__'". A
    # control that dies of that error measures nothing.
    sys.modules["_forking_pre_fix"] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


def test_control_pre_fix_cannot_distinguish_the_two_populations():
    pre = _load_pre_fix()
    if pre is None:
        pytest.skip("pre-fix commit %s not readable here" % PRE_FIX_COMMIT)
    report = pre.forking_report()
    # The defect by value: one report, and no way to ask for or learn the other.
    assert not hasattr(report.shape, "population"), (
        "the pre-fix shape already carries a population field")
    assert "challenge_population" not in report.summary()["tree"], (
        "the pre-fix summary already names the population")
    # And the figure it publishes is the paper one, unlabelled.
    assert abs(report.soundness_bits - PAPER_BITS) < 1e-9


def test_control_pre_fix_builder_takes_no_population():
    pre = _load_pre_fix()
    if pre is None:
        pytest.skip("pre-fix commit %s not readable here" % PRE_FIX_COMMIT)
    with pytest.raises(TypeError):
        pre.chitin_tree(population="sampler")
    # And the fixed tree does take it -- so the control is not testing a name
    # that exists on neither side.
    fixed = fb.chitin_tree(population="sampler")
    assert fixed.population == "sampler"


def test_control_pre_fix_source_lacks_the_vocabulary():
    source = _pre_fix_source()
    if source is None:
        pytest.skip("pre-fix commit %s not readable here" % PRE_FIX_COMMIT)
    for absent in ("CHALLENGE_POPULATIONS", "population_note",
                   "challenge_population"):
        assert absent not in source, "the pre-fix source already carries %r" % (
            absent,)
    fixed = (ROOT / PREFIX_FILE).read_text(encoding="utf-8", errors="replace")
    for present in ("CHALLENGE_POPULATIONS", "population_note",
                    "challenge_population"):
        assert present in fixed, "the fixed source lost %r" % (present,)
