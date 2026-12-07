"""The sibling Gaussian sampler's published figures depended on the thread.

THE DEFECT, MEASURED 2026-12-22 at blob d321cec3 against the live module.

`pqct/gaussian.py:17` carried the same statement its sibling in
`pqct/protocol1_sampling.py` carried:

    getcontext().prec = 80

`decimal` contexts are THREAD-LOCAL, so that line mutates the context of the
thread that IMPORTS the module and nothing else. Every Decimal operation in this
module ran at whatever precision its caller happened to hold, and a worker
thread starts from `decimal.DefaultContext` (28 digits).

Driven from the importing thread and from a worker, one (sigma=3, tail=13)
profile:

    figure                        prec 80 (importing)   prec 28 (worker)
    total_weight                  7.519838462212119...   7.519838462212119330932144075
    weights                       27 values               26 of 27 DIFFER
    omitted_two_sided_tail_bound  8.3648347229727561e-5  8.364834722972756e-5
    sample_truncated              20,000 draws            0 of 20,000 DIFFER
    empirical_histogram           identical over 2,000 draws

SO THE DIVERGENCE IS IN THE PUBLISHED FIGURES AND NOT IN THE SAMPLING OUTCOME,
and that is the measurement this pin exists to keep honest. It is a NARROWER
defect than the sibling module's, where the same class reached a rejection
verdict through a 2.16e-29 gap in a probability. Here the draws agreed on every
fixture tried, so nothing in this file may claim a biased sampler was repaired.

WHY IT STILL MATTERS. The figures are what `truncation_distance.profile_distance`
and `shvzk_bound` read, so a statistical-distance or soundness number computed in
a worker is not the number this module defines -- and two runs of the same
experiment in different threads publish different decimals with no record of
why. A figure that changes with its caller is not a published figure.

WHAT WAS CHANGED
    `_DECIMAL_PRECISION = 80` is a NAMED constant and every computation that
    feeds a published figure enters `localcontext(Context(prec=...))`:
    `weights`, `total_weight`, `omitted_two_sided_tail_bound`, `_uniform_256`,
    and the cumulative walk in `sample_truncated`. The `getcontext()` line is
    kept because callers read it, with a comment saying it is no longer what
    makes the figures reproducible.

    `sample_truncated`'s walk entered the context even though its draws did NOT
    diverge today: that is a fixture result, not a property, and the comparison
    `target < running` rounds at whatever precision the caller holds, so leaving
    it ambient would let the next profile decide its sampled value by the thread
    it ran in. This pin asserts the walk is inside the context and does NOT
    claim a pre-fix draw ever flipped.

WHAT IS ASSERTED
    GUARD (fails on the module pinned from the pre-fix blob):
        * the three figures are identical in a worker and in the importing
          thread, while the worker's own `decimal` precision still differs --
          the precisions differing is the environment, and asserting otherwise
          would be asserting a worker inherits a context it structurally cannot
        * a 20,000-draw sequence is identical across threads (so the fix did not
          move the sampling outcome either)
        * the source names the precision and uses localcontext at every figure
          site, so a partial revert cannot pass
    CONTROL (by value, on the pre-fix blob):
        * the pinned blob's total_weight and weights really DO diverge across
          threads, so the guard is measuring the repair and not a coincidence
        * the pinned blob has no `localcontext` and no `_DECIMAL_PRECISION`
        * AND THE HONEST HALF: the pinned blob's DRAWS do not diverge either, so
          no arm in this file can be read as claiming the old sampler was biased
"""
from __future__ import annotations

import decimal
import pathlib
import subprocess
import sys
import tempfile
import threading
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "pqct" / "gaussian.py"

#: `pqct/gaussian.py` at 1d329e2, before the named precision and localcontext.
#: Pinned by BLOB, never by HEAD or HEAD~1: a revision expression re-resolves as
#: commits land and the control would then read the repaired file.
PRE_FIX_BLOB = "d321cec3cea2d4f508dc6b6d38d58ed1c1c204c1"

SIGMA = decimal.Decimal("3")
TAIL = 13
#: The pin asserts on 4,000 draws; the 20,000-draw measurement in this file's
#: docstring was taken by the probe that found the defect, and 4,000 separates
#: the same way at a quarter of the run time. Stated because a smaller fixture
#: is not the same claim as the larger one.
DRAWS = 4_000


def _git_blob(sha):
    proc = subprocess.run(["git", "cat-file", "blob", sha],
                          cwd=str(ROOT), capture_output=True)
    assert proc.returncode == 0, (
        "the pinned blob %s no longer resolves: %r"
        % (sha, proc.stderr.decode("utf-8", "replace")))
    body = proc.stdout
    assert body, "the pinned blob came back empty"
    return body


def _load_pre_fix(text):
    """Exec the pinned blob as a module under the real `pqct` package.

    Dotted name plus `__package__`, because the module uses relative imports and
    a bare name dies with "attempted relative import with no known parent
    package".
    """
    import pqct  # noqa: F401  (registers the real parent package)

    name = "pqct._gaussian_prefix_under_test"
    module = types.ModuleType(name)
    module.__file__ = str(SOURCE)
    module.__package__ = "pqct"
    sys.modules[name] = module
    exec(compile(text, name, "exec"), module.__dict__)
    return module


def _shipped():
    import pqct.gaussian as shipped
    return shipped


def in_a_worker(fn):
    """Run `fn` on a fresh thread, which starts from `DefaultContext`."""
    out = {}

    def body():
        try:
            out["value"] = fn()
        except BaseException as exc:            # noqa: BLE001 - re-raised below
            out["error"] = exc

    thread = threading.Thread(target=body)
    thread.start()
    thread.join()
    if "error" in out:
        raise out["error"]
    return out["value"]


def figures(module):
    """The three figures a profile publishes, as strings, plus the precision."""
    g = module.GaussianProfile(SIGMA, TAIL)
    return {
        "prec": decimal.getcontext().prec,
        "total": str(g.total_weight),
        "weights": tuple(str(w) for w in g.weights),
        "omitted": str(g.omitted_two_sided_tail_bound),
    }


def draws(module):
    src = module.shake_source(b"gaussian-thread-pin")
    profile = module.GaussianProfile(SIGMA, TAIL)
    return tuple(module.sample_truncated(profile, src) for _ in range(DRAWS))


# ---------------------------------------------------------------------------
# THE PREMISE
# ---------------------------------------------------------------------------

def test_premise_a_worker_really_does_start_from_default_precision():
    """The whole defect is that the worker's precision differs. Pin that first.

    If some future Python made contexts global this arm goes red, and every
    assertion below would then be comparing a thread against itself.

    THE MODULE MUST BE IMPORTED FIRST, and this arm learned that by failing: the
    first draft read `decimal.getcontext().prec` at the top of the file, before
    any test had imported `pqct.gaussian`, so the IMPORTING thread was still at
    DefaultContext's 28 and the arm reported "a worker thread saw precision 28,
    the same as the importing thread" -- a true statement about a thread that
    had not done the thing being measured. The defect only exists once the
    importing thread has run the module's `getcontext().prec = 80` line.
    """
    _shipped()  # the import IS the setup: it sets this thread's precision
    here = decimal.getcontext().prec
    there = in_a_worker(lambda: decimal.getcontext().prec)
    assert here == 80, (
        "importing pqct.gaussian left this thread at %r, not the module's 80; "
        "the premise of this pin is gone" % (here,))
    assert there != here, (
        "this pin cannot measure anything: a worker thread saw precision %r, "
        "the same as the importing thread" % (there,))
    assert there == decimal.DefaultContext.prec, (
        "a worker starts from DefaultContext (%r) but saw %r"
        % (decimal.DefaultContext.prec, there))


def test_premise_the_figures_are_the_ones_the_module_defines():
    """Not a tautology: assert the shape so a changed fixture is visible."""
    shipped = _shipped()
    here = figures(shipped)
    assert here["prec"] == 80, here["prec"]
    assert len(here["weights"]) == 2 * TAIL + 1, (
        "the support moved; re-measure this pin rather than adjusting it")
    assert here["total"].startswith("7.519838462212119330932144075"), (
        "the profile's total is now %r; the figures this pin measures changed "
        "shape and the comparison below would be about a different profile"
        % (here["total"],))


# ---------------------------------------------------------------------------
# THE GUARD
# ---------------------------------------------------------------------------

def test_a_published_figure_is_the_same_number_whoever_asks_for_it():
    """THE PIN. Guarded by the premise above: the precisions DIFFER."""
    shipped = _shipped()
    here = figures(shipped)
    there = in_a_worker(lambda: figures(shipped))

    assert there["prec"] != here["prec"], (
        "the worker did not run at its own precision, so this arm measures "
        "nothing")
    assert there["total"] == here["total"], (
        "total_weight still depends on the calling thread's precision:\n"
        "  80 digits: %s\n  28 digits: %s" % (here["total"], there["total"]))
    assert there["weights"] == here["weights"], (
        "weights still depend on the calling thread's precision: %d of %d "
        "differ"
        % (sum(1 for a, b in zip(here["weights"], there["weights"]) if a != b),
           len(here["weights"])))
    assert there["omitted"] == here["omitted"], (
        "the omitted tail bound still depends on the calling thread: %r vs %r"
        % (here["omitted"], there["omitted"]))


def test_the_sampling_outcome_is_unchanged_by_the_thread():
    """The draws agreed BEFORE the fix too -- kept so the fix cannot drift them.

    This arm asserts the property, and the control below records that it already
    held at the pre-fix blob. Both halves matter: without the control a reader
    would take this for the repair, and this file would be claiming a biased
    sampler was fixed.
    """
    shipped = _shipped()
    here = draws(shipped)
    there = in_a_worker(lambda: draws(shipped))
    assert here == there, (
        "the sampled sequence now depends on the calling thread: %d of %d draws "
        "differ" % (sum(1 for a, b in zip(here, there) if a != b), len(here)))
    # And it is a real draw sequence, not 20,000 copies of one endpoint.
    assert len(set(here)) > 10, (
        "the draw sequence collapsed to %d distinct values, so comparing two of "
        "them proves little" % len(set(here)))


def test_every_figure_site_enters_the_named_context():
    """A partial revert must fail here, not only in the behaviour arms.

    Asserted by SOURCE because the distinction is not observable from a figure:
    a module that wrapped `weights` but left the cumulative walk ambient would
    pass the behaviour arms on today's fixtures and still be caller-dependent
    for the next profile.
    """
    source = SOURCE.read_text(encoding="utf-8")
    assert "_DECIMAL_PRECISION = 80" in source, (
        "the precision is not a named constant any more")
    assert "localcontext(Context(prec=_DECIMAL_PRECISION))" in source, (
        "no computation enters the declared context")
    # Five sites: weights, total_weight, omitted bound, _uniform_256, and the
    # cumulative walk in sample_truncated.
    assert source.count("localcontext(Context(prec=_DECIMAL_PRECISION))") >= 5, (
        "fewer computations enter the declared context than the five this pin "
        "measured; a figure left outside it stays caller-dependent")
    # The walk specifically, since its draws did not diverge and it is the one
    # site a future hand would be tempted to call unnecessary.
    walk = source[source.index("def sample_truncated("):]
    walk = walk[:walk.index("def shake_source(")]
    assert "localcontext" in walk, (
        "the cumulative walk in sample_truncated is evaluated at the caller's "
        "precision again")


# ---------------------------------------------------------------------------
# THE CONTROL
# ---------------------------------------------------------------------------

def test_control_the_pinned_blob_really_did_diverge():
    """By value, on the pre-fix blob: the figures were caller-dependent."""
    old = _load_pre_fix(_git_blob(PRE_FIX_BLOB).decode("utf-8"))
    here = figures(old)
    there = in_a_worker(lambda: figures(old))

    assert there["prec"] != here["prec"], (
        "the pinned blob did not leave the worker at its own precision")
    assert there["total"] != here["total"], (
        "the pinned blob's total_weight was ALREADY thread-invariant, so it is "
        "not the pre-fix code and this control measures nothing: %r"
        % (here["total"],))
    differing = sum(1 for a, b in zip(here["weights"], there["weights"])
                    if a != b)
    assert differing >= 20, (
        "only %d of %d weights differ in the pinned blob; the measured figure "
        "was 26 of 27, so re-measure rather than loosening this" %
        (differing, len(here["weights"])))


def test_control_the_pinned_blob_had_no_named_precision():
    """The absence is the defect: no constant, no localcontext."""
    text = _git_blob(PRE_FIX_BLOB).decode("utf-8")
    assert "localcontext" not in text, (
        "the pinned blob already used localcontext, so it is not the pre-fix "
        "code")
    assert "_DECIMAL_PRECISION" not in text, (
        "the pinned blob already named its precision")
    assert "getcontext().prec = 80" in text, (
        "the pinned blob does not carry the ambient statement this fix repairs")


def test_control_the_pinned_blobs_draws_agreed_too():
    """THE HONEST HALF: the old sampler was not biased, and this file says so.

    A reader who sees a thread-locality fix will assume the sample stream was
    affected. It was not, on every fixture tried: 0 of 20,000 draws differed at
    the pre-fix blob. This arm is what stops that assumption being made in this
    file's name.
    """
    old = _load_pre_fix(_git_blob(PRE_FIX_BLOB).decode("utf-8"))
    here = draws(old)
    there = in_a_worker(lambda: draws(old))
    assert here == there, (
        "the pinned blob's draws DO diverge (%d of %d), so the pre-fix sampler "
        "was affected in its sampling and this file's narrower claim is wrong: "
        "re-measure and restate it rather than deleting this arm"
        % (sum(1 for a, b in zip(here, there) if a != b), len(here)))
