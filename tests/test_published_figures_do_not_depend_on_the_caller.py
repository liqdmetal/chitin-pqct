"""A published figure must be the same number whoever asks for it.

THE DEFECT. `pqct/protocol1_sampling.py` set its precision with a module-level
statement:

    getcontext().prec = 80

`decimal` contexts are THREAD-LOCAL. That line mutates the context of the thread
that IMPORTS the module and nothing else, so every Decimal operation in the
module ran at whatever precision its caller happened to have. A worker thread
starts from `decimal.DefaultContext` (28 digits).

MEASURED 2026-12-22 on DESKTOP-V52NF2O at blob `907ad84`, driving the shipped
module from a thread and from a worker:

    (sigma=3, tail=13)      importing thread prec=80    worker thread prec=28
    total_weight           7.519838462212119330932...    7.519838462212119330932144075
    weights                27 values                     26 of 27 DIFFER
    cumulative table       —                            DIFFERS

    RejectionPolicy(phi=3, T=1000)   gamma    eq / mu    DIFFERS / log_mu DIFFERS
    rejection_log_probability(...)   -0.2222221666...    -0.2222221666...667 DIFFERS
    accept_rejection probability     0.800737447402...   0.800737447402...718  DIFFERS

WHY THAT MATTERS RATHER THAN BEING A COSMETIC DIFFERENCE. `accept_rejection`
decides by comparing a 32-byte draw against that probability, and a unit draw
has 2**-256 spacing. The gap between the two probabilities is 2.16e-29, which is
LARGER than 2**-256, so a draw landing in that gap returns True in one thread and
False in another for the same bytes and the same seed. That is a rejection
decision, i.e. a proof-side verdict, depending on which thread ran it.

WHAT WAS NOT BROKEN, measured so the fix is not read as broader than it is: the
two norm boundaries (`shift_norm >= T` and `response_norm > bound`) were swept
over 7 and 8 squared norms against 39 integer bounds each and FLIPPED 0 times.
An exact integer times an integer stays exact under Decimal, so the defect never
reached a comparison that flips. The 2.16e-29 gap is on the probability axis
only.

THE FIX. `_DECIMAL_PRECISION = 80` is now a NAMED constant and every computation
that feeds a published figure enters `localcontext(Context(prec=...))`:
`_gaussian_tables`, `_uniform_unit`, `RejectionPolicy.gamma`/`log_mu`/`mu`,
`rejection_log_probability` and `accept_rejection`'s `exp`. The `getcontext()`
line is kept because callers read it, with a comment saying it is no longer what
makes the figures reproducible.

THE SIBLING MODULE, fixed on 2026-12-22 and moved out of this file's
"not fixed here" note: `pqct/gaussian.py` carried the SAME statement. Its
figures diverged across threads the same way -- and its SAMPLING did not, which
is a narrower defect than this one and is measured in
`tests/test_gaussian_figures_do_not_depend_on_the_caller.py`. The last arm in
this file now asserts that module's fix is still there rather than asserting the
gap, because an arm that claims a hole after it is closed is the same stale
instrument as one that claims coverage it does not have.
"""
import decimal
import hashlib
import pathlib
import subprocess
import sys
import threading
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "pqct" / "protocol1_sampling.py"

# The literal BLOB this lane measured the defect at, pinned as a full sha.
# Never a revision expression: `HEAD~1` re-resolves as commits land, and a
# `sha:path` form silently stops resolving the moment the sha is a BLOB.
PINNED_PRE_FIX_BLOB = "907ad84da9d18659e2b7724a23183fff55516457"

MODULE_PRECISION = 80
DEFAULT_PRECISION = decimal.DefaultContext.prec


def _git_blob(sha):
    proc = subprocess.run(["git", "cat-file", "blob", sha],
                          cwd=str(ROOT), capture_output=True)
    assert proc.returncode == 0, (
        f"the pinned blob {sha} no longer resolves: "
        f"{proc.stderr.decode('utf-8', 'replace')!r}")
    body = proc.stdout
    assert body, "the pinned blob came back empty"
    return body


def _load_source(name, text):
    """Exec a copy of the module under package `pqct` so relative imports work."""
    module = types.ModuleType(name)
    module.__file__ = str(SOURCE)
    module.__package__ = "pqct"
    sys.modules[name] = module
    try:
        exec(compile(text, name, "exec"), module.__dict__)
    finally:
        pass
    return module


def _shipped():
    import pqct.protocol1_sampling as shipped
    return shipped


class _MaxStream:
    """The largest value `_uniform_unit` can produce: an all-0xFF stream.

    Fresh per call, because the draw reads 32 bytes once and a reused stream
    would answer zeros after that.
    """

    def read(self, count):
        return b"\xff" * count


class _FixedStream:
    """A seed-determined stream, so two runs draw the same bytes."""

    def __init__(self, seed):
        self._seed = seed
        self._index = 0

    def read(self, count):
        out = bytearray()
        while len(out) < count:
            out.extend(hashlib.shake_256(
                b"%s-%d" % (self._seed, self._index)).digest(128))
            self._index += 1
        return bytes(out[:count])


def profile_figures(module, sigma="3", tail=13):
    """The three figures a profile publishes, as strings."""
    g = module.FiniteDiscreteGaussian(decimal.Decimal(sigma), tail)
    return {
        "prec": decimal.getcontext().prec,
        "total": str(g.total_weight),
        "weights": tuple(str(w) for w in g.weights),
        "cumulative": tuple(str(c) for c in g._cumulative),
    }


def policy_figures(module):
    """The three figures a RejectionPolicy publishes, plus one log-probability."""
    pol = module.RejectionPolicy(phi=decimal.Decimal("3"),
                                 T=decimal.Decimal("1000"))
    return {
        "prec": decimal.getcontext().prec,
        "gamma": str(pol.gamma),
        "mu": str(pol.mu),
        "log_mu": str(pol.log_mu),
        "log_prob": str(module.rejection_log_probability(
            [5, -3, 2, 1], [1, 1, 0, -1], pol)),
    }


def in_a_worker_thread(fn):
    """Run `fn` on a fresh thread and return what it observed.

    A worker is the case that matters: `decimal` contexts are thread-local, so
    a new thread starts from `DefaultContext` and never sees the importing
    thread's precision.
    """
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


# ---------------------------------------------------------------------------
# THE GUARDS: the figures are the same number in either thread.
# ---------------------------------------------------------------------------

def test_the_profiles_published_figures_do_not_depend_on_the_caller():
    """Weights, their total and the cumulative table, in both threads."""
    module = _shipped()
    here = profile_figures(module)
    there = in_a_worker_thread(lambda: profile_figures(module))

    assert there["prec"] == DEFAULT_PRECISION, (
        "the worker thread ran at prec %d, not the default %d, so this arm "
        "did not actually exercise a coarser context"
        % (there["prec"], DEFAULT_PRECISION))
    assert there["prec"] != here["prec"], (
        "both threads ran at prec %d, so this arm measured nothing"
        % here["prec"])

    assert there["total"] == here["total"], (
        "the profile total depends on the caller's thread:\n"
        "  importing (prec %d): %s\n  worker    (prec %d): %s"
        % (here["prec"], here["total"][:60],
           there["prec"], there["total"][:60]))
    assert there["weights"] == here["weights"], (
        "the profile weights depend on the caller's thread")
    assert there["cumulative"] == here["cumulative"], (
        "the cumulative table depends on the caller's thread; the table is what "
        "decides which support index a draw selects")


def test_the_rejection_policys_published_figures_do_not_depend_on_the_caller():
    """gamma, mu, log_mu and a log-probability, in both threads."""
    module = _shipped()
    here = policy_figures(module)
    there = in_a_worker_thread(lambda: policy_figures(module))

    assert there["prec"] != here["prec"], "this arm measured nothing"
    for key in ("gamma", "mu", "log_mu", "log_prob"):
        assert there[key] == here[key], (
            "%s depends on the caller's thread:\n"
            "  importing (prec %d): %s\n  worker    (prec %d): %s"
            % (key, here["prec"], here[key][:60],
               there["prec"], there[key][:60]))


def test_the_acceptance_probability_does_not_depend_on_the_caller():
    """The number a unit draw is compared against, in both threads.

    This is the figure with a security consequence: a draw in the gap between
    two thread's probabilities flips a rejection verdict.
    """
    module = _shipped()

    def probability():
        pol = module.RejectionPolicy(phi=decimal.Decimal("3"),
                                     T=decimal.Decimal("1000"))
        acceptance, prob = module.accept_rejection(
            _FixedStream(b"acceptance-probe"), [5, -3, 2, 1], [1, 1, 0, -1], pol)
        return {"prob": str(prob), "accepted": acceptance,
                "prec": decimal.getcontext().prec}

    here = probability()
    there = in_a_worker_thread(probability)
    assert there["prec"] != here["prec"], "this arm measured nothing"
    assert there["prob"] == here["prob"], (
        "the acceptance probability depends on the caller's thread:\n"
        "  importing (prec %d): %s\n  worker    (prec %d): %s"
        % (here["prec"], here["prob"][:60], there["prec"], there["prob"][:60]))
    assert there["accepted"] == here["accepted"], (
        "the rejection VERDICT depends on the caller's thread")


def test_the_samples_a_caller_draws_do_not_depend_on_the_caller():
    """5000 draws from one fixed stream, in both threads."""
    module = _shipped()

    def draws():
        g = module.FiniteDiscreteGaussian(decimal.Decimal("3"), 13)
        src = _FixedStream(b"thread-invariance-probe")
        return [g.sample(src) for _ in range(5000)]

    here = draws()
    there = in_a_worker_thread(draws)
    differing = sum(1 for a, b in zip(here, there) if a != b)
    assert differing == 0, (
        f"{differing} of 5000 draws differ between threads")


def test_the_unit_draw_itself_is_no_longer_caller_dependent():
    """`_uniform_unit` is the quotient the fix moved into the declared context.

    Before the fix this value was 1 - 2**-28-ish at prec 28 and 1 - 2**-256 at
    prec 80. It is the same value at every caller precision now.
    """
    module = _shipped()
    values = {}
    for prec in (8, 12, 28, 60, 78, 80, 200):
        with decimal.localcontext(decimal.Context(prec=prec)):
            values[prec] = str(module._uniform_unit(_MaxStream()))
    distinct = set(values.values())
    assert len(distinct) == 1, (
        "the unit draw still varies with the caller's precision: %s"
        % {k: v[:30] for k, v in values.items()})


# ---------------------------------------------------------------------------
# THE RANGE THAT MUST NOT MOVE: a coarse caller and a fine one agree.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("precision", [8, 12, 16, 20, 24, 28, 40, 60, 78, 80])
def test_a_coarse_caller_gets_the_declared_figures(precision):
    """Every caller precision yields the figures the module DEFINES."""
    module = _shipped()
    with decimal.localcontext(decimal.Context(prec=precision)):
        coarse = profile_figures(module)
    with decimal.localcontext(decimal.Context(prec=MODULE_PRECISION)):
        declared = profile_figures(module)
    assert coarse["total"] == declared["total"], (
        f"prec {precision} gave a different total than prec {MODULE_PRECISION}")
    assert coarse["weights"] == declared["weights"]


# ---------------------------------------------------------------------------
# THE NEGATIVE CONTROL. The pre-fix blob must DIVERGE, or this pin is measuring
# something other than the defect it names.
# ---------------------------------------------------------------------------

def test_control_the_pinned_pre_fix_blob_diverges_across_threads():
    """THE CONTROL. Executed from the pinned pre-fix blob, by value."""
    body = _git_blob(PINNED_PRE_FIX_BLOB)
    assert b"with localcontext" not in body, (
        "the pinned blob already carries the fix, so it is not a pre-fix "
        "control")
    assert b"_DECIMAL_PRECISION" not in body, (
        "the pinned blob already names a declared precision")

    pre = _load_source("pqct._pre_fix_sampling_control",
                       body.decode("utf-8"))

    here = profile_figures(pre)
    there = in_a_worker_thread(lambda: profile_figures(pre))
    assert there["prec"] == DEFAULT_PRECISION
    assert there["prec"] != here["prec"], "this control measured nothing"

    diverged = (there["total"] != here["total"]
                or there["weights"] != here["weights"]
                or there["cumulative"] != here["cumulative"])
    assert diverged, (
        "the pre-fix blob produced IDENTICAL figures in both threads, so this "
        "control does not measure the defect and the guards above prove "
        "nothing:\n  importing (prec %d): %s\n  worker (prec %d): %s"
        % (here["prec"], here["total"][:60],
           there["prec"], there["total"][:60]))


def test_control_the_pre_fix_blob_has_no_declared_precision_name():
    """The fix's own shape: a named constant the figures are computed under."""
    body = _git_blob(PINNED_PRE_FIX_BLOB).decode("utf-8")
    assert "_DECIMAL_PRECISION = " not in body, (
        "the pre-fix blob already declares _DECIMAL_PRECISION")
    shipped = SOURCE.read_text(encoding="utf-8")
    assert "_DECIMAL_PRECISION = 80" in shipped, (
        "the shipped module does not declare its precision as a name, so the "
        "figures have no stated definition to be reproducible against")
    assert shipped.count("localcontext(Context(prec=_DECIMAL_PRECISION))") >= 6, (
        "fewer computations enter the declared context than the six this file "
        "measured; a figure left outside it stays caller-dependent")


# ---------------------------------------------------------------------------
# THE SIBLING MODULE, which used to be named here as NOT covered.
# ---------------------------------------------------------------------------

def test_the_sibling_sampler_note_has_been_moved_because_it_was_fixed():
    """`pqct/gaussian.py` carried the same statement and the same defect.

    THIS ARM USED TO ASSERT THE OPPOSITE. It said the module still diverges
    across threads, and its own docstring promised that the day it was fixed
    the arm would go red as the signal to move the note. It went red on
    2026-12-22 and this is the move, so the file is not left claiming a gap it
    no longer has.

    The repair is measured in its own pin,
    `tests/test_gaussian_figures_do_not_depend_on_the_caller.py`, which carries
    the by-value control on the pre-fix blob. This arm only keeps the two
    modules' stories from drifting apart: it asserts the SHAPE of the fix
    (a named precision plus localcontext) so a future edit that reverts one
    module cannot leave this file pointing at a fix that is not there.

    NOT CLAIMED HERE: that every Decimal in the package is now thread-invariant.
    `pqct/gaussian.py`'s figures are, and `protocol1_sampling`'s are; the rest of
    the tree was never measured for this axis and this arm says nothing about it.
    """
    source = (ROOT / "pqct" / "gaussian.py").read_text(encoding="utf-8")
    assert "localcontext" in source, (
        "pqct/gaussian.py stopped using localcontext, so the sibling defect is "
        "back: its published figures are caller-precision dependent again")
    assert "_DECIMAL_PRECISION" in source, (
        "pqct/gaussian.py no longer names the precision its figures are defined "
        "at, so the number is ambient again")

    # The measured behaviour, not only the source shape: the figures must be
    # the same whoever asks for them. Kept here as a one-line guard because the
    # detailed matrix lives in the dedicated pin.
    import pqct.gaussian as gaussian

    def figures():
        profile = gaussian.GaussianProfile(sigma=decimal.Decimal("3"), tail=13)
        return {"prec": decimal.getcontext().prec,
                "total": str(profile.total_weight),
                "weights": tuple(str(w) for w in profile.weights)}

    here = figures()
    there = in_a_worker_thread(figures)
    # The PRECISIONS still differ -- that is the environment, not a defect, and
    # asserting otherwise would be asserting that a worker inherits a context it
    # structurally cannot.
    assert there["prec"] != here["prec"], (
        "this arm cannot measure anything: the worker did not start from its own "
        "decimal context")
    # The FIGURES must not.
    assert there["total"] == here["total"], (
        "pqct/gaussian.py's total_weight still depends on the calling thread's "
        "precision: %r here against %r in a worker"
        % (here["total"], there["total"]))
    assert there["weights"] == here["weights"], (
        "pqct/gaussian.py's weights still depend on the calling thread's "
        "precision")
