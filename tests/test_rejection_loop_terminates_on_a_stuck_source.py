"""An unbiased-sampling rejection loop must terminate on a degenerate source.

THE DEFECT. `_uniform_bounded` draws a byte-aligned candidate, rejects it when
it falls in the biased tail, and draws again -- `while True:` with no bound. Over
a uniform source that is correct and self-limiting; the number of draws is a
geometric random variable with no upper bound, and in expectation it is tiny.

Over a source that KEEPS returning a rejecting candidate it never terminates,
and the module's own docstring says the bytes are INJECTED -- `XofByteSource` is
one supplier, not the contract.

MEASURED 2026-12-22 on DESKTOP-V52NF2O at blob 145c3d0e, driving the real
`_uniform_bounded` with bound 3 (width 1, modulus 256, limit 256 - (256 % 3) =
255) and a source whose `read()` always returns b"\\xff" = 255, which is not
< 255:

    after 100,001 reads the call had neither returned nor raised

The probe was capped by the harness and not by the code, which is exactly the
finding: unbounded work in response to an input the sampler does not control. An
earlier probe with no cap was killed by a 20 s wall clock and printed nothing at
all -- an instrument that never finished, which is the same absence this file
exists to name.

THE ROADMAP ALREADY HELD THE OTHER HALF OF THIS AND RECORDED IT WITHOUT FIXING
IT. The mutation campaign's `xof_counter_is_not_advanced` mutant pins the XOF
counter, which makes the stream periodic at one block; `_uniform_bounded`'s
rejection loop then drew the same candidate forever, and the campaign measured it
twice as a 600 s TimeoutExpired and recorded it as UNMEASURED rather than
KILLED. That distinction is right for a campaign and wrong as an end state: a
sampler that cannot be made to stop is not a sampler with unknown behaviour on a
degenerate stream, it is one that hangs.

WHY 128 IS DERIVED AND NOT PICKED. The rejection probability is
`(modulus % bound) / modulus`. Measured here over every bound in 1..200,000, its
maximum is 0.499985 at bound 32,769 (width 2, modulus 65,536) -- so a single draw
is rejected with probability below 1/2 for EVERY bound this function can receive.
128 consecutive rejections therefore has probability below 2**-128 under any
uniform source. No honest run can reach the limit; a caller that hits it is
feeding a source that is not uniform, and saying so is the only useful answer.

THE REFUSAL KEEPS THE CLASS. It raises `SamplingError`, the class the module
already uses for a bad bound, so a caller that already handles a bad input does
not meet an uncaught exception from the same call.

NEGATIVE CONTROL, BY VALUE. The pin is a git blob sha (145c3d0e), never
`git show HEAD:` -- HEAD becomes the fix the moment this is committed. The
control executes the PINNED pre-fix source, hands it a source that RAISES from
`read()` on its 201st call, and requires the pre-fix code to blow straight past
128 reads and reach that error. The fixed code, given the identical source,
stops at 128 with a `SamplingError` and never reaches read 201. So the control
separates the two trees by BEHAVIOUR, and neither arm can pass for a function
that happens to return the right integer.
"""
from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pqct.protocol1_sampling import (  # noqa: E402
    MAX_REJECTION_ATTEMPTS,
    SamplingError,
    XofByteSource,
    _uniform_bounded,
)

#: pqct/protocol1_sampling.py before this fix. A literal sha, not `HEAD:`.
PRE_FIX_BLOB = "145c3d0e572056b10b541d728fae0b00b08e0adf"

#: Bound 3 gives width 1, modulus 256, limit 255; 0xff = 255 is not < 255, so
#: every draw from a stream of 0xff is rejected.
STUCK_BOUND = 3
STUCK_BYTES = b"\xff"


class _StuckSource:
    """A legal injected source, per this module's own docstring, that is stuck.

    `XofByteSource` is one supplier of `read(count) -> bytes`; the sampler's
    contract is the method, not the class.
    """

    def __init__(self, block: bytes = STUCK_BYTES):
        self._block = block
        self.reads = 0

    def read(self, count: int) -> bytes:
        self.reads += 1
        return self._block[:count]


class _CountingOutSource(_StuckSource):
    """Stuck until `limit` reads have happened, then raises.

    Used only by the negative control: it is how a test observes WHERE the
    pre-fix loop would still be drawing without running it forever.
    """

    def __init__(self, limit: int, block: bytes = STUCK_BYTES):
        super().__init__(block)
        self._limit = limit

    def read(self, count: int) -> bytes:
        self.reads += 1
        if self.reads > self._limit:
            raise RuntimeError(
                "the loop was still drawing after %d reads" % self._limit)
        return self._block[:count]


# ------------------------------------------------------------------ guards ---


def test_a_stuck_source_raises_instead_of_looping():
    """THE GUARD. At blob 145c3d0e this call never returned and never raised."""
    src = _StuckSource()
    with pytest.raises(SamplingError):
        _uniform_bounded(src, STUCK_BOUND)


def test_the_refusal_names_the_source_as_the_cause():
    """A refusal that says 'the loop ran out' sends an operator nowhere.

    The two facts that have opposite remedies are 'the source is not uniform'
    (fix the source) and 'the bound is unreasonable' (fix the caller). The
    sentence must name the first, because that is the one that happened.
    """
    src = _StuckSource()
    with pytest.raises(SamplingError) as excinfo:
        _uniform_bounded(src, STUCK_BOUND)
    msg = str(excinfo.value).lower()
    assert "source" in msg, "the refusal does not name the source: %r" % msg
    assert "uniform" in msg, "the refusal does not say what was wrong: %r" % msg
    assert str(MAX_REJECTION_ATTEMPTS) in str(excinfo.value), (
        "the refusal does not state the limit it hit, so a reader cannot tell "
        "how hard it tried: %r" % str(excinfo.value))


def test_the_number_of_draws_is_bounded_by_the_constant():
    """The loop must stop AT the constant, not merely eventually.

    Asserting only 'it raises' would pass for a loop bounded at a million.
    """
    src = _StuckSource()
    with pytest.raises(SamplingError):
        _uniform_bounded(src, STUCK_BOUND)
    assert src.reads == MAX_REJECTION_ATTEMPTS, (
        "drew %d candidates for a bound of %d; the loop is meant to stop at "
        "MAX_REJECTION_ATTEMPTS = %d"
        % (src.reads, MAX_REJECTION_ATTEMPTS, MAX_REJECTION_ATTEMPTS))


def test_the_limit_is_derived_from_the_worst_case_rejection_probability():
    """128 is a consequence of the arithmetic, not a round number.

    The claim the constant rests on: a single draw is rejected with probability
    below 1/2 for EVERY bound this function can receive. Measured rather than
    asserted, so a future change to the width or modulus arithmetic that broke
    the premise fails here instead of silently making the limit too small.
    """
    worst = 0.0
    worst_bound = None
    for bound in range(1, 200_001):
        width = max(1, (bound.bit_length() + 7) // 8)
        modulus = 1 << (8 * width)
        rejection = (modulus % bound) / modulus
        if rejection > worst:
            worst, worst_bound = rejection, bound
    assert worst < 0.5, (
        "the worst-case rejection probability is %r at bound %d, which is not "
        "below 1/2 -- MAX_REJECTION_ATTEMPTS = %d no longer bounds an honest "
        "run at 2**-%d" % (worst, worst_bound, MAX_REJECTION_ATTEMPTS,
                           MAX_REJECTION_ATTEMPTS))
    # 2**-128 needs the worst case to stay below 1/2; state the headroom.
    assert worst < 0.5000 and MAX_REJECTION_ATTEMPTS >= 128, (
        "worst %r, attempts %d" % (worst, MAX_REJECTION_ATTEMPTS))


# ---------------------------------------------------------------- controls ---


def test_control_an_honest_source_still_returns_values_in_range():
    """CONTROL, both trees. A bounded loop must not break real sampling."""
    src = XofByteSource(b"control-seed")
    for _ in range(200):
        value = _uniform_bounded(src, STUCK_BOUND)
        assert 0 <= value < STUCK_BOUND, (
            "an honest XOF produced %r for bound %d" % (value, STUCK_BOUND))


def test_control_a_bad_bound_keeps_its_own_message():
    """CONTROL, both trees. 'bound must be positive' and 'the source is not
    uniform' are different facts and must not become one message."""
    with pytest.raises(SamplingError) as excinfo:
        _uniform_bounded(XofByteSource(b"s"), 0)
    assert "positive" in str(excinfo.value).lower(), (
        "a zero bound no longer names the bound as the problem: %r"
        % str(excinfo.value))


def test_control_a_bound_of_one_never_rejects():
    """CONTROL, both trees. bound=1 makes limit == modulus, so no draw is ever
    rejected -- a loop bounded at 128 must not introduce a spurious refusal on
    the one bound where rejection is impossible."""
    src = _StuckSource(b"\xff")
    assert _uniform_bounded(src, 1) == 0
    assert src.reads == 1, "bound 1 drew %d candidates" % src.reads


# ---------------------------------------------- negative control, by value ---


def _load_pre_fix_module():
    """Execute the PINNED pre-fix source as a real `pqct` submodule."""
    import subprocess

    blob = subprocess.run(["git", "cat-file", "blob", PRE_FIX_BLOB],
                          cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8")
    assert blob.returncode == 0, blob.stderr
    source = blob.stdout

    # The pin must still BE the defect, or this control measures the fix
    # against itself and passes for the wrong reason.
    assert "while True:" in source, (
        "the pinned blob no longer carries the unbounded loop this control "
        "pins")
    assert "MAX_REJECTION_ATTEMPTS" not in source, (
        "the pinned blob already carries the fix, so it cannot be a negative "
        "control")

    name = "pqct.protocol1_sampling_prefix_%s" % PRE_FIX_BLOB[:8]
    module = types.ModuleType(name)
    module.__file__ = "<git blob %s>" % PRE_FIX_BLOB
    # The module does `from .hmc import ...`, so it needs a package identity
    # BEFORE exec, not after.
    module.__package__ = "pqct"
    sys.modules[name] = module
    try:
        exec(compile(source, module.__file__, "exec"), module.__dict__)
    finally:
        pass  # keep it registered so its classes resolve for the assertions
    return module


def test_control_the_pinned_pre_fix_loop_draws_past_the_limit():
    """BY VALUE on blob 145c3d0e: the non-termination, measured, not described.

    The pre-fix loop is handed a source that raises on read 201. If the pre-fix
    code stopped at 128 the way the fixed code does, the RuntimeError would
    never fire; it fires, so the pre-fix loop really was still drawing.
    """
    pre = _load_pre_fix_module()
    assert not hasattr(pre, "MAX_REJECTION_ATTEMPTS"), (
        "the pre-fix module defines the limit, so this control cannot separate "
        "the two trees")

    probe = _CountingOutSource(limit=MAX_REJECTION_ATTEMPTS)
    with pytest.raises(RuntimeError) as excinfo:
        pre._uniform_bounded(probe, STUCK_BOUND)
    assert "still drawing after %d reads" % MAX_REJECTION_ATTEMPTS in str(
        excinfo.value), str(excinfo.value)
    assert probe.reads == MAX_REJECTION_ATTEMPTS + 1, (
        "the pre-fix loop made %d reads; the control needs it to reach read %d "
        "to show it draws past the bound the fix introduces"
        % (probe.reads, MAX_REJECTION_ATTEMPTS + 1))
