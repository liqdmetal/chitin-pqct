"""An infinite sigma passed the ordering guard and the sampler became UNIFORM.

THE DEFECT, MEASURED 2026-12-05 on DESKTOP-V52NF2O against the pre-fix module
(blob 9a11ce49), `GaussianProfile.__post_init__` was one comparison:

    if self.sigma <= 0 or self.tail < 0:
        raise GaussianError("sigma must be positive and tail nonnegative")

so the only thing standing between a parameter and the sampler was an
ORDERING test, and an ordering test cannot see a value that is not ordered.
Driven through the real constructor and the real `sample_truncated`, sigma
with tail 3 and 700 draws:

    Decimal("3.0")       4 distinct weights; histogram
                         (-3..3) = 77, 98, 130, 124, 107, 93, 71
    Decimal("Infinity")  CONSTRUCTED; 1 distinct weight ('1'); histogram
                         (-3..3) = 105, 102, 105, 110, 96, 86, 96

That second row is the UNIFORM distribution over the support, and the reason
is arithmetic rather than luck: `denominator` is `2*inf*inf` = Infinity, so
every exponent `-(x*x)/inf` is zero and `.exp()` of zero is exactly 1. A
`Decimal("Infinity")` sigma is therefore the uniform law while still
answering to the name D_sigma -- every draw is a well-formed int, nothing
raises, and the one parameter that says how wide the Gaussian is has silently
stopped meaning anything.

WHY IT IS NOT A CALLER'S TYPO. `sigma` is a published parameter:
`truncation_distance.profile_distance` reads `float(profile.sigma)` and
`shvzk_bound` reads it too, so an infinite profile produces statistical-
distance figures that look like measurements. The roadmap names `gaussian` as
one of the modules with NO mutation campaign at all, which is why this cell
was undefended: every existing test in `tests/test_gaussian.py` uses a
literal `Decimal("2.5")` or `Decimal("1.5")` and asserts a spread, and a
spread is exactly what the uniform sampler still has.

THE SECOND ESCAPE, same guard, different axis. A plain `float` sigma passed
the ordering test and then died inside `weights` with
`TypeError: unsupported operand type(s) for *: 'decimal.Decimal' and 'float'`
-- measured on sigma 2.5. The parameter is what is wrong, so the parameter is
what the message must name, and a `TypeError` from a constructor whose only
documented failure is `GaussianError` is the same class this repository
already repaired in `encoding.ring_parameters` (`552c60f`).

THE THIRD, the absent-as-zero shape one layer over: `True` is an `int`, so
`GaussianProfile(Decimal("2.5"), True)` built a profile over (-1, 0, 1). A
caller passing a flag where a tail belongs got a three-point sampler instead
of an error, and every weight was a plausible-looking number.

WHAT THIS DOES NOT CLAIM. The sampler is still not constant-time and is still
research reference code; nothing here says the Gaussian is correctly
calibrated, only that a profile which cannot be sampled as a Gaussian is
refused instead of silently sampled as a uniform. `int` sigma stays ACCEPTED
because `Decimal * int` is exact and it already worked -- refusing it would
break a working caller to fix a defect it does not have.

WHAT IS ASSERTED
    PREMISE
        * the finite fixture really produces more than one distinct weight,
          so "1 distinct weight" below is a difference and not a constant
        * an ordering comparison cannot see the non-finite values: Infinity
          compares False against 0, and NaN on Decimal RAISES rather than
          returning False, which is why finiteness must be checked first
    GUARD (each fails on the module pinned from the pre-fix blob)
        * an infinite sigma is refused with GaussianError
        * a negative-infinite sigma is refused with GaussianError
        * a NaN sigma is refused with GaussianError, not InvalidOperation
        * a signalling NaN is refused the same way
        * the NaN and infinite refusals use DIFFERENT words, because the two
          shapes have different causes and one message would serve neither
        * a float sigma is refused, and the message names float
        * a float tail is refused, and so is a bool tail
    KEPT (pass on both trees)
        * a real Decimal sigma still constructs and still samples a spread
        * an int sigma still constructs and still samples a spread
        * sigma 0 is still refused
        * a negative tail is still refused
        * the shipped paper-shaped profile still builds
    CONTROL (by value, on the pre-fix blob)
        * the pre-fix module CONSTRUCTS the infinite profile, every weight is
          exactly 1, total_weight is exactly 7, and 700 draws are spread over
          all seven support points with no point near zero -- the uniform law
        * the pre-fix module raises TypeError, not GaussianError, for a float
          sigma
        * the pre-fix module ACCEPTS a bool tail as 1
"""

from __future__ import annotations

import ast
import subprocess
import sys
import types
from collections import Counter
from decimal import Decimal
from hashlib import shake_256
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct.gaussian import (  # noqa: E402
    GaussianError,
    GaussianProfile,
    sample_truncated,
)

# The pre-fix module, by value. `git rev-parse <blob>` never resolves this --
# it is a BLOB sha, so it is read with `git cat-file blob`, never
# `git show <blob>:<path>`.
PRE_FIX_BLOB = "9a11ce49a68f037281529f87361dc29000613a48"


def _source(seed: bytes):
    counter = [0]

    def read(count: int) -> bytes:
        block = shake_256(seed + counter[0].to_bytes(8, "big")).digest(count)
        counter[0] += 1
        return block

    return read


def _histogram(profile, seed: bytes = b"uniform-probe", draws: int = 700):
    source = _source(seed)
    return Counter(sample_truncated(profile, source) for _ in range(draws))


def _load_pre_fix(sha: str) -> types.ModuleType:
    raw = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", sha],
        capture_output=True,
        check=True,
    )
    source = raw.stdout.decode("utf-8")
    module = types.ModuleType("pre_fix_gaussian_under_test")
    # The module reads getcontext() but not __file__; set it anyway so a later
    # edit to the pinned blob cannot turn the control into a NameError, which
    # would read as "the blob is broken" while measuring nothing.
    module.__file__ = "<pre-fix-blob-%s>" % sha
    module.__package__ = "pqct"
    # Register BEFORE exec_module/exec: a module that later grows a relative
    # import resolves through sys.modules, not through this local name.
    sys.modules["pre_fix_gaussian_under_test"] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


# ---------------------------------------------------------------------------
# PREMISE
# ---------------------------------------------------------------------------


def test_premise_the_finite_fixture_really_produces_a_spread():
    """If the finite profile had one weight, "1 distinct weight" would prove nothing."""
    profile = GaussianProfile(sigma=Decimal("3.0"), tail=3)
    distinct = set(profile.weights)
    assert len(distinct) > 1, (
        "the finite fixture has %d distinct weight(s), so the guard arms below "
        "cannot distinguish a Gaussian from a constant" % len(distinct))
    histogram = _histogram(profile)
    assert len(histogram) == 7, sorted(histogram)
    # A real Gaussian over tail=3 sigma=3 puts far more mass at 0 than at 3.
    assert histogram[0] > histogram[3], sorted(histogram.items())


def test_premise_an_ordering_comparison_cannot_see_a_non_finite_value():
    """The mechanism: this is why finiteness must be checked BEFORE ordering."""
    # Infinity compares False against 0 -- it passes `sigma <= 0`.
    assert (Decimal("Infinity") <= 0) is False
    # NaN on Decimal does not return False, it RAISES, so ordering cannot even
    # reach a verdict for it.
    with pytest.raises(Exception) as excinfo:
        Decimal("NaN") <= 0
    assert type(excinfo.value).__name__ == "InvalidOperation", excinfo.value
    # And is_finite() answers all three without raising.
    assert Decimal("NaN").is_finite() is False
    assert Decimal("sNaN").is_finite() is False
    assert Decimal("Infinity").is_finite() is False
    assert Decimal("3.0").is_finite() is True


# ---------------------------------------------------------------------------
# GUARD -- each of these FAILS on the module pinned from the pre-fix blob
# ---------------------------------------------------------------------------


def test_an_infinite_sigma_is_refused():
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=Decimal("Infinity"), tail=3)
    assert "infinite" in str(excinfo.value).lower(), excinfo.value


def test_a_negative_infinite_sigma_is_refused():
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=Decimal("-Infinity"), tail=3)
    assert "infinite" in str(excinfo.value).lower(), excinfo.value


def test_a_nan_sigma_is_refused_as_a_gaussian_error_not_an_invalid_operation():
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=Decimal("NaN"), tail=3)
    assert "nan" in str(excinfo.value).lower(), excinfo.value


def test_a_signalling_nan_sigma_is_refused_the_same_way():
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=Decimal("sNaN"), tail=3)
    assert "nan" in str(excinfo.value).lower(), excinfo.value


def test_the_nan_and_infinite_refusals_use_different_words():
    """Two shapes, two causes: one message would serve neither."""
    with pytest.raises(GaussianError) as nan_exc:
        GaussianProfile(sigma=Decimal("NaN"), tail=3)
    with pytest.raises(GaussianError) as inf_exc:
        GaussianProfile(sigma=Decimal("Infinity"), tail=3)
    nan_msg = str(nan_exc.value).lower()
    inf_msg = str(inf_exc.value).lower()
    assert nan_msg != inf_msg
    assert "nan" in nan_msg and "nan" not in inf_msg, (nan_msg, inf_msg)
    assert "infinite" in inf_msg and "infinite" not in nan_msg, (nan_msg, inf_msg)


def test_a_float_sigma_is_refused_and_the_message_names_float():
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=2.5, tail=3)
    assert "float" in str(excinfo.value).lower(), excinfo.value


def test_a_float_tail_is_refused():
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=Decimal("2.5"), tail=3.0)
    assert "int" in str(excinfo.value).lower(), excinfo.value


def test_a_bool_tail_is_refused_rather_than_read_as_one():
    """`True` is an int, so this built a three-point sampler over (-1, 0, 1)."""
    with pytest.raises(GaussianError) as excinfo:
        GaussianProfile(sigma=Decimal("2.5"), tail=True)
    assert "bool" in str(excinfo.value).lower(), excinfo.value
    # And the real 1 still works, or the guard would refuse a valid call.
    assert GaussianProfile(sigma=Decimal("2.5"), tail=1).support == (-1, 0, 1)


# ---------------------------------------------------------------------------
# KEPT -- pass on both trees, so the fix cannot have moved what was right
# ---------------------------------------------------------------------------


def test_a_real_decimal_sigma_still_samples_a_spread():
    profile = GaussianProfile(sigma=Decimal("3.0"), tail=3)
    histogram = _histogram(profile)
    assert len(histogram) == 7, sorted(histogram)
    assert histogram[0] > histogram[3], sorted(histogram.items())


def test_an_int_sigma_is_still_accepted_because_it_already_worked():
    """`Decimal * int` is exact; refusing it would break a working caller."""
    profile = GaussianProfile(sigma=3, tail=3)
    histogram = _histogram(profile)
    assert len(histogram) == 7, sorted(histogram)
    assert histogram[0] > histogram[3], sorted(histogram.items())


def test_a_zero_sigma_is_still_refused():
    with pytest.raises(GaussianError):
        GaussianProfile(sigma=Decimal(0), tail=3)


def test_a_negative_tail_is_still_refused():
    with pytest.raises(GaussianError):
        GaussianProfile(sigma=Decimal("2.5"), tail=-1)


def test_a_negative_sigma_is_still_refused():
    with pytest.raises(GaussianError):
        GaussianProfile(sigma=Decimal("-3.0"), tail=3)


# ---------------------------------------------------------------------------
# CONTROL -- by value, on the pre-fix blob
# ---------------------------------------------------------------------------


def test_the_pre_fix_module_sampled_the_uniform_distribution():
    """By value: the pinned blob must publish the collapse the fix removes."""
    pre = _load_pre_fix(PRE_FIX_BLOB)

    profile = pre.GaussianProfile(sigma=Decimal("Infinity"), tail=3)

    # PREMISE: the object really is the shape claimed before judging it.
    assert profile.support == (-3, -2, -1, 0, 1, 2, 3), profile.support
    weights = profile.weights
    assert set(weights) == {Decimal(1)}, set(weights)
    assert profile.total_weight == Decimal(7), profile.total_weight

    # THE DEFECT: every support point gets mass, so this is the uniform law
    # and not a Gaussian. A tail point must NOT be roughly as likely as 0.
    histogram = _histogram(profile)
    assert len(histogram) == 7, sorted(histogram)
    low = histogram[-3]
    assert low > 40, (
        "the pre-fix module did NOT spread mass to the tail, so this control "
        "cannot measure the collapse: %r" % (sorted(histogram.items()),))
    # Uniform over 7 points, 700 draws: about 100 each. A real Gaussian at
    # sigma=3 tail=3 gives ~64 at the tail and ~114 at the centre.
    assert histogram[0] < 2 * histogram[-3], (
        "the pre-fix histogram is not the uniform shape this control claims: "
        "%r" % (sorted(histogram.items()),))


def test_the_pre_fix_module_escaped_a_float_sigma_as_type_error():
    pre = _load_pre_fix(PRE_FIX_BLOB)
    profile = pre.GaussianProfile(sigma=2.5, tail=3)
    # PREMISE: it CONSTRUCTED, so the escape is later, at weights().
    assert profile.tail == 3
    with pytest.raises(Exception) as excinfo:
        profile.weights
    assert type(excinfo.value).__name__ == "TypeError", excinfo.value
    assert "Decimal" in str(excinfo.value), excinfo.value


def test_the_pre_fix_module_read_a_bool_tail_as_one():
    pre = _load_pre_fix(PRE_FIX_BLOB)
    profile = pre.GaussianProfile(sigma=Decimal("2.5"), tail=True)
    assert profile.support == (-1, 0, 1), profile.support


def test_the_pre_fix_blob_really_is_the_pre_fix_source():
    """A control that read a post-fix blob would pass by measuring nothing.

    Reads the blob directly rather than through `inspect.getsource`: the module
    above is exec'd from a string with a synthetic filename, so `getsource`
    raises OSError('could not get source code') -- a failure that reads as "the
    blob is broken" while measuring nothing. That is my own first draft of this
    arm, caught by running it.
    """
    raw = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")

    tree = ast.parse(raw)
    guard = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "__post_init__":
            guard = node
            break
    assert guard is not None, "no __post_init__ in the pinned blob"

    text = ast.get_source_segment(raw, guard) or ""
    # The pre-fix guard is ONE comparison and knows no word for finiteness.
    assert "is_finite" not in text, text
    assert "is_nan" not in text, text

    flat = " ".join(text.split())
    assert '"sigma must be positive and tail nonnegative"' in flat, flat

    # And the module we loaded IS that source, not some other revision.
    pre = _load_pre_fix(PRE_FIX_BLOB)
    assert pre.GaussianProfile.__post_init__.__doc__ is None, (
        "the pinned blob's guard carries a docstring, so it is not the pre-fix "
        "single-comparison guard this control claims to measure")


