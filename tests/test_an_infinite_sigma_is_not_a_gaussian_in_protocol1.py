"""An infinite sigma passed the ordering guard and the sampler became UNIFORM.

THE DEFECT, MEASURED 2026-12-06 on DESKTOP-V52NF2O at 41650593 against the
pre-fix module. `FiniteDiscreteGaussian.__post_init__` was one comparison:

    if self.sigma <= 0 or self.tail < 0:
        raise SamplingError("sigma must be positive and tail nonnegative")

so the only thing between a parameter and the sampler was an ORDERING test, and
an ordering test cannot see a value that is not ordered. Driven through the real
constructor and the real `sample`, tail 3, 400 draws:

    sigma=3          distinct weights -> probs 0.1063 0.1403 0.1658 0.1752
                                        0.1658 0.1403 0.1063
    sigma=Infinity   ONE distinct weight -> probs 0.1429 x 7, exactly the
                     UNIFORM law over the support

and the reason is arithmetic rather than luck: `denominator` is `2*inf*inf` =
Infinity, so every exponent `-(x*x)/inf` is zero and `.exp()` of zero is
exactly 1. A `Decimal("Infinity")` sigma is therefore the uniform law while
still answering to the name D_sigma -- every draw is a well-formed int, nothing
raises, and the parameter that says how wide the Gaussian is has stopped
meaning anything.

IT IS NOT ONLY A SAMPLING LIE. `omitted_tail_bound` is a published diagnostic
that reads `float(self.sigma)`, and on the same profile it reports exactly
`1.0` -- the claim that ALL the mass lies outside the support -- where sigma=3
reports 8.03e-06 and sigma=13 reports 0.4506. A figure that looks like a
measurement is produced from a parameter that has stopped meaning anything.

THIS IS THE SAME DEFECT ONE MODULE OVER. `pqct.gaussian.GaussianProfile` closed
it at `014c28e` and the roadmap records `gaussian` as the module whose campaign
found it; `protocol1_sampling` carried the identical one-comparison guard and
was left open. The roadmap's own paragraph for this module says the sampler
"DECIDES WHICH VALUES every other module works on, so a wrong sampler returns a
well-formed element, every downstream check passes, and the security argument
the proof rests on is about samples nobody drew." That sentence is this bug.

THREE MORE AXES, all measured on the same constructor:

    sigma=NaN        -> decimal.InvalidOperation ESCAPED from a constructor
                        documented to raise SamplingError, because
                        `Decimal("NaN") <= 0` RAISES rather than returning
    sigma=2.5 float  -> TypeError ESCAPED: "unsupported operand type(s) for *:
                        'decimal.Decimal' and 'float'"
    sigma="3"        -> TypeError ESCAPED: "'<=' not supported between
                        instances of 'str' and 'int'"
    tail=True        -> CONSTRUCTED a profile over (-1, 0, 1): a caller passing
                        a flag where a tail belongs got a three-point sampler
    tail=3.0 float   -> TypeError ESCAPED: "'float' object cannot be
                        interpreted as an integer"

A caller who catches the one exception class this module documents caught none
of those four.

WHAT IS ASSERTED
    GUARD (each fails on the module pinned from the pre-fix blob):
        * an infinite sigma is refused, in the words that name the consequence
        * NaN is refused as a SamplingError, not by an escaping
          InvalidOperation -- and the finiteness probe runs BEFORE the ordering
        * a float, a str and a bool sigma are each refused by name
        * a bool and a float tail are each refused by name
    KEPT:
        * a Decimal and an int sigma still construct every profile the tree
          ships (1, 3, 15, 120), and their supports are unchanged
        * a negative tail still raises the SAME pre-existing message
        * the mutation campaign's splice target still occurs EXACTLY ONCE, so
          both sigma/tail mutants stay APPLICABLE
    CONTROL (by value, on the pre-fix blob):
        * `Decimal("Infinity")` CONSTRUCTS there and every weight is exactly 1,
          i.e. the sampler is the uniform law
        * `Decimal("NaN")` raises InvalidOperation there, not SamplingError
        * a float sigma raises TypeError there, not SamplingError

THE SPLICE-TARGET ARM IS NOT DECORATION. `tools/mutate_protocol1_sampling.py`
splices its own text into this source and reports NOT APPLICABLE when a target
occurs zero times OR more than once. An earlier draft of this change quoted the
ordering line inside the new docstring, which would have made it occur twice and
silently disabled two mutants -- the arm below is what caught it.
"""
from __future__ import annotations

import ast
import subprocess
import sys
import types
from decimal import Decimal
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct.protocol1_sampling import (  # noqa: E402
    FiniteDiscreteGaussian,
    SamplingError,
    XofByteSource,
)

MODULE_PATH = REPO / "pqct" / "protocol1_sampling.py"

#: `pqct/protocol1_sampling.py` BEFORE this change, a literal BLOB id. Never a
#: revision expression: `HEAD~1:path` drifts with every later commit and the
#: control must measure the same bytes forever.
PRE_FIX_BLOB = "4165059320abe4060abfb1fa9b434d207f2d2779"

#: The single line `tools/mutate_protocol1_sampling.py` splices for two mutants.
#: Built by concatenation so this TEST file is not itself a second occurrence
#: in a grep over the module -- the arm below checks the MODULE's count, but an
#: honest reader should be able to find the literal easily.
SPLICE_TARGET = ("if self.sigma <= 0 or self.tail < 0:")


def _load_pre_fix(sha: str) -> types.ModuleType:
    """The pre-fix module BY VALUE, from a literal blob id.

    Raises rather than skips when git cannot answer: a control that skips is
    not a control, and a skip here would report green over an unrun arm.
    """
    proc = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", sha],
        capture_output=True,
    )
    assert proc.returncode == 0, (
        f"cannot read pinned pre-fix blob {sha[:12]} from {REPO}: "
        f"{proc.stderr.decode('utf-8', 'replace')[:200]}")
    source = proc.stdout.decode("utf-8")
    assert source, f"blob {sha[:12]} is empty"
    module = types.ModuleType("pre_fix_protocol1_sampling_under_test")
    # The module uses RELATIVE imports (`from .hmc import ...`), so __package__
    # must be the real package or it dies "attempted relative import with no
    # known parent package" -- which would read as "the blob is broken".
    module.__package__ = "pqct"
    module.__file__ = "<pre-fix-blob-%s>" % sha
    sys.modules["pre_fix_protocol1_sampling_under_test"] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


# ----------------------------------------------------------------------- guards

def test_an_infinite_sigma_is_refused():
    """GUARD. The shape that used to construct. Fails on the pre-fix blob."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("Infinity"), tail=3)
    text = str(exc.value)
    assert "infinite" in text.lower(), (
        f"the refusal does not name infinitude: {text!r}")
    # It must state the CONSEQUENCE, not merely that the value is odd: the
    # consequence is what makes this a security defect rather than a tidy-up.
    assert "uniform" in text.lower(), (
        f"the refusal does not name the uniform collapse: {text!r}")


def test_a_negative_infinity_sigma_is_refused_too():
    """GUARD. -Infinity passes `sigma <= 0`? No -- it fails it -- but the
    refusal must still be about finiteness rather than reach the ordering."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("-Infinity"), tail=3)
    assert "infinite" in str(exc.value).lower(), str(exc.value)


def test_nan_is_refused_as_a_SamplingError_not_an_InvalidOperation():
    """GUARD. The class a caller catches by name must be the class raised.

    `Decimal("NaN") <= 0` RAISES InvalidOperation, so checking the ordering
    first means a caller who catches SamplingError gets nothing catchable.
    """
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("NaN"), tail=3)
    assert "nan" in str(exc.value).lower(), str(exc.value)
    # And the same for a signalling NaN, which `is_nan()` also answers.
    with pytest.raises(SamplingError):
        FiniteDiscreteGaussian(sigma=Decimal("sNaN"), tail=3)


def test_the_finiteness_probe_runs_before_the_ordering_comparison():
    """GUARD. Order, not merely presence.

    A guard that tested `sigma <= 0` first would raise InvalidOperation on NaN
    and never reach any finiteness branch, so the presence of an is_finite call
    somewhere in __post_init__ is not the property that matters.
    """
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    # SCOPE TO THE CLASS. This module has more than one __post_init__ (three at
    # the time of writing), so a bare name census picks whichever the walk
    # reaches and asserts an ordering about somebody else's function -- my own
    # first draft did exactly that and failed on a tree that was correct.
    klass = None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "FiniteDiscreteGaussian":
            klass = node
            break
    assert klass is not None, "no FiniteDiscreteGaussian class in the module"
    spans = [n for n in klass.body
             if isinstance(n, ast.FunctionDef) and n.name == "__post_init__"]
    assert len(spans) == 1, (
        f"expected one __post_init__ in FiniteDiscreteGaussian, found {len(spans)}")
    node = spans[0]
    lines = source.splitlines()
    is_finite_line = None
    ordering_line = None
    for index in range(node.lineno - 1, node.end_lineno):
        line = lines[index]
        if is_finite_line is None and "is_finite()" in line:
            is_finite_line = index
        if ordering_line is None and SPLICE_TARGET in line:
            ordering_line = index
    assert is_finite_line is not None, (
        "no finiteness probe in __post_init__, so a NaN sigma escapes as "
        "InvalidOperation")
    assert ordering_line is not None, (
        "the ordering comparison is gone; the mutation campaign splices it")
    assert is_finite_line < ordering_line, (
        "the finiteness probe runs AFTER the ordering comparison, so the NaN "
        "case raises InvalidOperation before reaching it")


@pytest.mark.parametrize("bad,label", [
    (2.5, "float"),
    ("3", "str"),
    (None, "NoneType"),
])
def test_a_foreign_sigma_type_is_refused_by_name(bad, label):
    """GUARD. The parameter is what is wrong, so the parameter is named."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=bad, tail=3)
    text = str(exc.value)
    assert label in text, (
        f"the refusal does not name the offending type {label!r}: {text!r}")


def test_a_boolean_sigma_is_refused():
    """GUARD. `True` is an int, so isinstance alone would read it as sigma=1."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=True, tail=3)
    assert "bool" in str(exc.value), str(exc.value)


def test_a_boolean_tail_is_refused():
    """GUARD. A caller passing a flag where a tail belongs got a 3-point law."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("3"), tail=True)
    assert "bool" in str(exc.value), str(exc.value)


def test_a_float_tail_is_refused():
    """GUARD. Same escape as the float sigma, on the other field."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("3"), tail=3.0)
    assert "float" in str(exc.value), str(exc.value)


# ------------------------------------------------------------------------- kept

@pytest.mark.parametrize("sigma", [
    Decimal("1"), Decimal("3"), Decimal("15"), Decimal("120"), 3,
])
def test_every_profile_the_tree_ships_still_constructs(sigma):
    """KEPT. A guard that refused working callers would be a regression.

    These are the sigma values the shipped tests use (test_protocol1_sampling
    drives 1, 15 and 120; the boundary pins use Decimal(3) and int 1).
    """
    tail = 3
    g = FiniteDiscreteGaussian(sigma=sigma, tail=tail)
    assert g.support == tuple(range(-tail, tail + 1))
    # A finite sigma must NOT be uniform -- that is the property the defect
    # destroyed, and asserting only "it constructed" would not notice.
    assert len(set(g.weights)) > 1, (
        f"sigma={sigma!r} produced {len(set(g.weights))} distinct weight(s), "
        "which is the uniform collapse this fix is about")


def test_a_negative_tail_still_raises_the_pre_existing_message():
    """KEPT. The pre-fix refusal survives verbatim; the boundary pins match on
    the fragment "tail nonnegative"."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("1"), tail=-1)
    assert "tail nonnegative" in str(exc.value), str(exc.value)


def test_a_zero_sigma_still_raises_the_pre_existing_message():
    """KEPT. Same message as the pre-fix tree; the boundary pin matches on
    "sigma must be positive"."""
    with pytest.raises(SamplingError) as exc:
        FiniteDiscreteGaussian(sigma=Decimal("0"), tail=4)
    assert "sigma must be positive" in str(exc.value), str(exc.value)


def test_the_mutation_campaign_splice_target_still_occurs_exactly_once():
    """KEPT, and load bearing. Two mutants splice this line and the campaign
    reports NOT APPLICABLE when a target occurs zero times or more than once.

    An earlier draft of this change quoted the line inside the new docstring,
    which made it occur twice and would have disabled both mutants silently.
    """
    source = MODULE_PATH.read_text(encoding="utf-8")
    assert source.count(SPLICE_TARGET) == 1, (
        f"the splice target occurs {source.count(SPLICE_TARGET)} time(s) in "
        "pqct/protocol1_sampling.py; the campaign requires exactly one, or "
        "gaussian_accepts_a_negative_tail and gaussian_accepts_a_zero_sigma "
        "both become NOT APPLICABLE")


# --------------------------------------------------------------- control, by value

def test_control_the_pre_fix_blob_constructs_an_infinite_sigma_as_uniform():
    """CONTROL. On the pinned blob an infinite sigma must construct, uniformly.

    If this arm fails, every guard above is measuring a tree that already had
    the fix and proves nothing.
    """
    pre = _load_pre_fix(PRE_FIX_BLOB)

    g = pre.FiniteDiscreteGaussian(sigma=Decimal("Infinity"), tail=3)
    weights = tuple(g.weights)
    # THE CONSEQUENCE, measured rather than assumed: every weight is exactly 1
    # because exp(-(x*x)/Infinity) is exp(0) is 1.
    assert len(set(weights)) == 1, (
        "the pre-fix tree already produced a non-uniform distribution for an "
        f"infinite sigma ({len(set(weights))} distinct weights), so the "
        "defect this fix names does not exist there")
    assert weights[0] == Decimal(1), (
        f"expected every pre-fix weight to be exactly 1, got {weights[0]!r}")
    # And it is the uniform law over the support, which is what makes it
    # dangerous: it answers every query with a well-formed value.
    assert g.support == (-3, -2, -1, 0, 1, 2, 3)
    draws = [g.sample(pre.XofByteSource(i.to_bytes(32, "big")))
             for i in range(60)]
    assert set(draws) > {0}, (
        "the pre-fix sampler did not cover its support; the uniform claim "
        "would not be measurable this way")
    assert len(set(draws)) >= 5, (
        f"only {len(set(draws))} distinct values in 60 draws; a uniform "
        "sampler over 7 support points should not be that concentrated")


def test_control_the_pre_fix_blob_lets_a_nan_sigma_escape_as_InvalidOperation():
    """CONTROL. The second axis, on the pinned blob, by VALUE."""
    import decimal

    pre = _load_pre_fix(PRE_FIX_BLOB)
    with pytest.raises(decimal.InvalidOperation) as exc:
        pre.FiniteDiscreteGaussian(sigma=Decimal("NaN"), tail=3)
    # And explicitly NOT the module's own class -- that is the whole point of
    # the second axis, so an arm that accepted either would measure nothing.
    assert not isinstance(exc.value, pre.SamplingError), (
        "the pre-fix blob refused NaN as SamplingError, so it already had "
        "this fix's behaviour")


def test_control_the_pre_fix_blob_lets_a_foreign_sigma_escape_as_TypeError():
    """CONTROL. The type axis, on the pinned blob, by VALUE."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    with pytest.raises(TypeError) as exc:
        pre.FiniteDiscreteGaussian(sigma=2.5, tail=3)
    assert not isinstance(exc.value, pre.SamplingError), (
        "the pre-fix blob raised a SamplingError for a float sigma, so this "
        "axis was already closed")
    # The message names Decimal and float -- the arithmetic, not the parameter.
    assert "Decimal" in str(exc.value), str(exc.value)


def test_control_on_the_control_the_pinned_tree_is_the_same_module():
    """A broken blob read, or a blob from another era, would report success."""
    pre = _load_pre_fix(PRE_FIX_BLOB)
    assert hasattr(pre, "FiniteDiscreteGaussian")
    assert hasattr(pre, "XofByteSource")
    assert hasattr(pre, "SamplingError")
    # The pinned tree must NOT carry this fix's own vocabulary.
    source = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, check=True).stdout.decode("utf-8")
    assert "is_finite" not in source, (
        f"the pinned blob {PRE_FIX_BLOB[:12]} already carries a finiteness "
        "probe, so it is not the pre-fix tree and this control measures "
        "nothing")
    assert "is_nan" not in source
    # ... and it must be this module, not some other file.
    assert "class FiniteDiscreteGaussian" in source
    assert "def sample_box" in source
