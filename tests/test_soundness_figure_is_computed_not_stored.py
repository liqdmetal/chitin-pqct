"""A figure CERTIFIED as computed exactly must be computed, not stored.

WHAT WAS MEASURED, 2026-12-15 at ``9fedc07``, before this fix:

``security_budget.challenge_soundness_component`` published 256.04 bits at
``Certification.COMPUTED_EXACT`` with the basis::

    "|C_{w,p}| = C(64,56)*16^56 computed exactly in pqct/fiat_shamir_framework.py."

The number it published was a FROZEN DEFAULT ARGUMENT::

    def challenge_soundness_component(bits: float = 256.04) -> Component:

and the same literal appeared a second time in
``multiround_qrom.compare_losses(soundness_bits: float = 256.04)``.

THE MEASUREMENT THAT MAKES IT A DEFECT rather than a style note: replacing the
cited module's ``challenge_space_size`` with a different formula at runtime left
the published component at exactly 256.04. It did not move. So the certification
named a computation no code path performed.

The figure was not WRONG -- ``log2(comb(64,56) * 16**56)`` is 256.04341020732505,
which rounds to 256.04. It was correct because a constant happened to be right,
which is the difference between a derived figure and a lucky one, and it is
exactly the claim ``COMPUTED_EXACT`` makes.

WHY THIS IS THE THIRD LAYER OF ONE DEFECT, not a new one. ``f1ec3fb`` fixed the
challenge-space definitions in ``fiat_shamir_framework``; ``9fedc07`` carried the
population through ``forking_report`` so a report could say which set it counted.
Both were about a figure not naming its population. This is the same shape on the
next axis: a figure naming a PRODUCER it never calls. Reporting a population and
reporting a computation are both claims about where a number came from, and both
can be asserted in prose while nothing ties them to the code.

WHAT THIS PIN HOLDS
-------------------
1.  The published figure equals the value DERIVED at call time, so the two cannot
    drift apart. Asserted as equality with the function, never as the constant.
2.  Changing the producer MOVES the published figure. This is the arm that fails
    on the pre-fix code by value, and it is the only arm that can tell a derived
    number from a lucky one.
3.  An explicit override cannot claim ``COMPUTED_EXACT``. A caller stating a
    number this module did not compute is not entitled to the label, and leaving
    it would be the same defect one layer out.
4.  Both former literal sites read one source, so a second copy cannot survive.
5.  The published value is UNCHANGED for the current profile -- 256.04 before and
    after -- so no consumer's number moved and no verdict shifted.
6.  An AST census: neither module may carry a ``256.04`` float default again. A
    guard that only measured today's two sites would let a third one in.

The negative control loads the pre-fix source BY VALUE from a frozen snapshot
of the pinned commit's blob (tests/fixtures/prefix/, hash-checked by
tests/prefix_snapshots.py -- the commit itself is reachable from no ref, so
``git show`` fails in a fresh clone) and drives the real function with the cited
producer replaced, requiring the pre-fix figure to stay put. A control that died
of an import error would measure nothing, so it raises rather than skipping when
the snapshot is unavailable.
"""
import ast
import importlib.util
import io
import math
import pathlib
import sys

import pytest

from tests import prefix_snapshots

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" if (ROOT / "src").is_dir() else "."))

from pqct import fiat_shamir_framework as fsf  # noqa: E402
from pqct import multiround_qrom as mq  # noqa: E402
from pqct import security_budget as sb  # noqa: E402

BUDGET_FILE = "pqct/security_budget.py"
QROM_FILE = "pqct/multiround_qrom.py"
FSF_FILE = "pqct/fiat_shamir_framework.py"

#: A LITERAL commit sha -- never HEAD~1, which re-resolves as commits land and
#: would turn this control red for a reason unrelated to the defect. The blob
#: is carried as a frozen snapshot under tests/fixtures/prefix/ because no ref
#: reaches this commit.
PRE_FIX_COMMIT = "9fedc07"

#: The figure every consumer already quotes. Recorded here so the pin states what
#: must NOT move, separately from what must be derived.
PUBLISHED_FIGURE = 256.04


# ---------------------------------------------------------------------------
# 1-2. The figure is derived, and it moves with the producer it names.
# ---------------------------------------------------------------------------
def test_the_published_figure_equals_the_computed_one():
    derived = fsf.paper_challenge_space_bits()
    component = sb.challenge_soundness_component()
    assert component.bits_low == derived, (
        "the published figure %r is not the value derived at call time %r, so "
        "nothing ties the certification to the computation it names"
        % (component.bits_low, derived))


def test_the_derived_figure_reproduces_the_published_value():
    """A fix that moved every consumer's number would be a different bug."""
    assert fsf.paper_challenge_space_bits() == PUBLISHED_FIGURE
    assert sb.challenge_soundness_component().bits_low == PUBLISHED_FIGURE


def test_the_derived_figure_is_the_paper_set_and_not_a_guess():
    """Asserted against the arithmetic, so the value is right for a reason."""
    expected = math.log2(math.comb(64, 56) * (2 * 8) ** 56)
    assert expected == pytest.approx(256.04341020732505, abs=1e-12)
    assert round(expected, 2) == PUBLISHED_FIGURE


def test_changing_the_cited_producer_moves_the_published_figure(monkeypatch):
    """THE ARM THAT FAILS ON THE PRE-FIX CODE. A stored literal does not move."""
    before = sb.challenge_soundness_component().bits_low
    monkeypatch.setattr(fsf, "challenge_space_size", lambda w, p, d: 1 << 200)
    after = sb.challenge_soundness_component().bits_low
    assert after != before, (
        "replacing the computation this figure is certified against left it at "
        "%r, so the figure is a literal wearing a COMPUTED_EXACT label" % (after,))
    assert after == 200.0, after


def test_the_second_former_literal_site_derives_from_the_same_source(monkeypatch):
    before = mq.compare_losses().soundness_bits
    assert before == PUBLISHED_FIGURE
    monkeypatch.setattr(fsf, "challenge_space_size", lambda w, p, d: 1 << 200)
    after = mq.compare_losses().soundness_bits
    assert after != before, (
        "compare_losses kept its own copy of the figure: %r" % (after,))
    assert after == 200.0, after


def test_an_explicit_argument_is_still_honoured():
    """A caller comparing against its own figure must be able to state it."""
    assert mq.compare_losses(soundness_bits=128.0).soundness_bits == 128.0


# ---------------------------------------------------------------------------
# 3. An override cannot claim a certification the module did not earn.
# ---------------------------------------------------------------------------
def test_an_override_cannot_claim_computed_exact():
    derived = sb.challenge_soundness_component()
    assert derived.certification is sb.Certification.COMPUTED_EXACT

    override = sb.challenge_soundness_component(bits=256.04)
    assert override.certification is not sb.Certification.COMPUTED_EXACT, (
        "a caller-supplied figure still claims COMPUTED_EXACT, which is the "
        "same defect one layer out")
    assert override.certification is sb.Certification.UNANALYSED, (
        "an unearned figure must block a claim, not merely lose a label: %r"
        % (override.certification,))


def test_an_override_blocks_a_claim_while_the_derived_one_does_not_add_one():
    """The label must change what a consumer DOES, not only what it says."""
    assert not sb.challenge_soundness_component(bits=256.04).certified
    assert sb.challenge_soundness_component().certified


# ---------------------------------------------------------------------------
# 4-5. Nothing else moved.
# ---------------------------------------------------------------------------
def test_the_budget_verdict_is_unchanged():
    """The headline figure sits above the binding minimum, so it never bound
    the verdict -- which is why this defect could sit here with the build green.
    Asserted so a future change to it is visible rather than assumed identical."""
    budget = sb.paper_budget()
    assert budget.minimum_low == pytest.approx(91.5, abs=1e-9)
    assert budget.claimable is False


def test_the_basis_no_longer_claims_a_computation_it_does_not_perform():
    basis = sb.challenge_soundness_component().basis
    assert "paper_challenge_space_bits" in basis, (
        "the basis must name the function that actually computes the figure, "
        "or a reader still cannot check the claim: %r" % (basis,))


# ---------------------------------------------------------------------------
# 6. The census: no float literal may return as a default.
# ---------------------------------------------------------------------------
def _float_defaults(path):
    """Every numeric default in a module, as (function, argname, value)."""
    tree = ast.parse(io.open(ROOT / path, encoding="utf-8").read())
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = node.args
        positional = list(args.posonlyargs) + list(args.args)
        pairs = list(zip(positional[len(positional) - len(args.defaults):],
                         args.defaults))
        pairs += list(zip(args.kwonlyargs, args.kw_defaults))
        for arg, default in pairs:
            if isinstance(default, ast.Constant) and isinstance(
                    default.value, float):
                found.append((node.name, arg.arg, default.value))
    return found


def test_no_module_carries_the_figure_as_a_float_default():
    """A guard over today's two sites would let a third one in tomorrow."""
    offenders = []
    for path in (BUDGET_FILE, QROM_FILE):
        for fn, arg, value in _float_defaults(path):
            if abs(value - PUBLISHED_FIGURE) < 1e-9:
                offenders.append("%s: %s(%s=%r)" % (path, fn, arg, value))
    assert not offenders, (
        "the published figure is a defaulted literal again, so it can drift "
        "from the computation it is certified against: %s" % (offenders,))


def test_the_census_can_actually_see_a_float_default():
    """A census that walks nothing reports a clean tree. This proves it bites."""
    probe = ROOT / "pqct" / "_census_probe.py"
    probe.write_text(
        "def f(a, b: float = 256.04):\n    return a\n"
        "def g(a, *, b: float = 1.0):\n    return a\n",
        encoding="utf-8")
    try:
        found = _float_defaults(str(probe.relative_to(ROOT)))
    finally:
        probe.unlink()
    values = [v for _, _, v in found]
    assert 256.04 in values, (
        "the census walked nothing, so the clean result above means nothing: %r"
        % (found,))
    assert 1.0 in values, "the census missed a keyword-only default: %r" % (found,)


# ---------------------------------------------------------------------------
# By-value negative control on the pre-fix source.
# ---------------------------------------------------------------------------
def _pre_fix_source(path):
    return prefix_snapshots.read_text(PRE_FIX_COMMIT, path)


def _load_pre_fix_budget():
    source = _pre_fix_source(BUDGET_FILE)
    if source is None or not source.strip():
        raise AssertionError(
            "pre-fix snapshot %s:%s is unreadable here, so this control would "
            "measure nothing" % (PRE_FIX_COMMIT, BUDGET_FILE))
    spec = importlib.util.spec_from_loader("_budget_pre_fix", loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(ROOT / BUDGET_FILE)
    module.__package__ = "pqct"
    sys.modules["_budget_pre_fix"] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    return module


def test_control_pre_fix_figure_does_not_move_with_its_producer(monkeypatch):
    """THE CONTROL THAT MAKES ARM 2 NON-VACUOUS, by value on 9fedc07."""
    pre = _load_pre_fix_budget()
    monkeypatch.setattr(fsf, "challenge_space_size", lambda w, p, d: 1 << 200)
    try:
        stayed = pre.challenge_soundness_component().bits_low
    finally:
        monkeypatch.undo()
    assert stayed == PUBLISHED_FIGURE, (
        "the control must reproduce the defect by value -- a figure that does "
        "not move when its producer changes; got %r" % (stayed,))


def test_control_pre_fix_lacks_the_derived_vocabulary():
    pre_source = _pre_fix_source(BUDGET_FILE)
    assert pre_source is not None
    for absent in ("paper_challenge_space_bits", "bits: float | None"):
        assert absent not in pre_source, (
            "the pre-fix source already carries %r" % (absent,))
    fixed = io.open(ROOT / BUDGET_FILE, encoding="utf-8").read()
    for present in ("paper_challenge_space_bits", "bits: float | None"):
        assert present in fixed, "the fixed source lost %r" % (present,)


def test_control_pre_fix_override_claims_the_label_it_did_not_earn(monkeypatch):
    """The third axis, by value: an unearned figure carried COMPUTED_EXACT."""
    pre = _load_pre_fix_budget()
    override = pre.challenge_soundness_component(bits=256.04)
    assert override.certification.name == "COMPUTED_EXACT", (
        "the control must reproduce the unearned label; got %r"
        % (override.certification,))
