"""THE FOUR DISTRIBUTIONAL SURVIVORS, pinned by value -- and one of them moves.

WHERE THIS CAME FROM
--------------------
`docs/ROADMAP.md` P4 records campaign thirteen (`tools/mutate_protocol1_sampling.py`,
`pqct/protocol1_sampling.py`) as MEASURED: 27 mutants applied, 7 killed, 19
survived, 1 hung, score 0.269, control green. It classifies four of the nineteen
survivors as DISTRIBUTIONAL -- they survive because every assertion available in
this tree is an EQUALITY or a SHAPE check, which cannot see a shifted or biased
distribution. This file closes those four, and it is the "honest next piece for
this campaign" the roadmap names.

THE DEFECT EACH ONE ENCODES
---------------------------
    sample_box_is_not_centred
        real    `_uniform_bounded(.., 2*bound+1) - bound`   -> [-bound, +bound]
        mutant  `_uniform_bounded(.., 2*bound+1)`           -> [0, 2*bound]
      The box is specified symmetric about zero. Dropping the centring makes
      every coefficient non-negative, so the response's norm grows WITH the bound
      instead of staying at it -- and every consumer still receives well-formed
      elements.

    uniform_bounded_keeps_the_biased_range
        real    `if candidate < limit:`   mutant  `if True:`
    uniform_bounded_modulus_ignores_the_bound
        real    `limit = modulus - (modulus % bound)`   mutant  `limit = modulus`
      Two routes to the same modulo bias. Both are kept because a fix that only
      restored the comparison would still be biased if the limit itself were
      wrong. The bias is small per draw, which is exactly why a support-only
      assertion cannot see it.

    gaussian_clamp_returns_the_first_endpoint
        real    `return self.support[-1]`   mutant  `return self.support[0]`
      The clamp exists for the case where the cumulative table's last entry is
      exceeded by rounding; returning the BOTTOM turns a rare overflow into a
      large negative sample.

MEASURED 2026-12-10 at 36b68fa, all deterministic (fixed seeds, no timing):

    centring, sample_box(count=2000, bound=5), means over seeds s1..s4
        real    0.103, -0.072, 0.113, -0.076   min -5, max +5, 904/2000 negative
        mutant  5.103,  4.928, 5.112, 4.923   min  0, max +10,    0 negative

    modulo bias, chi-square over 200 categories (199 dof, expectation ~199),
    20,000 draws at bound 200, seeds s1..s4
        real    220.2, 166.8, 226.9, 240.4
        mutant  2805.4, 2626.4, 2614.9, 2756.1   (both routes identical)

    gaussian clamp, sigma 3.0, tail 13, an all-0xFF byte stream
        prec 28   unit == 1.0   index 27 of 27   clamp FIRES   real +13 / mutant -13
        prec 60   unit == 1.0   index 27 of 27   clamp FIRES   real +13 / mutant -13
        prec 78   unit <  1.0   index 26 of 27   clamp silent   real +13 / mutant +13
        prec 80   unit <  1.0   index 26 of 27   clamp silent   real +13 / mutant +13

THE CLAMP IS NOT THE SAME KIND OF SURVIVOR AS THE OTHER THREE, and that is this
file's finding rather than a footnote. `_uniform_unit` returns
`(2**256 - 1) / 2**256`, which is 1.0 - 2**-256. Representing that as 1.0 needs
78 significant digits, and the module sets `getcontext().prec = 80` at import --
so in the IMPORTING thread the clamp is unreachable and the mutant is invisible.
But `decimal` contexts are THREAD-LOCAL, so any worker thread gets the CPython
default of 28, where the maximum draw rounds to exactly 1.0, the target equals
`total_weight`, `bisect_right` returns `len(support)` and the clamp executes. A
sampler that is correct in the thread that imported it and biased in a thread
pool is a real hazard, not a theoretical one, and the roadmap's own sentence
classifies this mutant as merely distributional. Both halves are pinned below.

WHY CHI-SQUARE AND NOT A TIMING OR MOMENT ASSERTION
---------------------------------------------------
The bias is in the WEIGHT of the top `modulus % bound` residues, so a first
moment of a symmetric range is zero either way and an equality check sees
nothing. A chi-square over the categories is the direct test of the property the
rejection step exists to provide, and it is fully deterministic here because the
byte source is SHAKE with a fixed seed -- no flakiness, so this file can assert
a threshold instead of a timing bound, which the repo's other instruments
deliberately refuse to do.

Every arm is paired with a CONTROL that applies the campaign's own mutant to the
real source in memory and requires the arm to fail on it. A guard with no
failing control may be vacuous; these have one each.

    python -m pytest tests/test_mutation_survivors_protocol1_distribution.py -q
"""
from __future__ import annotations

import decimal
import hashlib
import pathlib
import sys
import threading
import types
from decimal import Decimal, localcontext

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from pqct import protocol1_sampling as sampling  # noqa: E402
from tools import mutate_protocol1_sampling as campaign  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "pqct" / "protocol1_sampling.py").read_text(encoding="utf-8")

SEEDS = (b"s1", b"s2", b"s3", b"s4")

#: The value the module itself sets at import. Named so an arm can say when it
#: is deliberately measuring outside it.
MODULE_PRECISION = 80

#: 1.0 - 2**-256 needs this many significant digits to stay below 1.0.
PRECISION_WHERE_UNIT_STAYS_BELOW_ONE = 78


def mutant_anchor(name: str) -> tuple[str, str]:
    """The (old, new) pair the campaign file states for `name`, asserted unique.

    Reading them from the campaign module rather than transcribing them keeps
    this file and the campaign from drifting: if a mutant is renamed or its
    anchor changes, this file fails to build rather than silently testing a
    mutation nobody applies any more.
    """
    for entry in campaign.MUTANTS:
        if entry[0] == name:
            old, new = entry[1], entry[2]
            assert SOURCE.count(old) == 1, (
                "mutant anchor for %r is absent or ambiguous (%d matches)"
                % (name, SOURCE.count(old)))
            return old, new
    raise AssertionError("campaign no longer defines a mutant named %r" % (name,))


def load_mutant(name: str):
    """Import a one-mutant copy of `protocol1_sampling` without touching disk."""
    old, new = mutant_anchor(name)
    module = types.ModuleType("pqct._mutant_" + name)
    module.__file__ = str(ROOT / "pqct" / "protocol1_sampling.py")
    module.__package__ = "pqct"
    sys.modules[module.__name__] = module
    exec(compile(SOURCE.replace(old, new, 1), module.__name__, "exec"),
         module.__dict__)
    return module


class FixedSource:
    """A byte source whose stream does not depend on Decimal precision."""

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self._index = 0

    def read(self, count: int) -> bytes:
        out = bytearray()
        while len(out) < count:
            out.extend(hashlib.shake_256(b"%s-%d" % (self._seed, self._index))
                       .digest(128))
            self._index += 1
        return bytes(out[:count])


class MaxSource:
    """The largest value `_uniform_unit` can produce: an all-0xFF stream."""

    def read(self, count: int) -> bytes:
        return b"\xff" * count


def box_mean(module, seed: bytes, count: int = 2000, bound: int = 5) -> float:
    values = module.sample_box(FixedSource(seed), count, bound)
    return sum(values) / len(values)


def chi_square(module, seed: bytes, bound: int = 200,
               draws: int = 20000) -> float:
    """Chi-square of `_uniform_bounded` over every residue of `bound`."""
    source = FixedSource(seed)
    counts = [0] * bound
    for _ in range(draws):
        counts[module._uniform_bounded(source, bound)] += 1
    expected = draws / bound
    return sum((seen - expected) ** 2 / expected for seen in counts)


# ---------------------------------------------------------------------------
# 1. THE BOX IS CENTRED. Three arms, one control.
# ---------------------------------------------------------------------------

def test_box_support_is_symmetric_about_zero():
    """The specification is [-bound, +bound]; a one-sided box is not that."""
    values = sampling.sample_box(FixedSource(b"centred"), 2000, 5)
    assert min(values) == -5, "the low end of the box is missing"
    assert max(values) == 5, "the high end of the box is missing"
    assert any(value < 0 for value in values), "no negative coefficient was drawn"


def test_box_mean_is_near_zero():
    """A centred box has expectation zero; a shifted one has expectation +bound."""
    means = [box_mean(sampling, seed) for seed in SEEDS]
    for seed, mean in zip(SEEDS, means):
        assert abs(mean) < 0.5, (
            "seed %r: mean %.3f is not near zero for a box centred on it"
            % (seed, mean))


def test_box_centring_mutant_is_caught():
    """CONTROL for the two arms above: the campaign's own mutant must fail them."""
    mutant = load_mutant("sample_box_is_not_centred")

    values = mutant.sample_box(FixedSource(b"centred"), 2000, 5)
    assert min(values) == 0, "the mutant was expected to have no negative draws"
    assert max(values) == 10, "the mutant was expected to span [0, 2*bound]"

    means = [box_mean(mutant, seed) for seed in SEEDS]
    assert all(mean > 4.5 for mean in means), (
        "the mutant's means %r are not clustered at +bound, so the centring "
        "arms above would not have caught it" % (means,))


# ---------------------------------------------------------------------------
# 2. THE REJECTION STEP REMOVES MODULO BIAS. Two arms per route, one per seed.
# ---------------------------------------------------------------------------

#: 199 degrees of freedom, so a uniform source sits near 199. Measured real:
#: 166.8 to 240.4. Measured mutant: 2614.9 to 2805.4. The threshold is placed in
#: that gap with room on both sides, and it is deterministic -- the byte stream
#: is SHAKE with a fixed seed, so this is not a statistical flake risk.
CHI_SQUARE_UNIFORM_CEILING = 400.0
CHI_SQUARE_BIASED_FLOOR = 1500.0


@pytest.mark.parametrize("seed", SEEDS)
def test_uniform_bounded_is_unbiased(seed):
    value = chi_square(sampling, seed)
    assert value < CHI_SQUARE_UNIFORM_CEILING, (
        "seed %r: chi-square %.1f over 199 dof is not the shape of a uniform "
        "draw; the rejection step is not removing modulo bias" % (seed, value))


@pytest.mark.parametrize(
    "mutant_name",
    ["uniform_bounded_keeps_the_biased_range",
     "uniform_bounded_modulus_ignores_the_bound"],
)
def test_both_bias_routes_are_caught(mutant_name):
    """CONTROL: each route to the same bias must exceed the ceiling."""
    mutant = load_mutant(mutant_name)
    for seed in SEEDS:
        value = chi_square(mutant, seed)
        assert value > CHI_SQUARE_BIASED_FLOOR, (
            "%s at seed %r gave chi-square %.1f, which the uniform arm above "
            "would NOT have caught" % (mutant_name, seed, value))


def test_the_two_bias_routes_are_distinguishable_in_the_source():
    """Both routes exist as separate anchors, so neither arm is redundant.

    The roadmap says both mutants are kept because a fix that restored only the
    comparison would still be biased if the limit itself were wrong. That is
    only true if the two anchors are different text.
    """
    keep = mutant_anchor("uniform_bounded_keeps_the_biased_range")
    ignore = mutant_anchor("uniform_bounded_modulus_ignores_the_bound")
    assert keep[0] != ignore[0], "the two bias mutants share one anchor"


# ---------------------------------------------------------------------------
# 3. THE GAUSSIAN CLAMP, AND WHERE IT IS REACHABLE. The finding of this file.
# ---------------------------------------------------------------------------

def clamp_index(module, precision: int) -> tuple[int, int, Decimal, bool]:
    """Draw one sample from an all-0xFF stream under an explicit precision.

    Returns (index, support length, the unit value actually drawn, whether the
    product of that unit value and the total weight overshoots the total).

    The four values are returned because the mechanism that reaches the clamp
    is NOT the draw any more, and an arm that reported only the draw could not
    say so. MEASURED 2026-12-22 after `_uniform_unit` was moved into the
    module's declared precision: the unit draw is now 1 - 2**-256 at EVERY
    caller precision, but `sample()` multiplies it by `total_weight` in the
    CALLER's context, and at 28 or 60 digits that product rounds ABOVE the
    total, past the last cumulative entry, so `bisect_right` returns the
    support length and the clamp fires. At 78 digits and above the product
    stays below the total and the clamp does not. So the clamp is still not
    dead code; what reaches it moved from the division to the multiplication.
    """
    with localcontext(decimal.Context(prec=precision)):
        profile = module.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        unit = module._uniform_unit(MaxSource())
        target = unit * profile.total_weight
        # The module's own selection rule, so the index is not re-derived by a
        # different bisect convention than the one under test.
        from bisect import bisect_right
        index = bisect_right(profile._cumulative, target)
        return (index, len(profile.support), unit,
                target > profile._cumulative[-1])


@pytest.mark.parametrize("precision", [MODULE_PRECISION,
                                       PRECISION_WHERE_UNIT_STAYS_BELOW_ONE])
def test_the_clamp_is_unreachable_at_or_above_78_digits(precision):
    """At or above 78 digits neither the draw nor the product reaches the end."""
    index, support, unit, overshoots = clamp_index(sampling, precision)
    assert unit < 1, (
        "at prec %d the maximum unit draw was 1.0, so the clamp is reachable "
        "there and this arm's premise is wrong" % precision)
    assert not overshoots, (
        "at prec %d the product of the maximum draw and the total weight "
        "exceeded the last cumulative entry, so the clamp IS reachable there"
        % precision)
    assert index < support, (
        "at prec %d the selection index %d reached the support length %d"
        % (precision, index, support))


@pytest.mark.parametrize("precision", [28, 60])
def test_the_clamp_is_reachable_below_78_digits(precision):
    """The clamp is not dead code, and the mechanism is the MULTIPLICATION.

    This arm used to assert `unit == 1`, which was true while `_uniform_unit`
    divided in the caller's context. The module now computes that quotient at
    its declared 80 digits, so the draw is 1 - 2**-256 here too and that
    premise is measurably false -- a repaired fixture, not a relaxed one. What
    still reaches the clamp is `sample()`'s `unit * total_weight`, evaluated in
    the caller's context: at 28 and 60 digits the product rounds past the last
    cumulative entry. The intent this arm exists for -- the clamp branch is
    reachable, so `gaussian_clamp_returns_the_first_endpoint` is not dead code
    -- is unchanged and now states its real mechanism.
    """
    index, support, unit, overshoots = clamp_index(sampling, precision)
    assert unit < 1, (
        "at prec %d the draw itself rounded to 1.0 (%s), so the quotient is "
        "still caller-dependent and the fix did not hold" % (precision, unit))
    assert overshoots, (
        "at prec %d the product did not exceed the last cumulative entry, so "
        "the clamp branch would not execute and this hazard is gone"
        % precision)
    assert index >= support, (
        "at prec %d the selection index %d did not reach the support length "
        "%d, so the clamp branch would not execute" % (precision, index, support))
    # And the branch is REACHED BY THE PATH A CALLER ACTUALLY TAKES, not only by
    # the helper's reconstruction of it.
    with localcontext(decimal.Context(prec=precision)):
        profile = sampling.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        assert profile.sample(MaxSource()) == profile.support[-1], (
            "at prec %d sample() did not return the top of the support, so the "
            "clamp did not fire on the real path" % precision)


def test_clamp_mutant_changes_the_sample_where_it_fires():
    """CONTROL by value: bottom-of-support is a large NEGATIVE sample."""
    mutant = load_mutant("gaussian_clamp_returns_the_first_endpoint")

    with localcontext(decimal.Context(prec=28)):
        real_profile = sampling.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        mutant_profile = mutant.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        real_sample = real_profile.sample(MaxSource())
        mutant_sample = mutant_profile.sample(MaxSource())

    assert real_sample == 13, "the real clamp was expected to return the top"
    assert mutant_sample == -13, (
        "the mutant was expected to return the bottom of the support; got %d"
        % mutant_sample)


def test_clamp_mutant_is_invisible_at_the_modules_own_precision():
    """The reason the roadmap saw this as merely distributional, stated.

    At prec 80 the branch never runs, so the mutant and the real code return
    the same value for every draw. This is not a defence of the mutant -- it is
    the measurement of why a test written in the importing thread cannot see it.
    """
    mutant = load_mutant("gaussian_clamp_returns_the_first_endpoint")

    with localcontext(decimal.Context(prec=MODULE_PRECISION)):
        real_profile = sampling.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        mutant_profile = mutant.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        assert real_profile.sample(MaxSource()) == mutant_profile.sample(MaxSource())


def test_a_worker_thread_gets_a_coarser_context_than_the_importing_thread():
    """`decimal` contexts are thread-local, which is what makes the clamp live.

    The module sets `getcontext().prec = 80` at import time. That mutates the
    IMPORTING thread's context only; a new thread starts from
    `decimal.DefaultContext`. So a sampler used from a worker is sampled at a
    precision where the clamp executes -- measured here rather than assumed.
    """
    observed = {}

    def worker():
        observed["precision"] = decimal.getcontext().prec
        observed["fired"] = clamp_index(sampling, decimal.getcontext().prec)[0] \
            >= clamp_index(sampling, decimal.getcontext().prec)[1]
        profile = sampling.FiniteDiscreteGaussian(Decimal("3.0"), 13)
        observed["sample"] = profile.sample(MaxSource())

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()

    assert observed["precision"] == decimal.DefaultContext.prec, (
        "the worker thread inherited prec %d instead of the default %d, so the "
        "thread-locality claim does not hold on this interpreter"
        % (observed["precision"], decimal.DefaultContext.prec))
    assert observed["precision"] < PRECISION_WHERE_UNIT_STAYS_BELOW_ONE, (
        "the default context is precise enough to keep the draw below 1.0, so "
        "the clamp is NOT reachable from a worker thread")
    assert observed["fired"], (
        "the clamp did not execute in the worker thread, so the hazard this "
        "arm records does not exist")
    assert observed["sample"] == 13, (
        "the real clamp should return the top of the support in any context "
        "where it fires; got %d" % observed["sample"])


# ---------------------------------------------------------------------------
# 4. THE ROADMAP RECORDS THESE NUMBERS RATHER THAN DENYING THEM.
# ---------------------------------------------------------------------------

def test_roadmap_carries_the_distributional_measurement():
    """A measurement that lives only in a chat is not recorded.

    The repo's own precedent (`test_amount_timing_instrument.py`,
    `test_sampling_leak_instrument.py`) pins that the roadmap carries the
    figures, so a later reader cannot conclude a measurement was never taken.
    """
    roadmap = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")

    for fragment in (
        "test_mutation_survivors_protocol1_distribution.py",
        "chi-square",
        "sample_box_is_not_centred",
        "PRECISION_WHERE_UNIT_STAYS_BELOW_ONE",
    ):
        assert fragment in roadmap, (
            "docs/ROADMAP.md does not mention %r, so this campaign's "
            "distributional measurement is not recorded in the repo" % fragment)
