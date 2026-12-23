"""The published soundness figure is exact about a set this tree's sampler cannot draw.

THE DEFECT -- three surfaces in this repository define the challenge set
``C_{w,p}`` three different ways, and one published figure stood for all of them.

    pqct/challenge.py            "each equal to +/-p"           magnitude FIXED at p
                                                                 + index n-1 pinned
    pqct/fiat_shamir_framework.py "one of 2p values (+-1..+-p)"  magnitude 1..p free
    docs/INDEPENDENT_REVIEW.md    "absolute value exactly p"     magnitude FIXED at p

MEASURED 2026-12-06 at a41a70f, exact integers, no sampling. Paper profile
``(d,w,p) = (64,56,8)``:

    challenge_space_size (published)  = comb(64,56)*16^56   log2 = 256.043
    what the shipped sampler reaches  = comb(63,55)*2^56     log2 =  87.851
    gap                                                     = 168.193 bits

and the gap splits exactly into the two axes the definitions disagree on:

    position axis   d/w    = 64/56     0.193 bits   (the sampler pins index d-1)
    magnitude axis  p**w   = 8**56   168.000 bits   (sampler fixes |c| = p, paper allows |c| <= p)

``security_budget.challenge_soundness_component`` publishes 256.04 bits at
``Certification.COMPUTED_EXACT`` with the basis "|C_{w,p}| = C(64,56)*16^56
computed exactly", and ``forking_bound.chitin_tree()`` and
``quantum_rewinding.check_h4_additive_error()`` both consume it to reach
soundness conclusions. So a reader measuring THIS TREE'S CODE against that
figure is overstating the challenge space by 168 bits.

WHICH SIDE IS WRONG IS A SPECIFICATION QUESTION, and this guard deliberately
does not decide it. The paper's own statement (``deg(x)=n-1``, ``HW(x)=w``,
``||x||_inf=p``) permits coefficients of magnitude 1..p and pins the top slot,
which is ``comb(d-1,w-1)*((2p)^w-(2p-2)^w)`` = 255.850 bits -- 0.2 bits BELOW
the published figure and nowhere near the sampler. So the published number is
very nearly right about the PAPER's set; it is the sampler that is stricter than
the paper. Either the sampler should draw magnitudes 1..p, or the published
figure must say which set it counts. Both are decisions, neither is an edit.

WHAT THE FIX DOES: names both populations instead of silently substituting one
for the other. ``challenge_space_size`` is unchanged, byte for byte, and keeps
counting the paper's set; ``sampler_challenge_space_size`` names the reachable
one; ``challenge_space_gap_bits`` reports the difference so neither axis hides
behind the other. No published figure moved, so nothing downstream is quietly
handed a smaller number.
"""

import itertools
import math
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tests import prefix_snapshots                              # noqa: E402

from pqct.challenge import sample_sparse_challenge          # noqa: E402
from pqct.fiat_shamir_framework import (                    # noqa: E402
    FrameworkError,
    challenge_space_gap_bits,
    challenge_space_size,
    sampler_challenge_space_size,
)
from pqct.ring_commitment import ToyParameters              # noqa: E402

PRE_FIX_REV = "a41a70f"
PRE_FIX_PATH = "pqct/fiat_shamir_framework.py"
#: The blob is carried as a frozen snapshot under tests/fixtures/prefix/
#: because no branch, tag or remote reaches the commit it was taken from.

#: The paper profile, in the ARGUMENT ORDER of challenge_space_size:
#: (weight, coefficient_bound, degree) = (w, p, d) = (56, 8, 64).
#: OWN ERROR, caught by running this file: it was first written (64, 56, 8), the
#: (d, w, p) reading, which unpacks to weight=64 > degree=8 and every arm died on
#: `weight cannot exceed the ring degree`. The profile is the same; the tuple
#: order is not free.
PAPER = (56, 8, 64)


# --------------------------------------------------------------------------
# The fix -- both populations named, neither substituted for the other
# --------------------------------------------------------------------------
def test_the_published_figure_still_counts_the_papers_set():
    """No regression: the paper set is unchanged, exactly.

    A fix that moved this number would be substituting one population for the
    other in the opposite direction, which is the same defect mirrored.
    """
    assert challenge_space_size(*PAPER) == math.comb(64, 56) * 16 ** 56


def test_the_reachable_set_is_the_one_the_sampler_can_emit():
    w, p, d = PAPER
    assert sampler_challenge_space_size(w, p, d) == math.comb(d - 1, w - 1) * 2 ** w


def test_the_two_populations_are_not_the_same_object():
    """Anti-vacuity for every arm below.

    If the two functions were aliased, ``gap_bits`` would be 0 and each arm
    asserting a difference would still pass on its own terms. Measured: they
    differ by 4.28e50 on the paper profile.
    """
    published = challenge_space_size(*PAPER)
    reachable = sampler_challenge_space_size(*PAPER)
    assert published != reachable
    assert published / reachable == pytest.approx(4.2759362189338414e50, rel=1e-9)


def test_the_gap_is_the_measured_168_bits_and_splits_exactly():
    """The gap is reported, and the two axes account for all of it.

    Asserting only "the number is 168" would leave a wrong split passing. The
    split is exact algebra (d/w on the position axis, p**w on the magnitude
    axis), so both halves are pinned separately and must sum to the whole.
    """
    w, p, d = PAPER
    gap = challenge_space_gap_bits(w, p, d)
    assert gap == pytest.approx(168.19264507794236, abs=1e-9)

    position_axis = math.log2(d / w)
    magnitude_axis = w * math.log2(p)
    assert position_axis == pytest.approx(0.19264507794239583, abs=1e-9)
    assert magnitude_axis == pytest.approx(168.0, abs=1e-12)
    assert position_axis + magnitude_axis == pytest.approx(gap, abs=1e-9)


# --------------------------------------------------------------------------
# The sampler's reachable set, BRUTE-FORCED rather than asserted
# --------------------------------------------------------------------------
def test_the_reachable_set_is_brute_forced_on_an_enumerable_profile():
    """Enumerate what the real sampler emits and count it.

    ``(n,w,p) = (4,2,2)`` is small enough to exhaust: comb(3,1)*2**2 = 12. The
    closed form is only allowed to stand for the set if the real sampler
    produces exactly that many distinct challenges and every one carries the
    top slot with every magnitude equal to p.
    """
    n, w, p = 4, 2, 2
    params = ToyParameters(n=n, q=12289, k=2)
    seen = set()
    for i in range(500):
        c = sample_sparse_challenge(("s%d" % i).encode(), params, w, p)
        seen.add((c.positions, c.coefficients))

    assert len(seen) == 12
    assert len(seen) == sampler_challenge_space_size(w, p, n)
    assert all((n - 1) in positions for positions, _ in seen)
    assert all({abs(v) for v in coefficients} == {p} for _, coefficients in seen)


def test_the_reachable_set_does_not_depend_on_p_while_the_paper_set_does():
    """The magnitude axis, measured as a functional dependence.

    The sampler fixes |c| = p, so its count must be IDENTICAL for p = 1, 2, 8
    and 1000. The paper set scales as p**w. If this arm ever saw the reachable
    count move with p, the sampler would have gained the magnitude freedom and
    the gap would have closed -- which is the repair, and it must be a
    deliberate change, not a silent one.
    """
    w, d = 56, 64
    reachable = {sampler_challenge_space_size(w, p, d) for p in (1, 2, 8, 1000)}
    assert len(reachable) == 1, "sampler count moved with p: %r" % (reachable,)
    published = [challenge_space_size(w, p, d) for p in (1, 2, 8, 1000)]
    assert published == sorted(published)
    assert len(set(published)) == 4


def test_the_papers_own_definition_sits_near_the_published_figure():
    """Where the truth actually lies, recorded so the verdict is not implied.

    ``deg=n-1`` AND ``||x||_inf=p`` permits 1..p magnitudes, so the paper's set
    is comb(d-1,w-1)*((2p)^w-(2p-2)^w) = 255.850 bits -- 0.19 bits BELOW the
    published 256.043, not 168 below it. This arm exists so nobody reads the
    previous arms as "the published figure is wrong"; it is right about a set
    the sampler does not draw from.
    """
    w, p, d = PAPER
    paper_definition = math.comb(d - 1, w - 1) * ((2 * p) ** w - (2 * (p - 1)) ** w)
    assert paper_definition == 104353986411382929637428885094052365662033769131465585068780966011605048360960
    assert math.log2(paper_definition) == pytest.approx(255.84994902005974, abs=1e-9)
    published_bits = math.log2(challenge_space_size(w, p, d))
    assert 0.0 < published_bits - math.log2(paper_definition) < 0.25


def test_bad_parameters_are_refused_by_both_populations():
    for fn in (challenge_space_size, sampler_challenge_space_size):
        with pytest.raises(FrameworkError):
            fn(0, 8, 64)
        with pytest.raises(FrameworkError):
            fn(56, 0, 64)
        with pytest.raises(FrameworkError):
            fn(65, 8, 64)


# --------------------------------------------------------------------------
# The negative control -- by value, on a pinned literal sha
# --------------------------------------------------------------------------
def _load_pre_fix_challenge_space_size():
    """The pre-fix ``challenge_space_size``, materialised from the pinned blob.

    Reads a frozen snapshot of ``a41a70f:pqct/fiat_shamir_framework.py``
    (tests/fixtures/prefix/, hash-checked by tests/prefix_snapshots.py -- the
    commit is reachable from no ref, so ``git show`` fails in a fresh clone) so
    the control runs the shipped pre-fix bytes rather than my reimplementation
    of them.
    """
    blob = prefix_snapshots.read_text(PRE_FIX_REV, PRE_FIX_PATH)
    start = blob.index("def challenge_space_size(")
    end = blob.index("def soundness_error_bits(", start)
    source = blob[start:end]
    namespace = {"math": math, "FrameworkError": FrameworkError}
    exec(compile(source, "<pre-fix>", "exec"), namespace)
    return namespace["challenge_space_size"], blob


def test_the_pinned_blob_predates_the_fix():
    """If this fails the pin has moved and the control measures nothing."""
    _fn, blob = _load_pre_fix_challenge_space_size()
    assert "sampler_challenge_space_size" not in blob
    assert "challenge_space_gap_bits" not in blob
    assert "reachable" not in blob


def test_control_the_pre_fix_blob_publishes_one_set_for_both():
    """The control MUST reproduce the defect, or this suite proves nothing.

    Requires BOTH halves: the pre-fix function returns the 256-bit paper figure
    -- which any reader measuring this tree's sampler would take as the
    denominator -- AND the module carries no way at all to see the 87.85-bit set
    it actually draws from.
    """
    fn, blob = _load_pre_fix_challenge_space_size()

    w, p, d = PAPER
    assert fn(w, p, d) == math.comb(d, w) * (2 * p) ** w
    assert math.log2(fn(w, p, d)) == pytest.approx(256.04341020732505, abs=1e-9)

    # The whole magnitude axis the sampler fixes is invisible before the fix:
    # there is no expression in the module whose value changes when the sampler
    # is what you meant.
    assert "comb(degree - 1" not in blob
    assert "comb(degree-1" not in blob
    assert "2 ** weight" not in blob.replace("(2 * coefficient_bound) ** weight", "")

    # And the only docstring in the module describes the PAPER's set, so a
    # reader had nothing to tell them a second set existed.
    assert "(+-1..+-p)" in blob


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
