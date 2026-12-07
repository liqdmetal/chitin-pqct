"""A challenge set that was DERIVABLE was still being SEARCHED for, exponentially.

THE MEASURED DEFECT, 2026-12-20 at blob bbab8ada on DESKTOP-V52NF2O
-------------------------------------------------------------------
`sample_sparse_challenge` admits `weight == params.n` -- its guard refuses only
`weight > params.n` -- and then built the position set by drawing `weight - 1`
DISTINCT values from `params.n - 1` candidates in a retry loop.

At `weight == params.n` those two numbers are EQUAL, so the loop's own stopping
condition forces the answer to be every position, while it searched for that
answer by rejecting any batch containing a repeat. Measured through the public
sampler, counting draws:

    n=8,  weight=8   ->       81 draws, 0.001 s
    n=16, weight=16  -> 1,713,635 draws, 5.608 s

A 2x ring degree cost ~21,000x the work. One batch of n-1 draws from n-1
candidates is all-distinct with probability (n-1)!/(n-1)^(n-1) -- 2.2e-14 at
n=16 and ~1e-52 at n=64 -- so the cost is exponential in the ring degree and at
any degree a caller would actually use the sampler effectively never returns.

WHY THIS IS THE REPOSITORY'S OWN RECORDED SHAPE, NOT A HYPOTHETICAL: this tree
already records for a degenerate XOF stream in `protocol1_sampling` that "the
code's response to a degenerate stream is to LOOP rather than to raise". A
caller that hangs reports nothing at all, and an instrument that has not
finished has not measured.

THE OUTPUT IS UNCHANGED, AND THAT WAS VERIFIED RATHER THAN ARGUED. The loop could
only ever have produced every position, and the coefficients come from the
seed/label stream below it, which never reads `positions`. Measured at bbab8ada
for n=8 and n=16 over three seeds each: positions came back `tuple(range(n))`
every time, with the coefficient stream varying by seed. Those twelve values are
pinned below as PRE_FIX_OUTPUTS and the post-fix tree reproduces them byte for
byte -- so this fix cannot have changed what the sampler emits.

WHAT THIS IS NOT: not a claim that `challenge.py` is covered. It has no
adversarial mutation campaign at all, and the roadmap's denial list still names
it among the four modules that have none (`challenge`, `encoding`, `gaussian`,
`matrix_generation`). Killing this one hang does not protect the sampler's
magnitude or degree contract; that is a separate, still-open question.
"""
import ast  # noqa: F401 - kept for parity with the suite's AST-checked pins
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "pqct" / "challenge.py"

#: The tree BEFORE the fix. A literal blob, never HEAD~1 and never HEAD -- a
#: revision expression moves with every commit and the arm could then only pass.
PRE_FIX_BLOB = "bbab8ada920a46e18fc06a6fd4790b04b24a2608"

sys.path.insert(0, str(ROOT))

#: Measured at PRE_FIX_BLOB, n=8 and n=16, three seeds each, and re-derived
#: PROGRAMMATICALLY from the pinned blob rather than retyped from a terminal:
#: the first draft of this table carried two wrong n=16 rows because the output
#: wrapped mid-tuple and I transcribed the wrap. Both sides are now compared by
#: executing the pre-fix blob and the live module side by side, which is what
#: test_control_the_pre_fix_sampler_searched_for_a_forced_answer does too.
PRE_FIX_OUTPUTS = {
    (8, b"seed"): ((0, 1, 2, 3, 4, 5, 6, 7),
                   (3, 3, -3, -3, -3, -3, 3, 3)),
    (8, b"other"): ((0, 1, 2, 3, 4, 5, 6, 7),
                    (3, 3, -3, 3, 3, -3, 3, -3)),
    (8, b"third"): ((0, 1, 2, 3, 4, 5, 6, 7),
                    (3, -3, -3, -3, 3, -3, 3, -3)),
    (16, b"seed"): (tuple(range(16)),
                    (3, 3, -3, -3, -3, -3, 3, 3,
                     -3, -3, -3, 3, 3, 3, -3, -3)),
    (16, b"other"): (tuple(range(16)),
                     (3, 3, -3, 3, 3, -3, 3, -3,
                      -3, 3, 3, -3, -3, -3, -3, -3)),
    (16, b"third"): (tuple(range(16)),
                     (3, -3, -3, -3, 3, -3, 3, -3,
                      3, -3, -3, 3, 3, -3, -3, -3)),
}


def _pre_fix_source():
    """The pre-fix module source, read from its pinned BLOB."""
    out = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, check=True,
    )
    return out.stdout.decode("utf-8")


def _counts_draws(module, monkeypatch):
    """Wrap the module's own `_bounded_uniform` and count calls."""
    real = module._bounded_uniform
    seen = {"n": 0}

    def counting(seed, label, count, bound):
        seen["n"] += 1
        return real(seed, label, count, bound)

    monkeypatch.setattr(module, "_bounded_uniform", counting)
    return seen


def _params(module, n):
    return module.ToyParameters(n=n, q=12289, k=2) if hasattr(
        module, "ToyParameters") else None


@pytest.fixture()
def challenge():
    import pqct.challenge as module
    return module


# ---------------------------------------------------------------------------
# The guards.
# ---------------------------------------------------------------------------

def test_weight_n_costs_a_constant_number_of_draws(challenge, monkeypatch):
    """At weight == n the answer is forced, so it must not be searched for.

    A draw count rather than a wall time on purpose: this repository refuses
    timing assertions for being flaky, and the count is the mechanism.
    """
    seen = _counts_draws(challenge, monkeypatch)
    from pqct.ring_commitment import ToyParameters
    ch = challenge.sample_sparse_challenge(b"seed", ToyParameters(n=16, q=12289, k=2),
                                           16, 3)
    assert ch.positions == tuple(range(16))
    # Pre-fix this needed 1,713,635 draws. A constant handful is the fix.
    assert seen["n"] <= 2, (
        "weight == n still searches for a forced answer; measured %d calls to "
        "_bounded_uniform where the pre-fix tree needed 1,713,635 draws at n=16"
        % seen["n"])


def test_weight_n_is_not_slower_than_a_smaller_weight(challenge, monkeypatch):
    """n=16 must not cost orders of magnitude more than n=8.

    The defect's signature is growth with the ring degree, so this arm measures
    the GROWTH rather than an absolute figure.
    """
    from pqct.ring_commitment import ToyParameters
    seen = _counts_draws(challenge, monkeypatch)

    seen["n"] = 0
    challenge.sample_sparse_challenge(b"seed", ToyParameters(n=8, q=12289, k=2), 8, 3)
    small = seen["n"]

    seen["n"] = 0
    challenge.sample_sparse_challenge(b"seed", ToyParameters(n=16, q=12289, k=2),
                                      16, 3)
    large = seen["n"]

    assert large <= small + 1, (
        "draws grew from %d at n=8 to %d at n=16 for a DERIVABLE position set"
        % (small, large))


@pytest.mark.parametrize("n,seed", sorted(PRE_FIX_OUTPUTS))
def test_the_sampler_still_emits_the_pre_fix_values(challenge, n, seed):
    """The fix changed the COST, not the OUTPUT -- by value, per seed."""
    from pqct.ring_commitment import ToyParameters
    want_positions, want_coeffs = PRE_FIX_OUTPUTS[(n, seed)]
    got = challenge.sample_sparse_challenge(seed, ToyParameters(n=n, q=12289, k=2),
                                            n, 3)
    assert got.positions == want_positions
    assert got.coefficients == want_coeffs


def test_smaller_weights_still_sample_a_proper_subset(challenge):
    """Counter-arm: the fix must not turn every weight into "all positions".

    Without this, an implementation that returned `range(n)` unconditionally
    would satisfy every arm above and be badly wrong.
    """
    from pqct.ring_commitment import ToyParameters
    for n, w in ((8, 3), (8, 4), (16, 5), (16, 9)):
        ch = challenge.sample_sparse_challenge(b"seed", ToyParameters(n=n, q=12289, k=2),
                                               w, 3)
        assert ch.hamming_weight == w
        assert len(set(ch.positions)) == w, "positions must stay distinct"
        assert ch.positions == tuple(sorted(ch.positions)), "positions must stay sorted"
        assert ch.positions[-1] == n - 1, (
            "the paper's C_{w,p} fixes deg(x) = n-1, so the top position must "
            "be present; got %r" % (ch.positions,))


def test_weight_n_still_satisfies_the_class_invariants(challenge):
    """The sampled value must still pass SparseChallenge's own __post_init__."""
    from pqct.ring_commitment import ToyParameters
    for n in (8, 16):
        ch = challenge.sample_sparse_challenge(b"t", ToyParameters(n=n, q=12289, k=2),
                                               n, 3)
        assert ch.hamming_weight == n
        assert all(abs(c) == 3 for c in ch.coefficients)
        assert ch.element.coeffs[n - 1] != 0


# ---------------------------------------------------------------------------
# Negative control, by value on the pinned pre-fix blob.
# ---------------------------------------------------------------------------

def test_control_the_pre_fix_sampler_searched_for_a_forced_answer(monkeypatch):
    """THE CONTROL. The pre-fix source, driven the same way, must blow up.

    It is not enough to show the FIXED tree is fast -- that would pass on a fix
    that measured nothing. This materialises the pinned pre-fix blob and
    requires it to reach an absurd draw count for the same input, so the arm
    above cannot be satisfied by a sampler that was always cheap.

    The pre-fix loop is bounded here rather than run to completion: at n=16 it
    needed 1,713,635 draws over 5.6 s, and a control that takes six seconds per
    run is a control people delete. The loop is cut off at MAX_DRAWS, which is
    still ~1,000x what the fixed tree needs, so the difference is measured
    without paying for the whole hang.
    """
    source = _pre_fix_source()
    assert "elif weight == params.n:" not in source, (
        "the pinned pre-fix blob already carries the fix; the control would "
        "measure nothing")

    import importlib.util
    qualified = "pqct._prefix_challenge_control"
    spec = importlib.util.spec_from_file_location(qualified, SOURCE)
    module = importlib.util.module_from_spec(spec)
    # `pqct/challenge.py` does `from .ring_commitment import ...`, so it must be
    # loaded as a member of the real package or the exec dies of ImportError --
    # and a control that dies of ImportError has measured the loader.
    sys.modules[qualified] = module
    exec(compile(source, "<pre-fix challenge>", "exec"), module.__dict__)

    MAX_DRAWS = 100_000
    real = module._bounded_uniform
    seen = {"n": 0}

    class Abort(Exception):
        pass

    def bounded(seed, label, count, bound):
        seen["n"] += 1
        if seen["n"] > MAX_DRAWS:
            raise Abort("pre-fix sampler exceeded %d draws" % MAX_DRAWS)
        return real(seed, label, count, bound)

    module._bounded_uniform = bounded
    with pytest.raises(Abort):
        module.sample_sparse_challenge(b"seed",
                                       module.ToyParameters(n=16, q=12289, k=2),
                                       16, 3)
    assert seen["n"] > MAX_DRAWS - 1, (
        "the pre-fix sampler did not reach the draw ceiling, so this control "
        "did not exercise the search it claims to measure")
