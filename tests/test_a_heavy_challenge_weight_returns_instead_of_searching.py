"""A challenge sampler whose answer to a hard draw was to loop, not to return.

THE DEFECT. `sample_sparse_challenge` in `pqct/challenge.py` has three branches
on `weight`. The `weight == n` branch was already fixed for exactly this shape:
its own comment records that the retry loop had to draw `n-1` DISTINCT values
from `n-1` candidates, so at `n=16` it cost 1,713,635 draws and 5.608 s, and the
fix was to return the forced answer instead of searching for it.

THE SAME SHAPE WAS LEFT STANDING ONE BRANCH BELOW. For any other weight the code
drew `weight-1` values from `n-1` candidates, rejected any batch containing a
repeat, and retried. P(one batch is all-distinct) is `m!/((m-k)! m^k)`, so the
expected number of batches is exponential in the weight:

    n=16  w=15    2.2e4 attempts    0.06 s   (measured, returns)
    n=32  w=31    6.7e10 attempts   2.6 days
    n=64  w=56    1.9e16 attempts   1.7e6 hours
    n=128 w=64    1.5e8 attempts    8.0 min
    n=256 w=128   4.9e16 attempts   5.1e3 years

`n=64, w=56` is not a contrived pair: it is Gao's Section-8 profile, stated in
this tree as `fiat_shamir_framework.paper_framework()` (weight=56, degree=64),
and `derive_ring_challenge` reaches the sampler with whatever weight the caller's
`RingChallengeParameters` carries.

MEASURED 2026-12-10 on DESKTOP-V52NF2O at blob 08ea314d: `n=32, w=31` did not
return inside a 300 s budget, and `n=64, w=56` is worse by four orders of
magnitude. A sampler whose answer to an unsatisfiable draw is to LOOP reports
nothing at all -- the same finding this module already records for a degenerate
XOF stream in `protocol1_sampling`.

THE FIX draws the same DISTRIBUTION, not merely a valid one. The rejected loop
produced a uniformly random `(weight-1)`-subset of `[0, n-2]` (rejecting
non-distinct batches leaves uniform over distinct tuples; sorting maps that to
uniform over subsets). A partial Fisher-Yates taking `weight-1` draws from a
shrinking pool is uniform over subsets too. What changes is which values a given
seed yields, because the byte stream is consumed differently -- a reproducibility
change, stated rather than glossed.

WHAT IS ASSERTED
    PREMISE
        * the sampler still returns at a weight where the old loop already
          returned, so the arms below are not measuring a broken import
    GUARD (fails on the behaviour described above)
        * `n=64, w=56` (the paper profile) returns within a hard budget
        * `n=128, w=64` and `n=256, w=128` return within the same budget
        * every returned challenge satisfies the class invariants at those sizes
    DISTRIBUTION (the fix must not have changed WHICH sets are reachable)
        * at `n=8, w=4` all 35 possible position sets appear over 28,000 seeds,
          and a chi-square over them is inside the p=0.05 critical value
    OVER-REACH
        * `weight == n` is untouched: still every position, still no search
        * small weights still sample a proper subset with the top position set
    BY-VALUE CONTROL
        * the pinned pre-fix blob `08ea314d`, installed as `pqct/challenge.py` in
          a scratch copy of the package, must NOT return at `n=32, w=31` inside
          the budget. A control that merely asserted an old string would pass if
          the string changed for an unrelated reason; this one measures the hang.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pqct.challenge import sample_sparse_challenge  # noqa: E402
from pqct.ring_commitment import ToyParameters  # noqa: E402

#: `git rev-parse HEAD:pqct/challenge.py` before this fix.
PRE_FIX_BLOB = "08ea314d1bff1cd551d89f464cfc3cd18c1eb68a"

#: The weight the pre-fix loop provably could not reach. 6.7e10 expected batches.
CONTROL_DEGREE = 32
CONTROL_WEIGHT = 31

#: Generous, because this is a budget for a loop that must not exist rather than
#: a performance target. The fixed sampler takes microseconds here.
BUDGET_SECONDS = 20


def _params(n: int) -> ToyParameters:
    return ToyParameters(n=n, q=12289, k=2)


# ---------------------------------------------------------------------------
# PREMISE
# ---------------------------------------------------------------------------


def test_premise_the_sampler_returns_where_it_always_did():
    """A weight the old loop could reach must still work, or nothing below is
    measuring the defect."""
    challenge = sample_sparse_challenge(b"seed", _params(8), 3, 1)
    assert challenge.hamming_weight == 3
    assert challenge.positions[-1] == 7


# ---------------------------------------------------------------------------
# GUARD -- the sizes the old loop could not reach
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("n,weight", [
    (64, 56),    # Gao Section-8: paper_framework() states weight=56, degree=64
    (128, 64),
    (256, 128),
    (64, 63),    # the worst ratio short of weight == n
])
def test_a_heavy_weight_returns_instead_of_searching_for_it(n, weight):
    """Each of these was unreachable: 2.6 days to 5.1e3 years of expected work."""
    import time

    started = time.monotonic()
    challenge = sample_sparse_challenge(b"seed", _params(n), weight, 1)
    elapsed = time.monotonic() - started

    assert elapsed < BUDGET_SECONDS, (
        "n=%d weight=%d took %.1f s, so the retry loop is still searching for a "
        "draw it should compute" % (n, weight, elapsed))
    assert challenge.hamming_weight == weight, challenge.positions
    assert len(set(challenge.positions)) == weight, "positions must be distinct"
    assert challenge.positions == tuple(sorted(challenge.positions))
    assert challenge.positions[-1] == n - 1, (
        "the paper's C_{w,p} fixes deg(x) = n-1, so the top position must be "
        "present; got %r" % (challenge.positions,))
    assert all(abs(c) == 1 for c in challenge.coefficients)


# ---------------------------------------------------------------------------
# DISTRIBUTION -- the fix must not have narrowed what is reachable
# ---------------------------------------------------------------------------


def test_every_position_set_is_reachable_and_roughly_equally_likely():
    """n=8, w=4 has C(7,3) = 35 possible position sets. All must appear.

    A fix that returned one fixed set, or that biased toward low positions,
    would satisfy every invariant arm above and be badly wrong. The chi-square
    is over the 34 degrees of freedom the 35 buckets give.
    """
    params = _params(8)
    counts: Counter[tuple[int, ...]] = Counter()
    draws = 28_000
    for index in range(draws):
        counts[sample_sparse_challenge(
            index.to_bytes(4, "big"), params, 4, 1).positions] += 1

    assert len(counts) == 35, (
        "only %d of the 35 possible position sets were reachable: %r"
        % (len(counts), sorted(counts)))
    assert all(positions[-1] == 7 for positions in counts), (
        "a sampled set omitted the forced top position")

    expected = draws / 35
    chi_square = sum((seen - expected) ** 2 / expected for seen in counts.values())
    # 34 dof, p = 0.05 -> 48.60. A fixed threshold is right here because the
    # seeds are fixed, so this is deterministic rather than a flaky bound.
    assert chi_square < 48.60, (
        "the position distribution is not uniform over the 35 sets: "
        "chi-square %.1f on 34 dof" % chi_square)


# ---------------------------------------------------------------------------
# OVER-REACH
# ---------------------------------------------------------------------------


def test_weight_n_is_still_forced_and_still_costs_no_search(monkeypatch):
    """The branch that was already fixed must not be disturbed."""
    calls = {"n": 0}
    from pqct import challenge as module

    original = module._bounded_uniform

    def counting(*args, **kwargs):
        calls["n"] += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(module, "_bounded_uniform", counting)
    challenge = sample_sparse_challenge(b"seed", _params(16), 16, 3)

    assert challenge.positions == tuple(range(16))
    # Exactly one call: the signs. A search would show many more.
    assert calls["n"] == 1, (
        "weight == n searched for a forced answer; %d sampler calls" % calls["n"])


@pytest.mark.parametrize("n,weight", [(8, 3), (8, 4), (16, 5), (16, 9)])
def test_smaller_weights_still_sample_a_proper_subset(n, weight):
    """The fix must not turn every weight into 'all positions'."""
    challenge = sample_sparse_challenge(b"seed", _params(n), weight, 3)
    assert challenge.hamming_weight == weight
    assert len(set(challenge.positions)) == weight
    assert challenge.positions[-1] == n - 1


# ---------------------------------------------------------------------------
# NEGATIVE CONTROL: the pinned pre-fix blob must HANG
# ---------------------------------------------------------------------------


def _install_pre_fix_package(tmp_path: Path) -> Path:
    """A scratch copy of `pqct` whose `challenge.py` is the pinned pre-fix blob."""
    package = tmp_path / "pqct"
    shutil.copytree(REPO / "pqct", package,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    blob = subprocess.run(
        ["git", "-C", str(REPO), "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, text=True, encoding="utf-8")
    assert blob.returncode == 0, (
        "the pinned pre-fix blob %s is not in this clone, so the control below "
        "would measure nothing: %s" % (PRE_FIX_BLOB, blob.stderr))
    source = blob.stdout

    # Pin the ARTIFACT. The pre-fix loop is the `while len(set(lower)) !=` shape;
    # the fix removes it, so its presence is what makes this a control.
    assert "while len(set(lower)) != weight - 1:" in source, (
        "the pinned blob does not carry the retry loop this pin is about")
    assert "pool.pop(draw[0])" not in source, (
        "the pinned blob already carries the fix, so it cannot be a control")

    (package / "challenge.py").write_text(source, encoding="utf-8")
    return tmp_path


def test_control_the_pre_fix_sampler_never_returned(tmp_path):
    """BY-VALUE CONTROL: the defect was real at the pinned blob.

    This arm FAILS if the pre-fix sampler returns inside the budget, which is
    what makes the guards above non-vacuous. It measures the hang rather than
    asserting an old string, because the finding IS the hang.
    """
    root = _install_pre_fix_package(tmp_path)
    script = (
        "import sys\n"
        "sys.path.insert(0, %r)\n"
        "from pqct.challenge import sample_sparse_challenge\n"
        "from pqct.ring_commitment import ToyParameters\n"
        "c = sample_sparse_challenge(b'seed', ToyParameters(n=%d, q=12289, k=2),"
        " %d, 1)\n"
        "print(c.hamming_weight)\n"
    ) % (str(root), CONTROL_DEGREE, CONTROL_WEIGHT)

    with pytest.raises(subprocess.TimeoutExpired):
        subprocess.run([sys.executable, "-c", script], cwd=str(root),
                       capture_output=True, text=True, timeout=BUDGET_SECONDS,
                       check=True)

    # And the shipped module answers the same call at once.
    challenge = sample_sparse_challenge(
        b"seed", _params(CONTROL_DEGREE), CONTROL_WEIGHT, 1)
    assert challenge.hamming_weight == CONTROL_WEIGHT
