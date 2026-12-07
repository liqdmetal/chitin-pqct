"""Measure how much work each lattice-sampling draw does, without timing it.

`docs/ROADMAP.md` line 236 keeps its side-channel item open because the lattice
sampling paths under `pqct/gaussian.py` and `pqct/protocol1_sampling.py` have
never been measured: "Those need their own measurement, not a docstring."  The
module docstrings do say "not constant-time", but a disclosure is not a
measurement, and the three samplers leak in three different ways with three
different magnitudes.

A timing assertion would be the wrong instrument here -- a 1.1x bound on a
desktop is flaky, and a flaky test is a broken instrument.  Every quantity below
is an OPERATION COUNT, which is exact and reproducible, and each is taken by
wrapping the real code path rather than by re-implementing it:

  * `sample_truncated` walks `for value, weight in zip(profile.support,
    profile.weights)`.  A GaussianProfile subclass whose `support`/`weights`
    properties return counting iterables makes `zip` count the iterations of
    the REAL loop, and the loop `return`s mid-way so the count is exact.
  * `FiniteDiscreteGaussian.sample` calls `bisect_right(self._cumulative,
    target)`.  `_cumulative` is rebound (via `object.__setattr__`, which is how
    the class itself sets it) to a sequence object whose `__getitem__` counts,
    so the C bisect takes its `PySequence_GetItem` path and every probe is
    counted on the REAL call.

Nothing here is a security claim.  What is measured: how many operations each
draw performs as a function of the value it returns, and therefore what a local
observer with a fine-grained timer or a cache trace could recover.  What is NOT
measured: what a remote observer sees, any cache model, or the third-party
`pqcrypto` KEM/signature internals.

Run:  python tools/measure_sampling_leak.py
"""

from __future__ import annotations

import sys
from bisect import bisect_right
from decimal import Decimal
from hashlib import shake_256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqct.gaussian import GaussianProfile, sample_truncated  # noqa: E402
from pqct.protocol1_sampling import (  # noqa: E402
    FiniteDiscreteGaussian,
    XofByteSource,
    sample_box,
)


class CountingIterable:
    """Counts how many items a `for`/`zip` actually pulls."""

    def __init__(self, values):
        self._values = tuple(values)
        self.pulled = 0

    def __iter__(self):
        for value in self._values:
            self.pulled += 1
            yield value


class CountingSequence:
    """Counts every `__getitem__`, which is what C-level bisect issues."""

    def __init__(self, values):
        self._values = tuple(values)
        self.probes = 0

    def __getitem__(self, index):
        self.probes += 1
        return self._values[index]

    def __len__(self):
        return len(self._values)


class InstrumentedProfile(GaussianProfile):
    """A real GaussianProfile whose support/weights report their own iteration."""

    def __init__(self, sigma: Decimal, tail: int):
        super().__init__(sigma=sigma, tail=tail)
        object.__setattr__(self, "_counter", None)

    def arm(self) -> CountingIterable:
        counter = CountingIterable(range(-self.tail, self.tail + 1))
        object.__setattr__(self, "_counter", counter)
        return counter

    @property
    def support(self):
        return self._counter if self._counter is not None else tuple(
            range(-self.tail, self.tail + 1)
        )

    @property
    def weights(self):
        denominator = Decimal(2) * self.sigma * self.sigma
        return tuple((-(Decimal(x * x) / denominator)).exp() for x in range(-self.tail, self.tail + 1))


class FixedSource:
    """Injected byte source returning predetermined 32-byte blocks."""

    def __init__(self, blocks):
        self._blocks = list(blocks)
        self.reads = 0

    def __call__(self, count: int) -> bytes:
        if count != 32:
            raise AssertionError(f"expected a 32-byte draw, got {count}")
        self.reads += 1
        if not self._blocks:
            raise AssertionError("source exhausted")
        return self._blocks.pop(0)


def _block_for(value: int, tail: int) -> bytes:
    """A 32-byte block whose uniform is inside the CDF cell of `value`."""
    profile = GaussianProfile(sigma=Decimal(3), tail=tail)
    weights = profile.weights
    total = profile.total_weight
    running = Decimal(0)
    low = Decimal(0)
    for index, weight in enumerate(weights):
        running += weight
        if profile.support[index] == value:
            low = running - weight
            break
    else:
        raise AssertionError(f"{value} outside support")
    # Aim at the middle of the cell so the block is robust to rounding.
    fraction = ((low + running) / 2) / total
    return int(fraction * (1 << 256)).to_bytes(32, "big")


def measure_linear_scan(tail: int = 6) -> dict:
    """`gaussian.sample_truncated`: iterations == index+1, so it names the value."""
    profile = InstrumentedProfile(Decimal(3), tail)
    rows = []
    for value in range(-tail, tail + 1):
        counter = profile.arm()
        source = FixedSource([_block_for(value, tail)])
        got = sample_truncated(profile, source)
        rows.append((got, counter.pulled, source.reads))
    return {"rows": rows, "support": 2 * tail + 1}


def measure_bisect(tail: int = 6) -> dict:
    """`FiniteDiscreteGaussian.sample`: probe count tracks where the value sits.

    `FiniteDiscreteGaussian` is a frozen dataclass and sets `_cumulative` the
    same way this does (`object.__setattr__` in its `__post_init__`), so the
    instrument rebinds the REAL attribute rather than shadowing it.  A frozen
    dataclass refuses plain `self._cumulative = ...`, which is how the first
    draft of this arm died with FrozenInstanceError -- a measurement tool that
    crashes has measured nothing.
    """
    profile_mod = sys.modules["pqct.protocol1_sampling"]
    rows = []
    for value in range(-tail, tail + 1):
        profile = FiniteDiscreteGaussian(sigma=Decimal(3), tail=tail)
        counter = CountingSequence(profile._cumulative)
        object.__setattr__(profile, "_cumulative", counter)
        block = _block_for(value, tail)
        target = Decimal(int.from_bytes(block, "big")) / Decimal(1 << 256)
        original = profile_mod._uniform_unit
        profile_mod._uniform_unit = lambda src, _t=target: _t
        try:
            got = profile.sample(XofByteSource(b"bisect-arm"))
        finally:
            profile_mod._uniform_unit = original
        rows.append((got, counter.probes))
    return {"rows": rows, "support": 2 * tail + 1}


def measure_rejection() -> dict:
    """`sample_box` -> `_uniform_bounded`: draw count reveals rejection events."""
    rows = []
    for bound in (2, 3, 5, 17, 255, 256, 1000):
        source = XofByteSource(b"rejection-arm-" + str(bound).encode())
        original_read = source.read
        count = {"n": 0}

        def counting_read(n, _o=original_read, _c=count):
            _c["n"] += 1
            return _o(n)

        source.read = counting_read
        values = sample_box(source, 64, bound)
        rows.append((bound, count["n"], len(values)))
    return {"rows": rows}


def measure_control() -> dict:
    """`_uniform_unit` reads exactly 32 bytes once: what constant work looks like."""
    reads = []
    for seed in (b"c0", b"c1", b"c2", b"c3"):
        source = XofByteSource(seed)
        original = source.read
        box = {"n": 0}

        def counting(n, _o=original, _b=box):
            _b["n"] += 1
            return _o(n)

        source.read = counting
        sys.modules["pqct.protocol1_sampling"]._uniform_unit(source)
        reads.append(box["n"])
    return {"reads": reads, "distinct": len(set(reads))}


def main() -> int:
    print("=" * 72)
    print("LINEAR SCAN -- pqct/gaussian.py sample_truncated")
    print("=" * 72)
    linear = measure_linear_scan()
    print(f"support size {linear['support']}")
    print(f"{'value':>6} {'iterations':>11} {'reads':>6}")
    for value, pulled, reads in linear["rows"]:
        print(f"{value:>6} {pulled:>11} {reads:>6}")
    injections = [pulled for _, pulled, _ in linear["rows"]]
    print(f"iteration counts: {injections}")
    print(f"distinct iteration counts: {len(set(injections))} of {len(injections)}")
    print(f"=> iterations identify the sampled value one-to-one: "
          f"{len(set(injections)) == len(injections)}")
    span = max(injections) / min(injections)
    print(f"work spread: min {min(injections)} max {max(injections)} = x{span:.2f}")

    print()
    print("=" * 72)
    print("BISECT -- pqct/protocol1_sampling.py FiniteDiscreteGaussian.sample")
    print("=" * 72)
    bisect_rows = measure_bisect()
    print(f"support size {bisect_rows['support']}")
    print(f"{'value':>6} {'probes':>7}")
    for value, probes in bisect_rows["rows"]:
        print(f"{value:>6} {probes:>7}")
    probes = [p for _, p in bisect_rows["rows"]]
    print(f"distinct probe counts: {len(set(probes))} of {len(probes)}")
    print(f"work spread: min {min(probes)} max {max(probes)} = x{max(probes)/min(probes):.2f}")

    print()
    print("=" * 72)
    print("REJECTION -- pqct/protocol1_sampling.py _uniform_bounded via sample_box")
    print("=" * 72)
    rejection = measure_rejection()
    print(f"{'bound':>7} {'draws':>7} {'values':>7} {'per value':>10}")
    for bound, draws, n in rejection["rows"]:
        print(f"{bound:>7} {draws:>7} {n:>7} {draws / n:>10.3f}")

    print()
    print("=" * 72)
    print("CONTROL -- _uniform_unit, expected to be constant")
    print("=" * 72)
    control = measure_control()
    print(f"reads per call: {control['reads']}  distinct {control['distinct']}")
    print(f"=> control is constant: {control['distinct'] == 1}")

    print()
    print("SUMMARY (operation counts, not timings)")
    print(f"  linear scan : iteration count == index+1 -> value is recoverable")
    print(f"  bisect      : probe count varies with the value's CDF position")
    print(f"  rejection   : draw count varies with rejection events")
    print(f"  control     : constant {control['reads'][0]} read(s) per draw")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
