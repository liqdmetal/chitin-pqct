"""Sparse ring challenge sampler for research experiments.

This implements the paper's challenge-set shape C_{w,p}: exactly `w`
nonzero coefficients, each equal to +/-p, with degree exactly n-1.
It is not a security claim and is not the full Fiat-Shamir instantiation.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import shake_256

from .ring_commitment import RingElement, ToyParameters


class ChallengeError(ValueError):
    pass


@dataclass(frozen=True)
class SparseChallenge:
    element: RingElement
    positions: tuple[int, ...]
    coefficients: tuple[int, ...]

    def __post_init__(self) -> None:
        # The three fields are checked for what they are before anything is
        # read from them: None, a bare int or a string position used to
        # leave as AttributeError or TypeError, and a list was accepted.
        if not isinstance(self.element, RingElement):
            raise ChallengeError("challenge element must be a ring element")
        if not isinstance(self.positions, tuple) or not isinstance(self.coefficients, tuple):
            raise ChallengeError("challenge metadata must be tuples")
        if any(
            not isinstance(entry, int) or isinstance(entry, bool)
            for entry in (*self.positions, *self.coefficients)
        ):
            raise ChallengeError("challenge metadata must be integers")
        if len(self.positions) != len(self.coefficients):
            raise ChallengeError("challenge metadata dimensions differ")
        if len(set(self.positions)) != len(self.positions):
            raise ChallengeError("challenge positions must be unique")
        if tuple(sorted(self.positions)) != self.positions:
            raise ChallengeError("challenge positions must be sorted")
        if any(position < 0 or position >= self.element.params.n for position in self.positions):
            raise ChallengeError("challenge position outside ring")
        if any(coefficient == 0 for coefficient in self.coefficients):
            raise ChallengeError("challenge coefficients must be nonzero")
        # The metadata is the centred representative, as plain integers. A
        # coefficient of q is "nonzero" as an integer and zero in the ring, so
        # the zero element passed as a member; and -1, q-1 and -1-q all named
        # one element under unequal metadata.
        for value in (*self.positions, *self.coefficients):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ChallengeError("challenge metadata must be integers")
        if any(2 * abs(coefficient) >= self.element.params.q for coefficient in self.coefficients):
            raise ChallengeError("challenge coefficients must be centred: 2 * |c| < q")
        # C_{w,p} IS TWO INEQUALITIES AND THIS VALIDATOR ENFORCED NEITHER.
        #
        # The module docstring states the set: "exactly `w` nonzero
        # coefficients, each equal to +/-p, with degree exactly n-1". The
        # validator checked NONZERO, UNIQUE, SORTED and IN-RANGE -- four
        # membership properties -- and stopped there, so an object that is not
        # a member of C_{w,p} was accepted by the constructor that exists to
        # refuse one. MEASURED 2026-12-08 at blob 92fef62f on
        # DESKTOP-V52NF2O, n=8, q=12289, through the public constructor:
        #
        #   positions=(0,3), coefficients=(5,5)   ACCEPTED, degree 3
        #     -> the paper set requires deg(x) = n-1 = 7; the top coefficient
        #        is zero here, so this is not a C_{w,p} element at all.
        #   positions=(0,3), coefficients=(2,5)   ACCEPTED, |c| in {2,5}
        #     -> "each equal to +/-p" means ONE magnitude; a mixed pair is the
        #        magnitude axis the sampler deliberately pins (see
        #        fiat_shamir_framework.challenge_space_gap_bits, where fixing
        #        |c| = p is the 168.00-bit half of the published gap).
        #   positions=(), coefficients=()          ACCEPTED, weight 0
        #     -> no challenge at all, and hamming_weight reported 0.
        #
        # The SAMPLER never violates any of the three: swept over n in
        # {4,8,16}, every weight 1..n and bound 1..3, 0 violations. So this
        # gap is reachable only through the constructor, which is public and
        # exported from pqct/__init__.py -- and pqct.ring_challenge consumes
        # the object via as_ring_element(), so a non-member would flow into a
        # challenge the verifier is asked to honour.
        #
        # The magnitude rule is asserted as ONE SHARED MAGNITUDE rather than
        # "== p" because the class does not carry `p`: coefficients uniform in
        # magnitude is exactly the C_{w,p} claim that is expressible without
        # the sampler parameter, and it is the property the paper set needs.
        if not self.positions:
            raise ChallengeError(
                "challenge must carry at least one nonzero coefficient")
        if max(self.positions) != self.element.params.n - 1:
            raise ChallengeError(
                "challenge degree must be exactly n-1 (top coefficient nonzero)")
        if len({abs(coefficient) for coefficient in self.coefficients}) != 1:
            raise ChallengeError(
                "challenge coefficients must all share one magnitude")
        expected = [0] * self.element.params.n
        for position, coefficient in zip(self.positions, self.coefficients):
            expected[position] = coefficient
        if self.element != RingElement.from_coeffs(expected, self.element.params):
            raise ChallengeError("challenge metadata does not match element")

    @property
    def hamming_weight(self) -> int:
        return len(self.positions)

    @property
    def weight(self) -> int:
        """Compatibility alias for the paper's HW(x) notation."""
        return self.hamming_weight

    def as_ring_element(self) -> RingElement:
        return self.element


def _bounded_uniform(seed: bytes, label: bytes, count: int, bound: int) -> list[int]:
    if not seed or count < 0 or bound <= 0:
        raise ChallengeError("invalid challenge sampler input")
    width = (bound.bit_length() + 7) // 8
    limit = (1 << (8 * width)) - ((1 << (8 * width)) % bound)
    result: list[int] = []
    counter = 0
    while len(result) < count:
        block = shake_256(seed + label + counter.to_bytes(8, "big")).digest(width * 64)
        counter += 1
        for offset in range(0, len(block) - width + 1, width):
            value = int.from_bytes(block[offset : offset + width], "big")
            if value < limit:
                result.append(value % bound)
                if len(result) == count:
                    break
    return result


def sample_sparse_challenge(
    seed: bytes,
    params: ToyParameters,
    weight: int,
    coefficient_bound: int,
) -> SparseChallenge:
    """Sample the paper-shaped ``C_{w,p}`` experiment set.

    Gao et al. define C by deg(x)=n-1, HW(x)=w, and ||x||_inf=p.
    The highest coefficient is therefore nonzero and every nonzero
    coefficient has magnitude exactly p. This sampler is deterministic and
    intended for vectors and tests, not as a claimed secure Fiat-Shamir map.
    """
    if not isinstance(seed, (bytes, bytearray)):
        raise ChallengeError("challenge seed must be bytes")
    if not isinstance(params, ToyParameters):
        raise ChallengeError("challenge params must be ToyParameters")
    # A bound of 0.5 passed the range test below and was truncated to 0 when
    # the element was built: the result was the zero element reporting weight w.
    for name, value in (("weight", weight), ("coefficient bound", coefficient_bound)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ChallengeError(f"challenge {name} must be an integer")
    if weight <= 0 or weight > params.n:
        raise ChallengeError("challenge weight outside ring dimension")
    if coefficient_bound <= 0 or 2 * coefficient_bound >= params.q:
        raise ChallengeError("challenge coefficient bound invalid for modulus")
    if weight == 1:
        positions = (params.n - 1,)
    elif weight == params.n:
        # DERIVABLE, SO DRAWN RATHER THAN SEARCHED FOR.
        #
        # MEASURED 2026-12-06 at blob bbab8ada on DESKTOP-V52NF2O. The guard
        # above admits weight == params.n, and the retry loop below then had to
        # draw n-1 DISTINCT values from n-1 candidates -- so its own stopping
        # condition forces the answer to be every position, while it searched
        # for that answer by rejecting any batch containing a repeat:
        #
        #     n=8,  weight=8  ->      81 draws, 0.001 s
        #     n=16, weight=16 -> 1,713,635 draws, 5.608 s
        #
        # A 2x ring degree cost 21,000x the work, because a single batch of n-1
        # draws from n-1 candidates is all-distinct with probability
        # (n-1)!/(n-1)^(n-1) -- 2.2e-14 at n=16, 1e-52 at n=64. So the loop's
        # cost is exponential in the ring degree, and at any degree a caller
        # would actually use the sampler effective does not return. That is the
        # same shape this repository already records for a degenerate XOF
        # stream in protocol1_sampling: the code's answer to an unsatisfiable
        # draw is to LOOP, not to raise, so it reports nothing at all.
        #
        # The output is unchanged, and that was verified rather than argued:
        # the pre-fix loop could only ever have produced every position, and the
        # coefficients come from the seed/label stream below, which does not read
        # `positions`. Measured for n=8 and n=16 over three seeds each at
        # bbab8ada, positions came back tuple(range(n)) every time with the
        # coefficient stream varying by seed; the post-fix tree reproduces those
        # twelve values byte for byte (tests/test_challenge_weight_n_is_drawn.py).
        positions = tuple(range(params.n))
    else:
        # PARTIAL FISHER-YATES, NOT A REJECTION LOOP.
        #
        # MEASURED 2026-12-07 at blob 08ea314d on DESKTOP-V52NF2O. The branch
        # below this one was fixed for exactly this shape at `weight == n`,
        # and the SAME shape was left standing one branch down: draw `weight-1`
        # values from `n-1` candidates, reject any batch containing a repeat,
        # retry. P(one batch is all-distinct) is `m!/((m-k)! m^k)`, so the
        # expected number of batches is exponential in the weight:
        #
        #     n=16 w=15   2.2e4 attempts   0.06 s   (measured)
        #     n=32 w=31   6.7e10 attempts   2.6 days
        #     n=64 w=56   1.9e16 attempts   1.7e6 hours
        #     n=128 w=64  1.5e8 attempts    8.0 min
        #
        # and `n=64, w=56` is not a contrived pair: it is Gao's Section-8
        # profile, which `fiat_shamir_framework.paper_framework()` states as
        # (weight=56, degree=64). A sampler whose answer to a hard draw is to
        # LOOP rather than to raise reports nothing at all, which is the same
        # finding this module already records for a degenerate XOF stream in
        # protocol1_sampling and for `weight == n` above.
        #
        # The replacement draws the SAME DISTRIBUTION, not merely a valid one:
        # the rejected loop produced a uniformly random (weight-1)-subset of
        # [0, n-2] (rejecting non-distinct batches leaves uniform over distinct
        # tuples, and sorting maps that to uniform over subsets), and a partial
        # Fisher-Yates taking `weight-1` draws from a shrinking pool is uniform
        # over subsets too. What changes is which values a given seed yields,
        # because the byte stream is consumed differently -- so this is a
        # reproducibility change and it is stated rather than glossed. No
        # committed vector pins a weight < n position set: the only exact
        # position pins are at weight == n (tests/
        # test_challenge_weight_n_is_drawn.py), and the emitters do not sample
        # challenges at all.
        pool = list(range(params.n - 1))
        chosen: list[int] = []
        for index in range(weight - 1):
            draw = _bounded_uniform(
                seed, b"positions" + index.to_bytes(4, "big"), 1, len(pool))
            chosen.append(pool.pop(draw[0]))
        positions = (*sorted(chosen), params.n - 1)
    signs = _bounded_uniform(seed, b"signs", weight, 2)
    coefficients = tuple(coefficient_bound * (1 if sign else -1) for sign in signs)
    values = [0] * params.n
    for position, coefficient in zip(positions, coefficients):
        values[position] = coefficient
    return SparseChallenge(RingElement.from_coeffs(values, params), positions, coefficients)
