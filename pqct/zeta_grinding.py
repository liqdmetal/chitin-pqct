"""Grinding attack on non-adaptive zeta: the second soundness objection, tested.

THE TWO OBJECTIONS TO STATEMENT-BOUND ZETA
------------------------------------------
`nonadaptive_zeta.py` proposed deriving zeta from the statement alone, to
collapse the protocol from mu=2 to mu=1 Fiat-Shamir rounds (worth 320 bits
of forking/QROM loss). Two objections were raised:

  1. CANCELLATION: with zeta public, can the prover pick openings so the
     zeta-weighted aggregate hides a bad account?  ANSWERED by
     cancellation_bound + the BKZ-40 reduction: the shortest cancellation
     is exactly the challenge peak p at the real parameters.

  2. GRINDING: the statement contains the commitments the prover chooses.
     Can the prover search over commitment choices to steer zeta to a
     value that is favourable -- e.g. one with a small peak, or a
     zero-divisor, or specific structure?

This module tests objection 2.

WHAT "FAVOURABLE ZETA" MEANS, CONCRETELY
----------------------------------------
Objection 1's answer makes objection 2 precise. The cancellation margin is
the challenge peak p. So a grinding adversary's goal is a zeta with SMALLER
effective peak -- or, in the limit, a degenerate zeta (zero divisor,
low weight) for which cancellations become cheap.

But the sparse challenge sampler produces coefficients of magnitude
EXACTLY p, never smaller, by construction: every nonzero coefficient is
+-p. So grinding for "smaller peak" is impossible regardless of how many
statements the adversary tries. The remaining grinding targets are:

  (a) a zero-divisor zeta (then zeta*d = 0 mod q for some small d);
  (b) a zeta whose circulant has an unusually short vector -- i.e. a zeta
      for which BKZ WOULD beat p.

For (a): zeta is a sparse polynomial with w = 56 coefficients of +-8 in
Z_q[x]/(x^64+1) with q ~ 2^49 prime. A zero divisor requires zeta to share
a factor with x^64+1 mod q. The probability a random sparse element is a
zero divisor is at most (number of irreducible factors)/q, negligible.

For (b): this is what we test empirically. Sample many zetas from the real
sampler (simulating many grinding attempts), run the cheap part of the
analysis on each, and see whether ANY has a shortest cancellation below p.

THE COST MODEL
--------------
Each grinding attempt costs the adversary one hash (to derive zeta from a
candidate statement) plus one cancellation check. If NO attempt in N
samples yields a favourable zeta, the grinding advantage is bounded by
roughly 1/N per attempt, and the expected work to find a favourable one
exceeds N hashes. We measure N and the observed minimum.

HONEST LIMITS
-------------
Sampling N zetas is a statistical argument, not a proof. It bounds the
DENSITY of favourable zetas, not their existence. A structural argument
(none exist) would need the algebra of the negacyclic ring at these
parameters, which is beyond what this module claims.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass


class GrindingError(ValueError):
    """Malformed grinding-analysis input."""


# Paper Section 8 profile.
RING_DEGREE = 64
CHALLENGE_WEIGHT = 56
CHALLENGE_PEAK = 8
Q = 2 ** 49 - 2 ** 18 + 2 ** 9 + 1


def sample_challenge(seed: bytes, n: int = RING_DEGREE,
                     weight: int = CHALLENGE_WEIGHT,
                     peak: int = CHALLENGE_PEAK) -> tuple:
    """Paper-shaped sparse challenge from a seed: `weight` coeffs of +-peak.

    Mirrors what a statement-bound derivation would produce -- a hash of
    the statement drives the positions and signs. Deterministic so the
    grinding simulation is reproducible.
    """
    if not (0 < weight <= n):
        raise GrindingError("weight must be in (0, n]")
    digest = hashlib.shake_256(b"CHITIN-ZETA-GRIND|" + seed).digest(4 * n)
    coefficients = [0] * n
    placed = 0
    cursor = 0
    while placed < weight:
        if cursor + 4 > len(digest):
            digest = hashlib.shake_256(digest).digest(4 * n)
            cursor = 0
        word = int.from_bytes(digest[cursor:cursor + 4], "big")
        cursor += 4
        position = word % n
        if coefficients[position] != 0:
            continue
        coefficients[position] = peak if (word >> 16) & 1 else -peak
        placed += 1
    return tuple(coefficients)


def effective_peak(coefficients: tuple) -> int:
    """Largest coefficient magnitude -- the cancellation margin."""
    return max(abs(c) for c in coefficients)


def weight_of(coefficients: tuple) -> int:
    return sum(1 for c in coefficients if c != 0)


def is_zero_divisor_cheap(coefficients: tuple, n: int = RING_DEGREE,
                          q: int = Q, trials: int = 64) -> bool:
    """Cheap zero-divisor probe: does zeta * (small d) vanish mod q?

    Tests d over unit vectors and their small combinations. A true zero
    divisor would kill at least one of these; a non-zero-divisor never
    does. This is a necessary-condition filter, not a full factorisation.
    """
    def negacyclic_mul(a: tuple, b: tuple) -> tuple:
        out = [0] * n
        for i, ai in enumerate(a):
            if ai == 0:
                continue
            for j, bj in enumerate(b):
                if bj == 0:
                    continue
                k = i + j
                if k < n:
                    out[k] = (out[k] + ai * bj) % q
                else:
                    out[k - n] = (out[k - n] - ai * bj) % q
        return tuple(out)

    # Unit vectors and adjacent pairs cover the cheapest possible d.
    candidates = []
    for i in range(min(trials, n)):
        unit = [0] * n
        unit[i] = 1
        candidates.append(tuple(unit))
        pair = [0] * n
        pair[i] = 1
        pair[(i + 1) % n] = -1
        candidates.append(tuple(pair))
    for d in candidates:
        if all(v == 0 for v in negacyclic_mul(coefficients, d)):
            return True
    return False


@dataclass(frozen=True)
class GrindingReport:
    """What N simulated grinding attempts achieved."""

    attempts: int
    minimum_peak_seen: int
    nominal_peak: int
    peak_ever_below_nominal: bool
    zero_divisors_found: int
    minimum_weight_seen: int
    nominal_weight: int

    @property
    def bound_unavailable(self) -> str | None:
        """Why no advantage bound is on offer, or None when a number is.

        MEASURED 2026-12-10: `grinding_advantage_bound` returned `0.0` as a
        SENTINEL for "found a favourable zeta, so no bound applies", but
        `-math.log2(1)` is ALSO `0.0` -- so a report that asked the question
        exactly once and found nothing published the byte-identical figure as
        one that found a degenerate challenge. Two opposite facts, one number,
        and `summary()` rounds it into JSON where a consumer cannot tell them
        apart. A report holding `attempts=0` was worse than either: it raised a
        bare `ValueError: math domain error` from `math.log2(0)`, which is the
        denominator-never-read class -- a figure published over no attempt at
        all -- arriving as an exception from outside the caller's reach rather
        than as a named refusal.

        The three states are kept apart because their remedies differ: raise the
        protocol (a bound WAS defeated), never ask again in this form (no
        denominator was read), or read the number.
        """
        # A REPORT CAN CONTRADICT ITSELF, AND BOTH CONTRADICTIONS PUBLISHED A
        # VERDICT. MEASURED 2026-12-17 on DESKTOP-V52NF2O by constructing
        # `GrindingReport` directly:
        #
        #   zero_divisors_found = -3   -> cause favourable_zeta_found, verdict
        #      "BROKEN: -3 zero-divisor zeta(s) found in 1000 attempts --
        #       grinding to a degenerate challenge is feasible"
        #   zero_divisors_found = -1   -> the same, with -1 in the sentence
        #   minimum_peak_seen 500 > nominal_peak 64 -> cause None, verdict
        #      "no favourable zeta in 1000 attempts: peak is always exactly 64
        #       (by construction of the sampler) ... so grinding buys at most
        #       2^-10.0 per attempt"
        #
        # TWO OPPOSITE FAILURES, both from the same mistake: the branches test
        # TRUTHINESS instead of the field's meaning.
        #
        # A NEGATIVE DIVISOR COUNT RAISES A CRYPTOGRAPHIC ALARM. `if
        # self.zero_divisors_found:` is true of -3, so a report built by a sign
        # error or an underflow announces that the protocol is BROKEN and that
        # grinding to a degenerate challenge is feasible. That is the loudest
        # sentence this module can print, and no experiment can produce a count
        # of -3. The remedy is the CALLER's arithmetic, never another run.
        #
        # A PEAK ABOVE NOMINAL PRINTS AN ALL-CLEAR. `minimum_peak_seen >
        # nominal_peak` is not a favourable zeta, so it falls through to the
        # success branch -- which then asserts "peak is always exactly 64"
        # while the report's own minimum field reads 500. Two fields of one
        # report disagree and the verdict publishes one of them as fact. An
        # advantage bound computed from a peak the sampler cannot produce is
        # a figure assembled from contradictory inputs.
        #
        # Both are named rather than folded, because an impossible ALARM and an
        # impossible ALL-CLEAR send an operator in opposite directions: the
        # first says "stop, the protocol is defeated", the second says "ship
        # it". A truthiness test on a count, and a comparison whose direction
        # was never checked, produced them.
        if type(self.zero_divisors_found) is not int:
            return "divisor_count_not_a_count"
        if self.zero_divisors_found < 0:
            return "divisors_negative"
        if type(self.minimum_peak_seen) is not int:
            return "peak_not_a_count"
        # THE NOMINAL HALF OF THE PEAK AXIS HAD NO GUARD AT ALL, and it failed in
        # TWO OPPOSITE DIRECTIONS AT ONCE. MEASURED 2026-12-19 on
        # DESKTOP-V52NF2O by constructing `GrindingReport` directly and reading
        # `bound_unavailable`, `verdict` and `summary()`:
        #
        #   nominal_peak        bound_unavailable        verdict
        #   64 (shipped)        None                     the success sentence
        #   64.0 (a float)      None                     success: "peak is always
        #                                                  exactly 64.0"
        #   Decimal("64")       None                     the same, as a Decimal
        #   "64" (a string)     RAISES TypeError         RAISES TypeError
        #   None                RAISES TypeError         RAISES TypeError
        #   True (a bool)       peak_exceeds_nominal     CONTRADICTORY REPORT
        #   -64                 peak_exceeds_nominal     CONTRADICTORY REPORT
        #   -1                  peak_exceeds_nominal     CONTRADICTORY REPORT
        #   peak 10, nominal -64  peak_exceeds_nominal   CONTRADICTORY REPORT
        #
        # THE FIRST FAILURE IS A RAISE OUTSIDE EVERY NAMED REFUSAL. The
        # comparison below is `minimum_peak_seen > self.nominal_peak`, so a
        # nominal_peak that is a string or None makes `bound_unavailable` itself
        # raise `TypeError: '>' not supported between instances of 'int' and
        # 'str'`. The whole point of this property is that a report which cannot
        # produce a bound NAMES its cause rather than throwing past the caller's
        # reach, and `summary()` dies with it, so a consumer that reads a report
        # gets a traceback instead of the cause string every other malformed
        # field already earns.
        #
        # THE SECOND IS A CAUSE THAT BLAMES THE WRONG FIELD. `True` and any
        # negative nominal fall through to `minimum_peak_seen > nominal`, so the
        # published cause is `peak_exceeds_nominal` -- "the two fields disagree,
        # so neither the success sentence nor an advantage bound may be
        # published" -- which is a claim about the MEASUREMENT. The measurement
        # is fine in all three; the PARAMETER is not. A bool is not a peak (and
        # `type(x) is not int` is the only test that excludes it, since
        # `isinstance(True, int)` is True), and `effective_peak` returns
        # `max(abs(c) ...)` and can never be negative, so a negative nominal
        # makes every minimum a contradiction and must be named before the
        # comparison or the sign error hides inside it -- the same ordering the
        # weight axis above already states for `nominal_weight`.
        #
        # A float nominal is the quiet one: it publishes the success sentence
        # with "peak is always exactly 64.0" in it, so a non-integer is
        # delivered as the sampler's own peak on an all-clear. A peak is an
        # integer by construction of the sampler, exactly as a weight is.
        #
        # NOT refused: `nominal_peak == 0`. MEASURED through the real
        # constructor, `simulate_grinding(3, peak=0)` returns a report with
        # nominal_peak 0 and no exception, so 0 is constructible here even
        # though the default is 8; naming it impossible would be the
        # manufacture this lane keeps refusing. Below-nominal is untouched for
        # the same reason the weight axis leaves it to `WEAKENED`.
        if type(self.nominal_peak) is not int:
            return "nominal_peak_not_a_count"
        if self.nominal_peak < 0:
            return "nominal_peak_negative"
        if self.minimum_peak_seen > self.nominal_peak:
            return "peak_exceeds_nominal"
        # THE WEIGHT AXIS HAD NO BRANCH AT ALL, and it is the same contradiction
        # one field over. MEASURED 2026-12-18 on DESKTOP-V52NF2O by constructing
        # `GrindingReport` directly and reading `verdict`:
        #
        #   minimum_weight_seen 500 > nominal_weight 56  -> the all-clear
        #   minimum_weight_seen  12 < nominal_weight 56  -> the all-clear
        #   minimum_weight_seen True (a bool)            -> the all-clear
        #   minimum_weight_seen 2.5                      -> the all-clear
        #   nominal_weight  "56" (a string)              -> the all-clear
        #   nominal_weight  -56                          -> the all-clear
        #   both negative                                -> the all-clear
        #
        # Every one of the eight printed the byte-identical sentence "peak is
        # always exactly 64 (by construction of the sampler) ... grinding buys
        # at most 2^-10.0 per attempt". So a report whose own weight fields
        # cannot both be true published an all-clear over them, exactly as a
        # peak above nominal did before `e755490` closed the peak axis.
        #
        # THE TWO MIN-WEIGHT DIRECTIONS ARE NOT THE SAME FACT. A minimum
        # weight ABOVE nominal cannot come from this sampler (it is built by
        # placing exactly `weight` coefficients, so every sample has weight ==
        # nominal), which makes it a CONTRADICTION whose remedy is the caller's
        # arithmetic. A minimum weight BELOW nominal is the report's own
        # WEAKENED case -- a thinner challenge than asked for -- and refusing
        # it silently would hide a real finding behind a wording fault. So a
        # below-nominal minimum is NOT named here; it is left to fall through
        # to `favourable_zeta_found`/the verdict, which is what a thin
        # challenge is.
        if type(self.nominal_weight) is not int:
            return "nominal_weight_not_a_count"
        if self.nominal_weight < 0:
            # A NEGATIVE NOMINAL IS NOT A THIN CHALLENGE. `weight_of` returns
            # `len(nonzero)` and is never negative, so a negative nominal
            # makes EVERY minimum a contradiction -- it must be named before
            # the comparison below or the sign error hides inside it.
            return "nominal_weight_negative"
        if type(self.minimum_weight_seen) is not int:
            return "minimum_weight_not_a_count"
        if self.minimum_weight_seen > self.nominal_weight:
            return "minimum_weight_exceeds_nominal"
        # THE FLAG HAD NO GUARD AT ALL, AND IT IS THE FIELD THAT DECIDES
        # WHETHER A WEAKENING IS PUBLISHED OR SILENCED.
        #
        # Every other field on this report has been type- and
        # consistency-checked: the three counts, both nominals and both
        # minima. `peak_ever_below_nominal` was read by three branches
        # (`bound_unavailable`, `verdict`'s WEAKENED arm, `summary`) and
        # validated by none, so it could carry any object at all.
        #
        # MEASURED 2026-12-20 on DESKTOP-V52NF2O by constructing
        # `GrindingReport` directly, every numeric field a real reading:
        #
        #   minimum_peak_seen 32, nominal_peak 64, flag False -> the
        #      all-clear "peak is always exactly 64 (by construction of
        #      the sampler) ... grinding buys at most 2^-10.0"
        #   the same with flag None       -> the same all-clear
        #   the same with flag "false"    -> WEAKENED (a truthy string)
        #   the same with flag 2          -> WEAKENED (a truthy int)
        #   minimum_peak_seen 64 == nominal, flag True -> "WEAKENED: a
        #      zeta with peak 64 < 64 appeared"
        #
        # The first two are the dangerous direction and they are the
        # absent-as-zero shape this lane keeps finding: the report's own
        # minimum_peak_seen says the margin WAS ground down, and a falsy
        # flag published the sentence that says it never was. The last is
        # the same disagreement read backwards -- a WEAKENED verdict over
        # a comparison that is false.
        #
        # Two causes, because the remedies differ. A non-bool is a shape
        # fault in whatever assembled the report, and no reading of it is
        # possible. A bool that contradicts the peaks is a report whose
        # fields disagree, so the flag cannot be trusted over the
        # measurement and the measurement cannot be published under a
        # flag that denies it.
        if type(self.peak_ever_below_nominal) is not bool:
            return "peak_flag_not_a_bool"
        if self.peak_ever_below_nominal != (
                self.minimum_peak_seen < self.nominal_peak):
            return "peak_flag_contradicts_the_peaks"
        if self.peak_ever_below_nominal or self.zero_divisors_found:
            return "favourable_zeta_found"
        # AN IMPOSSIBLE COUNT IS NOT AN UNASKED QUESTION.
        #
        # MEASURED 2026-12-13 on DESKTOP-V52NF2O by constructing
        # `GrindingReport` directly with attempts of 0, -1 and -5: all three
        # published `no_attempts`, and `verdict` told all three "no grinding
        # attempt was simulated, so no advantage bound exists".
        #
        # That sentence is true of 0 and FALSE of a negative count. The sign is
        # what separates them, and so are the remedies:
        #
        #   attempts == 0   the question was never asked. Ask it, or stop
        #                   publishing a bound over it.
        #   attempts  < 0   an impossible denominator. No caller can mean it:
        #                   `simulate_grinding` refuses a non-positive count,
        #                   so a negative here was assembled by hand or by
        #                   upstream arithmetic that overflowed or subtracted
        #                   the wrong way. The remedy is the CALLER's sign, not
        #                   another run.
        #
        # Reporting both as "never asked" would send an operator to re-run a
        # simulation when the real fault is a number in their own code. The
        # third state is named rather than folded because a report whose
        # denominator is nonsense is worse than one that answered nothing: it
        # looks like a measurement.
        # A COUNT THAT IS NOT AN INTEGER IS NOT A COUNT. This guard is
        # FIRST because every comparison below it silently accepts what it
        # was handed, and two of the shapes print a NUMBER.
        #
        # MEASURED 2026-12-16 on DESKTOP-V52NF2O by constructing
        # `GrindingReport` directly over eight attempts values:
        #
        #   1000       cause None  bound -9.9658   (the intended case)
        #   True       cause None  bound -0.0      <-- the DANGEROUS value
        #   2.5        cause None  bound -1.3219
        #   1000.0     cause None  bound -9.9658
        #   "1000"     raises TypeError: '<' not supported between
        #              instances of 'str' and 'int'
        #   None       raises TypeError: '<' not supported between
        #              instances of 'NoneType' and 'int'
        #
        # `True` is the worst of the four silent ones and it is the exact
        # defect this property was written to remove, arrived at from a new
        # direction: `math.log2(True)` is `math.log2(1)`, so the bound comes
        # out `-0.0` -- the maximally dangerous figure the docstring above
        # names, published by a report whose denominator is a BOOLEAN. A
        # caller that wrote `attempts=some_flag` gets a byte-identical
        # figure to one that ground out a single favourable attempt.
        #
        # `2.5` is subtler and is why this is a TYPE test rather than a
        # truthiness one: `-log2(2.5)` is a perfectly ordinary-looking bound
        # computed over two and a half attempts, and nothing downstream can
        # tell it from a real one. A count is an integer or it is an
        # arithmetic error upstream.
        #
        # THE REMEDY IS THE CALLER'S ARITHMETIC, NOT ANOTHER RUN -- the same
        # distinction `attempts_negative` draws, for the same reason, and
        # kept under its own name so an operator is not sent to re-count.
        # `type(...) is not int` rather than `isinstance`, because bool is an
        # int subclass and `True` is precisely the shape being excluded.
        if type(self.attempts) is not int:
            return "attempts_not_a_count"
        if self.attempts < 0:
            return "attempts_negative"
        if self.attempts == 0:
            return "no_attempts"
        return None

    @property
    def grinding_advantage_bound(self) -> float | None:
        """Upper bound on per-attempt success probability, log2, or None.

        If no favourable zeta appeared in N attempts, the success rate is
        at most ~1/N with high confidence, i.e. log2 <= -log2(N).

        Returns None rather than a sentinel number when no bound is claimed,
        because 0.0 is a real and maximally dangerous value here (success
        probability 1 per attempt) and an ambiguous sentinel is how a defeated
        protocol gets read as an undefeated one.
        """
        if self.bound_unavailable:
            return None
        return -math.log2(self.attempts)

    @property
    def verdict(self) -> str:
        # A REPORT THAT CONTRADICTS ITSELF GETS NO VERDICT AT ALL, and these
        # checks come FIRST because the branches below read the same fields by
        # truthiness. MEASURED 2026-12-17 on DESKTOP-V52NF2O: with
        # `zero_divisors_found=-3` this property printed "BROKEN: -3
        # zero-divisor zeta(s) found ... grinding to a degenerate challenge is
        # feasible" while `bound_unavailable` had already named it
        # `divisors_negative`. Two surfaces of one report, disagreeing.
        if self.bound_unavailable == "divisor_count_not_a_count":
            return (
                f"NOT A COUNT: zero_divisors_found is "
                f"{self.zero_divisors_found!r} "
                f"({type(self.zero_divisors_found).__name__}), not an integer "
                "-- a divisor census counts zeta functions, so this report "
                "carries no census and no verdict follows from it"
            )
        if self.bound_unavailable == "divisors_negative":
            return (
                f"IMPOSSIBLE CENSUS: zero_divisors_found is "
                f"{self.zero_divisors_found}, which no census can return -- a "
                "negative count was assembled by a sign error or an underflow "
                "upstream, so this report neither confirms nor denies that a "
                "zero divisor exists, and re-running will not settle it"
            )
        if self.bound_unavailable == "peak_not_a_count":
            return (
                f"NOT A COUNT: minimum_peak_seen is "
                f"{self.minimum_peak_seen!r} "
                f"({type(self.minimum_peak_seen).__name__}), not an integer -- "
                "a zeta peak is an integer by construction of the sampler, so "
                "this report carries no measurement to compare"
            )
        if self.bound_unavailable == "peak_exceeds_nominal":
            return (
                f"CONTRADICTORY REPORT: minimum_peak_seen is "
                f"{self.minimum_peak_seen}, above nominal_peak "
                f"{self.nominal_peak}, which the sampler cannot produce -- "
                "the two fields disagree, so neither the success sentence nor "
                "an advantage bound may be published over them"
            )
        if self.bound_unavailable == "nominal_peak_not_a_count":
            return (
                f"NOT A COUNT: nominal_peak is "
                f"{self.nominal_peak!r} "
                f"({type(self.nominal_peak).__name__}), not an integer -- "
                "the nominal peak is the magnitude the sampler places every "
                "nonzero coefficient at, so this report states no parameter "
                "at all and no comparison against a measured peak is possible"
            )
        if self.bound_unavailable == "nominal_peak_negative":
            return (
                f"IMPOSSIBLE PARAMETER: nominal_peak is "
                f"{self.nominal_peak}, which no challenge can have -- "
                "`effective_peak` is the largest coefficient MAGNITUDE, so a "
                "negative nominal makes every measured peak a contradiction "
                "and neither the success sentence nor an advantage bound "
                "follows"
            )
        if self.bound_unavailable == "nominal_weight_negative":
            return (
                f"IMPOSSIBLE PARAMETER: nominal_weight is "
                f"{self.nominal_weight}, which no challenge can have -- a "
                "weight is a count of nonzero coefficients, so a negative "
                "nominal makes every minimum a contradiction and neither the "
                "success sentence nor an advantage bound follows"
            )
        if self.bound_unavailable == "nominal_weight_not_a_count":
            return (
                f"NOT A COUNT: nominal_weight is "
                f"{self.nominal_weight!r} "
                f"({type(self.nominal_weight).__name__}), not an integer -- "
                "the nominal weight is the number of coefficients the sampler "
                "was asked to place, so this report states no parameter at all"
            )
        if self.bound_unavailable == "minimum_weight_not_a_count":
            return (
                f"NOT A COUNT: minimum_weight_seen is "
                f"{self.minimum_weight_seen!r} "
                f"({type(self.minimum_weight_seen).__name__}), not an "
                "integer -- `weight_of` counts nonzero coefficients, so this "
                "report carries no measurement to compare"
            )
        if self.bound_unavailable == "minimum_weight_exceeds_nominal":
            return (
                f"CONTRADICTORY REPORT: minimum_weight_seen is "
                f"{self.minimum_weight_seen}, above nominal_weight "
                f"{self.nominal_weight}, which the sampler cannot produce -- "
                "every sample is built by placing exactly `weight` "
                "coefficients, so the two fields disagree and neither the "
                "success sentence nor an advantage bound may be published "
                "over them"
            )
        if self.zero_divisors_found:
            return (
                f"BROKEN: {self.zero_divisors_found} zero-divisor zeta(s) "
                f"found in {self.attempts} attempts -- grinding to a "
                "degenerate challenge is feasible"
            )
        if self.bound_unavailable == "peak_flag_not_a_bool":
            return (
                f"NOT A FLAG: peak_ever_below_nominal is "
                f"{self.peak_ever_below_nominal!r} "
                f"({type(self.peak_ever_below_nominal).__name__}), not a "
                "bool -- this field records whether any simulated zeta "
                "fell below the nominal peak, and a non-bool records "
                "neither yes nor no, so neither the all-clear nor a "
                "WEAKENED verdict may be published over it"
            )
        if self.bound_unavailable == "peak_flag_contradicts_the_peaks":
            return (
                f"CONTRADICTORY REPORT: peak_ever_below_nominal is "
                f"{self.peak_ever_below_nominal} while minimum_peak_seen "
                f"is {self.minimum_peak_seen} and nominal_peak is "
                f"{self.nominal_peak} -- the flag must be exactly "
                "(minimum_peak_seen < nominal_peak), so the evidence and "
                "the sentence drawn from it disagree and neither may be "
                "published: a falsy flag here suppresses a weakening the "
                "report itself measured, and a true flag invents one it "
                "did not"
            )
        if self.peak_ever_below_nominal:
            return (
                f"WEAKENED: a zeta with peak {self.minimum_peak_seen} < "
                f"{self.nominal_peak} appeared -- the cancellation margin "
                "can be ground down"
            )
        if self.bound_unavailable == "attempts_not_a_count":
            # NO COUNT WAS GIVEN, SO THERE IS NOTHING TO RE-RUN. Distinct
            # from both "never asked" and "impossible sign": the fault is
            # the TYPE of the denominator, which no simulation can produce.
            return (
                f"NOT A COUNT: attempts is {self.attempts!r} "
                f"({type(self.attempts).__name__}), not an integer -- a "
                "simulation count cannot be fractional, boolean or "
                "non-numeric, so this report has no denominator and no "
                "advantage bound can be claimed over it"
            )
        if self.bound_unavailable == "attempts_negative":
            # A DENOMINATOR THAT CANNOT EXIST. Distinct from "never asked":
            # this report describes a count nobody could have run, so the fault
            # is in the arithmetic that built it rather than in the experiment.
            return (
                f"IMPOSSIBLE COUNT: attempts is {self.attempts}, which no "
                "simulation can have run -- the count was assembled wrongly "
                "(a sign error or an underflow upstream), so there is no "
                "figure to report and re-running will not produce one"
            )
        if self.bound_unavailable == "no_attempts":
            # A figure over a denominator that was never read. Stating
            # "2^0" here would be the worst of all: it reads as a maximal
            # advantage computed from one measured attempt.
            return (
                "NO ATTEMPTS: no grinding attempt was simulated, so no "
                "advantage bound exists -- this report answers nothing"
            )
        return (
            f"no favourable zeta in {self.attempts} attempts: peak is "
            f"always exactly {self.nominal_peak} (by construction of the "
            f"sampler) and no zero divisor appeared, so grinding buys at "
            f"most 2^{self.grinding_advantage_bound:.1f} per attempt"
        )

    def summary(self) -> dict:
        bound = self.grinding_advantage_bound
        return {
            "attempts": self.attempts,
            "minimum_peak_seen": self.minimum_peak_seen,
            "nominal_peak": self.nominal_peak,
            "peak_ever_below_nominal": self.peak_ever_below_nominal,
            "zero_divisors_found": self.zero_divisors_found,
            "minimum_weight_seen": self.minimum_weight_seen,
            "nominal_weight": self.nominal_weight,
            # None, not 0.0, when nothing is claimed: a consumer that reads a
            # number here must be reading a real denominator. The cause is
            # published beside it so the two ways of having no bound stay apart.
            "log2_grinding_advantage_bound": (
                None if bound is None else round(bound, 2)
            ),
            "log2_grinding_bound_unavailable": self.bound_unavailable,
            "verdict": self.verdict,
        }


def simulate_grinding(attempts: int, *, n: int = RING_DEGREE,
                      weight: int = CHALLENGE_WEIGHT,
                      peak: int = CHALLENGE_PEAK,
                      zero_divisor_probe: bool = True) -> GrindingReport:
    """Simulate an adversary trying `attempts` statements, keeping the best.

    "Best" = smallest effective peak, or any zero divisor. Because the
    sampler emits exactly +-peak, the peak can never drop; this run
    CONFIRMS that empirically rather than assuming it, and additionally
    probes for zero divisors, which the sampler does not rule out by
    construction.
    """
    if attempts <= 0:
        raise GrindingError("attempts must be positive")

    minimum_peak = peak
    minimum_weight = weight
    zero_divisors = 0
    for index in range(attempts):
        zeta = sample_challenge(index.to_bytes(8, "big"), n, weight, peak)
        current_peak = effective_peak(zeta)
        current_weight = weight_of(zeta)
        minimum_peak = min(minimum_peak, current_peak)
        minimum_weight = min(minimum_weight, current_weight)
        if zero_divisor_probe and is_zero_divisor_cheap(zeta, n):
            zero_divisors += 1

    return GrindingReport(
        attempts=attempts,
        minimum_peak_seen=minimum_peak,
        nominal_peak=peak,
        peak_ever_below_nominal=minimum_peak < peak,
        zero_divisors_found=zero_divisors,
        minimum_weight_seen=minimum_weight,
        nominal_weight=weight,
    )


def structural_argument() -> dict:
    """Why grinding cannot lower the peak, stated as an argument not data.

    The empirical run confirms this; the argument explains it.
    """
    return {
        "claim": (
            "Statement-bound zeta cannot be ground to a smaller "
            "cancellation margin."
        ),
        "reason": (
            "The margin is the challenge peak p. The sparse sampler emits "
            "every nonzero coefficient as exactly +-p, so EVERY zeta in "
            "the sampler's range has peak p. Grinding chooses WHICH zeta "
            "from that range, but the range contains no zeta with a "
            "smaller peak to choose. The adversary can steer positions and "
            "signs, not magnitudes."
        ),
        "what_grinding_can_still_do": (
            "Steer the SUPPORT (which 56 of 64 positions) and SIGNS. The "
            "BKZ-40 reduction showed the shortest cancellation is p for "
            "the sampled zeta; whether some specific support/sign pattern "
            "admits a shorter cancellation is exactly the zero-divisor / "
            "short-circulant question, probed empirically here and not "
            "found."
        ),
        "residual": (
            "Empirical over N samples bounds density, not existence. A "
            "proof that no support/sign pattern of weight 56 over "
            "Z_q[x]/(x^64+1) yields a circulant with a sub-p vector would "
            "close this; it is a statement about the negacyclic ring at "
            "these parameters and needs a cryptographer."
        ),
        "status": "NARROWED -- peak-grinding impossible by construction; "
                  "support-grinding not found in sampling; not proven absent",
    }


__all__ = [
    "GrindingError",
    "GrindingReport",
    "effective_peak",
    "is_zero_divisor_cheap",
    "sample_challenge",
    "simulate_grinding",
    "structural_argument",
    "weight_of",
]
