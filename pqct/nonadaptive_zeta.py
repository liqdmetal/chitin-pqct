"""Non-adaptive zeta: an attempt to reduce the protocol from mu=2 to mu=1.

THE PROBLEM (from pqct/multiround_qrom.py)
------------------------------------------
The implemented protocol has TWO Fiat-Shamir challenges:

    P -> V : B_i        V -> P : zeta = H(statement, keys, B_i)
    P -> V : E,F,G      V -> P : x    = H(statement, keys, B_i, E,F,G, zeta)
    P -> V : responses

Two challenges cost 4*log2(Q) QROM plus 5*log2(Q) forking (6-leaf tree), a
combined -576 bits at Q = 2^64 against 256 bits of soundness.

THE OBSERVATION
---------------
zeta does one job: it supplies the weights zeta^i that aggregate S accounts
into a single check. It is NOT a soundness challenge in the usual sense --
it is an amortisation weight. Crucially, the verifier needs zeta only to
recompute the SAME weighted sums the prover used; it does not need zeta to
be unpredictable *to the prover at commitment time* for the aggregation to
be well-defined.

What zeta DOES need: the prover must not be able to choose the bit
commitments AFTER seeing zeta, because then it could pick commitments whose
weighted combination cancels an error. That is the grinding attack.

THE FIX
-------
Derive zeta from data the prover has already committed to IRREVOCABLY before
proof generation -- specifically the transaction envelope statement, which
`pqct/tx_envelope.py` already binds to chain_id, prev_state_root, nonce,
expiry AND the relation shape. If the bit commitments are ALSO fixed into
that statement (they are part of the transaction), then zeta is a
deterministic function of data the prover cannot change without invalidating
the whole transaction.

zeta then stops being an adaptively-chosen challenge and becomes a public
parameter of the statement. The protocol collapses to mu = 1:

    P -> V : B_i, E, F, G       (one message; zeta is public from the start)
    V -> P : x
    P -> V : responses

WHAT THIS MODULE DOES, AND WHAT IT DOES NOT
-------------------------------------------
It implements the derivation (`derive_statement_bound_zeta`) and an
executable GRINDING TEST (`grinding_resistance`) that measures whether an
attacker who mutates commitments can steer zeta while keeping the statement
fixed. That is the concrete property the reduction rests on.

It does NOT prove the amortisation is still sound with a
statement-determined zeta. The residual risk is precise and stated in
`residual_soundness_question()`: with zeta fixed before the commitments are
chosen *within* a statement, an adversary who controls which commitments go
into the statement still picks them knowing the statement -- and therefore
knowing zeta. Whether that reintroduces the cancellation attack depends on
whether the per-account errors can be steered once zeta is known, which is a
soundness question for a cryptographer, not something this code settles.

So: mu = 1 is ACHIEVABLE structurally, worth 5*log2(Q) = 320 bits at
Q = 2^64, conditional on that one question. That is the honest result of the
attempt.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .ring_challenge import RingChallengeParameters, challenge_ring_element
from .ring_challenge import derive_ring_challenge
from .ring_commitment import RingElement

ZETA_DOMAIN = b"CHITIN-ZETA-STATEMENT-BOUND-V1"


class NonAdaptiveZetaError(ValueError):
    """Raised on malformed non-adaptive zeta derivation."""


def derive_statement_bound_zeta(
    statement: bytes, ring_params, challenge_params: RingChallengeParameters
) -> RingElement:
    """zeta from the STATEMENT ALONE -- no commitments, no prover input.

    This is the whole point: the derivation cannot depend on anything the
    prover chooses after the statement is fixed, or zeta remains adaptive
    and the round cannot be removed.
    """
    if not statement:
        raise NonAdaptiveZetaError("statement must not be empty")
    sparse = derive_ring_challenge(
        ZETA_DOMAIN + statement, ring_params, challenge_params, ()
    )
    return challenge_ring_element(sparse)


@dataclass(frozen=True)
class GrindingReport:
    """Can an attacker steer zeta by mutating commitments?"""

    attempts: int
    distinct_zetas: int
    distinct_variants: int = 0

    @property
    def statement_fixed(self) -> bool:
        """Whether the derivation ignores the commitments.

        DERIVED, not stored. This was a hardcoded literal `True` at the
        construction site -- the only occurrence of the name in the
        package -- so it reported the same fact for every run, including
        `adaptive=True`, where zeta is derived from statement PLUS
        commitments and is therefore not determined by the statement
        alone. MEASURED 2026-12-04: `adaptive=True` with 20 variants
        reached 20 distinct zetas and still published
        statement_fixed=True.
        """
        return not self.adaptive

    adaptive: bool = False

    def __post_init__(self):
        """Refuse a report the module's own probe could never produce.

        FIXED 2026-12-25 (adversarial review): there was no check, so a
        report built directly could say statement_fixed and steerable
        together, or count five distinct zetas in one attempt. Every count
        is a plain int; an attempt reaches at least one zeta; neither the
        zeta count nor the variant count exceeds the attempts; and a
        statement-bound report reaches at most one zeta. The variant count
        may be 0 only because that is its default for a report built
        without one.
        """
        for name in ("attempts", "distinct_zetas", "distinct_variants"):
            value = getattr(self, name)
            if type(value) is not int:
                raise NonAdaptiveZetaError(
                    "%s must be an int, got %r" % (name, value))
        if self.attempts < 1:
            raise NonAdaptiveZetaError(
                "attempts must be at least 1, got %d" % self.attempts)
        if self.distinct_zetas < 1:
            raise NonAdaptiveZetaError(
                "distinct_zetas must be at least 1, got %d"
                % self.distinct_zetas)
        if self.distinct_variants < 0:
            raise NonAdaptiveZetaError(
                "distinct_variants must not be negative, got %d"
                % self.distinct_variants)
        if self.distinct_zetas > self.attempts:
            raise NonAdaptiveZetaError(
                "distinct_zetas %d exceeds attempts %d"
                % (self.distinct_zetas, self.attempts))
        if self.distinct_variants > self.attempts:
            raise NonAdaptiveZetaError(
                "distinct_variants %d exceeds attempts %d"
                % (self.distinct_variants, self.attempts))
        if not self.adaptive and self.distinct_zetas > 1:
            raise NonAdaptiveZetaError(
                "a statement-bound report reaches at most one zeta, got %d"
                % self.distinct_zetas)

    @property
    def probe_answered(self) -> bool:
        """Did this run actually PUT the question?

        Two opposite causes produced one sentence before this:
        `adaptive=False` ANSWERS the question (zeta ignores commitments by
        construction), while `adaptive=True` over one variant -- or over N
        copies of one variant -- never asked it, because there was no
        variation to steer with. Both published
        'zeta is determined by the statement alone', which is false of the
        second: there zeta is determined by statement plus commitments and
        the fixture simply never moved one.

        MEASURED 2026-12-04, verdicts compared byte for byte:
          adaptive=False, 20 variants  -> NOT GRINDABLE under a fixed...
          adaptive=True,   1 variant   -> IDENTICAL STRING
        """
        if not self.adaptive:
            return True
        return self.distinct_variants >= 2

    @property
    def steerable(self) -> bool:
        """More than one zeta reachable under a fixed statement means the
        prover can grind, and the round cannot be removed."""
        return self.distinct_zetas > 1

    def summary(self) -> dict:
        return {
            "attempts": self.attempts,
            "distinct_zetas": self.distinct_zetas,
            "statement_fixed": self.statement_fixed,
            "steerable": self.steerable,
            "verdict": self._verdict(),
            "probe_answered": self.probe_answered,
            "distinct_variants": self.distinct_variants,
        }

    def _verdict(self) -> str:
        """Three outcomes, because two of them were one sentence.

        The old body was a two-way conditional on `steerable`. A fixture
        that could not vary its commitments fell into the same branch as a
        derivation measured to ignore them, so a degenerate probe reported
        a conclusion about the CODE.
        """
        if self.steerable:
            return (
                "GRINDABLE: zeta moves when commitments move, so it is "
                "adaptive and mu cannot be reduced"
            )
        if not self.probe_answered:
            return (
                "PROBE DEGENERATE: %d attempt(s) over %d distinct "
                "commitment variant(s), so the question was never put -- "
                "supply at least two DISTINCT variants. NOT a finding "
                "about the derivation." % (self.attempts, self.distinct_variants)
            )
        return (
            "NOT GRINDABLE: zeta is determined by the statement alone, so "
            "it is a public parameter rather than an adaptive challenge"
        )


def grinding_resistance(
    statement: bytes, ring_params, challenge_params: RingChallengeParameters,
    commitment_variants, adaptive: bool = False, base_key=None,
) -> GrindingReport:
    """Measure how many distinct zetas an attacker can reach.

    With `adaptive=False` zeta comes from the statement only, so every
    variant must yield the SAME zeta. With `adaptive=True` the commitments
    are hashed in (the current behaviour), so variants should yield
    DIFFERENT zetas -- demonstrating the grinding surface that motivates the
    change.

    An empty statement is refused under EITHER derivation. FIXED 2026-12-25
    (adversarial review): before, only the statement-bound branch refused
    it (through `derive_statement_bound_zeta`), while the adaptive branch
    hashed the domain tag and the commitments alone and published GRINDABLE
    about a statement that does not exist.
    """
    if not statement:
        raise NonAdaptiveZetaError(
            "statement must not be empty under either derivation"
        )
    variants = tuple(commitment_variants)
    if not variants:
        raise NonAdaptiveZetaError("at least one commitment variant is required")

    seen = set()
    seen_variants = set()
    for variant in variants:
        # A variant counts as DISTINCT only if its bytes differ from every
        # variant already seen. Twenty copies of one commitment are one
        # fixture, whatever `attempts` says -- and an adaptive probe over
        # one fixture never puts the question.
        seen_variants.add(
            repr(tuple(tuple(row) for row in variant))
        )
        if adaptive:
            rows = tuple(tuple(row) for row in variant)
            sparse = derive_ring_challenge(
                ZETA_DOMAIN + statement, ring_params, challenge_params, rows
            )
            zeta = challenge_ring_element(sparse)
        else:
            zeta = derive_statement_bound_zeta(
                statement, ring_params, challenge_params
            )
        seen.add(zeta.encode())

    return GrindingReport(
        attempts=len(variants),
        distinct_zetas=len(seen),
        distinct_variants=len(seen_variants),
        adaptive=bool(adaptive),
    )


def round_reduction_saving(queries: int = 2 ** 64) -> dict:
    """What removing the zeta round is worth, from multiround_qrom."""
    from .multiround_qrom import chitin_round_structure, three_move_structure

    two_round = chitin_round_structure()
    one_round = three_move_structure()
    return {
        "before": {
            "challenges": two_round.challenges,
            "leaves": two_round.extraction_leaves,
            "total_loss_bits": round(two_round.total_loss_bits(queries), 1),
        },
        "after": {
            "challenges": one_round.challenges,
            "leaves": one_round.extraction_leaves,
            "total_loss_bits": round(one_round.total_loss_bits(queries), 1),
        },
        "saving_bits": round(
            two_round.total_loss_bits(queries)
            - one_round.total_loss_bits(queries), 1
        ),
    }


def residual_soundness_question(queries: int = 2 ** 64) -> dict:
    """The one thing this attempt does NOT settle. Stated precisely.

    `value_if_resolved_bits` is the saving of `round_reduction_saving` at
    `queries`, published beside that budget. FIXED 2026-12-25 (adversarial
    review): it was the literal 320.0, which is the saving only at
    Q = 2^64 (at Q = 1000 the saving is 49.8 bits).
    """
    saving = round_reduction_saving(queries)["saving_bits"]
    return {
        "question": (
            "With zeta determined by the statement, an adversary who chooses "
            "which commitments to place INTO that statement still knows zeta "
            "before choosing them. Does that reintroduce the cross-account "
            "cancellation attack that randomised aggregation was meant to "
            "prevent?"
        ),
        "why_it_might_be_fine": (
            "The commitments are bound into the statement, so choosing them "
            "changes the statement and therefore changes zeta -- a fixed "
            "point would have to be found, which is a hash-inversion problem "
            "rather than a free choice. Grinding then costs ~|C| work per "
            "attempt instead of being free."
        ),
        "why_it_might_not_be": (
            "Only the FINAL commitments need be bound; an adversary may be "
            "able to fix a statement, read zeta, and then search within the "
            "remaining freedom (openings, masks) for a cancellation. Whether "
            "that freedom suffices is relation-specific."
        ),
        "status": "OPEN -- soundness argument required",
        "who": "lattice/ZK cryptographer",
        "value_if_resolved_bits": saving,
        "value_if_resolved_queries": queries,
    }


__all__ = [
    "GrindingReport",
    "NonAdaptiveZetaError",
    "ZETA_DOMAIN",
    "derive_statement_bound_zeta",
    "grinding_resistance",
    "residual_soundness_question",
    "round_reduction_saving",
]
