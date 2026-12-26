"""Paper-grounded parameter validation: relation bound -> hardness estimate.

Composes the paper-transcribed bound formulas (pqct.paper_bounds) with the
core-SVP hardness estimator (pqct.lattice_estimate) into one chain:

  Protocol parameters
    -> required HMC binding bound (gamma_bin / gamma_LE, Theorem 1/2)
    -> Theorem 1 q/2 precondition check
    -> feed the binding bound as the M-SIS beta into Gao Eq.(2)
    -> required root-Hermite factor delta
    -> BKZ blocksize -> core-SVP bit estimates

This answers "do these parameters deliver the claimed security level?" for
a CONCRETE parameter set. It does not certify anything: the hardness
estimator is the self-built cited-constants approximation, not the verified
Albrecht/Player/Scott lattice-estimator (unavailable without Sage).
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from . import range_policy
from .lattice_estimate import LatticeEstimateError, estimate_sis_hardness
from .paper_bounds import (
    PaperBoundsError,
    gamma_bin,
    gamma_le,
    protocol1_q_precondition_holds,
)


class ParameterValidationError(ValueError):
    """Invalid parameter-validation input."""


@dataclass(frozen=True)
class Protocol1Validation:
    """Theorem 1 precondition + binding-bound hardness for Protocol 1.

    CARRIES THE THIRD RANGE-POLICY BOUND. `docs/ROADMAP.md` P1 closes "Define
    overflow and balance-range policy" by naming three bounds, and says of the
    third -- modulus coverage `2^k <= q` -- that it "is REPORTED and
    deliberately NOT a rejection ... It is reported, never silently assumed,
    because the two cases need different downstream treatment."

    MEASURED 2026-12-03 at 8954e16, both halves of that sentence were false at
    this surface:

        production sites asking coverage (pqct/ + tools/)       0
        validate_protocol1_parameters (coverage FALSE)         note
                                                              'precondition OK'
        validate_protocol1_parameters (coverage TRUE)          identical fields

    and the paper profile is ITSELF the False case -- 64-bit amounts against a
    49-bit q -- so the one legal profile this repo ships could not be told
    which case it was in, and neither could a hypothetical conforming one. The
    predicate was exact and its only callers were tests: defect class #6, a
    correct predicate with zero production callers. What made it worse than an
    unused helper is that the ROADMAP cited it as evidence the reporting
    happens.

    Coverage is a REPORT here, never a rejection: `q_precondition_holds` stays
    the only gate, so the paper profile still validates. What changes is that a
    caller can READ which case it is in, and the note names the numbers.
    """

    q_precondition_holds: bool
    gamma_bin_required: Decimal
    hardness: object
    note: str
    # Coverage of the amount range by the modulus, for THIS (q, k). False means
    # two integer amounts can be the same element of Z_q, so an amount must not
    # be treated as a single ring element without naming its representative.
    modulus_covers_amounts: bool = True
    # The same fact as modulus_covers_amounts, under the name
    # `range_policy.describe` gives it: an amount is a single ring element
    # exactly when the modulus covers the width, so both construction sites pass
    # `covers` for both fields. It is NOT the negation; the field that is the
    # negation in `describe` is `collision_exists`, which this record carries
    # as `collision_witness is not None`.
    amount_is_single_ring_element: bool = True
    # The (small, large) pair that is distinct as integers and equal mod q, or
    # None when coverage holds. Offered deliberately: a bound is only
    # meaningful if the thing it excludes can be exhibited.
    collision_witness: tuple[int, int] | None = None


@dataclass(frozen=True)
class Protocol5Validation:
    """Theorem 2 binding-bound hardness for Protocol 5."""

    gamma_le_required: Decimal
    hardness: object
    note: str


def _to_sis_beta(gamma: Decimal) -> int:
    """Convert a real-valued binding bound to the integer beta the estimator wants.

    The bound is a norm ceiling; round UP so the hardness estimate is not
    optimistic about the adversary's allowed solution size. No floor is
    applied: the ceiling of a bound above zero is already at least 1.
    """
    if gamma <= 0:
        raise ParameterValidationError("binding bound must be positive")
    return int(gamma.to_integral_value(rounding="ROUND_CEILING"))


def _all_integers(*values) -> bool:
    """True when every value is a plain int (bool excluded, as in range_policy)."""
    return all(isinstance(v, int) and not isinstance(v, bool) for v in values)


def _coverage_note(bit_width: int, q: int, covers: bool,
                   witness: tuple[int, int] | None) -> str:
    """The sentence a reader needs, naming the numbers rather than the verdict.

    "coverage failed" is an adjective. A profile check has to state 2^k, q and
    the pair that collides, or two independent implementations still cannot
    agree on what was decided -- which is the whole test this lane applies to a
    specification step.
    """
    if covers:
        return (f"modulus coverage: 2^{bit_width} <= q ({q.bit_length()} bits), "
                f"so every amount at this width is a distinct element of Z_q")
    small, large = witness
    return (
        f"modulus coverage FAILS: 2^{bit_width} > q ({q.bit_length()} bits), so "
        f"an amount is NOT a single ring element here -- {small} and {large} "
        f"are distinct as integers and equal mod q. That is not a rejection "
        f"(the paper profile is legitimately in this case); it means "
        f"conservation must be checked over Z and an amount must never be read "
        f"as one element without naming its representative")


def validate_protocol1_parameters(
    *, q: int, n: int, d: int, w: int, p: int, k: int,
    phi1: Decimal, phi2: Decimal, B: int, m: int,
) -> Protocol1Validation:
    """Run Theorem 1's precondition and binding-bound hardness estimate."""
    # Integers first: a float dimension would reach the paper bounds (p = 1e-200
    # underflows gamma_bin to zero), and a float or bool k or q would escape
    # from range_policy as a raw RangePolicyError.
    if not _all_integers(q, n, d, w, p, k, B, m):
        raise ParameterValidationError(
            "dimensions, bit width and modulus must be integers")
    if min(n, d, w, p, k, B, m) <= 0 or q <= 2:
        raise ParameterValidationError("all dimensions positive and q>2 required")
    try:
        holds = protocol1_q_precondition_holds(q, w, phi1, p, k, d)
        gb = gamma_bin(p, d, w, k, phi1, phi2, B, m)
    except PaperBoundsError as error:
        raise ParameterValidationError(str(error)) from error

    # THE THIRD BOUND, REPORTED BESIDE THE OTHER TWO. `docs/ROADMAP.md` says of
    # modulus coverage that it is "REPORTED and deliberately NOT a rejection ...
    # reported, never silently assumed, because the two cases need different
    # downstream treatment". This is the only surface in the tree that receives
    # both q and k for one profile, so it is the only place that sentence can
    # become true. `k` and `q` are already integers (the type gate above), and
    # `k` is range-checked here: `modulus_covers_amounts` raises outside 1..64,
    # and a validator that let that escape would turn a dimension error into a
    # raw traceback.
    if not range_policy.MIN_BIT_WIDTH <= k <= range_policy.MAX_BIT_WIDTH:
        raise ParameterValidationError(
            f"amount bit width must be within {range_policy.MIN_BIT_WIDTH}.."
            f"{range_policy.MAX_BIT_WIDTH}")
    covers = range_policy.modulus_covers_amounts(k, q)
    witness = range_policy.collision_witness(k, q)

    beta = _to_sis_beta(gb)
    note = "precondition OK" if holds else (
        "q/2 <= 16*(w*phi1)^2*p*k*d -- Theorem 1 precondition FAILS; "
        "soundness theorem does not apply to these parameters"
    )
    # Appended, never replaced. The precondition verdict and the coverage
    # report answer different questions and a caller must be able to read both.
    note = f"{note}; {_coverage_note(k, q, covers, witness)}"
    try:
        hardness = estimate_sis_hardness(n=n, d=d, q=q, beta_bound=beta)
    except LatticeEstimateError as error:
        return Protocol1Validation(holds, gb, None, note + f"; hardness: {error}",
                                   covers, covers, witness)
    return Protocol1Validation(holds, gb, hardness, note,
                               covers, covers, witness)


def validate_protocol5_parameters(
    *, q: int, n: int, d: int, w: int, p: int,
    phi3: Decimal, B: int, m: int, omega_l1: int, account_count: int,
) -> Protocol5Validation:
    """Run Theorem 2's binding-bound hardness estimate."""
    if not _all_integers(q, n, d, w, p, B, m, omega_l1, account_count):
        raise ParameterValidationError("invalid Protocol 5 dimensions")
    if min(n, d, w, p, B, m, omega_l1) <= 0 or account_count < 1 or q <= 2:
        raise ParameterValidationError("invalid Protocol 5 dimensions")
    try:
        gle = gamma_le(phi3, m, d, B, w, p, omega_l1, account_count)
    except PaperBoundsError as error:
        raise ParameterValidationError(str(error)) from error

    beta = _to_sis_beta(gle)
    try:
        hardness = estimate_sis_hardness(n=n, d=d, q=q, beta_bound=beta)
    except LatticeEstimateError as error:
        return Protocol5Validation(gle, None, f"hardness: {error}")
    return Protocol5Validation(gle, hardness, "binding-bound hardness estimated")


__all__ = [
    "ParameterValidationError",
    "Protocol1Validation",
    "Protocol5Validation",
    "validate_protocol1_parameters",
    "validate_protocol5_parameters",
]
