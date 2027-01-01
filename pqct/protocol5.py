"""Gao Protocol 5 end-to-end: linear-equation satisfiability proof.

Ring-valued cycle masking, two rejection stages, abort/retry, verifier
that never sees c or rc. Research scaffold: finite-support reference
distributions, not exact D_3; toy parameters; no soundness proof.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Sequence

from .balance_composition import BalanceCompositionError, SignedAmount, build_balance_columns
from .hmc import HMCError, HMCKey, centered_coefficients, infinity_norm
from .linear_equation_transcript import (
    f0_in_canonical_range,
    reconstruct_f0_over_integers,
)
from .paper_bounds import gamma_le
from .parameterization import _MR_EXACT_BELOW, _is_prime
from .protocol1_sampling import (
    FiniteDiscreteGaussian,
    Protocol1DistributionParameters,
    RejectionPolicy,
    SamplingError,
    XofByteSource,
    accept_rejection,
    coefficient_vector,
    sample_box_ring_vector,
    sample_gaussian_ring_vector,
    tail_for_sigma,
    MAX_GAUSSIAN_TAIL,
)
from .relations import decompose_unsigned
from .ring_challenge import (
    RingChallengeError,
    RingChallengeParameters,
    challenge_ring_element,
    derive_ring_challenge,
)
from .ring_commitment import EncodingError, RingElement
from .ring_commitment import ToyParameters


class Protocol5Error(ValueError):
    """Malformed Protocol 5 input or exhausted retry budget."""


def _tail_for_sigma(sigma: Decimal, minimum: int = 8) -> int:
    """Per-profile support tail; delegates to the shared helper (one source).

    Uses the shared ZK-grade default (ZK_TAIL_SIGMAS = 13). Previously pinned
    multiplier=6 here, which silently overrode the shared default and would
    have left Protocol 5 at the 2^-15 leak even after Protocol 1 was fixed.
    """
    return tail_for_sigma(sigma, minimum=minimum)


def _constant_poly(value: int, params) -> RingElement:
    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)


def _zero_poly(params) -> RingElement:
    return RingElement.zero(params)


def _is_int(value) -> bool:
    """An exact integer: a bool is not one.

    Nor is a subclass, whose own abs() or comparison could answer one thing to
    the limits here and another to the arithmetic they protect.
    """
    return type(value) is int


def lambdas_can_wrap(omega_l1: int, q: int) -> bool:
    """Whether a bit column sum lambda_i*b_ij can leave the centered range.

    C = sum lambda_i * B_i is formed mod q. With lambdas that are, or add up
    to, a multiple of q, C can vanish and a proof of nothing then verifies.
    omega_l1 = sum |lambda_i| bounds every column, so at most q // 2 keeps each
    one exact over Z. That is enough for a prime q, such as the 12289 in use;
    modulo a composite q a smaller lambda can still be a zero divisor.
    """
    return omega_l1 > q // 2


def modulus_is_prime(q) -> bool:
    """Whether q is a prime, so that the bound above is enough.

    Modulo a composite q a lambda within the bound can still be a zero divisor:
    at q = 12321 = 111**2 the lambdas (3, -3) and commitments whose
    coefficients are multiples of 4107 give C = 0, and a proof built from the
    mask alone verified. Primality is exact below _MR_EXACT_BELOW; a larger q
    is refused rather than guessed prime.
    """
    return type(q) is int and q < _MR_EXACT_BELOW and _is_prime(q)


#: No integer field, slack or bound of a parameter set may reach 10**100 in
#: magnitude, nor a nonzero Decimal fall below 10**-100. Real profiles stay far
#: inside; past it the products below leave the decimal exponent range and
#: raise decimal.Overflow instead of a refusal.
_MAGNITUDE_DIGITS = 100


def _is_moderate(value) -> bool:
    """A finite Decimal or exact int whose size the arithmetic here can hold."""
    if type(value) is int:
        return -10 ** _MAGNITUDE_DIGITS < value < 10 ** _MAGNITUDE_DIGITS
    return value == 0 or -_MAGNITUDE_DIGITS <= value.adjusted() < _MAGNITUDE_DIGITS


def masking_tails(p5, lambdas, phi2, phi3):
    """The (width, tail) of the two masking Gaussians the prover would build.

    Refuses a width whose table the sampler does not build, before any table
    or any proof work is started.
    """
    try:
        widths = (phi3 * compute_t3(lambdas, p5.p, p5.w, p5.k), phi2 * p5.t2_prime)
        tails = tuple(_tail_for_sigma(width) for width in widths)
    except (SamplingError, ArithmeticError, TypeError, ValueError) as error:
        if isinstance(error, Protocol5Error):
            raise
        raise Protocol5Error(f"masking width cannot be computed: {error}") from error
    if max(tails) > MAX_GAUSSIAN_TAIL:
        raise Protocol5Error(
            f"phi2 or phi3 needs a masking tail of {max(tails)}, past the "
            f"largest tail of {MAX_GAUSSIAN_TAIL} the sampler builds a table for")
    return tuple(zip(widths, tails))


def _is_finite_number(value) -> bool:
    """What a phi or a norm bound may be: a finite Decimal or an exact int."""
    if _is_int(value):
        return True
    return isinstance(value, Decimal) and value.is_finite()


def _is_ring_vector(values) -> bool:
    return isinstance(values, (tuple, list)) and all(
        isinstance(value, RingElement) for value in values
    )


def _ring_rows(rows) -> tuple | None:
    """Rows of ring elements, read once as tuples; None for anything else."""
    try:
        rows = tuple(tuple(row) for row in rows)
    except TypeError:
        return None
    return rows if all(_is_ring_vector(row) for row in rows) else None


def _require_int_lambdas(values) -> None:
    if not isinstance(values, (tuple, list)):
        raise Protocol5Error("lambdas must be a sequence of integers")
    if any(not _is_int(value) for value in values):
        raise Protocol5Error("lambdas must be integers")


@dataclass(frozen=True)
class Protocol5Proof:
    """Public Protocol 5 transcript: D, response tail f_1..f_{k-1}, z."""

    commitment_d: tuple[RingElement, ...]
    response_tail: tuple[RingElement, ...]
    response_z: tuple[RingElement, ...]


@dataclass(frozen=True)
class Protocol5Result:
    proof: Protocol5Proof
    challenge_x: RingElement
    columns: tuple[int, ...]
    attempts: int
    weighted_sum: int
    conserved: bool
    bit_commitments: tuple[tuple[RingElement, ...], ...]
    lambdas: tuple[int, ...]


def compute_t3(signs: Sequence[int], p: int, w: int, k: int) -> Decimal:
    """Gao Protocol 2 step 2: T3 = max(-sum_{neg} lam, sum_{pos} lam)*p*sqrt(wk)."""
    _require_int_lambdas(signs)
    if len(signs) == 0:
        raise Protocol5Error("lambda vector cannot be empty")
    if not (_is_int(p) and _is_int(w) and _is_int(k)):
        raise Protocol5Error("p, w, k must be integers")
    positive = sum(value for value in signs if value > 0)
    negative = -sum(value for value in signs if value < 0)
    if min(p, w, k) <= 0:
        raise Protocol5Error("p, w, k must be positive")
    return Decimal(max(positive, negative) * p) * Decimal(w * k).sqrt()


def derive_ring_cycle_mask(
    sampled_tail: Sequence[RingElement],
    params,
) -> tuple[RingElement, ...]:
    """Ring-valued cycle mask: d_j = d~_j - 2*d~_{j+1}, d~_0 = d~_k = 0.

    sampled_tail supplies d~_1..d~_{k-1} as full ring elements. The
    telescoping identity sum_j 2^j d_j = d~_0 - 2^k d~_k = 0 holds
    COEFFICIENTWISE over Z (each coefficient is an independent integer
    cycle mask), which is what makes f_0 verifier-recoverable and the
    overflow gate sound. Gao eq.16 generalized from scalars to R.
    """
    if not _is_ring_vector(sampled_tail):
        raise Protocol5Error("sampled mask must be ring elements")
    k_minus_1 = len(sampled_tail)
    if k_minus_1 < 1:
        raise Protocol5Error("cycle mask needs at least one sampled coordinate")
    if any(value.params != params for value in sampled_tail):
        raise Protocol5Error("sampled mask parameter mismatch")
    d_tilde = (_zero_poly(params), *tuple(sampled_tail), _zero_poly(params))
    mask = tuple(
        d_tilde[j].sub(d_tilde[j + 1].scalar_mul(2))
        for j in range(len(d_tilde) - 1)
    )
    return mask


def ring_cycle_mask_weighted_sum_is_zero(
    mask: Sequence[RingElement],
) -> bool:
    """Verify sum_j 2^j d_j == 0 coefficientwise over the integers."""
    if not _is_ring_vector(mask):
        return False
    if not mask:
        return False
    params = mask[0].params
    if any(value.params != params for value in mask):
        return False
    n = params.n
    total = [0] * n
    for j, element in enumerate(mask):
        for index, coefficient in enumerate(centered_coefficients(element)):
            total[index] += (1 << j) * coefficient
    return all(value == 0 for value in total)


@dataclass(frozen=True)
class Protocol5Parameters:
    """Protocol 5 knobs with the paper's EXACT verifier norm bounds.

    f_bound = 6*phi_3*T_3*sqrt(d)  and  z_bound = 2*phi_2*T_2*sqrt(m*d)
    were transcribed from Protocol 2 step 17 at 500 dpi
    (Gao et al., IACR ePrint 2021/1674, step 17) and match the values this class
    computes.
    They are the paper's STATED verifier checks -- not independently
    re-derived here, and matching them is not a security certification
    (that needs the verified lattice estimate). T3 uses compute_t3 with
    the concrete lambda signs; T2 is the Appendix C eq.(48) value,
    B*w*p*sqrt(m*d*(||omega||_1^2 + S + 1)).
    """

    p: int
    w: int
    k: int
    B: int
    m: int
    d: int
    phi2: Decimal
    phi3: Decimal
    omega_l1: int
    account_count: int
    f_bound: Decimal
    z_bound: Decimal
    challenge_domain: bytes = b"PQCT-PROTOCOL5-CHALLENGE-V1"

    def __post_init__(self) -> None:
        for name in ("p", "w", "k", "B", "m", "d", "omega_l1", "account_count"):
            if not _is_int(getattr(self, name)):
                raise Protocol5Error(f"{name} must be an integer")
        for name in ("phi2", "phi3", "f_bound", "z_bound"):
            # Finiteness BEFORE the ordering comparisons below: a NaN there
            # raises decimal.InvalidOperation, and an infinite bound passes
            # them and switches the verifier's norm gate off.
            if not _is_finite_number(getattr(self, name)):
                raise Protocol5Error(f"{name} must be a finite Decimal")
        for name in ("p", "w", "k", "B", "m", "d", "omega_l1", "account_count",
                     "phi2", "phi3", "f_bound", "z_bound"):
            if not _is_moderate(getattr(self, name)):
                raise Protocol5Error(f"{name} is outside the range a parameter set can hold")
        if not isinstance(self.challenge_domain, bytes) or not self.challenge_domain:
            raise Protocol5Error("challenge_domain must be non-empty bytes")
        if min(self.p, self.w, self.k, self.B, self.m, self.d) <= 0:
            raise Protocol5Error("Protocol 5 dimensions must be positive")
        if self.phi2 <= 0 or self.phi3 <= 0:
            raise Protocol5Error("phi2 and phi3 must be positive")
        if self.omega_l1 <= 0 or self.account_count <= 0:
            raise Protocol5Error("omega_l1 and account_count must be positive")
        if self.f_bound <= 0 or self.z_bound <= 0:
            raise Protocol5Error("verifier bounds must be positive")
        if self.k < 2:
            # k = 1 leaves no sampled mask coordinate: the prover can never
            # succeed and the verifier has no response tail to lift f_0 from.
            raise Protocol5Error("k must be at least 2")

    @property
    def t2_prime(self) -> Decimal:
        """T2' = B*w*p*sqrt(m*d*(||omega||_1^2 + S + 1)) -- Gao eq.(48).

        omega is the PUBLIC linear-function coefficient vector (lambda_i),
        S = account_count. Earlier code wrongly used Protocol 1's
        sqrt(3*m*d) binary T2 here; corrected against the paper's
        Theorem 2 / Appendix C eq.(48) via high-res PDF transcription.
        """
        inner = Decimal(self.m * self.d) * Decimal(
            self.omega_l1 * self.omega_l1 + self.account_count + 1
        )
        return Decimal(self.B * self.w * self.p) * inner.sqrt()

    @property
    def gamma_le_required(self) -> Decimal:
        """Gao Theorem 2: the HMC must be gamma_LE-binding for this relation.

        gamma_LE = 4*phi_3*m*d*B*w*p*sqrt(||omega||_1^2 + S + 1), computed
        from pqct.paper_bounds (paper-transcribed formula, not a placeholder).
        This is the bound the underlying commitment scheme must actually
        satisfy for Protocol 5's soundness theorem to apply.
        """
        return gamma_le(
            self.phi3, self.m, self.d, self.B, self.w, self.p,
            self.omega_l1, self.account_count,
        )

    @classmethod
    def from_research_bounds(
        cls, *, p: int, w: int, k: int, B: int, m: int, d: int,
        phi2: Decimal, phi3: Decimal, sign_max: int,
        omega_l1: int, account_count: int,
    ) -> "Protocol5Parameters":
        for name, value in (
            ("p", p), ("w", w), ("k", k), ("B", B), ("m", m), ("d", d),
            ("sign_max", sign_max), ("omega_l1", omega_l1),
            ("account_count", account_count),
        ):
            if not _is_int(value):
                raise Protocol5Error(f"{name} must be an integer")
        for name, value in (("phi2", phi2), ("phi3", phi3)):
            if not _is_finite_number(value):
                raise Protocol5Error(f"{name} must be a finite Decimal")
        for name, value in (
            ("p", p), ("w", w), ("k", k), ("B", B), ("m", m), ("d", d),
            ("sign_max", sign_max), ("omega_l1", omega_l1),
            ("account_count", account_count), ("phi2", phi2), ("phi3", phi3),
        ):
            if not _is_moderate(value):
                raise Protocol5Error(f"{name} is outside the range a parameter set can hold")
        # Refused here, before the square roots below see a negative number.
        if min(p, w, k, B, m, d) <= 0:
            raise Protocol5Error("Protocol 5 dimensions must be positive")
        if omega_l1 <= 0 or account_count <= 0:
            raise Protocol5Error("omega_l1 and account_count must be positive")
        t3 = Decimal(sign_max * p) * Decimal(w * k).sqrt()
        inner = Decimal(m * d) * Decimal(omega_l1 * omega_l1 + account_count + 1)
        t2p = Decimal(B * w * p) * inner.sqrt()
        return cls(
            p=p, w=w, k=k, B=B, m=m, d=d, phi2=phi2, phi3=phi3,
            omega_l1=omega_l1, account_count=account_count,
            f_bound=Decimal(6) * phi3 * t3 * Decimal(d).sqrt(),
            z_bound=Decimal(2) * phi2 * t2p * Decimal(m * d).sqrt(),
        )


def derive_protocol5_challenge(
    statement: bytes,
    ring_params,
    p5: Protocol5Parameters,
    bit_commitments: Sequence[Sequence[RingElement]],
    commitment_d: Sequence[RingElement],
) -> RingElement:
    """Fiat-Shamir challenge bound to statement, B_i's, and D."""
    if not isinstance(statement, bytes):
        raise Protocol5Error("statement must be bytes")
    if not isinstance(p5, Protocol5Parameters):
        raise Protocol5Error("p5 must be a Protocol5Parameters")
    if not isinstance(ring_params, ToyParameters):
        raise Protocol5Error("ring_params must be ToyParameters")
    bit_commitments = _ring_rows(bit_commitments)
    if bit_commitments is None:
        raise Protocol5Error("B_i must be ring elements")
    if not _is_ring_vector(commitment_d):
        raise Protocol5Error("D must be ring elements")
    try:
        sparse = derive_ring_challenge(
            statement + b"|P5|" + p5.challenge_domain,
            ring_params,
            RingChallengeParameters(p5.w, p5.p),
            (*[tuple(row) for row in bit_commitments], tuple(commitment_d)),
        )
        return challenge_ring_element(sparse)
    except (RingChallengeError, TypeError, ValueError) as error:
        raise Protocol5Error(f"challenge derivation failed: {error}") from error


def compute_sign_max(lambdas: Sequence[int]) -> int:
    """max(sum of positive lambdas, -sum of negative lambdas) for T3."""
    _require_int_lambdas(lambdas)
    positive = sum(value for value in lambdas if value > 0)
    negative = -sum(value for value in lambdas if value < 0)
    return max(positive, negative)


def protocol5_params_for_lambdas(
    lambdas: Sequence[int], *,
    p: int, w: int, k: int, B: int, m: int, d: int,
    phi2: Decimal, phi3: Decimal,
) -> Protocol5Parameters:
    """Build Protocol5Parameters consistent with a concrete lambda vector.

    omega_l1 = sum |lambda_i| and account_count = S are PUBLIC relation
    data; the verifier recomputes the T2'/z bound from them, so they must
    match the lambdas the proof actually uses.
    """
    if not lambdas:
        raise Protocol5Error("lambda vector cannot be empty")
    _require_int_lambdas(lambdas)
    if any(value == 0 for value in lambdas):
        raise Protocol5Error("lambda entries must be nonzero")
    return Protocol5Parameters.from_research_bounds(
        p=p, w=w, k=k, B=B, m=m, d=d, phi2=phi2, phi3=phi3,
        sign_max=compute_sign_max(lambdas),
        omega_l1=sum(abs(value) for value in lambdas),
        account_count=len(lambdas),
    )


def _l2(elements: Sequence[RingElement]) -> Decimal:
    total = sum(
        coefficient * coefficient
        for element in elements
        for coefficient in centered_coefficients(element)
    )
    return Decimal(total).sqrt()


@dataclass(frozen=True)
class Protocol5Verification:
    """Per-gate verifier results (never uses c or r_c)."""

    f0_in_range: bool
    f_norms_ok: bool
    z_norm_ok: bool
    commitment_equation_ok: bool

    @property
    def accepted(self) -> bool:
        return (
            self.f0_in_range
            and self.f_norms_ok
            and self.z_norm_ok
            and self.commitment_equation_ok
        )


def verify_linear_equation(
    *,
    statement: bytes,
    key_c: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    lambdas: Sequence[int],
    proof: Protocol5Proof,
    p5: Protocol5Parameters,
    challenge_x: RingElement | None = None,
    enforce_fiat_shamir: bool = True,
) -> Protocol5Verification:
    """Gao Protocol 2 verifier steps 16-17 (minus Vbin composition).

    C is computed locally from the public B_i and lambdas (eq.11); f_0
    is reconstructed over the integers from the response tail; the
    transcript is accepted only if f_0 lies in R_q's centered range,
    all norms pass, and x*C + D = Com((f_0,f_1..); z).
    """
    if not isinstance(enforce_fiat_shamir, bool):
        # A falsy None, 0 or "" would otherwise read as "binding off".
        raise Protocol5Error("enforce_fiat_shamir must be a bool")
    if not isinstance(statement, bytes):
        raise Protocol5Error("statement must be bytes")
    if len(statement) == 0:
        raise Protocol5Error("statement cannot be empty")
    if not isinstance(key_c, HMCKey):
        raise Protocol5Error("key_c must be an HMCKey")
    if not isinstance(p5, Protocol5Parameters):
        raise Protocol5Error("p5 must be a Protocol5Parameters")
    if not isinstance(proof, Protocol5Proof):
        raise Protocol5Error("proof must be a Protocol5Proof")
    if not (
        _is_ring_vector(proof.commitment_d)
        and _is_ring_vector(proof.response_tail)
        and _is_ring_vector(proof.response_z)
    ):
        raise Protocol5Error("proof fields must be tuples of ring elements")
    bit_commitments = _ring_rows(bit_commitments)
    if bit_commitments is None:
        raise Protocol5Error("B_i must be ring elements")
    if not isinstance(lambdas, (tuple, list)) or any(
        not _is_int(value) for value in lambdas
    ):
        raise Protocol5Error("lambdas must be integers")
    if challenge_x is not None and not isinstance(challenge_x, RingElement):
        raise Protocol5Error("challenge_x must be a ring element")
    params = key_c.params
    public = tuple(tuple(row) for row in bit_commitments)
    if len(public) != len(lambdas) or not public:
        raise Protocol5Error("commitment/lambda count mismatch")
    # The parameter set's omega/account fields must match the PUBLIC lambdas;
    # otherwise the T2'/z bound would be computed from a different relation.
    if p5.omega_l1 != sum(abs(value) for value in lambdas):
        raise Protocol5Error("p5.omega_l1 does not match the lambda vector")
    if p5.account_count != len(lambdas):
        raise Protocol5Error("p5.account_count does not match lambda count")
    if any(lam == 0 for lam in lambdas):
        raise Protocol5Error("lambda entries must be nonzero")
    if lambdas_can_wrap(p5.omega_l1, params.q):
        raise Protocol5Error("lambda vector can wrap modulo q")
    if not modulus_is_prime(params.q):
        raise Protocol5Error("ring modulus q must be prime")
    if key_c.message_width != p5.k:
        raise Protocol5Error("HMC message width must equal k")
    if key_c.randomness_width != p5.m:
        raise Protocol5Error("randomness width must equal m")
    if params.n != p5.d:
        raise Protocol5Error("ring degree must equal d")
    if len(proof.response_tail) != p5.k - 1:
        raise Protocol5Error("response tail must have k-1 elements")
    if len(proof.response_z) != key_c.randomness_width:
        raise Protocol5Error("z width mismatch")
    if len(proof.commitment_d) != key_c.ring_rows:
        raise Protocol5Error("D row count mismatch")
    if any(value.params != params for value in (*proof.response_tail, *proof.response_z, *proof.commitment_d)):
        raise Protocol5Error("proof parameter mismatch")

    zero_rows = tuple(RingElement.zero(params) for _ in range(key_c.ring_rows))
    c_commitment = tuple(zero_rows)
    for lam, row in zip(lambdas, public):
        if len(row) != key_c.ring_rows:
            raise Protocol5Error("B_i row count mismatch")
        if any(value.params != params for value in row):
            raise Protocol5Error("B_i parameter mismatch")
        c_commitment = tuple(
            total.add(value.scalar_mul(lam))
            for total, value in zip(c_commitment, row)
        )

    derived_x = derive_protocol5_challenge(statement, params, p5, public, proof.commitment_d)
    if derived_x.params != params:
        raise Protocol5Error("challenge parameter mismatch")
    if enforce_fiat_shamir:
        # FS binding is load-bearing. The commitment equation is
        #   x*C + D = Com(f; z).
        # If a caller may choose x, they choose small f and z FIRST and then
        # set D = Com(f; z) - x*C. The equation then holds for ANY public
        # commitments -- including non-conserving ones -- and every norm gate
        # passes, so a forged proof would verify. The verifier must therefore
        # derive x itself from statement, B_i's and D.
        if challenge_x is not None and challenge_x != derived_x:
            raise Protocol5Error(
                "challenge_x does not match the Fiat-Shamir derived challenge"
            )
        x = derived_x
    else:
        # Escape hatch for the fixed-challenge SHVZK/simulation research labs,
        # which must compare honest and simulated transcripts AT one x. Never
        # use this in a real verifier: it re-opens the forgery vector above.
        x = challenge_x if challenge_x is not None else derived_x

    f0_int = reconstruct_f0_over_integers(proof.response_tail)
    gate_range = f0_in_canonical_range(f0_int, params.q)

    f0_element = RingElement.from_coeffs(
        tuple(value % params.q for value in f0_int), params
    )
    f_norms_ok = all(
        _l2((element,)) <= p5.f_bound
        for element in (f0_element, *proof.response_tail)
    )
    z_norm_ok = _l2(proof.response_z) <= p5.z_bound

    commitment_equation_ok = False
    if gate_range:
        try:
            lhs = tuple(
                x.mul(c_row).add(d_row)
                for c_row, d_row in zip(c_commitment, proof.commitment_d)
            )
            rhs = key_c.commit((f0_element, *proof.response_tail), proof.response_z)
            commitment_equation_ok = lhs == rhs
        except (HMCError, EncodingError, TypeError, ValueError):
            commitment_equation_ok = False

    return Protocol5Verification(
        f0_in_range=gate_range,
        f_norms_ok=f_norms_ok,
        z_norm_ok=z_norm_ok,
        commitment_equation_ok=commitment_equation_ok,
    )


def prove_linear_equation(
    *,
    seed: bytes,
    statement: bytes,
    key: HMCKey,
    amounts: Sequence[SignedAmount],
    bit_width: int,
    p5: Protocol5Parameters,
    phi2: Decimal,
    phi3: Decimal,
    max_attempts: int = 256,
    openings_override: Sequence[Sequence[RingElement]] | None = None,
) -> Protocol5Result:
    """Gao Protocol 2 prover for signed-amount conservation.

    Steps: decompose amounts to bits, commit B_i with r_{b,i} from
    S_B^m, derive c_j columns and r_c = sum lam_i r_{b,i}, sample the
    ring cycle mask d (D_{3,T3}, per-profile tail), D = Com(d; r_d),
    FS challenge x, f_1 = x*c_1 + d_1 (tail only), Rej stage 1
    (phi_3,T_3), z = x*r_c + r_d, Rej stage 2 (phi_2,T2'), abort and
    retry with a fresh attempt seed on rejection.

    Protocol 1 binary proofs for the B_i are NOT run here; composition
    with balance_transcript's per-amount proofs is the caller's job
    (steps 1/9 of the paper delegate to Pbin).
    """
    if not isinstance(seed, bytes) or not isinstance(statement, bytes):
        raise Protocol5Error("seed and statement must be bytes")
    if not _is_int(max_attempts):
        raise Protocol5Error("max_attempts must be an integer")
    if not _is_int(bit_width):
        raise Protocol5Error("bit_width must be an integer")
    if not isinstance(key, HMCKey):
        raise Protocol5Error("key must be an HMCKey")
    if not isinstance(p5, Protocol5Parameters):
        raise Protocol5Error("p5 must be a Protocol5Parameters")
    if not seed or not statement:
        raise Protocol5Error("seed and statement cannot be empty")
    if max_attempts <= 0:
        raise Protocol5Error("max_attempts must be positive")
    if bit_width != p5.k:
        raise Protocol5Error("bit width must equal k")
    if bit_width != key.message_width:
        raise Protocol5Error("HMC message width must equal k")
    params = key.params
    if key.randomness_width != p5.m:
        raise Protocol5Error("randomness width must equal m")
    if params.n != p5.d:
        raise Protocol5Error("ring degree must equal d")
    if not _is_finite_number(phi2) or not _is_finite_number(phi3):
        raise Protocol5Error("phi2 and phi3 must be finite Decimals")
    if phi2 != p5.phi2 or phi3 != p5.phi3:
        # The verifier's bounds come from p5; masking at any other width
        # returns a proof whose zero-knowledge margin is not the declared one.
        raise Protocol5Error("phi2 and phi3 must equal the parameter set's")
    try:
        iter(amounts)
    except TypeError:
        raise Protocol5Error("amounts must be a sequence of signed amounts") from None

    signed = tuple(amounts)
    try:
        columns = build_balance_columns(signed, bit_width)
    except BalanceCompositionError as error:
        raise Protocol5Error(str(error)) from error
    except TypeError as error:
        raise Protocol5Error(f"malformed signed amount: {error}") from error
    lambdas = tuple(amount.sign for amount in signed)
    if p5.omega_l1 != sum(abs(value) for value in lambdas):
        raise Protocol5Error("p5.omega_l1 does not match the amount signs")
    if p5.account_count != len(lambdas):
        raise Protocol5Error("p5.account_count does not match the amount count")
    if lambdas_can_wrap(p5.omega_l1, params.q):
        # The verifier refuses it, so every attempt would be wasted.
        raise Protocol5Error("lambda vector can wrap modulo q")
    if not modulus_is_prime(params.q):
        raise Protocol5Error("ring modulus q must be prime")
    t3 = compute_t3(lambdas, p5.p, p5.w, p5.k)
    t2_prime = p5.t2_prime

    (f_sigma, f_tail), (z_sigma, z_tail) = masking_tails(p5, lambdas, phi2, phi3)
    try:
        f_profile = FiniteDiscreteGaussian(f_sigma, f_tail)
        z_profile = FiniteDiscreteGaussian(z_sigma, z_tail)
    except SamplingError as error:
        raise Protocol5Error(f"masking distribution refused: {error}") from error

    if openings_override is not None:
        openings_override = _ring_rows(openings_override)
        if openings_override is None:
            raise Protocol5Error("override openings must be ring elements")
    fixed_openings = None
    if openings_override is not None:
        # Validated OUTSIDE the retry loop so malformed input raises
        # instead of being swallowed into "no accepted transcript".
        fixed_openings = tuple(tuple(row) for row in openings_override)
        if len(fixed_openings) != len(signed):
            raise Protocol5Error("openings_override count differs from amounts")
        for row in fixed_openings:
            if len(row) != p5.m:
                raise Protocol5Error("override opening width differs from m")
            if any(value.params != params for value in row):
                raise Protocol5Error("override opening parameter mismatch")

    for attempt in range(1, max_attempts + 1):
        attempt_seed = seed + b"|attempt|" + attempt.to_bytes(8, "big")
        try:
            bits_rows = []
            openings = []
            commitments = []
            for index, amount in enumerate(signed):
                bits_int = decompose_unsigned(amount.value, bit_width)
                bits = tuple(
                    _constant_poly(bit, params) for bit in bits_int
                )
                if fixed_openings is not None:
                    opening = fixed_openings[index]
                else:
                    opening = sample_box_ring_vector(
                        XofByteSource(attempt_seed + b"|rb|" + index.to_bytes(4, "big")),
                        params, p5.m, p5.B,
                    )
                bits_rows.append(bits)
                openings.append(opening)
                commitments.append(key.commit(bits, opening))

            zero_rand = tuple(_zero_poly(params) for _ in range(p5.m))
            r_c = tuple(zero_rand)
            for lam, opening in zip(lambdas, openings):
                r_c = tuple(
                    total.add(value.scalar_mul(lam))
                    for total, value in zip(r_c, opening)
                )

            d_tilde_tail = sample_gaussian_ring_vector(
                XofByteSource(attempt_seed + b"|dtilde"),
                params, p5.k - 1, f_profile,
            )
            d = derive_ring_cycle_mask(d_tilde_tail, params)
            r_d = sample_gaussian_ring_vector(
                XofByteSource(attempt_seed + b"|rd"), params, p5.m, z_profile,
            )
            commitment_d = key.commit(d, r_d)

            x = derive_protocol5_challenge(
                statement, params, p5, commitments, commitment_d,
            )

            c_elements = tuple(_constant_poly(value, params) for value in columns.columns)
            f_tail = tuple(
                x.mul(c_element).add(d_element)
                for c_element, d_element in zip(c_elements[1:], d[1:])
            )

            policy3 = RejectionPolicy(phi3, t3)
            shift_f = tuple(
                x.mul(c_element)
                for c_element in c_elements[1:]
            )
            stage1 = accept_rejection(
                XofByteSource(attempt_seed + b"|rej3"),
                coefficient_vector(f_tail), coefficient_vector(shift_f), policy3,
            )
            if not stage1[0]:
                continue

            z = tuple(
                x.mul(rc).add(rd) for rc, rd in zip(r_c, r_d)
            )
            policy2 = RejectionPolicy(phi2, t2_prime)
            shift_z = tuple(x.mul(rc) for rc in r_c)
            stage2 = accept_rejection(
                XofByteSource(attempt_seed + b"|rej2"),
                coefficient_vector(z), coefficient_vector(shift_z), policy2,
            )
            if not stage2[0]:
                continue

            proof = Protocol5Proof(commitment_d, f_tail, z)
            verification = verify_linear_equation(
                statement=statement, key_c=key,
                bit_commitments=commitments, lambdas=lambdas,
                proof=proof, p5=p5, challenge_x=x,
            )
            if not verification.accepted:
                continue
            return Protocol5Result(
                proof=proof, challenge_x=x, columns=columns.columns,
                attempts=attempt, weighted_sum=columns.weighted_sum,
                conserved=columns.conserved,
                bit_commitments=tuple(commitments), lambdas=lambdas,
            )
        except (SamplingError, HMCError, EncodingError, Protocol5Error, TypeError, ValueError):
            continue

    raise Protocol5Error(
        f"no accepted Protocol 5 transcript in {max_attempts} attempts"
    )


__all__ = [
    "Protocol5Error",
    "Protocol5Parameters",
    "Protocol5Proof",
    "Protocol5Result",
    "Protocol5Verification",
    "compute_sign_max",
    "compute_t3",
    "derive_protocol5_challenge",
    "derive_ring_cycle_mask",
    "prove_linear_equation",
    "protocol5_params_for_lambdas",
    "ring_cycle_mask_weighted_sum_is_zero",
    "verify_linear_equation",
]







