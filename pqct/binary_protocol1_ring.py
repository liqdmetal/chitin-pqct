"""Ring-valued Protocol 1 equation reference.

This module mirrors the public algebra of Gao et al. IACR 2021/1674,
Protocol 1, using the paper's two public challenges:

* zeta is derived before E/F/G and supplies the zeta**i aggregation;
* x is derived after E/F/G and masks the bit witnesses.

It is still research code. The high-level sampled prover is separate because
finite-support distributions and rejection decisions are not a security proof.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, DecimalException
from typing import Sequence

from .hmc import HMCError, HMCKey, centered_coefficients, infinity_norm
from .ring_challenge import RingChallengeParameters, derive_ring_challenge
from .ring_commitment import EncodingError, RingElement, ToyParameters


class RingProtocol1Error(ValueError):
    """Malformed or dimensionally invalid ring Protocol 1 input."""


def _finite_positive(value, name: str) -> Decimal:
    """Convert a policy bound to Decimal, rejecting non-finite or non-positive.

    These bounds are local verifier policy, not wire data: a NaN or an
    Infinity reaching a norm cap comparison is a configuration fault, so it
    must surface as RingProtocol1Error instead of an Infinity that never binds
    or a decimal.InvalidOperation leaking out of the constructor. Decimal is
    the documented numeric domain; anything it cannot convert fails here too.
    """
    try:
        converted = Decimal(value)
    except (DecimalException, TypeError, ValueError) as error:
        raise RingProtocol1Error(f"{name} must be a finite positive number") from error
    except ArithmeticError as error:  # Overflow on an extreme exponent
        raise RingProtocol1Error(f"{name} must be a finite positive number") from error
    if not converted.is_finite():
        raise RingProtocol1Error(f"{name} must be finite")
    if converted <= 0:
        raise RingProtocol1Error(f"{name} must be positive")
    return converted


def _zero(params) -> RingElement:
    return RingElement.zero(params)


def _sum_elements(elements: Sequence[RingElement], params) -> RingElement:
    result = _zero(params)
    for element in elements:
        result = result.add(element)
    return result


def _add(left: Sequence[RingElement], right: Sequence[RingElement]) -> tuple[RingElement, ...]:
    if len(left) != len(right):
        raise RingProtocol1Error("vector dimensions differ")
    return tuple(a.add(b) for a, b in zip(left, right))


def _scale_ring(scalar: RingElement, values: Sequence[RingElement]) -> tuple[RingElement, ...]:
    return tuple(scalar.mul(value) for value in values)


def _flatten(rows: Sequence[Sequence[RingElement]]) -> tuple[RingElement, ...]:
    return tuple(element for row in rows for element in row)


def _sum_vectors(
    vectors: Sequence[Sequence[RingElement]],
    params,
    weights: Sequence[int | RingElement] | None = None,
) -> tuple[RingElement, ...]:
    """Sum equal-width ring vectors using scalar or ring weights."""
    if not vectors:
        raise RingProtocol1Error("cannot sum empty vectors")
    width = len(vectors[0])
    if width == 0 or any(len(vector) != width for vector in vectors):
        raise RingProtocol1Error("vector dimensions differ")
    coefficients: tuple[int | RingElement, ...] = (
        tuple(weights) if weights is not None else (1,) * len(vectors)
    )
    if len(coefficients) != len(vectors):
        raise RingProtocol1Error("weight dimensions differ")
    terms: list[tuple[RingElement, ...]] = []
    for vector, weight in zip(vectors, coefficients):
        if isinstance(weight, RingElement):
            if weight.params != params:
                raise RingProtocol1Error("ring weight parameter mismatch")
            terms.append(tuple(weight.mul(value) for value in vector))
        else:
            terms.append(tuple(value.scalar_mul(weight) for value in vector))
    return tuple(
        _sum_elements(tuple(row[index] for row in terms), params)
        for index in range(width)
    )


def _ring_one(params) -> RingElement:
    return RingElement.from_coeffs((1,) + (0,) * (params.n - 1), params)


def _ring_powers(base: RingElement, count: int) -> tuple[RingElement, ...]:
    if count <= 0:
        raise RingProtocol1Error("power count must be positive")
    powers = [_ring_one(base.params)]
    for _ in range(1, count):
        powers.append(powers[-1].mul(base))
    return tuple(powers)


def _l2_norm(elements: Sequence[RingElement]) -> Decimal:
    total = sum(
        coefficient * coefficient
        for element in elements
        for coefficient in centered_coefficients(element)
    )
    return Decimal(total).sqrt()


def _same_key_shape(left: HMCKey, right: HMCKey) -> bool:
    return (
        left.params == right.params
        and left.ring_rows == right.ring_rows
        and left.randomness_width == right.randomness_width
    )


def _check_opening(opening: Sequence[RingElement], key: HMCKey, label: str) -> tuple[RingElement, ...]:
    result = tuple(opening)
    if len(result) != key.randomness_width:
        raise RingProtocol1Error(f"{label} opening width mismatch")
    if any(value.params != key.params for value in result):
        raise RingProtocol1Error(f"{label} opening parameter mismatch")
    return result


def _check_bits(
    key: HMCKey,
    commitments: Sequence[Sequence[RingElement]],
    bits: Sequence[Sequence[RingElement]],
    openings: Sequence[Sequence[RingElement]],
) -> tuple[tuple[tuple[RingElement, ...], ...], int, int]:
    if len(commitments) != len(bits) or len(bits) != len(openings):
        raise RingProtocol1Error("bit commitment dimensions differ")
    if not bits or not bits[0]:
        raise RingProtocol1Error("bit witness cannot be empty")
    width = len(bits[0])
    normalized_bits = tuple(tuple(vector) for vector in bits)
    for index, (public, vector, opening) in enumerate(zip(commitments, normalized_bits, openings)):
        if len(vector) != width:
            raise RingProtocol1Error("bit vector widths differ")
        public_tuple = tuple(public)
        if len(public_tuple) != key.ring_rows:
            raise RingProtocol1Error("bit commitment row count mismatch")
        checked_opening = _check_opening(opening, key, f"bit[{index}]")
        if public_tuple != key.commit(vector, checked_opening):
            raise RingProtocol1Error(f"bit commitment {index} does not match witness")
        for bit in vector:
            coefficients = centered_coefficients(bit)
            if coefficients[0] not in (0, 1) or any(value != 0 for value in coefficients[1:]):
                raise RingProtocol1Error("bits must be constant ring polynomials equal to 0 or 1")
    return normalized_bits, len(normalized_bits), width


def _transcript_frame(*parts: bytes) -> bytes:
    output = bytearray(b"PQCT-PROTOCOL1-RING-V2")
    for part in parts:
        output.extend(len(part).to_bytes(8, "big"))
        output.extend(part)
    return bytes(output)


CHALLENGE_WEIGHT_ABOVE_RING_DEGREE = "challenge weight exceeds the ring degree"
CHALLENGE_BOUND_TOO_LARGE_FOR_MODULUS = "challenge coefficient bound must satisfy 2 * bound < q"
RING_MODULUS_TOO_WIDE_FOR_CHALLENGE = "ring modulus must be below 2**64 to derive a challenge"
RING_NOT_ENCODABLE_FOR_CHALLENGE = "ring cannot be encoded to derive a challenge"


@dataclass(frozen=True)
class RingProtocol1Parameters:
    """Challenge and verifier bounds for the research transcript.

    Bounds are explicit policy inputs. They are not security parameters unless
    derived from the paper formulas and then checked against a concrete
    Module-SIS/LWE estimate.
    """

    challenge_weight: int
    challenge_coefficient_bound: int
    g_bound: int | Decimal
    zg_bound: int | Decimal
    zb_bound: int | Decimal
    max_vectors: int = 2
    challenge_domain: bytes = b"PQCT-PROTOCOL1-RING-CHALLENGE-V2"

    def __post_init__(self) -> None:
        # A float weight, or a str domain, passed every comparison below and
        # failed only inside a challenge derivation, which the verifier turns
        # into a bare False.
        for name in ("challenge_weight", "challenge_coefficient_bound"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool):
                raise RingProtocol1Error(f"{name} must be an integer")
        if not isinstance(self.challenge_domain, bytes):
            raise RingProtocol1Error("challenge domain must be bytes")
        if min(self.challenge_weight, self.challenge_coefficient_bound) <= 0:
            raise RingProtocol1Error("challenge parameters must be positive")
        # Each bound is checked on its own after numeric conversion so an
        # infinite bound cannot silently disable its own norm cap and a NaN
        # cannot escape as InvalidOperation.
        for name in ("g_bound", "zg_bound", "zb_bound"):
            _finite_positive(getattr(self, name), name)
        if type(self.max_vectors) is not int:
            # 1.5 passed the range check below, and "2" or None left as TypeError.
            raise RingProtocol1Error("max_vectors must be an integer")
        if not 1 <= self.max_vectors <= 2:
            raise RingProtocol1Error("Gao Theorem 1 reference path supports S <= 2")
        if not self.challenge_domain or len(self.challenge_domain) > 220:
            raise RingProtocol1Error("challenge domain must contain 1..220 bytes")

    def check_against_ring(self, ring: ToyParameters) -> None:
        """Refuse challenge settings no challenge over `ring` can be drawn from.

        These parameters do not know the ring, so they used to accept a weight
        above the ring degree, a coefficient bound with 2 * bound >= q, and any
        modulus. Nothing noticed until a Fiat-Shamir derivation ran: a builder
        handed zeta and x built the proof, and only the verifier, which always
        derives zeta, refused it, with False and no reason. Each condition is
        now named at the first point that holds both the parameters and the
        ring: the equation prover, the sampled wrapper and the balance
        transcript before they sample, `compare_fixed_challenge` before its
        first sample, and the verifier. `from_paper_bounds` does not refuse a
        weight above its d: there d is an input to the displayed bound
        formulas, and a formula-only fixture with no ring (weight 3, d = 2)
        is pinned as golden values.
        """
        if self.challenge_weight > ring.n:
            raise RingProtocol1Error(CHALLENGE_WEIGHT_ABOVE_RING_DEGREE)
        if 2 * self.challenge_coefficient_bound >= ring.q:
            raise RingProtocol1Error(CHALLENGE_BOUND_TOO_LARGE_FOR_MODULUS)
        if ring.q.bit_length() > 64:
            raise RingProtocol1Error(RING_MODULUS_TOO_WIDE_FOR_CHALLENGE)
        # The derivation hashes the keys' and commitments' encodings, so the
        # ring must be one the encoder accepts (n <= 4096, k <= 64, plain int
        # fields). The encoder's own check is used so the two cannot drift.
        from .encoding import ring_parameters
        try:
            ring_parameters(ring.n, ring.q, ring.k)
        except ValueError as error:
            raise RingProtocol1Error(f"{RING_NOT_ENCODABLE_FOR_CHALLENGE}: {error}") from error

    @classmethod
    def from_paper_bounds(
        cls,
        *,
        challenge_weight: int,
        challenge_coefficient_bound: int,
        B: int,
        p: int,
        k: int,
        m: int,
        d: int,
        phi1: Decimal,
        phi2: Decimal,
        max_vectors: int = 2,
    ) -> "RingProtocol1Parameters":
        """Build verifier bounds from Protocol 1's displayed formulas."""
        if min(B, p, k, m, d) <= 0:
            raise RingProtocol1Error("paper-bound inputs must be positive")
        # phi1/phi2 scale every displayed bound, so a non-finite value must be
        # rejected before the formula arithmetic rather than after it.
        phi1 = _finite_positive(phi1, "phi1")
        phi2 = _finite_positive(phi2, "phi2")
        t1 = Decimal(p) * Decimal(2 * challenge_weight * k).sqrt()
        t2 = Decimal(B * challenge_weight * p) * Decimal(3 * m * d).sqrt()
        g_bound = Decimal(2) * phi1 * t1 * Decimal(d).sqrt()
        zg_bound = Decimal(2) * phi2 * t2 * Decimal(m * d).sqrt()
        zb_bound = Decimal(2 * m * d) * phi2 * t2 * Decimal(challenge_weight * p + 1)
        return cls(
            challenge_weight,
            challenge_coefficient_bound,
            g_bound,
            zg_bound,
            zb_bound,
            max_vectors,
        )


@dataclass(frozen=True)
class RingProtocol1Proof:
    commitment_e: tuple[RingElement, ...]
    commitment_f: tuple[RingElement, ...]
    commitment_g: tuple[RingElement, ...]
    responses_g: tuple[tuple[RingElement, ...], ...]
    response_zg: tuple[RingElement, ...]
    response_zb: tuple[RingElement, ...]


def _derive_challenge(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    stage_commitments: Sequence[Sequence[RingElement]],
    params: RingProtocol1Parameters,
    *,
    stage: bytes,
    prior: Sequence[bytes] = (),
) -> RingElement:
    if not statement or not stage:
        raise RingProtocol1Error("statement and challenge stage cannot be empty")
    challenge_params = RingChallengeParameters(
        weight=params.challenge_weight,
        coefficient_bound=params.challenge_coefficient_bound,
        domain=params.challenge_domain + b"|" + stage,
    )
    commitments = tuple(tuple(row) for row in (*bit_commitments, *stage_commitments))
    bound_statement = _transcript_frame(
        statement,
        base_key.encode(),
        key_e.encode(),
        key_f.encode(),
        key_g.encode(),
        stage,
        *prior,
    )
    return derive_ring_challenge(
        bound_statement, base_key.params, challenge_params, commitments,
    ).element


def _derive_zeta(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    params: RingProtocol1Parameters,
) -> RingElement:
    return _derive_challenge(
        statement, base_key, key_e, key_f, key_g, bit_commitments, (), params,
        stage=b"zeta",
    )


def _derive_x(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    proof_commitments: Sequence[Sequence[RingElement]],
    zeta: RingElement,
    params: RingProtocol1Parameters,
) -> RingElement:
    return _derive_challenge(
        statement, base_key, key_e, key_f, key_g, bit_commitments,
        proof_commitments, params, stage=b"x", prior=(zeta.encode(),),
    )


def _check_key_shapes(base_key: HMCKey, key_e: HMCKey, key_f: HMCKey, key_g: HMCKey) -> None:
    if not (
        _same_key_shape(base_key, key_e)
        and _same_key_shape(base_key, key_f)
        and _same_key_shape(base_key, key_g)
    ):
        raise RingProtocol1Error(
            "all Protocol 1 commitment keys must share ring, row, and randomness shapes"
        )


def _check_key_contract(base_key: HMCKey, key_e: HMCKey, key_f: HMCKey, key_g: HMCKey) -> None:
    """Refuse keys outside the Protocol 1 key contract, compared by value.

    Both verifier equations close only by the linearity of ONE key:
        x * sum zeta^i B_i + G == key_g.commit(sum zeta^i g_i, z_b)
    needs key_g == base_key, and
        x * E + F == key_e.commit(g o (x - g), z_g)
    needs key_f == key_e. key_e itself may be a separate key of the right
    shape. Up to 2026-12-26 this path checked key SHAPES only: an
    out-of-contract key ran the whole sampling loop and failed late as
    "accepted transcript failed independent verification", and because the
    G equation is off only by (base_key - key_g).commit(b, r), a key_g that
    differed only on zero-bit G_m columns was ACCEPTED, so success or failure
    revealed which committed bits were zero. The binary scaffold
    (`binary_hmc.py`) and the independent oracle already refused these keys
    up front; this matches them.
    """
    if key_f != key_e:
        raise RingProtocol1Error("F key must equal E key")
    if key_g != base_key:
        raise RingProtocol1Error("G key must equal base key")


def build_protocol1_ring_transcript(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    bits: Sequence[Sequence[RingElement]],
    openings: Sequence[Sequence[RingElement]],
    masks_t: Sequence[Sequence[RingElement]],
    mask_opening_e: Sequence[RingElement],
    mask_opening_f: Sequence[RingElement],
    mask_openings_t: Sequence[Sequence[RingElement]],
    params: RingProtocol1Parameters,
    *,
    zeta: RingElement | None = None,
    challenge_x: RingElement | None = None,
) -> RingProtocol1Proof:
    """Create the public equation transcript with caller-supplied masks.

    This is the exact public equation path, but it intentionally does not
    perform sampling or rejection. Use the sampled wrapper for an experiment.
    """
    _check_key_shapes(base_key, key_e, key_f, key_g)
    _check_key_contract(base_key, key_e, key_f, key_g)
    params.check_against_ring(base_key.params)
    normalized_bits, count, width = _check_bits(base_key, bit_commitments, bits, openings)
    if count > params.max_vectors:
        raise RingProtocol1Error("unsupported vector count")
    masks = tuple(tuple(row) for row in masks_t)
    if len(masks) != count or any(len(row) != width for row in masks):
        raise RingProtocol1Error("mask t dimensions differ")
    if any(value.params != base_key.params for row in masks for value in row):
        raise RingProtocol1Error("mask t parameter mismatch")
    re = _check_opening(mask_opening_e, key_e, "r_e")
    rf = _check_opening(mask_opening_f, key_f, "r_f")
    rt = tuple(
        _check_opening(row, key_g, f"r_t[{index}]")
        for index, row in enumerate(mask_openings_t)
    )
    if len(rt) != count:
        raise RingProtocol1Error("r_t dimensions differ")

    e_message = tuple(
        masks[i][j].scalar_mul(
            1 - 2 * centered_coefficients(normalized_bits[i][j])[0]
        )
        for i in range(count)
        for j in range(width)
    )
    f_message = tuple(
        masks[i][j].mul(masks[i][j]).scalar_mul(-1)
        for i in range(count)
        for j in range(width)
    )
    if key_e.message_width != len(e_message) or key_f.message_width != len(f_message):
        raise RingProtocol1Error("E/F message width must equal S times bit width")
    if key_g.message_width != width:
        raise RingProtocol1Error("G message width must equal bit width")

    if zeta is None:
        zeta = _derive_zeta(
            statement, base_key, key_e, key_f, key_g, bit_commitments, params,
        )
    elif zeta.params != base_key.params:
        raise RingProtocol1Error("zeta parameter mismatch")
    zeta_powers = _ring_powers(zeta, count)
    g_message = _sum_vectors(masks, base_key.params, zeta_powers)
    g_opening = _sum_vectors(rt, base_key.params, zeta_powers)
    commitment_e = key_e.commit(e_message, re)
    commitment_f = key_f.commit(f_message, rf)
    commitment_g = key_g.commit(g_message, g_opening)
    x = challenge_x if challenge_x is not None else _derive_x(
        statement, base_key, key_e, key_f, key_g, bit_commitments,
        (commitment_e, commitment_f, commitment_g), zeta, params,
    )
    if x.params != base_key.params:
        raise RingProtocol1Error("x challenge parameter mismatch")

    responses_g = tuple(
        tuple(x.mul(normalized_bits[i][j]).add(masks[i][j]) for j in range(width))
        for i in range(count)
    )
    response_zg = _add(_scale_ring(x, re), rf)
    response_zb_by_index = tuple(
        _add(_scale_ring(x, openings[i]), rt[i])
        for i in range(count)
    )
    response_zb = _sum_vectors(response_zb_by_index, base_key.params, zeta_powers)

    if any(
        _l2_norm((value,)) > Decimal(params.g_bound)
        for row in responses_g
        for value in row
    ):
        raise RingProtocol1Error("g response norm exceeds bound")
    if _l2_norm(response_zg) > Decimal(params.zg_bound):
        raise RingProtocol1Error("z_g response norm exceeds bound")
    if _l2_norm(response_zb) > Decimal(params.zb_bound):
        raise RingProtocol1Error("z_b response norm exceeds bound")
    return RingProtocol1Proof(
        commitment_e, commitment_f, commitment_g,
        responses_g, response_zg, response_zb,
    )


# Backward-compatible name for the FS-derived equation prover.
prove_protocol1_ring = build_protocol1_ring_transcript


def verify_protocol1_ring(
    statement: bytes,
    base_key: HMCKey,
    key_e: HMCKey,
    key_f: HMCKey,
    key_g: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    proof: RingProtocol1Proof,
    params: RingProtocol1Parameters,
    *,
    zeta: RingElement | None = None,
    challenge_x: RingElement | None = None,
    enforce_fiat_shamir: bool = True,
) -> bool:
    """Verify Protocol 1's public equations and Euclidean response bounds.

    When enforce_fiat_shamir is true (the default) zeta and x are always
    derived from the transcript, and any caller-supplied value that differs
    causes rejection. See the note on the forgery vector below -- supplying
    your own challenges makes this verifier forgeable.

    Set enforce_fiat_shamir=False ONLY in the fixed-challenge SHVZK/simulator
    research labs, which must evaluate honest and simulated transcripts at one
    common (zeta, x). Never use it in a real verifier.
    """
    try:
        _check_key_shapes(base_key, key_e, key_f, key_g)
        _check_key_contract(base_key, key_e, key_f, key_g)
        params.check_against_ring(base_key.params)
        public = tuple(tuple(row) for row in bit_commitments)
        count = len(public)
        if count == 0 or count > params.max_vectors:
            return False
        if any(len(row) != base_key.ring_rows for row in public):
            return False
        width = len(proof.responses_g[0]) if proof.responses_g else 0
        if width == 0 or len(proof.responses_g) != count:
            return False
        if any(len(row) != width for row in proof.responses_g):
            return False
        if len(proof.response_zg) != key_e.randomness_width:
            return False
        if len(proof.response_zb) != key_g.randomness_width:
            return False
        if key_e.message_width != count * width or key_f.message_width != count * width:
            return False
        if key_g.message_width != width:
            return False

        if any(
            _l2_norm((value,)) > Decimal(params.g_bound)
            for row in proof.responses_g
            for value in row
        ):
            return False
        if _l2_norm(proof.response_zg) > Decimal(params.zg_bound):
            return False
        if _l2_norm(proof.response_zb) > Decimal(params.zb_bound):
            return False

        derived_zeta = _derive_zeta(
            statement, base_key, key_e, key_f, key_g, public, params,
        )
        if not enforce_fiat_shamir:
            # Research-lab escape hatch: fixed (zeta, x) so honest and
            # simulated transcripts can be compared at one challenge. This
            # re-opens the forgery vector below -- never use in production.
            zeta = zeta if zeta is not None else derived_zeta
        else:
            if zeta is not None and zeta != derived_zeta:
                return False
            zeta = derived_zeta
        if zeta.params != base_key.params:
            return False
        zeta_powers = _ring_powers(zeta, count)

        derived_x = _derive_x(
            statement, base_key, key_e, key_f, key_g, public,
            (proof.commitment_e, proof.commitment_f, proof.commitment_g),
            zeta, params,
        )
        if not enforce_fiat_shamir:
            x = challenge_x if challenge_x is not None else derived_x
        else:
            # FS binding is load-bearing. The public equations are
            #   x*weighted_public + commitment_g = Com(weighted_g; z_b)
            #   x*commitment_e + commitment_f   = Com(e; z_g).
            # Whoever picks x picks small responses FIRST and solves both
            # commitments backwards, so a forged binary proof verifies for ANY
            # commitments -- including ones encoding no bits at all. zeta is
            # equally load-bearing: it sets weighted_public/weighted_g, so a
            # chosen zeta lets the attacker pick the aggregation too.
            if challenge_x is not None and challenge_x != derived_x:
                return False
            x = derived_x
        if x.params != base_key.params:
            return False
        weighted_public = _sum_vectors(public, base_key.params, zeta_powers)
        weighted_g = _sum_vectors(proof.responses_g, base_key.params, zeta_powers)
        lhs_g = _add(_scale_ring(x, weighted_public), proof.commitment_g)
        rhs_g = key_g.commit(weighted_g, proof.response_zb)
        if lhs_g != rhs_g:
            return False

        x_one_minus_g = tuple(
            tuple(response.mul(x.sub(response)) for response in row)
            for row in proof.responses_g
        )
        e_message = _flatten(x_one_minus_g)
        lhs_e = _add(_scale_ring(x, proof.commitment_e), proof.commitment_f)
        rhs_e = key_e.commit(e_message, proof.response_zg)
        return lhs_e == rhs_e
    except (HMCError, RingProtocol1Error, EncodingError, TypeError, ValueError, OverflowError):
        return False


__all__ = [
    "RingProtocol1Error",
    "RingProtocol1Parameters",
    "RingProtocol1Proof",
    "build_protocol1_ring_transcript",
    "prove_protocol1_ring",
    "verify_protocol1_ring",
]
