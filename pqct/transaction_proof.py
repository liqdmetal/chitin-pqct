"""Transaction proof: Protocol 1 (binary) + Protocol 5 (conservation) composed.

One shared set of HMC bit commitments B_i serves BOTH halves:
per-amount Protocol 1 sampled proofs (the bits are binary) and one
Protocol 5 linear-equation proof (sum_i lambda_i * a_i = 0 over Z,
mod-q cheats rejected by the f_0 range gate). The verifier re-checks
that Protocol 5 used the SAME commitments as the binary proofs.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Sequence

from .balance_composition import SignedAmount
from .binary_protocol1_ring import RingProtocol1Parameters, RingProtocol1Proof, verify_protocol1_ring
from .hmc import HMCKey
from .protocol1_sampled import SampledProtocol1Result, prove_protocol1_ring_sampled
from .protocol1_sampling import Protocol1DistributionParameters
from .protocol5 import Protocol5Error, Protocol5Parameters, Protocol5Result, Protocol5Proof
from .protocol5 import (lambdas_can_wrap, masking_tails, modulus_is_prime,
                        prove_linear_equation, verify_linear_equation)
from .ring_commitment import RingElement


class TransactionProofError(ValueError):
    """Malformed transaction proof input or failed composition check."""


@dataclass(frozen=True)
class TransactionProof:
    """PRIVATE experiment result. Contains amounts and masks; never serialize it.

    Use :meth:`public_proof` to export the witness-free transaction artifact.
    """

    bit_width: int
    amounts: tuple[SignedAmount, ...]
    bit_commitments: tuple[tuple[RingElement, ...], ...]
    binary_proofs: tuple[SampledProtocol1Result, ...]
    conservation: Protocol5Result
    shared_commitments_ok: bool
    binary_ok: bool
    conservation_ok: bool

    @property
    def accepted(self) -> bool:
        return self.shared_commitments_ok and self.binary_ok and self.conservation_ok

    def public_proof(self) -> "PublicTransactionProof":
        return PublicTransactionProof(
            self.bit_width, self.bit_commitments,
            tuple(result.proof for result in self.binary_proofs),
            self.conservation.proof, tuple(amount.sign for amount in self.amounts),
        )


@dataclass(frozen=True)
class PublicTransactionProof:
    """Only public commitments/responses; no masks, witnesses or prover flags."""

    bit_width: int
    bit_commitments: tuple[tuple[RingElement, ...], ...]
    binary_proofs: tuple[RingProtocol1Proof, ...]
    conservation: Protocol5Proof
    signs: tuple[int, ...]


@dataclass(frozen=True)
class TransactionVerification:
    """Witness-free verification result for a composed transaction.

    Every field is recomputed from PUBLIC data only (commitments, proofs,
    statement, key, signs). It never consults the secret amounts or
    openings, so a malicious prover cannot influence these flags.
    """

    binary_ok: bool
    binary_count: int
    binary_failures: tuple[int, ...]
    conservation_ok: bool
    conservation_gates: tuple[bool, bool, bool, bool]
    signs_consistent: bool
    dimensions_ok: bool

    @property
    def accepted(self) -> bool:
        return (
            self.dimensions_ok
            and self.signs_consistent
            and self.binary_ok
            and self.conservation_ok
        )


def _constant_poly(value: int, params) -> RingElement:
    return RingElement.from_coeffs((value,) + (0,) * (params.n - 1), params)


_REFUSED_AS_MALFORMED = (False, 0, (), False, (False,) * 4, False, False)


def _is_sequence(value) -> bool:
    return isinstance(value, (tuple, list))


def _is_ring_vector(value) -> bool:
    return _is_sequence(value) and all(isinstance(e, RingElement) for e in value)


def _public_proof_is_well_typed(statement, proof) -> bool:
    """Types only. A proof part of the wrong type is a refusal, not a crash."""
    if not isinstance(statement, (bytes, bytearray)):
        return False
    if not isinstance(proof, PublicTransactionProof):
        return False
    if isinstance(proof.bit_width, bool) or not isinstance(proof.bit_width, int):
        return False
    if not (_is_sequence(proof.bit_commitments) and _is_sequence(proof.binary_proofs)
            and _is_sequence(proof.signs)):
        return False
    if not all(_is_ring_vector(row) for row in proof.bit_commitments):
        return False
    for binary in proof.binary_proofs:
        if not isinstance(binary, RingProtocol1Proof):
            return False
        if not all(_is_ring_vector(vector) for vector in (
                binary.commitment_e, binary.commitment_f, binary.commitment_g,
                binary.response_zg, binary.response_zb)):
            return False
        if not (_is_sequence(binary.responses_g)
                and all(_is_ring_vector(vector) for vector in binary.responses_g)):
            return False
    conservation = proof.conservation
    return isinstance(conservation, Protocol5Proof) and all(
        _is_ring_vector(vector) for vector in (
            conservation.commitment_d, conservation.response_tail,
            conservation.response_z))


def verify_transaction(
    *,
    statement: bytes,
    key: HMCKey,
    bit_commitments: Sequence[Sequence[RingElement]],
    binary_proofs: Sequence[SampledProtocol1Result],
    conservation: Protocol5Result,
    signs: Sequence[int],
    bit_width: int,
    p1_params: RingProtocol1Parameters,
    p5: Protocol5Parameters,
) -> TransactionVerification:
    """Compatibility adapter for PRIVATE research results, not a wire API.

    New callers must export PublicTransactionProof and use
    verify_public_transaction. This adapter retains consistency checks for
    experiment metadata so existing adversarial research remains meaningful.
    """
    if (not isinstance(conservation, Protocol5Result)
            or not _is_sequence(binary_proofs)
            or any(not isinstance(result, SampledProtocol1Result) for result in binary_proofs)
            or not _is_sequence(bit_commitments)
            or any(not _is_sequence(row) for row in bit_commitments)
            or not _is_sequence(signs)
            or not _is_sequence(conservation.lambdas)):
        return TransactionVerification(*_REFUSED_AS_MALFORMED)
    public = tuple(tuple(row) for row in bit_commitments)
    sign_tuple = tuple(signs)
    if (conservation.bit_commitments != public
            or sign_tuple != tuple(conservation.lambdas)):
        return TransactionVerification(False, len(binary_proofs), (), False,
                                       (False,) * 4, False, False)
    return verify_public_transaction(
        statement=statement, key=key,
        proof=PublicTransactionProof(bit_width, public,
            tuple(result.proof for result in binary_proofs),
            conservation.proof, sign_tuple),
        p1_params=p1_params, p5=p5,
    )


def verify_public_transaction(
    *, statement: bytes, key: HMCKey, proof: PublicTransactionProof,
    p1_params: RingProtocol1Parameters, p5: Protocol5Parameters,
) -> TransactionVerification:
    """Independently verify a composed transaction from PUBLIC data only.

    This is the witness-free counterpart to prove_transaction. It must be
    what an outside verifier runs -- prove_transaction's own self-checks are
    not evidence of soundness, since a dishonest prover controls them.

    Checks performed:
      1. dimensions: one commitment + one Protocol 1 proof per signed amount,
         each commitment having the right row count, and signs matching the
         conservation proof's lambdas.
      2. binary: each Protocol 1 proof re-verified against ITS OWN commitment
         with the per-amount domain-separated statement.
      3. conservation: Protocol 5 re-verified (f_0 range gate, f/z norms,
         commitment equation) against the SAME commitments.
      4. the conservation proof must commit to exactly these commitments, so
         the two halves cannot prove facts about different values.
    """
    if (not isinstance(key, HMCKey)
            or not isinstance(p1_params, RingProtocol1Parameters)
            or not isinstance(p5, Protocol5Parameters)):
        raise TransactionProofError("key, p1_params and p5 have the wrong type")
    if not _public_proof_is_well_typed(statement, proof):
        return TransactionVerification(*_REFUSED_AS_MALFORMED)
    # Read a bytearray once: the two halves see the same, unchangeable bytes.
    statement = bytes(statement)
    public = proof.bit_commitments
    proofs = proof.binary_proofs
    sign_tuple = proof.signs
    bit_width = proof.bit_width

    dimensions_ok = (
        bool(public)
        and len(public) == len(proofs)
        and len(public) == len(sign_tuple)
        and all(len(row) == key.ring_rows for row in public)
        and bit_width == key.message_width
        and bit_width == p5.k
    )
    signs_consistent = all(type(value) is int and value in (-1, 1) for value in sign_tuple)

    binary_failures: list[int] = []
    if dimensions_ok:
        for index, binary_proof in enumerate(proofs):
            if not verify_protocol1_ring(
                statement + b"|amount|" + index.to_bytes(4, "big"),
                key, key, key, key,
                (public[index],),
                binary_proof,
                p1_params,
            ):
                binary_failures.append(index)
    else:
        binary_failures = list(range(len(proofs)))
    binary_ok = dimensions_ok and not binary_failures

    gates: tuple[bool, bool, bool, bool] = (False, False, False, False)
    conservation_ok = False
    if dimensions_ok and signs_consistent:
        try:
            p5_verification = verify_linear_equation(
                statement=statement + b"|conservation", key_c=key,
                bit_commitments=public, lambdas=sign_tuple,
                proof=proof.conservation, p5=p5,
            )
            gates = (
                p5_verification.f0_in_range,
                p5_verification.f_norms_ok,
                p5_verification.z_norm_ok,
                p5_verification.commitment_equation_ok,
            )
            conservation_ok = p5_verification.accepted
        except (Protocol5Error, TypeError, ValueError):
            conservation_ok = False

    return TransactionVerification(
        binary_ok=binary_ok,
        binary_count=len(proofs),
        binary_failures=tuple(binary_failures),
        conservation_ok=conservation_ok,
        conservation_gates=gates,
        signs_consistent=signs_consistent,
        dimensions_ok=dimensions_ok,
    )


def prove_transaction(
    *,
    seed: bytes,
    statement: bytes,
    key: HMCKey,
    amounts: Sequence[SignedAmount],
    bit_width: int,
    distribution: Protocol1DistributionParameters,
    p1_params: RingProtocol1Parameters,
    p5: Protocol5Parameters,
    phi2: Decimal,
    phi3: Decimal,
    p1_max_attempts: int = 512,
    p5_max_attempts: int = 512,
    openings_override: Sequence[Sequence[RingElement]] | None = None,
) -> TransactionProof:
    """Prove one transaction: bits binary (P1 per amount) + conserved (P5).

    Both halves run over ONE shared set of commitments/openings sampled
    up-front here; Protocol 5 receives them via openings_override so it
    cannot commit to different bits than the Protocol 1 proofs cover.
    The composed verifier checks that identity explicitly.
    """
    if not seed or not statement:
        raise TransactionProofError("seed and statement cannot be empty")
    if (not isinstance(key, HMCKey)
            or not isinstance(p1_params, RingProtocol1Parameters)
            or not isinstance(p5, Protocol5Parameters)
            or not isinstance(distribution, Protocol1DistributionParameters)):
        raise TransactionProofError("key, parameter sets and distribution have the wrong type")
    if type(bit_width) is not int:
        raise TransactionProofError("bit width must be an integer")
    if isinstance(seed, bytearray):
        seed = bytes(seed)
    if isinstance(statement, bytearray):
        statement = bytes(statement)
    # The f and z bounds in p5 were derived from p5's own slack, and the
    # Gaussian tables grow with the slack, so any other value is refused here.
    for slack, pinned in ((phi2, p5.phi2), (phi3, p5.phi3)):
        if ((type(slack) is not int and not isinstance(slack, Decimal))
                or (isinstance(slack, Decimal) and not slack.is_finite())
                or slack != pinned):
            raise TransactionProofError(
                "phi2 and phi3 must equal the slack of the protocol 5 parameter set")
    try:
        iter(amounts)
    except TypeError:
        raise TransactionProofError("amounts must be a sequence of signed amounts") from None
    signed = tuple(amounts)
    if not signed:
        raise TransactionProofError("amount set cannot be empty")
    if bit_width != key.message_width or bit_width != p5.k:
        raise TransactionProofError("bit width must equal HMC message width and k")
    if bit_width < 2:
        raise TransactionProofError(
            "bit width must be at least 2 for the protocol 5 cycle mask")
    params = key.params

    # Fail fast: a non-conserved transaction can never yield an accepted
    # Protocol 5 proof (that IS the soundness property), so refuse before
    # burning the full retry budget on an impossible goal.
    from .balance_composition import BalanceCompositionError, build_balance_columns
    try:
        columns = build_balance_columns(signed, bit_width)
    except BalanceCompositionError as error:
        raise TransactionProofError(str(error)) from error
    except (TypeError, ValueError, ArithmeticError) as error:
        raise TransactionProofError(f"malformed signed amount: {error}") from error
    if not columns.conserved:
        raise TransactionProofError(
            "transaction is not conserved over the integers "
            f"(sum_j 2^j c_j = {columns.weighted_sum} != 0); "
            "no Protocol 5 proof can exist for it"
        )
    if lambdas_can_wrap(sum(abs(amount.sign) for amount in signed), params.q):
        raise TransactionProofError("lambda vector can wrap modulo q")
    if not modulus_is_prime(params.q):
        raise TransactionProofError("ring modulus q must be prime")
    try:
        # Before any binary proof is made: a width the sampler refuses would
        # otherwise surface only after all of them.
        masking_tails(p5, tuple(amount.sign for amount in signed), phi2, phi3)
    except Protocol5Error as error:
        raise TransactionProofError(
            f"Protocol 5 conservation proof failed: {error}") from error

    from .protocol1_sampling import XofByteSource, sample_box_ring_vector
    from .relations import decompose_unsigned

    try:
        openings = tuple(
            sample_box_ring_vector(
                XofByteSource(seed + b"|rb|" + index.to_bytes(4, "big")),
                params, p5.m, p5.B,
            )
            for index in range(len(signed))
        ) if openings_override is None else tuple(tuple(row) for row in openings_override)
        if len(openings) != len(signed):
            raise TransactionProofError("opening count differs from amounts")
        bits_rows = tuple(
            tuple(
                _constant_poly(bit, params)
                for bit in decompose_unsigned(amount.value, bit_width)
            )
            for amount in signed
        )
        commitments = tuple(
            key.commit(bits, opening)
            for bits, opening in zip(bits_rows, openings)
        )
    except (TypeError, ValueError) as error:
        raise TransactionProofError(f"amount decomposition failed: {error}") from error
    except (AttributeError, ArithmeticError) as error:
        raise TransactionProofError(f"amount decomposition failed: {error}") from error

    binary_proofs = []
    for index in range(len(signed)):
        try:
            result = prove_protocol1_ring_sampled(
                seed + b"|p1|" + index.to_bytes(4, "big"),
                statement + b"|amount|" + index.to_bytes(4, "big"),
                key, key, key, key,
                (commitments[index],), (bits_rows[index],), (openings[index],),
                p5.p, p5.w, distribution, p1_params,
                max_attempts=p1_max_attempts,
            )
        except (TypeError, ValueError) as error:
            raise TransactionProofError(
                f"Protocol 1 proof for amount {index} failed: {error}"
            ) from error
        except (AttributeError, ArithmeticError) as error:
            raise TransactionProofError(
                f"Protocol 1 proof for amount {index} failed: {error}"
            ) from error
        binary_proofs.append(result)

    try:
        conservation = prove_linear_equation(
            seed=seed + b"|p5",
            statement=statement + b"|conservation",
            key=key,
            amounts=signed,
            bit_width=bit_width,
            p5=p5,
            phi2=phi2,
            phi3=phi3,
            max_attempts=p5_max_attempts,
            openings_override=openings,
        )
    except (TypeError, ValueError) as error:
        raise TransactionProofError(
            f"Protocol 5 conservation proof failed: {error}"
        ) from error
    except (AttributeError, ArithmeticError) as error:
        raise TransactionProofError(
            f"Protocol 5 conservation proof failed: {error}"
        ) from error

    shared_ok = conservation.bit_commitments == commitments
    binary_ok = all(
        verify_protocol1_ring(
            statement + b"|amount|" + index.to_bytes(4, "big"),
            key, key, key, key,
            (commitments[index],),
            proof.proof,
            p1_params,
        )
        for index, proof in enumerate(binary_proofs)
    )
    p5_verification = verify_linear_equation(
        statement=statement + b"|conservation", key_c=key,
        bit_commitments=conservation.bit_commitments,
        lambdas=conservation.lambdas,
        proof=conservation.proof, p5=p5,
    )
    conservation_ok = p5_verification.accepted and conservation.conserved

    return TransactionProof(
        bit_width=bit_width,
        amounts=signed,
        bit_commitments=commitments,
        binary_proofs=tuple(binary_proofs),
        conservation=conservation,
        shared_commitments_ok=shared_ok,
        binary_ok=binary_ok,
        conservation_ok=conservation_ok,
    )


__all__ = [
    "PublicTransactionProof",
    "TransactionProof",
    "TransactionProofError",
    "TransactionVerification",
    "prove_transaction",
    "verify_transaction",
    "verify_public_transaction",
]

