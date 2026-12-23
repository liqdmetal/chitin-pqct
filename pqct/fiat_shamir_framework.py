"""Framework for the Fiat-Shamir / QROM security argument.

WHAT THIS IS
------------
NOT a proof. A proof of Fiat-Shamir security for this construction in the
quantum random-oracle model is research-paper-scale work and is not
attempted here or anywhere else in this repository.

What this module IS: the argument's SKELETON made executable and checkable.
It states each obligation the proof must discharge, records which ones the
codebase can currently evidence, computes the concrete quantities the proof
would be parameterised by (soundness error, challenge-space size, rewinding
loss, QROM reprogramming loss), and refuses to report a security level while
any obligation is unmet.

The value is in making the gap precise and non-negotiable: right now the
soundness error and the QROM loss can be COMPUTED, while the extractor's
existence and the reprogramming argument CANNOT be discharged by code. A
framework that quietly conflated those two categories would be worse than
none, so `overall_status` is OPEN whenever a proof-obligation is open.

WHY THE INTERACTIVE WORK IS NOT ENOUGH
--------------------------------------
The repository has a real 3-transcript extractor
(`pqct/three_transcript_extraction.py`) that recovers a relaxed witness and
detects non-affine responses. That establishes SPECIAL SOUNDNESS in a
bounded, executable sense: GIVEN three accepting transcripts on distinct
challenges, a witness comes out. Fiat-Shamir needs strictly more:

  1. From a single non-interactive prover, PRODUCE those three transcripts.
     Classically this is rewinding (forking lemma). Quantumly, rewinding a
     superposition query is not generally possible -- measuring collapses
     the state -- so the classical argument does not transfer.
  2. Handle the adversary's Q queries to the random oracle, each of which
     may be a SUPERPOSITION over inputs.
  3. Reprogram the oracle at the challenge point without the adversary
     detecting it, paying the QROM reprogramming loss.

Each is a named obligation below.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum


class FrameworkError(ValueError):
    """Raised on inconsistent framework parameters."""


class Status(Enum):
    """Whether an obligation is discharged, and by what kind of evidence."""

    CODE_EVIDENCED = "code-evidenced"       # executable check in this repo
    COMPUTED = "computed"                   # a number this module derives
    OPEN = "open"                           # needs a human cryptographer
    NOT_ATTEMPTED = "not-attempted"         # out of scope here


@dataclass(frozen=True)
class Obligation:
    """One thing the Fiat-Shamir proof must establish."""

    name: str
    requirement: str
    status: Status
    evidence: str

    @property
    def discharged(self) -> bool:
        return self.status in (Status.CODE_EVIDENCED, Status.COMPUTED)


def challenge_space_size(weight: int, coefficient_bound: int, degree: int) -> int:
    """|C_{w,p}| for the PAPER's sparse challenge set: choose w of d positions,
    each coefficient one of 2p nonzero values (+-1..+-p).

    WHICH POPULATION THIS COUNTS, because one number was standing for two sets.
    MEASURED 2026-12-06 at a41a70f: this function returned 256.04 bits for the
    paper profile (64, 56, 8) and was published beside a sampler in
    ``pqct/challenge.py`` that can only emit 87.85 bits' worth of challenges.
    The two are not the same set and are not interchangeable. THIS one is the
    PAPER's: its magnitude axis allows every coefficient in +-1..+-p. The set
    the shipped sampler actually reaches is
    ``sampler_challenge_space_size``, 168.19 bits smaller on that profile.

    A caller measuring THIS TREE'S CODE must not take this figure as the
    denominator of what it drew. See ``challenge_space_gap_bits`` for the two
    axes the difference splits into, so neither hides behind the other.

    This is the soundness denominator: a cheating prover who guesses the
    challenge wins, so 1/|C| is the floor on soundness error per repetition.
    """
    if min(weight, coefficient_bound, degree) <= 0:
        raise FrameworkError("weight, bound and degree must be positive")
    if weight > degree:
        raise FrameworkError("weight cannot exceed the ring degree")
    return math.comb(degree, weight) * (2 * coefficient_bound) ** weight


#: The paper profile this repository's headline figures are quoted on.
PAPER_PROFILE_WEIGHT = 56
PAPER_PROFILE_BOUND = 8
PAPER_PROFILE_DEGREE = 64
#: The published soundness figure carries two decimals, so that is the rounding
#: the derived value must reproduce. MEASURED: log2 of the paper set is
#: 256.04341020732505, which rounds to 256.04 -- the figure every consumer
#: already quotes, byte for byte.
PUBLISHED_SOUNDNESS_DECIMALS = 2


def paper_challenge_space_bits(decimals: int = PUBLISHED_SOUNDNESS_DECIMALS,
                               weight: int = PAPER_PROFILE_WEIGHT,
                               coefficient_bound: int = PAPER_PROFILE_BOUND,
                               degree: int = PAPER_PROFILE_DEGREE) -> float:
    """The paper set's soundness bits, COMPUTED at call time, never stored.

    WHY THIS FUNCTION EXISTS. ``security_budget.challenge_soundness_component``
    published 256.04 at ``Certification.COMPUTED_EXACT`` with the basis
    "|C_{w,p}| = C(64,56)*16^56 computed exactly in
    pqct/fiat_shamir_framework.py", while the number it published was a FROZEN
    DEFAULT ARGUMENT (``bits: float = 256.04``). MEASURED 2026-12-06 at 9fedc07:
    replacing this module's ``challenge_space_size`` with a different formula at
    runtime left the published component at exactly 256.04 -- it did not move.
    So the certification named a computation that no code path performed, and
    the figure was correct only because a constant happened to be right.

    The same literal appeared a second time in
    ``multiround_qrom.compare_losses(soundness_bits=256.04)``. One source of
    truth, read at call time, is what makes both of them impossible to
    desynchronise from the computation they name.

    Rounding is deliberate and lives HERE rather than at each call site: the
    published figure is a two-decimal number, and a derived value that silently
    carried 15 decimals would move every consumer's output. Two decimals keeps
    every pre-existing figure byte-identical while making it derived.
    """
    if decimals < 0:
        raise FrameworkError("decimals must be nonnegative")
    size = challenge_space_size(weight, coefficient_bound, degree)
    return round(math.log2(size), decimals)


def sampler_challenge_space_size(weight: int, coefficient_bound: int,
                                 degree: int) -> int:
    """|C| actually REACHABLE by ``pqct.challenge.sample_sparse_challenge``.

    NOT interchangeable with ``challenge_space_size``. The shipped sampler
    emits exactly ``weight`` nonzero coefficients, ALL of magnitude
    ``coefficient_bound``, and always places one at index ``degree - 1``. So
    its reachable set is ``comb(degree-1, weight-1) * 2**weight``: signed choice
    only, magnitude fixed, top slot pinned.

    BRUTE-FORCED rather than asserted, on a profile small enough to enumerate:
    (d=4, w=2, p=2) over 500 seeds produced exactly 12 distinct
    (positions, coefficients) pairs, equal to comb(3,1)*2**2 = 12, every one
    carrying the top slot and every magnitude equal to p.

    Paper profile (64, 56, 8): 279,071,473,828,069,920,202,555,392, log2 87.85,
    against ``challenge_space_size``'s 1.19e77 / 256.04.
    """
    if min(weight, coefficient_bound, degree) <= 0:
        raise FrameworkError("weight, bound and degree must be positive")
    if weight > degree:
        raise FrameworkError("weight cannot exceed the ring degree")
    return math.comb(degree - 1, weight - 1) * 2 ** weight


def challenge_space_gap_bits(weight: int, coefficient_bound: int,
                             degree: int) -> float:
    """log2(published set / reachable set), and the two axes it splits into.

    Reported as a gap rather than a verdict, because which of the two sets a
    proof should be argued over is a specification question, not an arithmetic
    one. The split is exact:

        position axis   d/w        the sampler pins index d-1
        magnitude axis  p**w       the sampler fixes |c| = p, the paper allows
 |c| <= p

    Paper profile: d/w = 64/56 = 1.143x (0.19 bits) and 8**56 (168.00 bits),
    which sums to the measured 168.19.
    """
    published = challenge_space_size(weight, coefficient_bound, degree)
    reachable = sampler_challenge_space_size(weight, coefficient_bound, degree)
    return math.log2(published) - math.log2(reachable)


def soundness_error_bits(weight: int, coefficient_bound: int,
                         degree: int) -> float:
    """log2(1/|C|): bits of soundness from one challenge draw."""
    size = challenge_space_size(weight, coefficient_bound, degree)
    return math.log2(size)


def forking_loss_bits(queries: int, transcripts: int = 3) -> float:
    """Classical forking-lemma loss.

    CORRECTED: `transcripts` must be the number of TREE LEAVES, not the
    number of challenges per round. The implemented protocol has TWO
    Fiat-Shamir challenges (zeta then x), so extraction needs a 2x3 = 6-leaf
    tree, not 3 transcripts -- see pqct/multiround_qrom.py, which reads the
    structure off the derivation functions.

    Extracting `transcripts` accepting transcripts from a prover that
    succeeds with probability eps costs roughly eps^transcripts / Q^(t-1),
    i.e. a loss of about (transcripts-1)*log2(Q) bits plus the eps powers.
    """
    if queries <= 0:
        raise FrameworkError("query count must be positive")
    if transcripts < 2:
        raise FrameworkError("at least two transcripts are needed to extract")
    return (transcripts - 1) * math.log2(queries)


def qrom_reprogramming_loss_bits(queries: int, rounds: int = 1) -> float:
    """QROM adaptive-reprogramming loss: 2*rounds*log2(Q).

    CORRECTED: the loss COMPOUNDS PER REPROGRAMMED ROUND. The
    measure-and-reprogram technique (Don-Fehr-Majenz-Schaffner) loses
    O(Q^2) per round, so a mu-round protocol loses O(Q^{2mu}). Charging
    2*log2(Q) is only right for a single-challenge (three-move) protocol,
    and this one has mu = 2.

    Which precise theorem applies remains an open obligation; this is
    conservative bookkeeping with the correct round dependence.
    """
    if queries <= 0:
        raise FrameworkError("query count must be positive")
    if rounds < 1:
        raise FrameworkError("round count must be at least one")
    return 2.0 * rounds * math.log2(queries)


def _shvzk_evidence() -> str:
    """SHVZK obligation evidence, DERIVED from those figures not restated.

    The bound is quoted at the sampler tail the codebase actually ships
    (ZK_TAIL_SIGMAS) and the old 6-sigma toy tail is named as old --
    measured 2026-12-22: this string still called 6 sigma the codebase
    default and reported 2^-15 after the shipped default became 13.
    """
    from .protocol1_sampling import ZK_TAIL_SIGMAS
    from .shvzk_bound import paper_profile_bound

    sigma = int(ZK_TAIL_SIGMAS)
    shipped = paper_profile_bound(float(sigma)).total_log2
    old = paper_profile_bound(6.0).total_log2
    return (
        "SCOPE: Protocol 1 responses (g, z_g, z_b) only; Protocol 5 and "
        "the composed transaction have no simulator or distance bound. "
        "pqct/shvzk_bound.py: full-transcript distance is BOUNDED, not "
        "sampled. Delta(Honest|acc, Sim|acc) <= sum over 15872 response "
        "coords of (Lemma-6 2^-100 + truncation); commitments add 0 by "
        "data-processing (they are a deterministic function of responses, "
        "which the simulator back-solves and the verifier accepts). "
        f"FINDING: at the SHIPPED {sigma}-sigma sampler tail "
        f"(ZK_TAIL_SIGMAS) the bound is 2^{shipped:.0f}, at the Lemma-6 "
        f"floor. The OLD 6-sigma toy tail gave 2^{old:.0f} -- "
        "truncation-dominated and not usable ZK. ~12.35 sigma was the "
        "requirement that shvzk_bound and truncation_distance derived "
        "independently. Lemma 6's 2^-100 is Gao's stated constant "
        "(acceptance RATE verified in simulator_rejection; the distance "
        "constant is cited, not re-derived)."
    )


OBLIGATIONS = (
    Obligation(
        name="special-soundness-3-transcripts",
        requirement=(
            "Given three accepting transcripts on distinct challenges with a "
            "common first message, output a (relaxed) witness."
        ),
        status=Status.CODE_EVIDENCED,
        evidence=(
            "pqct/three_transcript_extraction.py: extracts relaxed bit y*b "
            "and mask -y*t, enforces cross-consistency "
            "(x1-x2)(g0-g1)==(x0-x1)(g1-g2) and the binary check B*(y-B)==0; "
            "17 tests including a non-affine attack caught only by the "
            "three-point identity. Refuses repeated challenges (y=0 would "
            "make every check vacuous)."
        ),
    ),
    Obligation(
        name="challenge-space-size",
        requirement=(
            "The challenge set must be large enough that guessing is "
            "negligible; 1/|C| bounds the per-repetition soundness error."
        ),
        status=Status.COMPUTED,
        evidence="challenge_space_size(); paper's C_{w,p} with w=56, p=8, d=64.",
    ),
    Obligation(
        name="commitment-binding-under-relaxation",
        requirement=(
            "The extracted opening is RELAXED (scaled by y = x_i - x_j). The "
            "binding argument must hold for relaxed openings, i.e. the "
            "M-SIS bound must cover y*witness, not just witness."
        ),
        status=Status.CODE_EVIDENCED,
        evidence=(
            "pqct/relaxation_binding.py: the paper's gamma_bin = 4p^2*sqrt(...) "
            "has leading factor 4p^2 = (2p)^2, which is EXACTLY two relaxation "
            "factors (|y|_inf <= 2p per cleared challenge difference, verified "
            "on sampled pairs). The paper defined its binding parameter FOR "
            "relaxed openings; msis_hardness scores M-SIS at beta = "
            "2*gamma_bin, so 92-117 bits is already the relaxation-aware "
            "figure and no further penalty is owed. Mechanically: a real "
            "inconsistent triple (spliced witness) yields a NONZERO cleared "
            "collision vector within the 4p^2 accounting -- i.e. Step 2 of "
            "special-soundness delivers a usable M-SIS solution. Toy ring for "
            "the mechanical check; structural and accounting parts are "
            "parameter-free."
        ),
    ),
    Obligation(
        name="classical-rewinding-to-3-transcripts",
        requirement=(
            "From ONE non-interactive prover, obtain three accepting "
            "transcripts sharing a first message (forking lemma)."
        ),
        status=Status.CODE_EVIDENCED,
        evidence=(
            "Attema-Fehr-Kloss 2022 IS the multi-round forking lemma: "
            "kappa_FS <= (Q+1)*kappa, computed in pqct/forking_bound "
            "(64 bits at Q=2^64). It takes special-soundness as INPUT, and "
            "that is machine-checked in pqct/special_soundness: five "
            "adversaries (honest, non-affine, non-bit b=2, spliced witness, "
            "repeated challenge), zero counterexamples -- every accepting "
            "triple yields a relaxed witness or is refused. The non-bit case "
            "is decisive: it FOOLS the extractor's cross-consistency but the "
            "verifier's equation (B) rejects it, which is Step 3 of the "
            "argument working as designed. Still toy-parameter, enumerated "
            "adversaries, honest-key model."
        ),
    ),
    Obligation(
        name="quantum-rewinding-obstruction",
        requirement=(
            "Address why classical rewinding fails quantumly: measuring a "
            "superposition query collapses the adversary's state, so the "
            "forking lemma does not transfer."
        ),
        status=Status.CODE_EVIDENCED,
        evidence=(
            "pqct/quantum_rewinding.py: rewinding is not fixed, it is ROUTED "
            "AROUND. DFM'20 Cor.13 (measure-and-reprogram) turns the "
            "FS-adversary into a classical prover S against the interactive "
            "verifier at cost n!/(2q+n+1)^(2n) -- TIGHT per their Sec.6 -- and "
            "classical extraction then applies to S. All six hypotheses of "
            "Cor.13 are checked against THIS codebase: public-coin (H1), "
            "zeta bound into x's hash = mFS ordering (H2, read from source), "
            "oracle range = C (H3), n!/|C| ~ 2^-255 (H4), bounded Q (H5), "
            "interactive knowledge-soundness via special_soundness (H6). No "
            "collapsing/Thm-28 argument is owed: that is for a quantum prover "
            "attacking the INTERACTIVE protocol, and Chitin is non-interactive."
        ),
    ),
    Obligation(
        name="qrom-reprogramming-loss",
        requirement=(
            "Quantify the security loss from reprogramming the oracle at the "
            "challenge point against an adversary making Q quantum queries."
        ),
        status=Status.COMPUTED,
        evidence=(
            "qrom_reprogramming_loss_bits() = 2*log2(Q) as conservative "
            "bookkeeping. WHICH theorem applies is part of the "
            "quantum-rewinding obligation above, so this number is a budget "
            "line, not a derived bound."
        ),
    ),
    Obligation(
        name="transcript-simulation-shvzk",
        requirement=(
            "A simulator must produce transcripts indistinguishable from "
            "honest ones without the witness, including the abort behaviour."
        ),
        status=Status.CODE_EVIDENCED,
        evidence=_shvzk_evidence(),
    ),
    Obligation(
        name="statement-binding",
        requirement=(
            "The hashed statement must bind everything the proof is about, "
            "so a proof cannot be transplanted to another context."
        ),
        status=Status.CODE_EVIDENCED,
        evidence=(
            "pqct/tx_envelope.py folds chain_id, prev_state_root, nonce, "
            "expiry and the relation shape into the Fiat-Shamir statement; "
            "4 subtests confirm mutating ANY field invalidates the proof. "
            "Challenge derivation is domain-separated and FS enforcement is "
            "the verifier default (pqct/binary_protocol1_ring.py, "
            "pqct/protocol5.py) after a real challenge-injection forgery."
        ),
    ),
    Obligation(
        name="protocol5-composition-soundness",
        requirement=(
            "From accepting Protocol 5 transcripts, extract a relaxed "
            "opening of C = sum(lambda_i * B_i) satisfying the linear "
            "relation over the integers, and show the composition over "
            "shared commitments inherits it, including consistency with the "
            "Protocol 1 relaxation factor."
        ),
        status=Status.OPEN,
        evidence=(
            "OPEN -- no extractor, special-soundness argument or Fiat-Shamir "
            "argument exists for Protocol 5 or the composition. What exists: "
            "the verifier pqct/protocol5.py verify_linear_equation (f_0 range "
            "gate, commitment equation); end-to-end accept and tamper-reject "
            "tests at q=12289 (tests/test_protocol5.py); the integer f_0 "
            "reconstruction in pqct/linear_equation_transcript.py, with "
            "honest-versus-overflow tests at q=17 on a unit challenge and zero "
            "mask; and the composed witness-free verifier "
            "pqct/transaction_proof.py verify_public_transaction. The "
            "end-to-end q=17 cheat test does NOT discriminate: at q=17 the "
            "prover exhausts its attempts on the honest transaction too. A "
            "same-modulus fixture at q=12289, k=14 (2026-12-23) shows an "
            "honest accept and a mod-q cheat refusal (weighted_sum = q; its "
            "deterministic transcript fails f0_in_range), but that is "
            "evidence for the toy f0 gate, not an extractor or soundness "
            "argument. "
            "docs/PROTOCOL5.md (Theorem 2's reduction is unimplemented) and "
            "docs/TRANSACTION_PROOF.md (no soundness/SHVZK/Fiat-Shamir proof "
            "of the composition) state the gap. SHVZK for Protocol 5 and for "
            "the composed transaction is likewise unestablished: the "
            "transcript-simulation-shvzk entry bounds Protocol 1 responses "
            "only. Conservation rests on this obligation, and it depends on "
            "the Protocol 1 obligations above."
        ),
    ),
)


@dataclass(frozen=True)
class FiatShamirFramework:
    """Concrete parameterisation plus the obligation ledger."""

    weight: int
    coefficient_bound: int
    degree: int
    quantum_queries: int
    transcripts_needed: int = 6   # 2 zeta branches x 3 x leaves
    challenge_rounds: int = 2     # zeta then x -- see multiround_qrom

    @property
    def challenge_space(self) -> int:
        return challenge_space_size(
            self.weight, self.coefficient_bound, self.degree
        )

    @property
    def soundness_bits(self) -> float:
        return soundness_error_bits(
            self.weight, self.coefficient_bound, self.degree
        )

    @property
    def forking_loss(self) -> float:
        """COMPUTED via Attema-Fehr-Kloss 2022, not the per-leaf placeholder.

        The old `forking_loss_bits(Q, leaves)` charged (leaves-1)*log2 Q =
        320 bits. AFK'22 bounds the whole multi-round FS transform by a
        single factor (Q+1): log2(Q+1) ~ 64 bits. See pqct/forking_bound.
        """
        from .forking_bound import forking_report
        return forking_report(self.quantum_queries).classical_loss_bits

    @property
    def qrom_loss(self) -> float:
        """QROM penalty BEYOND the classical loss (conservative
        measure-and-reprogram), so forking_loss + qrom_loss = total."""
        from .forking_bound import forking_report
        report = forking_report(self.quantum_queries)
        return report.qrom_loss_bits - report.classical_loss_bits

    @property
    def residual_bits_optimistic(self) -> float:
        """soundness - losses. OPTIMISTIC and NOT a security claim.

        Named 'optimistic' because it presumes every open obligation would
        be discharged with no additional loss, which is exactly what has NOT
        been established.
        """
        return self.soundness_bits - self.forking_loss - self.qrom_loss

    @property
    def open_obligations(self) -> tuple:
        return tuple(o for o in OBLIGATIONS if not o.discharged)

    @property
    def discharged_obligations(self) -> tuple:
        return tuple(o for o in OBLIGATIONS if o.discharged)

    @property
    def overall_status(self) -> str:
        if self.open_obligations:
            return (
                f"OPEN -- {len(self.open_obligations)} of {len(OBLIGATIONS)} "
                "obligations undischarged; no Fiat-Shamir security claim is "
                "made and residual_bits_optimistic is NOT a security level"
            )
        residual = self.residual_bits_optimistic
        sign = "NEGATIVE" if residual < 0 else "positive"
        return (
            f"all {len(OBLIGATIONS)} framework obligations code-evidenced or "
            f"computed; residual is {sign} ({residual:.1f} bits) under the "
            f"tight 2-round QROM bound -- no Fiat-Shamir security claim is "
            f"made; still requires external cryptanalytic review and toy-"
            f"parameter checks do not transfer to the paper profile"
        )

    def summary(self) -> dict:
        return {
            "challenge_space_size": self.challenge_space,
            "soundness_bits_per_repetition": round(self.soundness_bits, 2),
            "quantum_queries_assumed": self.quantum_queries,
            "forking_loss_bits": round(self.forking_loss, 2),
            "qrom_reprogramming_loss_bits": round(self.qrom_loss, 2),
            "residual_bits_optimistic": round(self.residual_bits_optimistic, 2),
            "obligations_total": len(OBLIGATIONS),
            "obligations_discharged": len(self.discharged_obligations),
            "obligations_open": [o.name for o in self.open_obligations],
            "overall_status": self.overall_status,
            "warning": (
                "This is a FRAMEWORK, not a proof. residual_bits_optimistic "
                "presumes every open obligation is discharged at no extra "
                "loss -- precisely what has not been shown."
            ),
        }


def paper_framework(quantum_queries: int = 2 ** 64) -> FiatShamirFramework:
    """The framework at Gao's Section-8 challenge parameters (w=56, p=8, d=64)."""
    return FiatShamirFramework(
        weight=56, coefficient_bound=8, degree=64,
        quantum_queries=quantum_queries,
    )


__all__ = [
    "FiatShamirFramework",
    "FrameworkError",
    "OBLIGATIONS",
    "Obligation",
    "Status",
    "challenge_space_size",
    "paper_challenge_space_bits",
    "forking_loss_bits",
    "paper_framework",
    "qrom_reprogramming_loss_bits",
    "soundness_error_bits",
]
