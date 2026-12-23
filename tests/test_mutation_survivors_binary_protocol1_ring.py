"""The nineteen mutants the `binary_protocol1_ring` campaign left alive.

`tools/mutate_binary_protocol1_ring.py` measured 2026-12-23: 28 mutants, 9
killed, 19 survived. The shipped module refuses everything below; what was
missing is a test that would notice if it stopped.

The two that matter most removed ONE of the verifier's two challenge checks.
`test_protocol1_challenge_injection.py` supplies a chosen zeta AND a chosen x in
the same call, so either remaining check still refused its forgery. An attacker
does not need both: zeta is derived from public data before E, F and G exist, so
they can keep the honest zeta and choose only x. Each check is therefore
exercised alone here, on a transcript that verifies when enforcement is off.
"""
from __future__ import annotations

from dataclasses import replace
from decimal import Decimal

import pytest

import pqct.binary_protocol1_ring as P
from pqct.hmc import HMCKey, bounded_ring_element, centered_coefficients
from pqct.ring_commitment import RingElement, ToyParameters

RING = ToyParameters(n=8, q=12289, k=1)
STATEMENT = b"survivors"


def r(*values: int) -> RingElement:
    return bounded_ring_element(tuple(values) + (0,) * (8 - len(values)), RING)


ONE, X1, ZERO = r(1), r(0, 1), r(0)


def key(width: int, *, scale: RingElement = ONE, randomness: int = 1) -> HMCKey:
    return HMCKey(G_r=((scale,) * randomness,),
                  G_m=(tuple((ONE, X1)[i % 2] for i in range(width)),),
                  params=RING)


BASE, KEY_E, KEY_F, KEY_G = key(2), key(4), key(4), key(2)
KEYS = (BASE, KEY_E, KEY_F, KEY_G)
BITS = ((ZERO, ONE), (ONE, ZERO))
OPENINGS = ((r(2),), (r(3),))
PUBLIC = tuple(BASE.commit(b, o) for b, o in zip(BITS, OPENINGS))
MASKS = ((r(1), r(2)), (r(3), r(4)))
LOOSE = P.RingProtocol1Parameters(3, 5, 10 ** 9, 10 ** 9, 10 ** 9)


def build(*, statement=STATEMENT, keys=KEYS, public=PUBLIC, bits=BITS,
          openings=OPENINGS, params=LOOSE, **challenges):
    return P.build_protocol1_ring_transcript(
        statement, *keys, public, bits, openings, MASKS,
        (r(1),), (r(2),), ((r(3),), (r(4),)), params, **challenges)


def verify(proof, *, public=PUBLIC, params=LOOSE, **options) -> bool:
    return P.verify_protocol1_ring(STATEMENT, *KEYS, public, proof, params, **options)


PROOF = build()


def norm(elements) -> Decimal:
    return Decimal(sum(c * c for e in elements
                       for c in centered_coefficients(e))).sqrt()


def test_the_honest_proof_verifies() -> None:
    """Every refusal below is about its one change, not a broken fixture."""
    assert verify(PROOF)


# --- each Fiat-Shamir check on its own -------------------------------------

def test_a_chosen_x_alone_does_not_forge() -> None:
    """Honest zeta, chosen x, zero responses, commitments to non-bits."""
    bogus = ((r(7),), (r(9),))
    zeta = P._derive_zeta(STATEMENT, *KEYS, bogus, LOOSE)
    x = r(2, 1)
    weighted = bogus[0][0].add(zeta.mul(bogus[1][0]))
    # Com(0; 0) = 0, so both equations are solved by G = -x * weighted, E = F = 0.
    forged = P.RingProtocol1Proof(
        (ZERO,), (ZERO,), (ZERO.sub(x.mul(weighted)),),
        ((ZERO, ZERO), (ZERO, ZERO)), (ZERO,), (ZERO,))
    assert verify(forged, public=bogus, challenge_x=x, enforce_fiat_shamir=False)
    assert not verify(forged, public=bogus, challenge_x=x)
    assert not verify(forged, public=bogus, zeta=zeta, challenge_x=x)


def test_a_chosen_zeta_alone_is_refused() -> None:
    """x is honestly derived from the chosen zeta, so only zeta is wrong."""
    chosen = r(1, 1)
    assert chosen != P._derive_zeta(STATEMENT, *KEYS, PUBLIC, LOOSE)
    proof = build(zeta=chosen)
    assert verify(proof, zeta=chosen, enforce_fiat_shamir=False)
    assert not verify(proof, zeta=chosen)


# --- what the challenges bind ----------------------------------------------

def _x(efg=None, zeta=ONE) -> RingElement:
    efg = efg or (PROOF.commitment_e, PROOF.commitment_f, PROOF.commitment_g)
    return P._derive_x(STATEMENT, *KEYS, PUBLIC, efg, zeta, LOOSE)


@pytest.mark.parametrize("index", [0, 1, 2], ids=["E", "F", "G"])
def test_x_depends_on_each_prover_commitment(index: int) -> None:
    efg = [PROOF.commitment_e, PROOF.commitment_f, PROOF.commitment_g]
    efg[index] = (efg[index][0].add(ONE),)
    assert _x(tuple(efg)) != _x()


def test_x_depends_on_zeta() -> None:
    assert _x(zeta=r(1, 1)) != _x(zeta=r(1, 2))


@pytest.mark.parametrize("index", range(4), ids=["base", "E", "F", "G"])
def test_zeta_depends_on_each_key(index: int) -> None:
    keys = list(KEYS)
    keys[index] = key(keys[index].message_width, scale=r(2))
    assert (P._derive_zeta(STATEMENT, *keys, PUBLIC, LOOSE)
            != P._derive_zeta(STATEMENT, *KEYS, PUBLIC, LOOSE))


def test_transcript_parts_cannot_be_split_differently() -> None:
    assert P._transcript_frame(b"a", b"bc") != P._transcript_frame(b"ab", b"c")


def test_an_empty_statement_has_no_challenge() -> None:
    with pytest.raises(P.RingProtocol1Error, match="statement and challenge stage"):
        build(statement=b"")


# --- norm caps ---------------------------------------------------------------
# The caps are not hashed, so tightening one leaves both challenges unchanged
# and the proof can fail for no other reason.

NORMS = {
    "g_bound": max(norm((v,)) for row in PROOF.responses_g for v in row),
    "zg_bound": norm(PROOF.response_zg),
    "zb_bound": norm(PROOF.response_zb),
}


@pytest.mark.parametrize("name", sorted(NORMS))
def test_the_verifier_enforces_each_norm_cap(name: str) -> None:
    assert verify(PROOF, params=replace(LOOSE, **{name: NORMS[name]}))
    below = NORMS[name] * Decimal("0.999")
    assert not verify(PROOF, params=replace(LOOSE, **{name: below}))


def test_the_prover_refuses_an_oversized_z_b() -> None:
    tight = replace(LOOSE, zb_bound=NORMS["zb_bound"] * Decimal("0.999"))
    with pytest.raises(P.RingProtocol1Error, match="z_b response norm"):
        build(params=tight)


# --- vector count ------------------------------------------------------------

def test_two_vectors_are_refused_under_a_one_vector_policy() -> None:
    single = replace(LOOSE, max_vectors=1)
    assert not verify(PROOF, params=single)
    with pytest.raises(P.RingProtocol1Error, match="unsupported vector count"):
        build(params=single)


@pytest.mark.parametrize("count, legal", [(0, False), (1, True), (2, True), (3, False)])
def test_the_policy_stops_at_two_vectors(count: int, legal: bool) -> None:
    if legal:
        assert replace(LOOSE, max_vectors=count).max_vectors == count
    else:
        with pytest.raises(P.RingProtocol1Error, match="S <= 2"):
            replace(LOOSE, max_vectors=count)


# --- witness and shape checks --------------------------------------------------

@pytest.mark.parametrize("value", [r(2), r(-1), r(1, 1), r(0, 0, 1)],
                         ids=["two", "minus-one", "one-plus-X", "X-squared"])
def test_a_committed_non_bit_is_refused(value: RingElement) -> None:
    bits = ((value, ONE), BITS[1])
    public = (BASE.commit(bits[0], OPENINGS[0]), PUBLIC[1])
    with pytest.raises(P.RingProtocol1Error, match="bits must be constant"):
        build(bits=bits, public=public)


def test_a_commitment_to_another_witness_is_refused() -> None:
    with pytest.raises(P.RingProtocol1Error, match="bit commitment 1 does not match"):
        build(openings=(OPENINGS[0], (r(4),)))


@pytest.mark.parametrize("index", [1, 2, 3], ids=["E", "F", "G"])
def test_each_key_must_share_the_base_shape(index: int) -> None:
    keys = list(KEYS)
    keys[index] = key(keys[index].message_width, randomness=2)
    with pytest.raises(P.RingProtocol1Error, match="must share ring"):
        P._check_key_shapes(*keys)


@pytest.mark.parametrize("length, legal", [(0, False), (220, True), (221, False)])
def test_the_domain_length_limit(length: int, legal: bool) -> None:
    if legal:
        assert len(replace(LOOSE, challenge_domain=b"d" * length).challenge_domain) == length
    else:
        with pytest.raises(P.RingProtocol1Error, match="1..220 bytes"):
            replace(LOOSE, challenge_domain=b"d" * length)
