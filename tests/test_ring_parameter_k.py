"""`k` names three quantities; the wire publishes one and can contradict it.

THE GAP
-------
`ToyParameters.k` is serialized into the params header and bounded only by
`1..MAX_RING_ROWS`. Three different objects then read that one field:

  Matrix        enforces it as the SQUARE ORDER   (k-by-k)  -> refuses 1x1
  Vector        enforces it as the LENGTH         (= k)     -> refuses length 1
  HMCKey        does not check it against anything          -> accepts 1x1

and `generate_hmc_key` defaults `ring_rows` to `params.n`, so the PRODUCTION
generator with default parameters builds a key whose header states `k=2`
beside `ring_rows=8`.

This is a specification gap, not a live soundness bug: every production caller
derives the shape from the matrices (`ring_rows`, `message_width`) and never
reads `params.k` to learn a shape. What it breaks is the standard this repo
holds itself to -- two independent implementations reading this header cannot
agree on what `k` denotes.

WHY THE PIN MEASURES CONSEQUENCES
---------------------------------
A test asserting `HMCKey` lacks a check would fail on a pre-fix tree by
AttributeError and bound nothing. Every assertion here drives the existing
public constructors and asserts what they DO (accepted / refused / published
bytes), so it runs unchanged on either tree and reports the fact rather than a
missing symbol.

CONTROLS ARE THE POINT
----------------------
A test saying "the header disagrees with itself" passes trivially if the
harness never looked. So each gap assertion is paired with a control that
proves the same instrument DETECTS disagreement: Matrix and Vector do refuse
the shapes that disagree with `k`, and an agreeing key produces a header whose
two statements match.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pqct.encoding import MAX_RING_ROWS, ring_parameters  # noqa: E402
from pqct.hmc import HMCKey  # noqa: E402
from pqct.matrix_generation import generate_hmc_key  # noqa: E402
from pqct.range_policy import MAX_BIT_WIDTH  # noqa: E402
from pqct.ring_commitment import (  # noqa: E402
    EncodingError,
    Matrix,
    RingElement,
    ToyParameters,
    Vector,
)
from pqct.wire_codec import _Reader  # noqa: E402

PARAMS = ToyParameters()            # n=8, q=12289, k=2
K = PARAMS.k


def _ring(value: int = 0) -> RingElement:
    coeffs = [0] * PARAMS.n
    coeffs[0] = value
    return RingElement.from_coeffs(coeffs, PARAMS)


ONE = _ring()


def _decode_hmc_header(encoded: bytes) -> dict:
    """Read the HMC header by position -- the only way in, since HMCKey has no decoder."""
    reader = _Reader(encoded)
    tag = reader.take(len(b"PQCT-HMC-V2"))
    return {
        'tag': tag,
        'n': reader.uint(4),
        'q': reader.bigint(),
        'k': reader.uint(4),
        'ring_rows': reader.uint(4),
        'randomness_width': reader.uint(4),
        'message_width': reader.uint(4),
    }


# ------------------------------------------------ controls: the instrument works

def test_control_matrix_refuses_a_shape_that_disagrees_with_k():
    """CONTROL: Matrix enforces params.k as its order, so the detector fires."""
    with pytest.raises(EncodingError):
        Matrix(rows=((ONE,),), params=PARAMS)          # 1x1 against k=2


def test_control_vector_refuses_a_length_that_disagrees_with_k():
    """CONTROL: Vector enforces params.k as its length."""
    with pytest.raises(EncodingError):
        Vector(elements=(ONE,), params=PARAMS)         # length 1 against k=2


def test_control_a_square_matrix_of_order_k_is_accepted():
    """CONTROL the other way: k-by-k is legal, so the refusal above is about shape."""
    square = tuple(tuple(ONE for _ in range(K)) for _ in range(K))
    assert Matrix(rows=square, params=PARAMS).params.k == K


def test_control_an_agreeing_key_publishes_two_matching_statements():
    """CONTROL: when rows DO equal k, the header's two statements agree.

    Without this, 'the header disagrees' could be an artefact of how the header
    is written rather than of the key it describes.
    """
    agreeing = tuple(tuple(ONE for _ in range(K)) for _ in range(K))
    key = HMCKey(G_r=agreeing, G_m=agreeing, params=PARAMS)
    header = _decode_hmc_header(key.encode())
    assert header['k'] == K
    assert header['ring_rows'] == K
    assert header['k'] == header['ring_rows']      # agreement is observable


# ------------------------------------------------- the gap: HMCKey does not check

def test_hmckey_accepts_a_shape_that_disagrees_with_k():
    """THE GAP. 1x1 under k=2, where Matrix and Vector both refuse."""
    key = HMCKey(G_r=((ONE,),), G_m=((ONE,),), params=PARAMS)
    assert key.ring_rows == 1
    assert key.message_width == 1
    assert key.params.k == K
    assert key.ring_rows != key.params.k           # the disagreement is real


def test_the_header_publishes_the_disagreement_rather_than_resolving_it():
    """THE CONSEQUENCE. Both numbers leave the wire, and neither is marked wrong."""
    key = HMCKey(G_r=((ONE,),), G_m=((ONE,),), params=PARAMS)
    header = _decode_hmc_header(key.encode())
    assert header['k'] == K                        # claims order 2
    assert header['ring_rows'] == 1                # describes a 1-row matrix
    assert header['k'] != header['ring_rows']


def test_ring_challenge_frames_the_ambiguous_field():
    """THE BLAST RADIUS. params.k is hashed into every ring challenge.

    So deciding later what `k` means changes the challenge for a fixed
    statement -- the decision has to precede further vector pinning.
    """
    from pqct.ring_challenge import (
        RingChallengeParameters,
        derive_ring_challenge,
    )

    cp = RingChallengeParameters(weight=1, coefficient_bound=1)

    def commitment_pair(params):
        ring = RingElement.from_coeffs([0] * params.n, params)
        return ((ring, ring),)

    base = derive_ring_challenge(b"statement", PARAMS, cp, commitment_pair(PARAMS))

    # Same statement, same shape, a params object differing only in k. The
    # commitments are rebuilt under that params object because _hash_seed
    # refuses an element/params mismatch BEFORE it reaches the k frame -- so
    # the first draft of this test proved only that the mismatch check exists.
    other = ToyParameters(n=PARAMS.n, q=PARAMS.q, k=K + 1)
    moved = derive_ring_challenge(
        b"statement", other, cp, commitment_pair(other))
    assert moved != base, "k must feed the challenge or this pin's premise is wrong"

    # CONTROL: the same inputs twice must agree, else the difference above
    # could be nondeterminism rather than k.
    again = derive_ring_challenge(b"statement", PARAMS, cp, commitment_pair(PARAMS))
    assert again == base

    # CONTROL: an element/params mismatch is refused before k is framed, which
    # is why the commitments above had to be rebuilt.
    from pqct.ring_challenge import RingChallengeError

    with pytest.raises(RingChallengeError):
        derive_ring_challenge(b"statement", other, cp, commitment_pair(PARAMS))


# -------------------------------------------- production reachability, measured

def test_the_production_generator_defaults_rows_to_n_not_k():
    """MEASURED: with default params the generator's own output disagrees with k."""
    key = generate_hmc_key(b"seed", PARAMS, randomness_width=3, message_width=14)
    assert key.params.k == K
    assert key.ring_rows == PARAMS.n               # 8, not 2
    assert key.ring_rows != key.params.k

    header = _decode_hmc_header(key.encode())
    assert header['k'] == K
    assert header['ring_rows'] == PARAMS.n
    assert header['randomness_width'] == 3
    assert header['message_width'] == 14


def test_the_two_ceilings_are_the_same_number():
    """WHY NO BOUND CATCHES IT: a dimension ceiling and a bits ceiling coincide.

    So 'k is within 1..64' is satisfied by the matrix order, the vector length,
    the row count AND the amount bit width -- the bound cannot tell them apart.
    """
    assert MAX_RING_ROWS == MAX_BIT_WIDTH == 64
    for value in (1, 2, 14, 64):
        assert bool(ring_parameters(PARAMS.n, PARAMS.q, value))


def test_bit_width_is_a_different_object_under_the_same_name():
    """`Protocol5Parameters.k` is the amount bit width, tied to message_width.

    Recorded so a reader who greps `k` finds all three meanings side by side.
    """
    key = generate_hmc_key(b"seed", PARAMS, randomness_width=3, message_width=14)
    header = _decode_hmc_header(key.encode())

    # The bit width rides in the HMC header as message_width, NOT as k.
    assert header['message_width'] == 14
    assert header['k'] == K
    assert header['message_width'] != header['k']

    # And it is recoverable only from that field.
    assert header['k'] != header['message_width']
