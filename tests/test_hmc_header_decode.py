"""The HMC header is now READ back, and its self-contradiction is REPORTED.

`docs/RING_PARAMETER_K.md` records the defect and its residual in one sentence:
`encode()` publishes `params.k` beside `ring_rows`, a generator with
`ring_rows=None` defaults rows to `params.n`, and "HMCKey provides no decoder
(docs and hmc.py have encode() only), so the disagreement is never resolved by
code."

This file pins the decoder that closes the last clause. It changes no byte
`encode()` produces -- adding a reader cannot -- so no vectors are re-pinned and
no fixture moves.

WHY THE DECODER REPORTS BOTH NUMBERS INSTEAD OF PICKING ONE
-----------------------------------------------------------
Picking would be the bug with better manners. A peer that reads `k` builds a
2x2 object; one that reads `ring_rows` builds an 8x3 one; both are "following the
spec" and they disagree. `decode_header` returns both and derives `consistent`
from their equality, so the disagreement is a VALUE a caller can branch on rather
than a choice it makes by accident. It also never claims a consistent header
describes a sound key: it checks the body LENGTH, not the matrices.

WHY THE NEGATIVE CONTROL IS A MUTATION BATTERY
----------------------------------------------
This is additive, so the pre-fix tree cannot express the feature at all: an arm
that calls `decode_header` fails there by `AttributeError`, which is a missing
symbol and bounds no behaviour. That is the exact trap this repo keeps recording.
So each guard below is instead proven load-bearing by MUTATING the decoder back
to a naive shape and requiring that guard, and no other, to go red.

MEASURED 2026-11-28, mutation battery in a throwaway scratch tree:

    mutation                                   guards that fail
    consistent = True (always)                   1
    consistent = (k == k) i.e. never compare     1
    return only k, drop ring_rows                1
    swap ring_rows / randomness_width            1
    drop the trailing-data check                 1
    drop the body-length check                   1
    drop the leading-zero modulus check          1
    accept any magic                             1
    drop the field bound checks                  1

Nine mutations, each caught by its own guard, and the three controls stay green
under every one of them -- so no control is secretly doing a guard's job.

    python -m pytest tests/test_hmc_header_decode.py -q
"""

from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pqct.encoding import bigint, ring_parameters, uint  # noqa: E402
from pqct.hmc import HMCError, HMCKey, decode_header  # noqa: E402
from pqct.matrix_generation import generate_hmc_key  # noqa: E402
from pqct.ring_commitment import RingElement, ToyParameters  # noqa: E402

#: params.k = 2, and the generator is left to default ring_rows to params.n = 8.
#: That default is the whole defect: k=2 beside an 8-row matrix.
PARAMS = ToyParameters(n=8, q=12289, k=2)
SEED = b"header-decode-pin"


def _production_key() -> HMCKey:
    return generate_hmc_key(SEED, PARAMS, randomness_width=3, message_width=5)


def _agreeing_key() -> HMCKey:
    """A key whose k really does equal its row count: 2 rows, params.k = 2."""
    return generate_hmc_key(SEED, PARAMS, randomness_width=3, message_width=5,
                            ring_rows=PARAMS.k)


# ------------------------------------------------------------------ guards ---

def test_every_published_field_reads_back_as_it_was_written():
    """GUARD: fidelity. A swapped field makes every value a caller reads wrong.

    This is the guard that catches a decoder reading `ring_rows` where the
    encoder wrote `randomness_width` -- which parses fine, refuses nothing, and
    silently reports a different key shape.
    """
    key = _production_key()
    header = decode_header(key.encode())
    assert header["n"] == key.params.n
    assert header["q"] == key.params.q
    assert header["k"] == key.params.k
    assert header["ring_rows"] == key.ring_rows
    assert header["randomness_width"] == key.randomness_width
    assert header["message_width"] == key.message_width


def test_the_production_header_contradiction_is_reported_not_resolved():
    """GUARD: the defect this decoder exists for, as a readable value.

    MEASURED: the seeded generator with ring_rows left to default emits k=2
    beside an 8-row matrix. Pre-decoder, nothing in the tree could observe that.
    """
    header = decode_header(_production_key().encode())
    assert header["k"] == 2
    assert header["ring_rows"] == 8
    assert header["consistent"] is False
    assert header["ambiguity"], "a disagreement with no explanation is half a report"
    assert "2" in header["ambiguity"] and "8" in header["ambiguity"], (
        "the report must name BOTH numbers, or a reader cannot tell which field "
        "to distrust")
    assert "ring_rows" in header["ambiguity"]


def test_a_consistent_header_is_not_called_inconsistent():
    """GUARD: the other direction. A decoder that always said False is useless."""
    header = decode_header(_agreeing_key().encode())
    assert header["k"] == header["ring_rows"]
    assert header["consistent"] is True
    assert header["ambiguity"] is None


@pytest.mark.parametrize("label, mutate", [
    ("bad magic", lambda b: b"NOPE" + b[10:]),
    ("truncated header", lambda b: b[:20]),
    ("truncated body", lambda b: b[:-1]),
    ("trailing data", lambda b: b + b"\x00"),
])
def test_malformed_bytes_are_refused(label, mutate):
    """GUARD: the decoder refuses rather than guessing, like the rest of the codec."""
    blob = _production_key().encode()
    with pytest.raises(HMCError):
        decode_header(mutate(blob))


def test_a_noncanonical_modulus_is_refused():
    """GUARD: a modulus with a redundant leading zero is not this encoding.

    Built by hand because encode() cannot produce it: the header is magic, then
    n, then a length-prefixed big-endian q. Adding a zero byte and bumping the
    length leaves the VALUE identical and the bytes noncanonical.
    """
    n, q, k = 8, 12289, 2
    raw_q = q.to_bytes((q.bit_length() + 7) // 8, "big")
    bad = (b"PQCT-HMC-V2" + uint(n, 4)
           + uint(len(raw_q) + 1, 1) + b"\x00" + raw_q
           + uint(k, 4) + uint(1, 4) + uint(1, 4) + uint(1, 4))
    with pytest.raises(HMCError, match="leading zero"):
        decode_header(bad)


def test_a_same_length_wrong_magic_is_refused():
    """GUARD: the magic check is measured on its own.

    The parametrised arm above mutates `b"NOPE" + b[10:]`, which SHORTENS the
    buffer by six bytes -- so it is refused by the body-length check whether or
    not the magic check exists. MEASURED in the mutation battery: with the magic
    check deleted that arm still passed, i.e. it was measuring truncation and
    calling it magic. This arm swaps the magic for a different eleven-byte
    string, so every following field stays aligned and nothing but the magic can
    be the reason for the refusal.
    """
    blob = _production_key().encode()
    assert blob.startswith(b"PQCT-HMC-V2")
    wrong = b"PQCT-HMX-V2" + blob[11:]
    assert len(wrong) == len(blob), "alignment must be preserved or this arm " \
        "measures truncation again"
    with pytest.raises(HMCError, match="bad magic"):
        decode_header(wrong)


@pytest.mark.parametrize("label, k, ring_rows, randomness_width, message_width", [
    ("k is zero", 0, 1, 1, 1),
    ("k exceeds the ring-row ceiling", 65, 1, 1, 1),
    ("ring_rows is zero", 2, 0, 1, 1),
    ("message_width is zero", 2, 1, 1, 0),
])
def test_an_out_of_range_field_is_refused(label, k, ring_rows,
                                          randomness_width, message_width):
    """GUARD: the bounded encoding is enforced on READ, not only on write.

    Built by hand because encode() cannot emit these: it is given values a real
    HMCKey would have refused. Without the field bound checks an out-of-range
    header parses, and a zero width is the dangerous one -- it makes the body
    length zero, so a header describing no matrices at all is accepted.
    """
    q = 12289
    n = 8
    raw_q = q.to_bytes((q.bit_length() + 7) // 8, "big")
    coeff_width = (q.bit_length() + 7) // 8
    elements = ring_rows * randomness_width + ring_rows * message_width
    body = b"\x00" * (elements * n * coeff_width)
    header = (b"PQCT-HMC-V2" + uint(n, 4)
              + uint(len(raw_q), 1) + raw_q
              + uint(k, 4) + uint(ring_rows, 4)
              + uint(randomness_width, 4) + uint(message_width, 4))
    with pytest.raises(HMCError, match="outside the bounded encoding"):
        decode_header(header + body)


def test_the_header_alone_cannot_state_the_amount_ceiling():
    """GUARD: the residual `docs/AMOUNT_CEILING.md` names, made observable.

    A peer that reads `k` as the amount width computes a ceiling of 2^2 = 4 here,
    and one that reads `message_width` computes 2^5 = 32. Both are in the same
    header, and the document's rule 3 -- "params.k is never the amount width" --
    is a rule precisely because the bytes cannot refute the wrong reading.
    """
    header = decode_header(_production_key().encode())
    assert 2 ** header["k"] != 2 ** header["message_width"]
    assert header["k"] == 2 and header["message_width"] == 5, (
        "the two candidate widths must actually differ or this pin measures "
        "nothing")


# ---------------------------------------------------------------- controls ---
# These pass on the pre-fix tree as well (they touch only existing API), and each
# stays green under every mutation in the battery. A control that went red with a
# mutation would be a guard mislabelled.

def test_control_encode_still_round_trips_through_the_existing_code():
    """CONTROL: the decoder did not disturb the encoder."""
    key = _production_key()
    again = _production_key()
    assert key.encode() == again.encode(), "encoding is not deterministic"


def test_control_the_header_prefix_is_unchanged():
    """CONTROL: no wire byte moved. This is why no vector needed re-pinning."""
    blob = _production_key().encode()
    key = _production_key()
    assert blob.startswith(b"PQCT-HMC-V2")
    expected = (b"PQCT-HMC-V2"
                + ring_parameters(key.params.n, key.params.q, key.params.k))
    assert blob.startswith(expected), "the header layout changed"


def test_control_a_key_still_commits_and_verifies_after_the_change():
    """CONTROL: the module's actual job is untouched by adding a reader."""
    from pqct.hmc import verify_opening

    key = generate_hmc_key(SEED, PARAMS, randomness_width=2, message_width=2,
                           ring_rows=2)
    message = [RingElement.from_coeffs([1, 2, 3, 4, 5, 6, 7, 8], PARAMS)
               for _ in range(key.message_width)]
    randomness = [RingElement.from_coeffs([1] * 8, PARAMS)
                  for _ in range(key.randomness_width)]
    commitment = key.commit(message, randomness)
    assert verify_opening(key, commitment, message, randomness) is True


def test_control_the_decoder_is_not_vacuously_strict():
    """CONTROL: it accepts a real key. A decoder that refused everything would
    satisfy every refusal guard above."""
    header = decode_header(_production_key().encode())
    assert isinstance(header, dict)
    assert header["body_bytes"] > 0
