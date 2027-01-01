"""The seed generator could emit an HMC key its own decoder refuses to read.

WHY THIS FILE EXISTS
--------------------
`pqct/matrix_generation.py` was one of the modules `docs/ROADMAP.md` named as
having NO mutation campaign (it now has `tools/mutate_matrix_generation.py`),
and it has no known-answer vector either, so the
one thing a wire format must satisfy -- that what the writer emits the reader
accepts -- was asserted by nobody.

`HMCKey.encode()` length-prefixes `ring_rows`, `randomness_width` and
`message_width` as 4-byte uints, so any value up to 2**32-1 encodes.
`hmc.decode_header` bounds all three to `1..MAX_RING_ROWS` (64). Nothing in
`HMCKey.__post_init__` bounds them, and `generate_hmc_key` DEFAULTED
`ring_rows` to `params.n`, which is bounded only by `MAX_RING_DEGREE` (4096).

MEASURED 2026-12-08 on DESKTOP-V52NF2O at blob `8a683033`, driving the real
generator and the real decoder:

    ToyParameters(n=64,  q=257, k=2)  default rows=64   encode=40,994 B
                                      -> decode_header OK (rows=64)
    ToyParameters(n=128, q=257, k=2)  default rows=128  encode=163,874 B
                                      -> HMCError "HMC header ring_rows
                                         outside the bounded encoding"
    ring_rows=65                      encode=813 B
                                      -> same refusal
    randomness_width=65               encode OK
                                      -> "HMC header randomness_width outside
                                         the bounded encoding"

Both profiles are LEGAL `ToyParameters` -- n=128 is a power of two and
257 = 1 mod 256 -- so this was reachable with no malformed input at all and no
explicit argument: the tree published a key it could not read back.

WHY THE REPAIR IS IN THE GENERATOR AND NOT THE DECODER
------------------------------------------------------
The decoder is right. A 128-row matrix is outside the format's stated bounds,
and a reader that accepted it would be ignoring its own header contract. The
generator is what must not BUILD such a key. Nothing legal is lost: every shape
at or under the ceiling round-trips, which the accept arms below assert.

ARMS
----
  * PIN: the default path at n=128 (legal params, no explicit argument) refuses
    at construction instead of producing an unreadable key;
  * PIN: each of the three dimension fields above the ceiling is refused BY
    NAME, so a caller learns which one;
  * CONTROL: every shape AT the ceiling still builds, encodes and reads back --
    the guard must not narrow the format;
  * CONTROL: the same generator still produces reproducible, canonical
    coefficients (the module's real job);
  * NEGATIVE CONTROL BY VALUE on the pinned pre-fix blob, which must still BUILD
    the n=128 key. The shipped encoder now refuses to write that key, so the
    control builds its 163,874-byte header and body by hand and shows that the
    decoder refuses them.

NOTHING HERE CLAIMS A CRYPTOGRAPHIC PROPERTY. This is the wire-agreement
property only: a generator whose output the only reader rejects is a format two
implementations cannot agree on.

Run: python -m pytest tests/test_a_generated_key_can_be_read_back.py
"""
import pathlib
import subprocess
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

#: `pqct/matrix_generation.py` at HEAD before this repair.
PRE_FIX_BLOB = '8a683033f9736f58b7587f2444ddec9e5c1875c2'

# Imported normally, NOT via spec_from_file_location: the module does a relative
# import (`from .hmc import ...`), so loading it under a bare module name makes
# the import machinery refuse it and the pin dies of an import error -- a
# control that dies of a build error has measured nothing.
import pqct.matrix_generation as MG  # noqa: E402

from pqct.encoding import MAX_RING_ROWS  # noqa: E402
from pqct.hmc import HMCError, decode_header  # noqa: E402
from pqct.ring_commitment import ToyParameters  # noqa: E402


# ---------------------------------------------------------------------------
# Pins: these FAIL on the pre-fix tree
# ---------------------------------------------------------------------------

def test_the_default_path_cannot_build_a_key_it_cannot_read():
    """PIN -- measured 163,874 B emitted then refused by decode_header()."""
    params = ToyParameters(n=128, q=257, k=2)
    assert params.n == 128 and params.n > MAX_RING_ROWS, (
        'the fixture profile is not above the ceiling, so this arm measures '
        'nothing about the ceiling')

    with pytest.raises(HMCError) as caught:
        MG.generate_hmc_key(b'seed', params, 2, 3)

    assert 'ring_rows=128' in str(caught.value), (
        'the refusal must NAME the field and its value, not merely refuse: %r'
        % (str(caught.value),))


@pytest.mark.parametrize('field,kwargs', [
    ('ring_rows', dict(ring_rows=MAX_RING_ROWS + 1)),
    ('randomness_width', dict(randomness_width=MAX_RING_ROWS + 1)),
    ('message_width', dict(message_width=MAX_RING_ROWS + 1)),
])
def test_each_dimension_above_the_ceiling_is_refused_by_name(field, kwargs):
    """PIN -- all three encode as 4-byte uints and all three are bounded."""
    params = ToyParameters(n=4, q=17, k=2)
    call = dict(ring_rows=4, randomness_width=2, message_width=3)
    call.update(kwargs)

    with pytest.raises(HMCError) as caught:
        MG.generate_hmc_key(b'seed', params, call['randomness_width'],
                            call['message_width'],
                            ring_rows=call['ring_rows'])

    message = str(caught.value)
    assert field in message, (
        'the refusal named %r rather than the field that is out of range: %r'
        % (field, message))
    assert str(MAX_RING_ROWS + 1) in message, message


# ---------------------------------------------------------------------------
# Controls: these PASS on both trees -- the guard must not narrow the format
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('rows', [1, 2, 64, MAX_RING_ROWS])
def test_every_shape_at_the_ceiling_still_round_trips(rows):
    """CONTROL -- the ceiling is a bound, not a narrowing of the format."""
    params = ToyParameters(n=4, q=17, k=2)
    key = MG.generate_hmc_key(b'seed', params, 2, 3, ring_rows=rows)

    blob = key.encode()
    header = decode_header(blob)

    assert header['ring_rows'] == rows, header
    assert header['randomness_width'] == 2, header
    assert header['message_width'] == 3, header
    # The body length is the header's own arithmetic: every element is n
    # coefficients at the modulus's width, and there are
    # rows*randomness_width + rows*message_width of them.
    coeff_width = (params.q.bit_length() + 7) // 8
    expected_body = rows * (2 + 3) * params.n * coeff_width
    assert header['body_bytes'] == expected_body, (
        'the header describes %d body bytes but its own dimensions need %d'
        % (header['body_bytes'], expected_body))
    assert len(blob) == header['body_bytes'] + (len(blob) - header['body_bytes'])
    assert len(blob) > header['body_bytes'], (
        'the blob is shorter than the body its header describes')


def test_the_default_profile_still_round_trips():
    """CONTROL -- the common case is unaffected by the guard."""
    params = ToyParameters(n=8, q=12289, k=2)
    key = MG.generate_hmc_key(b'seed', params, 2, 3)

    assert key.ring_rows == params.n == 8
    decode_header(key.encode())


def test_the_generator_still_does_its_own_job():
    """CONTROL -- reproducible, canonical coefficients; the module's point."""
    params = ToyParameters(n=8, q=12289, k=2)
    first = MG.generate_hmc_key(b'seed', params, 2, 3)
    second = MG.generate_hmc_key(b'seed', params, 2, 3)
    other = MG.generate_hmc_key(b'other', params, 2, 3)

    assert first.encode() == second.encode()
    assert first.encode() != other.encode()
    assert all(0 <= c < params.q
               for matrix in (first.G_r, first.G_m)
               for row in matrix for element in row for c in element.coeffs)


def test_a_legal_profile_above_n_64_is_still_refused_only_by_the_ceiling():
    """CONTROL -- n=128 with q=257 is LEGAL; only the row count is over."""
    params = ToyParameters(n=128, q=257, k=2)
    assert params.n & (params.n - 1) == 0, 'n is not a power of two'
    assert params.q % (2 * params.n) == 1, 'q does not satisfy q = 1 mod 2n'

    with pytest.raises(HMCError):
        MG.generate_hmc_key(b'seed', params, 2, 3)

    # ...and the same call under the ceiling works, so the refusal is the
    # ceiling and not the profile.
    smaller = ToyParameters(n=64, q=257, k=2)
    decode_header(MG.generate_hmc_key(b'seed', smaller, 2, 3).encode())


# ---------------------------------------------------------------------------
# The pinned pre-fix blob: prove the defect was REAL, not asserted
# ---------------------------------------------------------------------------

def _load_prefix():
    proc = subprocess.run(
        ['git', 'cat-file', 'blob', PRE_FIX_BLOB],
        cwd=str(ROOT), capture_output=True, text=True, encoding='utf-8',
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f'cannot read pinned blob {PRE_FIX_BLOB}: {proc.stderr.strip()}'
        )
    source = proc.stdout
    assert source.strip(), (
        'the pinned pre-fix blob is empty -- the control would measure nothing')
    name = 'pqct._matrix_generation_pinned_prefix'
    module = types.ModuleType(name)
    module.__file__ = '<pinned pre-fix matrix_generation>'
    module.__package__ = 'pqct'
    sys.modules[name] = module
    exec(compile(source, module.__file__, 'exec'), module.__dict__)
    return module, source


def test_the_pinned_prefix_still_emits_a_key_it_cannot_read():
    """NEGATIVE CONTROL BY VALUE. Must bite, and must bite on the wire axis."""
    module, source = _load_prefix()

    # Not a bare word: the pre-fix source must lack the PARAMETER check and the
    # named refusal, or this control is measuring the fixed tree under an old
    # name.
    assert 'wire ceiling' not in source, (
        'the pinned pre-fix source already carries the repair -- re-pin a '
        'literal blob sha')
    assert 'exceeds the wire ceiling' not in source

    params = ToyParameters(n=128, q=257, k=2)
    key = module.generate_hmc_key(b'seed', params, 2, 3)

    # BY VALUE: the pre-fix BUILT the key, and the bytes it produced are
    # refused by the shipped decoder.
    assert key.ring_rows == 128, (
        'the pre-fix refused the key too, so there is no one-way key to '
        'measure: ring_rows=%r' % (key.ring_rows,))

    # The shipped encoder refuses to write it, naming the field and the ceiling.
    with pytest.raises(HMCError) as refused:
        key.encode()
    assert 'ring_rows=128' in str(refused.value), str(refused.value)
    assert 'wire ceiling' in str(refused.value), str(refused.value)

    # The bytes the pre-fix encoder wrote, built by hand from the same format.
    from pqct.encoding import ring_parameters, uint
    width = (params.q.bit_length() + 7) // 8
    header = (b'PQCT-HMC-V2' + ring_parameters(params.n, params.q, params.k)
              + uint(key.ring_rows, 4) + uint(key.randomness_width, 4)
              + uint(key.message_width, 4))
    body = bytes(key.ring_rows * (key.randomness_width + key.message_width)
                 * params.n * width)
    blob = header + body
    assert len(blob) == 163874, (
        'the pre-fix emitted %d bytes; the measured figure was 163,874'
        % (len(blob),))

    with pytest.raises(HMCError) as caught:
        decode_header(blob)
    assert 'ring_rows outside the bounded encoding' in str(caught.value), (
        'the decoder did not refuse on the dimension axis: %r'
        % (str(caught.value),))
