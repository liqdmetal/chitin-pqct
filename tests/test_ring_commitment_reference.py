"""The toy commitment was only ever compared to itself.

THE GAP, MEASURED 2026-11-28 (corrected twice before it was a claim)

``pqct/independent_oracle.py`` exists precisely to be a second, slower
implementation of the ring arithmetic -- its own docstring says it "intentionally
does not call HMCKey.commit or RingElement.mul ... so the optimized/convenience
path has a genuinely independent differential check". What it is wired to today:

    negacyclic_mul     vs RingElement.mul          tests/test_independent_oracle.py
    matrix_commit      vs HMCKey.commit            tests/test_independent_oracle.py
    mul_vector         vs DIRTY NOTHING            census: zero test callers
    ring_commitment.commit vs DIRTY NOTHING        census: no oracle test imports it

So the two functions in ``ring_commitment`` that DEFINE the toy commitment
``C = A*r + g*m`` -- ``Matrix.mul_vector`` and ``commit`` -- had no second
implementation checking them. ``tests/test_ring_commitment.py`` exercises both,
but only against itself: homomorphism is checked by comparing one ``commit()``
to another ``commit()``, which passes just as happily if ``mul`` is wrong in a
way that is consistent.

Two instrument errors of my own, both caught before becoming claims:
  1. A first grep pattern ``ring_commitment`` matched "ring_*commit*ment" inside
     every import line and reported 60+ files, hiding the real answer.
  2. A first AST census looked only for ``from pqct.ring_commitment import ...``
     and missed that the tests import ``commit`` from the ``pqct`` PACKAGE, and
     reported zero coverage -- a false "no tests at all" that would have
     justified a much larger rewrite than the gap needed.
A census that cannot see indirection is the instrument lying, not the repo.

WHY THIS IS A GUARD AND NOT DECORATION

The differential is not vacuous by construction: it disagrees with every mutant
in the battery below, at values, across two coefficient byte widths. ``q=17``
gives one byte per coefficient and ``q=12289`` gives two, so a width-specific
error cannot hide in a single-ring test.

NEGATIVE CONTROL

A purely additive test cannot fail on a pre-change tree -- there is no pre-change
tree to run it against, because nothing was repaired. So the control is a
MUTATION BATTERY: four single-defect mutants of ``pqct.ring_commitment`` are
compiled in-process from the real source (the file on disk is never touched) and
each must be caught. A battery whose mutants are all caught is the only evidence
that the differential measures anything.
"""
import importlib.util
import pathlib
import random
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pqct import ring_commitment  # noqa: E402
from pqct.independent_oracle import matrix_commit  # noqa: E402
from pqct.ring_commitment import (  # noqa: E402
    Matrix,
    RingElement,
    ToyParameters,
    Vector,
    commit,
)

# Two rings, chosen for coefficient WIDTH rather than flavour: q=17 encodes one
# byte per coefficient, q=12289 two. A bug that only bites when a coefficient
# needs a second byte cannot survive both.
RINGS = ((4, 17, 1), (8, 12289, 2), (2, 257, 2), (8, 12289, 1))
SEED = 20261128
TRIALS = 8


def _load_mutant(suffix, substitutions):
    """Compile pqct.ring_commitment from source with single anchored edits.

    Same idiom as tests/test_parser_fuzz_boundaries.py: read the real file, apply
    substitutions that must each match exactly once, exec into a fresh module.
    The file on disk is never modified.
    """
    spec = importlib.util.find_spec("pqct.ring_commitment")
    with open(spec.origin, encoding="utf-8", newline="") as handle:
        source = handle.read().replace("\r\n", "\n")
    for anchor, replacement in substitutions:
        occurrences = source.count(anchor)
        if occurrences != 1:
            raise AssertionError(
                "mutation anchor appears %d times, not once, so the mutant "
                "would not be the single defect it claims: %r"
                % (occurrences, anchor))
        source = source.replace(anchor, replacement)
    name = "pqct._mutant_ring_commitment_%s" % suffix
    module = types.ModuleType(name)
    module.__package__ = "pqct"
    module.__file__ = spec.origin
    sys.modules[name] = module
    exec(compile(source, spec.origin + "#" + suffix, "exec"), module.__dict__)
    return module


def _case(rng, n, q, k):
    """One seeded commitment instance, as plain coefficient lists."""
    matrix = [[[rng.randrange(q) for _ in range(n)] for _ in range(k)]
              for _ in range(k)]
    randomness = [[rng.randrange(q) for _ in range(n)] for _ in range(k)]
    generator = [[rng.randrange(q) for _ in range(n)] for _ in range(k)]
    message = [rng.randrange(q) for _ in range(n)]
    return matrix, randomness, generator, message


def _objects(module, params, matrix, randomness, generator, message):
    return (
        module.Matrix(
            tuple(tuple(module.RingElement.from_coeffs(row, params)
                        for row in matrix_row) for matrix_row in matrix),
            params),
        module.Vector.from_rows(randomness, params),
        module.Vector.from_rows(generator, params),
        module.RingElement.from_coeffs(message, params),
    )


def _assert_matches_oracle(module):
    """Every ring, every trial: module's commitment equals the oracle's."""
    rng = random.Random(SEED)
    checked = 0
    for n, q, k in RINGS:
        params = module.ToyParameters(n=n, q=q, k=k)
        for _ in range(TRIALS):
            matrix, randomness, generator, message = _case(rng, n, q, k)
            mat, rv, gv, mv = _objects(module, params, matrix, randomness,
                                       generator, message)
            got = tuple(element.coeffs for element in
                        module.commit(mat, rv, mv, gv).elements)
            expected = matrix_commit(matrix, [[g] for g in generator],
                                     randomness, [message], q)
            assert got == expected, (
                "the independent oracle and the ring path disagree at "
                "n=%d q=%d k=%d check=%d:\n  ring   %r\n  oracle %r"
                % (n, q, k, checked, got, expected))
            checked += 1
    assert checked == len(RINGS) * TRIALS


# ------------------------------------------------------------------ guards ---

def test_mul_vector_matches_the_independent_oracle():
    """A*r alone, so a defect in the matrix product cannot hide behind g*m."""
    rng = random.Random(SEED + 1)
    checked = 0
    for n, q, k in RINGS:
        params = ToyParameters(n=n, q=q, k=k)
        for _ in range(TRIALS):
            matrix, randomness, _generator, _message = _case(rng, n, q, k)
            mat, rv, _gv, _mv = _objects(ring_commitment, params, matrix,
                                         randomness,
                                         [[0] * n for _ in range(k)],
                                         [0] * n)
            got = tuple(element.coeffs for element in mat.mul_vector(rv).elements)
            # gm of zeros makes the oracle's second term vanish identically.
            expected = matrix_commit(matrix, [[[0] * n] for _ in range(k)],
                                     randomness, [[0] * n], q)
            assert got == expected, (
                "Matrix.mul_vector disagrees with the oracle at n=%d q=%d k=%d"
                % (n, q, k))
            checked += 1
    assert checked == len(RINGS) * TRIALS


def test_commit_matches_the_independent_oracle():
    """The whole commitment C = A*r + g*m against the second implementation."""
    _assert_matches_oracle(ring_commitment)


def test_the_differential_spans_two_coefficient_widths():
    """Both a one-byte and a two-byte ring must be exercised.

    Without this arm the suite would still pass if every ring in RINGS happened
    to encode coefficients in the same width, which is how a width-specific bug
    survives a differential.
    """
    widths = {(q.bit_length() + 7) // 8 for _n, q, _k in RINGS}
    assert widths == {1, 2}, (
        "the rings under test cover widths %r; a single width cannot show a "
        "width-specific defect" % (sorted(widths),))


def test_homomorphism_holds_against_the_oracle_not_against_itself():
    """C(r1+r2, m1+m2) must equal C(r1,m1)+C(r2,m2) AND match the oracle.

    The existing test compares one commit() to another commit(); that passes if
    mul is consistently wrong. This arm re-derives both sides through the
    independent implementation as well.
    """
    rng = random.Random(SEED + 2)
    n, q, k = 8, 12289, 2
    params = ToyParameters(n=n, q=q, k=k)
    matrix, r1, g, m1 = _case(rng, n, q, k)
    _m2, r2, _g2, m2 = _case(rng, n, q, k)
    mat, rv1, gv, mv1 = _objects(ring_commitment, params, matrix, r1, g, m1)
    _mat2, rv2, _gv2, mv2 = _objects(ring_commitment, params, matrix, r2, g, m2)

    lhs = commit(mat, rv1, mv1, gv).add(commit(mat, rv2, mv2, gv))
    r_sum = Vector(tuple(a.add(b) for a, b in zip(rv1.elements, rv2.elements)),
                   params)
    rhs = commit(mat, r_sum, mv1.add(mv2), gv)
    assert lhs == rhs, "the ring path is not additive"

    oracle_lhs = matrix_commit(
        matrix, [[gi] for gi in g],
        [[(a + b) % q for a, b in zip(x, y)] for x, y in zip(r1, r2)],
        [[(a + b) % q for a, b in zip(m1, m2)]], q)
    assert tuple(element.coeffs for element in rhs.elements) == oracle_lhs, (
        "the additive result does not match the independent oracle, so the "
        "homomorphism above is self-consistent but wrong")


# ----------------------------------------------------------------- controls --

def test_ctrl_the_oracle_is_not_a_copy_of_the_ring_path():
    """CONTROL: the oracle must not import the code it is checking.

    Passes on both trees. If pqct.independent_oracle ever imported
    ring_commitment, every differential above would compare the module to
    itself and pass unconditionally.
    """
    source = pathlib.Path(ring_commitment.__file__).parent / "independent_oracle.py"
    text = source.read_text(encoding="utf-8")
    assert "ring_commitment" not in text, (
        "the independent oracle references ring_commitment, so it is no longer "
        "independent of what it verifies")


def test_ctrl_a_wrong_message_still_fails_verification():
    """CONTROL: the harness itself must still reject a bad opening."""
    rng = random.Random(SEED + 3)
    n, q, k = 4, 17, 2
    params = ToyParameters(n=n, q=q, k=k)
    matrix, randomness, generator, message = _case(rng, n, q, k)
    mat, rv, gv, mv = _objects(ring_commitment, params, matrix, randomness,
                               generator, message)
    commitment, opening = ring_commitment.open_commitment(mat, rv, mv, gv)
    assert ring_commitment.verify_opening(commitment, opening, mat, gv) is True
    wrong = ring_commitment.Opening(
        opening.randomness,
        RingElement.from_coeffs([(c + 1) % q for c in message], params))
    assert ring_commitment.verify_opening(commitment, wrong, mat, gv) is False, (
        "a tampered message verified, so the pins above measure nothing")


# ------------------------------------------------------- mutation battery ---

MUTANTS = {
    # The classic negacyclic bug: the wrap term keeps its sign instead of the
    # x^n = -1 negation. Self-consistent, so a self-comparison cannot see it.
    "negacyclic-sign": [
        ("out[index - self.params.n] -= a * b",
         "out[index - self.params.n] += a * b"),
    ],
    # Pair each row against the reversed vector. Differs only when k > 1, which
    # is why k=1-only coverage would miss it.
    "matmul-transposed": [
        ("for coefficient, value in zip(row, vector.elements):",
         "for coefficient, value in zip(reversed(row), vector.elements):"),
    ],
    # Drop the g*m term entirely, leaving A*r -- the commitment stops depending
    # on the message at all.
    "generator-dropped": [
        ("Vector(tuple(g.scalar_mul(1).mul(message) for g in "
         "generator.elements), matrix.params)",
         "Vector(tuple(RingElement.zero(matrix.params) for g in "
         "generator.elements), matrix.params)"),
    ],
    # Offset every scalar product by one: a value-level error that keeps every
    # length, type and canonicality check green.
    "scalar-offset": [
        ("(scalar * a for a in self.coeffs)",
         "(scalar * a + 1 for a in self.coeffs)"),
    ],
}


@pytest.mark.parametrize("suffix", sorted(MUTANTS))
def test_battery_catches_each_single_defect_mutant(suffix):
    """NEGATIVE CONTROL: every mutant must be caught by the differential."""
    mutant = _load_mutant(suffix, MUTANTS[suffix])
    with pytest.raises(AssertionError):
        _assert_matches_oracle(mutant)


def test_battery_controls_the_battery_itself():
    """CONTROL: an unmutated load must pass, or the battery proves nothing.

    A loader that broke the module on the way in would make every mutant arm
    above 'fail' for a reason unrelated to the mutation.
    """
    pristine = _load_mutant("pristine", [])
    _assert_matches_oracle(pristine)
