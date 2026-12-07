"""Campaign twelve's five "parameter-agreement" survivors: THREE are reachable
with well-formed objects, TWO are provably redundant.

WHY THIS FILE EXISTS
--------------------
`docs/ROADMAP.md` P4 records campaign twelve (`tools/mutate_ring_commitment.py`,
`pqct/ring_commitment.py`) as MEASURED 2026-12-09: 17 mutants applied, 10
killed, 7 survived, score 0.588, control green. The seven survivors were split
into two groups, and the five in the PARAMETER-AGREEMENT group were recorded as
untested with this reason, quoted:

    "every fixture builds both operands from ONE `ToyParameters` so no test ever
     hands the module two rings or two vectors to disagree about ... Testing
     them means testing the acceptance boundary with mismatched parameters,
     which no current constructor path produces."

This file measures that premise instead of assuming it, the way
`tests/test_mutation_survivors_hmc_boundary.py` did for the hmc campaign. The
premise is WRONG for three of the five and RIGHT for the other two, and the
split is the finding:

  * THREE ARE REACHABLE with objects every guard in the tree ACCEPTS --
    `ToyParameters(n=8, q=97, k=2)` is a legal toy ring (97 = 1 mod 16) that
    `RingElement.from_coeffs` and `Vector` and `Matrix` all construct happily.
    `ring_element_param_mismatch_accepted`,
    `vector_element_param_mismatch_accepted` and
    `verify_opening_fails_open_on_error` are all separated by handing the module
    two legal objects from two legal rings.

  * TWO ARE REDUNDANT, and that is measured rather than argued.
    `matrix_vector_param_mismatch_accepted` and `from_rows_length_not_checked`
    each survive alone AND survive with their own guard deleted, because a
    SECOND guard catches the same input: `RingElement._same_params` for the
    first, `Vector.__post_init__`'s count check for the second. Removing BOTH is
    what finally accepts. So they are in the same class as `range_policy`'s
    `witness_equal_guard` and `protocol5`'s `nonce_upper_bound_inclusive`, and
    they must NOT be "fixed" by writing a test that cannot reach them.

THE METHOD IS THE REPO'S OWN RULE
---------------------------------
A survivor is a finding about the TEST SURFACE only after the CODE is measured
to PERMIT a difference. So every mutant here is the campaign tool's own
old -> new replacement string, applied to the real source text in memory and
exec'd as a module under `pqct`, and every arm pairs the shipped refusal with
the mutant's ACCEPTANCE. An arm that asserted only "it raises" would pin a
behaviour the shipped code already has.

MEASURED 2026-12-13 at `0648114`, both rings legal:

    [1] RingElement.add, (1,)*8 mod q=97  +  (5000,)*8 mod q=12289
        shipped  ValueError: parameter mismatch
        mutant   ACCEPTED -> coeffs=(54,)*8, params.q=97
        5000 is canonical in q=12289 and NOT in q=97, and 5001 mod 97 = 54, so
        the mutant's answer is the OTHER ring's arithmetic: it reduced a
        q=12289 coefficient into a q=97 ring and returned a well-formed element.

    [2] Vector((element@97, element@12289), params=@97)
        shipped  EncodingError: vector parameter mismatch
        mutant   ACCEPTED -> params.q=97, element qs [97, 12289]

    [3] verify_opening over an opening whose randomness is from the other ring
        shipped  False
        mutant   True
        and the honest path is still True, so [3] is not a broken verifier.

    [4] Matrix@12289.mul_vector(Vector@97)
        shipped  ValueError: parameter mismatch
        mv only  ValueError: parameter mismatch
        mv+ring  ACCEPTED -> coeffs=(12271, 12277, 12283, 0, 6, 12, 18, 24)

    [5] Vector.from_rows(((1,)*8,), params with k=2)
        shipped    EncodingError: wrong vector length
        rows only  EncodingError: wrong vector length
        rows+ctor  ACCEPTED -> a 1-element Vector

    python -m pytest tests/test_mutation_survivors_ring_commitment_params.py -q
"""

import sys
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pqct.ring_commitment import ToyParameters  # noqa: E402

SOURCE_PATH = REPO_ROOT / "pqct" / "ring_commitment.py"
SOURCE = SOURCE_PATH.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The five survivor anchors, exactly as `tools/mutate_ring_commitment.py`
# states them, plus the two SECOND guards the redundancy measurement needs.
# ---------------------------------------------------------------------------

RING_ANCHOR = ('    def _same_params(self, other: "RingElement") -> None:\n'
               "        if self.params != other.params:")
RING_MUTANT = ('    def _same_params(self, other: "RingElement") -> None:\n'
               "        if False:")

VEC_ANCHOR = ('        if any(element.params != self.params for element in '
              'self.elements):\n'
              '            raise EncodingError("vector parameter mismatch")')
VEC_MUTANT = ('        if False:\n'
              '            raise EncodingError("vector parameter mismatch")')

MATVEC_ANCHOR = ('    def mul_vector(self, vector: Vector) -> Vector:\n'
                 "        if vector.params != self.params:\n"
                 '            raise ValueError("parameter mismatch")')
MATVEC_MUTANT = ('    def mul_vector(self, vector: Vector) -> Vector:\n'
                 "        if False:\n"
                 '            raise ValueError("parameter mismatch")')

FROM_ROWS_ANCHOR = ('        if len(rows) != params.k:\n'
                    '            raise EncodingError("wrong vector length")')
FROM_ROWS_MUTANT = ('        if False:\n'
                    '            raise EncodingError("wrong vector length")')

# The second guard on the same input, which is what makes the two above
# redundant. These are NOT campaign mutants -- no mutant exists for either --
# they are what the redundancy measurement peels.
VECTOR_CTOR_ANCHOR = ('        if len(self.elements) != self.params.k:\n'
                      '            raise EncodingError("wrong vector length")')
VECTOR_CTOR_MUTANT = ('        if False:\n'
                      '            raise EncodingError("wrong vector length")')

FAILOPEN_ANCHOR = ("    except (EncodingError, ValueError):\n        return False")
FAILOPEN_MUTANT = ("    except (EncodingError, ValueError):\n        return True")


def mutate(pairs):
    """Apply campaign replacement strings to the real source, IN MEMORY.

    Every anchor is asserted unique. An anchor matching twice would mutate an
    unintended site; one matching zero times would make the control below
    silently vacuous -- the two ways a by-value control lies.
    """
    text = SOURCE
    for old, new in pairs:
        assert text.count(old) == 1, (
            "mutant anchor is absent or ambiguous (count=%d): %r"
            % (text.count(old), old))
        text = text.replace(old, new, 1)
    return text


def load(name, pairs):
    """Import a mutated copy of `ring_commitment` without touching the tree.

    Registered under `pqct` with `__package__` set: the module's own
    `from .encoding import ring_parameters` needs a package parent.
    """
    module = types.ModuleType("pqct." + name)
    module.__file__ = str(SOURCE_PATH)
    module.__package__ = "pqct"
    sys.modules["pqct." + name] = module
    try:
        exec(compile(mutate(pairs), str(SOURCE_PATH), "exec"), module.__dict__)
    finally:
        sys.modules.pop("pqct." + name, None)
    return module


def _raises(fn):
    """The class NAME of what `fn` raises, or None if it returns."""
    try:
        fn()
    except BaseException as exc:                     # noqa: BLE001 - measuring
        return type(exc).__name__
    return None


# ---------------------------------------------------------------------------
# TWO LEGAL RINGS. This is the whole premise the roadmap got wrong: reaching
# these guards needs no malformed key, no bypass, and no private attribute. It
# needs two `ToyParameters` that both pass `__post_init__`.
# ---------------------------------------------------------------------------

SMALL = ToyParameters(n=8, q=97, k=2)        # 97 == 1 (mod 16), so it is legal
BIG = ToyParameters(n=8, q=12289, k=2)

SMALL_COEFFS = (1,) * 8
BIG_COEFFS = (5000,) * 8


def _build(module, params):
    rows = tuple(
        tuple(module.RingElement.from_coeffs((i + 1,) * 8, params)
              for i in range(2))
        for _ in range(2)
    )
    return module.Matrix(rows, params)


def _generator(module, params):
    return module.Vector(
        tuple(module.RingElement.from_coeffs((7,) * 8, params)
              for _ in range(2)), params)


def _vector(module, coeffs, params):
    return module.Vector(
        tuple(module.RingElement.from_coeffs(coeffs, params)
              for _ in range(2)), params)


def _commitment(module, params):
    return module.Vector(
        tuple(module.RingElement.from_coeffs((0,) * 8, params)
              for _ in range(2)), params)


# ---------------------------------- premise: BOTH rings are legal objects


def test_both_toy_rings_are_legal_and_differ_only_in_q():
    """The premise the roadmap denied. Neither ring is malformed.

    If this arm ever fails, every guard below is being tested with an object
    the constructors reject, which is the "malformed key" objection the roadmap
    raised -- so it is asserted rather than assumed.
    """
    assert SMALL.n == BIG.n == 8 and SMALL.k == BIG.k == 2
    assert SMALL.q != BIG.q
    assert SMALL.q % (2 * SMALL.n) == 1, "q must satisfy q = 1 mod 2n"
    assert BIG.q % (2 * BIG.n) == 1
    for params in (SMALL, BIG):
        Ring = ToyParameters(**vars(params))
        assert Ring == params, "ToyParameters round-trips, so neither is exotic"
    assert all(0 <= c < BIG.q for c in BIG_COEFFS), (
        "the coefficient is canonical in BIG")
    assert not all(0 <= c < SMALL.q for c in BIG_COEFFS), (
        "and it is NOT canonical in SMALL, which is what makes the collapse "
        "visible rather than cosmetic")


# ------------------------- SURVIVOR 1: ring_element_param_mismatch_accepted


def test_adding_two_different_rings_is_refused():
    """`RingElement.add` is where two algebras would silently mix."""
    import pqct.ring_commitment as R

    def cross_ring():
        left = R.RingElement.from_coeffs(SMALL_COEFFS, SMALL)
        right = R.RingElement.from_coeffs(BIG_COEFFS, BIG)
        return left.add(right)

    assert _raises(cross_ring) == "ValueError"


def test_control_the_ring_mutant_accepts_and_its_answer_is_the_other_arithmetic():
    """NEGATIVE CONTROL by value: the guard removed must ACCEPT, and WRONGLY.

    The mut ant's result is not merely "some tuple": it is `(54,)*8` in a q=97
    ring, which is 5001 mod 97. So the mutant reduced a q=12289 coefficient
    into the q=97 ring and returned a well-formed `RingElement` the rest of the
    module would go on to treat as valid. That is why a shape check cannot see
    this defect and why the equality of the two arms' classes matters.
    """
    mutant = load("rc_ring", [(RING_ANCHOR, RING_MUTANT)])
    left = mutant.RingElement.from_coeffs(SMALL_COEFFS, SMALL)
    right = mutant.RingElement.from_coeffs(BIG_COEFFS, BIG)
    result = left.add(right)

    assert result.coeffs == (54,) * 8, (
        "5000 canonical in q=12289 reduced into q=97 gives 54")
    assert 5001 % 97 == 54, "and that is the modulo the mutant performed"
    assert result.params.q == SMALL.q, (
        "the result claims the LEFT ring, so the coefficient it just reduced "
        "belongs to the ring it was not taken from")
    assert len(result.coeffs) == SMALL.n, (
        "still a well-formed element: no shape check anywhere separates this "
        "from a correct addition")


# ----------------------- SURVIVOR 2: vector_element_param_mismatch_accepted


def test_a_vector_of_elements_from_two_rings_is_refused():
    """A `Vector` whose elements disagree has no single parameter set."""
    import pqct.ring_commitment as R

    def mixed():
        return R.Vector(
            (R.RingElement.from_coeffs(SMALL_COEFFS, SMALL),
             R.RingElement.from_coeffs(BIG_COEFFS, BIG)),
            SMALL)

    assert _raises(mixed) == "EncodingError"


def test_control_the_vector_mutant_stores_elements_from_two_rings():
    """NEGATIVE CONTROL: the mutant hands the rest of the module a mixed vector.

    This is reachable through the PUBLIC constructor with no bypass, which is
    exactly what the roadmap said no constructor path produces.
    """
    mutant = load("rc_vec", [(VEC_ANCHOR, VEC_MUTANT)])
    vector = mutant.Vector(
        (mutant.RingElement.from_coeffs(SMALL_COEFFS, SMALL),
         mutant.RingElement.from_coeffs(BIG_COEFFS, BIG)),
        SMALL)

    assert [element.params.q for element in vector.elements] == [SMALL.q, BIG.q], (
        "two different rings inside one Vector")
    assert vector.params.q == SMALL.q, (
        "the vector's own params name only the first, so every later product "
        "silently uses the wrong one for the second element")
    assert len(vector.elements) == vector.params.k, (
        "and the count check still passes, so the defect is invisible to it")


# -------------------------- SURVIVOR 3: verify_opening_fails_open_on_error


def test_an_opening_the_commitment_cannot_recompute_is_refused():
    """`verify_opening` must say NO when `commit` raises inside the try."""
    import pqct.ring_commitment as R

    matrix = _build(R, BIG)
    opening = R.Opening(_vector(R, (1,) * 8, SMALL),
                        R.RingElement.from_coeffs((5,) * 8, BIG))

    assert R.verify_opening(_commitment(R, BIG), opening, matrix,
                            _generator(R, BIG)) is False


def test_control_the_fail_open_mutant_accepts_the_same_commitment():
    """NEGATIVE CONTROL: `return True` in the except branch accepts it.

    The commitment handed in here was made over nothing; the opening cannot be
    recomputed because its randomness lives in another ring. The shipped
    verifier refuses, the mutant vouches for it.
    """
    mutant = load("rc_open", [(FAILOPEN_ANCHOR, FAILOPEN_MUTANT)])
    matrix = _build(mutant, BIG)
    opening = mutant.Opening(_vector(mutant, (1,) * 8, SMALL),
                             mutant.RingElement.from_coeffs((5,) * 8, BIG))

    assert mutant.verify_opening(
        _commitment(mutant, BIG), opening, matrix,
        _generator(mutant, BIG)) is True


def test_the_scalar_valued_path_still_accepts_so_the_arm_above_is_not_a_broken_verifier():
    """CONTROL on the opposite side: the honest path is still True.

    Without this, "shipped returns False" would also be satisfied by a verifier
    that returns False for everything, and the survivor arm would measure
    nothing.
    """
    import pqct.ring_commitment as R

    matrix = _build(R, BIG)
    randomness = _vector(R, (1,) * 8, BIG)
    message = R.RingElement.from_coeffs((5,) * 8, BIG)
    commitment = R.commit(matrix, randomness, message, _generator(R, BIG))

    assert R.verify_opening(commitment, R.Opening(randomness, message), matrix,
                            _generator(R, BIG)) is True


# -------------------- SURVIVOR 4: matrix_vector_param_mismatch_accepted
#                                -- PROVABLY REDUNDANT, not a hole


def test_removing_the_mul_vector_guard_alone_changes_nothing():
    """The campaign reports this mutant as surviving. It survives because a
    SECOND guard refuses the same input, not because the input is unreachable.
    """
    import pqct.ring_commitment as R

    def cross(matrix_params, vector_params, module):
        return _build(module, matrix_params).mul_vector(
            _vector(module, (1,) * 8, vector_params))

    assert _raises(lambda: cross(BIG, SMALL, R)) == "ValueError"

    mutant = load("rc_mv", [(MATVEC_ANCHOR, MATVEC_MUTANT)])
    assert _raises(lambda: cross(BIG, SMALL, mutant)) == "ValueError", (
        "with its own guard deleted, mul_vector STILL refuses: the refusal was "
        "never this guard's")


def test_control_the_refusal_belongs_to_same_params_so_the_guard_is_redundant():
    """NEGATIVE CONTROL: delete BOTH guards and the input is finally accepted.

    This is what separates a redundant guard from an unreachable one. The input
    IS reachable -- `mul_vector`'s own check just never gets to decide.
    """
    both = load("rc_mv_ring", [(MATVEC_ANCHOR, MATVEC_MUTANT),
                               (RING_ANCHOR, RING_MUTANT)])
    result = _build(both, BIG).mul_vector(_vector(both, (1,) * 8, SMALL))

    assert result.elements[0].coeffs == (12271, 12277, 12283, 0, 6, 12, 18, 24), (
        "the double mutant accepts and returns a well-formed Vector in the "
        "WRONG ring, which is what the single mutant could not reach")
    assert result.params.q == BIG.q, (
        "the product claims the matrix's ring while its operands were mixed")


# ---------------------- SURVIVOR 5: from_rows_length_not_checked
#                                -- PROVABLY REDUNDANT, not a hole


def test_removing_the_from_rows_count_guard_alone_changes_nothing():
    """Same shape as the one above, one constructor over."""
    import pqct.ring_commitment as R

    def short(module):
        return module.Vector.from_rows(((1,) * 8,), BIG)      # k == 2

    assert _raises(lambda: short(R)) == "EncodingError"

    mutant = load("rc_rows", [(FROM_ROWS_ANCHOR, FROM_ROWS_MUTANT)])
    assert _raises(lambda: short(mutant)) == "EncodingError", (
        "the constructor's own count check catches it, so from_rows' guard "
        "never decides anything")


def test_control_both_count_guards_removed_is_what_accepts_a_short_vector():
    """NEGATIVE CONTROL: peel both and a k-1 row list becomes a Vector."""
    both = load("rc_rows_ctor", [(FROM_ROWS_ANCHOR, FROM_ROWS_MUTANT),
                                 (VECTOR_CTOR_ANCHOR, VECTOR_CTOR_MUTANT)])
    vector = both.Vector.from_rows(((1,) * 8,), BIG)

    assert len(vector.elements) == 1
    assert vector.params.k == 2, (
        "a Vector that states k=2 and holds one element, which every later "
        "zip in this module would silently truncate against")
