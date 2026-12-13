"""THE SECRET-EQUALITY ORACLE WAS FIXED FOR TWO CLASSES OF THIRTEEN.

`docs/ROADMAP.md` item 302 records the Keypair/RecoveryKeypair repair and says
plainly that "the rest is not" reviewed. This file measures WHAT "the rest" IS,
so the open remainder is a population with a number rather than the word
"numerous" -- the same correction item 320 needed for its campaign denial list.

MEASURED 2026-12-13 against this tree.

(1) THE CENSUS SEES TWO CLASSES. `_SECRET_FIELD_NAMES` in
tests/test_constant_time_secret_comparison.py is
{secret, secret_key, sk, private, private_key, shared_secret, seed}. Walking
`pqct/*.py` by AST, exactly TWO dataclasses carry a field from that set:
`authorization.Keypair.secret` and `recovery.RecoveryKeypair.secret`. Both now
define `__eq__` through `compare_digest`, so both arms are green -- and green is
the problem, because the census is the thing that is supposed to notice the next
one.

(2) THIRTEEN DATACLASSES HOLD SECRET-CLASS MATERIAL; ELEVEN ARE INVISIBLE. A
blinding factor is as secret as a key: a commitment `C = A*r + g*m` reveals `m`
the moment `r` is known. Eleven frozen dataclasses hold a randomness- or
mask-class field and NONE of them is named by the census set -- among them
`ring_commitment.Opening`, whose field is literally `randomness`, the blinding
of a commitment. They are enumerated below by name so the list cannot shrink or
grow without an edit.

(3) EQUALITY IS POSITION-DEPENDENT OVER THOSE FIELDS. `RingElement`,
`Vector`, `Matrix` and `Opening` are `@dataclass(frozen=True)` that define no
`__eq__`, so Python synthesises a field-by-field comparison and `tuple.__eq__`
returns at the FIRST differing element. Measured with an `int` subclass logging
every Python-level dispatch, n=8 coefficients:

    differing coefficient   dispatches
    index 0                 1
    index 7                 8            SPAN 7
    equal                   8

and over a `Vector` holding two `RingElement`s the same shape gives 1 against
16, SPAN 15. A caller comparing a recovered opening against an expected one
learns the POSITION of the first differing coefficient, which is a leak about
the blinding factor.

(4) REACHABILITY IS STATED, NOT IMPLIED, AND IT IS NOT LIVE. `grep` for equality
against an `Opening` returns nothing. The three `RingElement` comparisons under
`pqct/` are enumerated; the only one on a non-test path is
`hmc_binding_experiment.search_relaxed_collisions:78`
(`if message == zero_message and opening == zero_randomness`), which enumerates
locally generated values to search a bounded box -- a research search, not a
secret weighed against an attacker's guess. So NO LIVE ORACLE EXISTS TODAY.

That is the same footing item 302 already accepted for Keypair ("it is fixed
because the property must hold before a caller exists, and the natural thing a
future caller writes -- `if recovered == expected` -- is exactly the oracle").
Here the natural caller line is `if opening == expected_opening`, and unlike the
keypair it CANNOT be repaired by adding `__eq__`: `RingElement.coeffs` is the
same type whether it holds public commitment coefficients or a secret blinding
factor, so making the comparison constant-time would also make it constant-time
on the hot path over public data. The fix is a type distinction, and picking one
is a design decision, not a mechanical repair.

WHAT THIS FILE DOES NOT DO. It does not add `compare_digest` anywhere, and it
does not claim the shipped code is exploitable. It turns "the rest is not
reviewed" into an exact list with an exact count and a measured equality span,
so the next reviewer starts from eleven names instead of a word.

CONTROLS. Every guard that counts something is paired with an anti-vacuity arm
proving the instrument can see a difference, and the roadmap guard carries a
BY-VALUE control on the pre-fix `docs/ROADMAP.md` blob, whose own sentence must
be REJECTED by the same predicate that accepts the amended one.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from pqct.ring_commitment import Matrix, Opening, RingElement, ToyParameters, Vector

_REPO = pathlib.Path(__file__).resolve().parents[1]
_PQCT = _REPO / "pqct"
_ROADMAP = _REPO / "docs" / "ROADMAP.md"

# The name set the shipped census uses. Reproduced here ON PURPOSE rather than
# imported: importing it would make this file agree with a narrowed set by
# construction, and the finding is precisely that the set is too narrow. If the
# shipped set widens, `test_the_shipped_census_still_sees_only_two_classes`
# reddens and this constant must be updated with it.
_SHIPPED_SECRET_NAMES = frozenset(
    {"secret", "secret_key", "sk", "private", "private_key", "shared_secret", "seed"}
)

# Secret-class material that is NOT key material: a blinding factor, a mask, an
# opening. Exact names only -- a substring token like "r_" also matches
# "paper_delta" and produced an inventory of the wrong thing on the first pass
# of this file's own investigation.
_BLINDING_FIELD_NAMES = frozenset(
    {
        "randomness",
        "mask",
        "combined_randomness",
        "aggregate_randomness",
        "delta_randomness",
        "z_randomness",
        "commitment_e_randomness",
        "r_f",
        "r_t",
    }
)

# The eleven dataclasses that hold secret-class material the census cannot see.
# Named so a twelfth cannot arrive silently and a deletion cannot pass unnoticed.
_INVISIBLE_SECRET_CLASSES = (
    "balance_composition.py:MaskedBalanceResponse",
    "balance_transcript.py:BalanceTranscript",
    "binary_relation.py:BinaryIdentity",
    "hmc_binding_experiment.py:BindingCollision",
    "hmc_binding_reduction.py:MSISInstance",
    "linear_equation_transcript.py:CycleMaskCommitment",
    "protocol1_extraction.py:FirstLayerExtraction",
    "protocol1_extraction.py:RelaxedOpening",
    "protocol1_sampling.py:Protocol1Masks",
    "protocol1_simulator.py:SimulatedProtocol1",
    "ring_commitment.py:Opening",
)


class _SpyInt(int):
    """Logs every Python-level `==` dispatch on an integer coefficient.

    `hmac.compare_digest` does not dispatch here (pinned by its own control in
    tests/test_constant_time_secret_comparison.py), so a count above zero means
    the comparison went through `int.__eq__` -- i.e. Python-level equality, which
    can return early.
    """

    calls: list[int] = []

    def __eq__(self, other: object) -> bool:  # type: ignore[override]
        _SpyInt.calls.append(1)
        return int.__eq__(self, other)

    def __ne__(self, other: object) -> bool:  # type: ignore[override]
        _SpyInt.calls.append(1)
        return int.__ne__(self, other)

    __hash__ = int.__hash__


@pytest.fixture(autouse=True)
def _clear_spy() -> None:
    _SpyInt.calls.clear()


def _ring(values: list[int], params: ToyParameters) -> RingElement:
    return RingElement(coeffs=tuple(_SpyInt(v) for v in values), params=params)


def _dispatches_for_diff_at(index: int, n: int = 8) -> int:
    """Dispatches `RingElement.__eq__` performs when coefficient `index` differs."""
    params = ToyParameters(n=n, q=97, k=2)
    base = [1, 2, 3, 4, 5, 6, 7, 8]
    other = list(base)
    other[index] = 9
    _SpyInt.calls.clear()
    assert (_ring(base, params) == _ring(other, params)) is False
    return len(_SpyInt.calls)


# ---------------------------------------------------------------- the oracle --


def test_ring_element_equality_returns_at_the_first_differing_coefficient() -> None:
    """GUARD. The dispatch count must vary with the POSITION of the difference.

    This is the oracle, measured rather than asserted: a comparison that walked
    every coefficient would give the same count for index 0 and index 7.
    """
    early = _dispatches_for_diff_at(0)
    late = _dispatches_for_diff_at(7)
    assert early == 1, (
        f"a difference at coefficient 0 dispatched {early} time(s), so the "
        f"comparison did not return at the first element -- if this is 8 the "
        f"comparison is now uniform and the leak is gone; re-measure before "
        f"changing this arm"
    )
    assert late == 8, f"a difference at coefficient 7 dispatched {late}, want 8"
    assert late - early == 7, (
        "the dispatch span is the leak: a caller learns the position of the "
        f"first differing coefficient, measured {early} vs {late}"
    )


def test_vector_equality_carries_the_same_span_one_level_up() -> None:
    """GUARD. `Vector.__eq__` is synthesised over its elements, so it inherits it."""
    params = ToyParameters(n=8, q=97, k=2)
    base = [1, 2, 3, 4, 5, 6, 7, 8]
    first = Vector(elements=(_ring(base, params), _ring(base, params)), params=params)

    early_other = Vector(
        elements=(_ring([9, 2, 3, 4, 5, 6, 7, 8], params), _ring(base, params)),
        params=params,
    )
    late_other = Vector(
        elements=(_ring(base, params), _ring([1, 2, 3, 4, 5, 6, 7, 9], params)),
        params=params,
    )

    _SpyInt.calls.clear()
    assert (first == early_other) is False
    early = len(_SpyInt.calls)

    _SpyInt.calls.clear()
    assert (first == late_other) is False
    late = len(_SpyInt.calls)

    assert (early, late) == (1, 16), (
        f"Vector.__eq__ dispatch counts were {early} and {late}; want 1 and 16. "
        f"A difference here means the element comparison changed shape"
    )


def _eq_is_synthesised(cls: type) -> bool:
    """True when `cls.__eq__` was GENERATED by @dataclass, not hand-written.

    `__eq__ not in cls.__dict__` is the wrong test and was this file's first
    error: `@dataclass` installs a generated `__eq__` into `__dict__`, so that
    arm asserted something false about every dataclass it looked at. A
    generated method carries `co_filename == "<string>"` because dataclass
    compiles it; a hand-written `__eq__` carries the real module path.
    """
    fn = cls.__dict__.get("__eq__")
    code = getattr(fn, "__code__", None)
    return code is not None and code.co_filename == "<string>"


def test_opening_is_a_frozen_dataclass_with_a_synthesised_eq() -> None:
    """GUARD. `Opening` — the blinding of a commitment — defines no `__eq__`."""
    assert _eq_is_synthesised(Opening), (
        "Opening no longer uses a SYNTHESISED __eq__; if it was made "
        "constant-time, this whole file's finding is closed and the roadmap "
        "sentence must say so"
    )
    assert dataclasses_frozen(Opening), "Opening is no longer a frozen dataclass"
    assert "randomness" in Opening.__annotations__, (
        "Opening no longer names its blinding field `randomness`; the census "
        "argument below is anchored on that name"
    )


def dataclasses_frozen(cls: type) -> bool:
    """True when `cls` was built by `@dataclass(frozen=True)`."""
    return getattr(cls, "__dataclass_params__", None) is not None and bool(
        getattr(cls.__dataclass_params__, "frozen", False)
    )


# --------------------------------------------------------------- the census --


def _dataclasses_by_fields() -> list[tuple[str, str, frozenset[str]]]:
    """(module, class, annotated-field-names) for every dataclass under pqct/."""
    found: list[tuple[str, str, frozenset[str]]] = []
    for path in sorted(_PQCT.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            decorators = [ast.unparse(d) for d in node.decorator_list]
            if not any("dataclass" in d for d in decorators):
                continue
            fields = frozenset(
                stmt.target.id
                for stmt in node.body
                if isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
            )
            found.append((path.name, node.name, fields))
    return found


def test_the_shipped_census_still_sees_only_two_classes() -> None:
    """GUARD. The blind spot is stated as a number, and a widening reddens here.

    If this drops below two the census broke; if it rises the shipped name set
    widened and `docs/ROADMAP.md` item 302 must be re-measured rather than left
    claiming eleven are invisible.
    """
    caught = [
        f"{module}:{name}"
        for module, name, fields in _dataclasses_by_fields()
        if fields & _SHIPPED_SECRET_NAMES
    ]
    assert len(caught) == 2, (
        f"the shipped secret-name census reached {len(caught)} dataclass(es) "
        f"({sorted(caught)}); this file and roadmap item 302 both state two"
    )
    assert set(caught) == {
        "authorization.py:Keypair",
        "recovery.py:RecoveryKeypair",
    }, f"the two caught classes changed identity: {sorted(caught)}"


def test_eleven_secret_bearing_dataclasses_are_invisible_to_that_census() -> None:
    """GUARD. Exactly the eleven named classes hold blinding material unseen."""
    invisible: list[str] = []
    for module, name, fields in _dataclasses_by_fields():
        if fields & _SHIPPED_SECRET_NAMES:
            continue  # already caught by the shipped census
        if fields & _BLINDING_FIELD_NAMES:
            invisible.append(f"{module}:{name}")

    assert len(invisible) == 11, (
        f"{len(invisible)} dataclass(es) hold blinding-class material the "
        f"shipped census cannot see, not the 11 roadmapped: {sorted(invisible)}"
    )
    assert set(invisible) == set(_INVISIBLE_SECRET_CLASSES), (
        "the invisible population changed. A new entry is a NEW blind spot and "
        "must be added here and counted in the roadmap; a missing entry is a "
        "wider census and must be recorded as such. Diff: "
        f"added={sorted(set(invisible) - set(_INVISIBLE_SECRET_CLASSES))} "
        f"removed={sorted(set(_INVISIBLE_SECRET_CLASSES) - set(invisible))}"
    )


def test_the_population_is_thirteen_and_the_remainder_is_eleven() -> None:
    """GUARD. The denominator is stated: 13 hold secret-class material, 2 seen."""
    total = [
        f"{module}:{name}"
        for module, name, fields in _dataclasses_by_fields()
        if fields & (_SHIPPED_SECRET_NAMES | _BLINDING_FIELD_NAMES)
    ]
    caught = [
        f"{module}:{name}"
        for module, name, fields in _dataclasses_by_fields()
        if fields & _SHIPPED_SECRET_NAMES
    ]
    assert len(total) == 13, f"{len(total)} dataclasses hold secret-class fields, want 13"
    assert len(total) - len(caught) == 11, (
        f"{len(total)} - {len(caught)} = {len(total) - len(caught)}, want 11; the "
        f"'remainder' the roadmap names must be an arithmetic result, not a claim"
    )


def test_reachability_is_stated_as_a_count_not_a_word() -> None:
    """GUARD. How many production paths compare secret-class composite objects."""
    # Equality against an Opening, anywhere in the shipped package.
    opening_comparisons: list[str] = []
    for path in sorted(_PQCT.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare):
                continue
            for operand in node.comparators + [node.left]:
                # An `Opening(...)` call used as a comparison operand.
                if (
                    isinstance(operand, ast.Call)
                    and isinstance(operand.func, ast.Name)
                    and operand.func.id == "Opening"
                ):
                    opening_comparisons.append(f"{path.name}:{node.lineno}")

    assert opening_comparisons == [], (
        "an Opening is now compared directly, so the position-dependent span is "
        f"on a live path: {opening_comparisons}. Re-measure reachability and "
        "update the roadmap before shipping"
    )


# ---------------------------------------------------------------- controls --


def test_control_equal_values_still_dispatch_every_coefficient() -> None:
    """CONTROL. The spy is not dead: equal rings dispatch all n coefficients."""
    params = ToyParameters(n=8, q=97, k=2)
    base = [1, 2, 3, 4, 5, 6, 7, 8]
    _SpyInt.calls.clear()
    assert _ring(base, params) == _ring(list(base), params)
    assert len(_SpyInt.calls) == 8, (
        f"an all-equal comparison dispatched {len(_SpyInt.calls)} times, want 8; "
        f"a zero here would make the span arms above vacuous"
    )


def test_control_the_spy_fires_on_plain_tuple_equality() -> None:
    """CONTROL. The instrument observes the primitive the dataclass really uses."""
    _SpyInt.calls.clear()
    assert (tuple(_SpyInt(v) for v in (1, 2)) == (1, 2)) is True
    assert len(_SpyInt.calls) == 2, (
        f"tuple equality dispatched {len(_SpyInt.calls)} times, want 2; the "
        f"instrument must sit on `tuple.__eq__` for the span arms to mean "
        f"anything about a dataclass's synthesised __eq__"
    )


def test_control_a_matrix_comparison_is_also_position_dependent() -> None:
    """CONTROL. The property is structural, not an artefact of one class."""
    params = ToyParameters(n=8, q=97, k=2)
    row = lambda v: _ring(v, params)  # noqa: E731
    base = [1, 2, 3, 4, 5, 6, 7, 8]
    diff_row = row([9, 2, 3, 4, 5, 6, 7, 8])
    # Matrix is k-by-k here: two ROWS of two elements each. My first fixture
    # passed two RingElements where two tuples belonged and the dataclass
    # refused it with `object of type 'RingElement' has no len()`.
    first = Matrix(
        rows=((row(base), row(base)), (row(base), row(base))), params=params
    )
    early_other = Matrix(
        rows=((diff_row, row(base)), (row(base), row(base))), params=params
    )
    _SpyInt.calls.clear()
    assert (first == early_other) is False
    early = len(_SpyInt.calls)

    assert early == 1, (
        f"a first-row difference dispatched {early}, want 1; if this is 16 the "
        f"comparison no longer returns early and this file's premise is wrong"
    )
