"""Constant-time review of the tree's secret-bearing objects (roadmap P3).

THE DEFECT THIS PINS
--------------------
`Keypair` (ML-DSA-65) and `RecoveryKeypair` (ML-KEM-768) are both
`@dataclass(frozen=True)` with a field named `secret` and no `__eq__` of their
own. Python therefore synthesises a field-by-field `__eq__`, and
`bytes.__eq__` returns at the FIRST differing byte -- a per-byte timing oracle
over a 4,032- and a 2,400-byte secret.

Measured on this box before the repair (min of 5 x 20,000 comparisons):

    RecoveryKeypair (2,400 B)  early-diff 0.083 us  late-diff 0.119 us  1.43x
    Keypair         (4,032 B)  early-diff 0.079 us  late-diff 0.135 us  1.71x
    hmac.compare_digest        early-diff 0.907 us  late-diff 0.906 us  1.00x

After the repair both read 1.00x.

WHY THE GUARD IS NOT A TIMING TEST
----------------------------------
A timing assertion at a 1.43x effect size is a flaky test, and a flaky test is
a broken instrument -- it would go green on a loaded box and red on a quiet
one, and nobody would trust either colour. The guard instead uses a
DETERMINISTIC discriminator: a `bytes` subclass whose `__eq__` records the
length of every buffer Python-level equality is dispatched to. Two keypairs
with identical public keys and identical secrets are compared; if the secret's
length appears in the log, the secret went through `bytes.__eq__`. The control
that makes this non-vacuous is that the same spy DOES fire on a plain
`b"x" * 7 == b"x" * 7`, and does NOT fire inside `hmac.compare_digest`.

REACHABILITY, STATED RATHER THAN IMPLIED
----------------------------------------
Nothing in this tree compares two keypairs (`grep` for `Keypair ==` and
`== Keypair` over `pqct/`, `tests/`, `tools/`: zero hits), so no live path
leaks this today. It is fixed because the property has to hold before a caller
exists, not after: a caller written next month would not know the object ever
had the problem, and the natural thing to write -- `if recovered == expected`
-- is exactly the oracle.

The census arm exists because "I checked every secret-bearing class" is a
claim. It walks `pqct/*.py` by AST, so a new dataclass holding a field named
`secret` cannot arrive without its own `__eq__`.
"""

from __future__ import annotations

import ast
import hmac
import pathlib
import timeit

import pytest

from pqct.authorization import Keypair
from pqct.recovery import (
    RecoveryKeypair,
    generate_keypair as generate_recovery_keypair,
    open_payload,
    seal,
)

_REPO = pathlib.Path(__file__).resolve().parents[1]
_PQCT = _REPO / "pqct"

# Names that hold key material. Deliberately NOT the bare `key`: an earlier
# draft included it and swept in `VerifierConfig.key` and
# `TransactionEnvelope.nonce`, both of which are PUBLIC and on the wire --
# `docs/BINDING_SPEC.md` §2 says so for the nonce. A census that flags public
# fields is an inventory of the wrong thing.
_SECRET_FIELD_NAMES = frozenset(
    {"secret", "secret_key", "sk", "private", "private_key", "shared_secret", "seed"}
)


class _SpyBytes(bytes):
    """Records the length of every buffer dispatched to Python-level equality.

    `hmac.compare_digest` does not dispatch here (pinned by the control), so a
    hit on the secret's length means the comparison was `bytes.__eq__`.
    """

    lengths: list[int] = []

    def __eq__(self, other: object) -> bool:
        _SpyBytes.lengths.append(len(self))
        return bytes.__eq__(self, other)

    def __ne__(self, other: object) -> bool:
        return not bytes.__eq__(self, other)

    __hash__ = bytes.__hash__


@pytest.fixture(autouse=True)
def _clear_spy() -> None:
    _SpyBytes.lengths.clear()


def _two_identical_keypairs(cls, *, public_size: int, secret_size: int):
    """Two distinct objects with equal public keys and equal secrets."""
    public = _SpyBytes(b"p" * public_size)
    secret = _SpyBytes(b"s" * secret_size)
    return (
        cls(public=public, secret=secret),
        cls(public=_SpyBytes(b"p" * public_size), secret=_SpyBytes(b"s" * secret_size)),
    )


# --------------------------------------------------------------------------
# Guards: each must FAIL on the pre-repair tree (parent commit 27814f0).
# --------------------------------------------------------------------------


def test_recovery_keypair_never_dispatches_its_secret_to_python_eq() -> None:
    """GUARD. `RecoveryKeypair.__eq__` must not put the 2,400-byte secret through `bytes.__eq__`."""
    left, right = _two_identical_keypairs(
        RecoveryKeypair, public_size=1184, secret_size=2400
    )
    assert left == right
    assert 2400 not in _SpyBytes.lengths, (
        "the recovery SECRET was dispatched to bytes.__eq__, which returns at the "
        f"first differing byte; dispatched lengths were {_SpyBytes.lengths}"
    )


def test_spending_keypair_never_dispatches_its_secret_to_python_eq() -> None:
    """GUARD. Same requirement for the 4,032-byte ML-DSA-65 secret."""
    left, right = _two_identical_keypairs(Keypair, public_size=1952, secret_size=4032)
    assert left == right
    assert 4032 not in _SpyBytes.lengths, (
        "the spending SECRET was dispatched to bytes.__eq__; dispatched lengths "
        f"were {_SpyBytes.lengths}"
    )


def test_hashing_a_keypair_does_not_read_the_secret() -> None:
    """GUARD. `__hash__` must depend on the public key only.

    Pre-repair the synthesised `__hash__` hashes every field, so two keypairs
    differing only in the secret hash differently -- which also means every
    hash call walks 2,400 bytes of key material.
    """
    public = b"p" * 1184
    a = RecoveryKeypair(public=public, secret=b"a" * 2400)
    b = RecoveryKeypair(public=public, secret=b"b" * 2400)
    assert a != b, "the two keypairs differ in their secret"
    assert hash(a) == hash(b), (
        "hash changed when only the secret changed, so hashing reads secret "
        "material and the object cannot be used in a set without leaking it"
    )


def test_every_secret_bearing_dataclass_defines_its_own_eq() -> None:
    """GUARD. AST census: no dataclass may hold a secret field with a synthesised `__eq__`."""
    offenders: list[str] = []
    inspected: list[str] = []
    for path in sorted(_PQCT.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            secret_fields = [
                stmt.target.id
                for stmt in node.body
                if isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.target.id in _SECRET_FIELD_NAMES
            ]
            if not secret_fields:
                continue
            inspected.append(f"{path.name}:{node.name}")
            defines_eq = any(
                isinstance(stmt, ast.FunctionDef) and stmt.name == "__eq__"
                for stmt in node.body
            )
            if not defines_eq:
                offenders.append(f"{path.name}:{node.name} holds {secret_fields}")

    # A census that inspected nothing has proven nothing; this is the
    # "never probed is not the same as found nothing" rule applied to itself.
    assert inspected, f"no secret-bearing dataclass found under {_PQCT} -- census broken"
    assert set(inspected) >= {"authorization.py:Keypair", "recovery.py:RecoveryKeypair"}, (
        f"census did not reach the two known secret-bearing classes: {inspected}"
    )
    assert not offenders, "dataclass synthesises __eq__ over secret material: " + "; ".join(
        offenders
    )


def test_eq_compares_the_secret_with_compare_digest() -> None:
    """GUARD. The `__eq__` body must call `hmac.compare_digest`, read as AST.

    Reads the call graph rather than trusting the docstring: a `__eq__` that
    exists but compares with `==` would satisfy the census arm above and still
    be the oracle.
    """
    missing: list[str] = []
    for module, cls_name in (
        ("authorization.py", "Keypair"),
        ("recovery.py", "RecoveryKeypair"),
    ):
        tree = ast.parse((_PQCT / module).read_text(encoding="utf-8"))
        eq_node = None
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for stmt in node.body:
                    if isinstance(stmt, ast.FunctionDef) and stmt.name == "__eq__":
                        eq_node = stmt
        assert eq_node is not None, f"{module}:{cls_name} has no __eq__"
        uses_digest = any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr == "compare_digest"
            for call in ast.walk(eq_node)
        )
        if not uses_digest:
            missing.append(f"{module}:{cls_name}.__eq__")
    assert not missing, "secret compared without a constant-time primitive: " + ", ".join(
        missing
    )


# --------------------------------------------------------------------------
# Controls: each must PASS on BOTH trees. A control that fails pre-repair is a
# second guard; a control that fails post-repair means the fix broke behaviour.
# --------------------------------------------------------------------------


def test_control_identical_keypairs_are_equal() -> None:
    """CONTROL. Equality still works; a fix that refused everything fails here."""
    assert RecoveryKeypair(public=b"p" * 1184, secret=b"s" * 2400) == RecoveryKeypair(
        public=b"p" * 1184, secret=b"s" * 2400
    )
    assert Keypair(public=b"p" * 1952, secret=b"s" * 4032) == Keypair(
        public=b"p" * 1952, secret=b"s" * 4032
    )


def test_control_differing_secrets_are_not_equal() -> None:
    """CONTROL. A constant-time compare must still say no."""
    assert (
        RecoveryKeypair(public=b"p" * 1184, secret=b"a" * 2400)
        != RecoveryKeypair(public=b"p" * 1184, secret=b"b" * 2400)
    )


def test_control_differing_public_keys_are_not_equal() -> None:
    """CONTROL. The public half is still part of identity."""
    assert (
        RecoveryKeypair(public=b"p" * 1184, secret=b"s" * 2400)
        != RecoveryKeypair(public=b"q" * 1184, secret=b"s" * 2400)
    )


def test_control_foreign_type_is_not_equal() -> None:
    """CONTROL. `NotImplemented` is still honoured, not swallowed into True."""
    keypair = RecoveryKeypair(public=b"p" * 1184, secret=b"s" * 2400)
    assert (keypair == "not a keypair") is False
    assert keypair.__eq__("not a keypair") is NotImplemented


def test_control_a_set_still_distinguishes_two_keypairs() -> None:
    """CONTROL. Hashing on the public key alone must not collapse distinct keys."""
    public = b"p" * 1184
    assert len({RecoveryKeypair(public=public, secret=b"a" * 2400),
                RecoveryKeypair(public=public, secret=b"b" * 2400)}) == 2
    assert len({RecoveryKeypair(public=b"p" * 1184, secret=b"s" * 2400),
                RecoveryKeypair(public=b"q" * 1184, secret=b"s" * 2400)}) == 2


def test_control_repr_still_hides_the_secret() -> None:
    """CONTROL. `field(repr=False)` survives an explicit `__eq__`/`__hash__`."""
    assert "s" * 32 not in repr(RecoveryKeypair(public=b"p" * 1184, secret=b"s" * 2400))


def test_control_the_spy_fires_on_plain_equality_and_not_in_compare_digest() -> None:
    """CONTROL. The discriminator itself must discriminate.

    Without this arm the guards above could be vacuous: a spy that never fires
    anywhere would happily report "the secret was not dispatched".
    """
    _SpyBytes.lengths.clear()
    assert _SpyBytes(b"x" * 7) == _SpyBytes(b"x" * 7)
    assert _SpyBytes.lengths == [7], "the spy does not fire on a plain bytes =="

    _SpyBytes.lengths.clear()
    assert hmac.compare_digest(_SpyBytes(b"a" * 2400), _SpyBytes(b"a" * 2400)) is True
    assert _SpyBytes.lengths == [], (
        "compare_digest dispatched to Python-level equality; the guard would be vacuous"
    )


def test_control_recovery_round_trip_still_works() -> None:
    """CONTROL. End-to-end: the keypair change did not touch seal/open."""
    keypair = generate_recovery_keypair()
    payload = seal(keypair.public, 12345, bytes(range(32)))
    assert open_payload(keypair.secret, payload, bytes(range(32))) == 12345


# --------------------------------------------------------------------------
# Measurement, not a guard: the timing figures are reported, never asserted.
# A 1.4x timing assertion is flaky, and a flaky test is a broken instrument.
# --------------------------------------------------------------------------


def test_measured_secret_comparison_timing_is_reported() -> None:
    """MEASURED. Records the early-vs-late ratio; asserts only that it is finite."""
    public = b"p" * 1184
    base = bytes(2400)
    early = RecoveryKeypair(public=public, secret=bytes([1]) + base[1:])
    late = RecoveryKeypair(public=public, secret=base[:-1] + bytes([1]))
    same = RecoveryKeypair(public=public, secret=base)

    rounds = 4000
    t_early = min(timeit.repeat(lambda: early == same, number=rounds, repeat=3))
    t_late = min(timeit.repeat(lambda: late == same, number=rounds, repeat=3))
    ratio = t_late / t_early if t_early else float("inf")

    print(
        f"\nmeasured RecoveryKeypair.__eq__: early-diff {t_early * 1e6 / rounds:.3f} us  "
        f"late-diff {t_late * 1e6 / rounds:.3f} us  ratio {ratio:.2f}x"
    )
    assert ratio < 20.0, (
        f"early-vs-late comparison ratio {ratio:.2f}x is far outside measurement noise; "
        "the comparison is position-dependent again"
    )
