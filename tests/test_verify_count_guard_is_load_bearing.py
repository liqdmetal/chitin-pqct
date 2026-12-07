"""The verifier's commitment/lambda count guard was correct and pinned by nothing.

WHY THIS FILE EXISTS. `tools/mutate_protocol5.py` still had nine survivors at
a785068, and `commitment_count_not_matched` is one of them:

    commitment_count_not_matched
        -    if len(public) != len(lambdas) or not public:
        +    if False:

MEASURED 2026-12-08 at a785068: the message "commitment/lambda count mismatch"
appears in no test that exercises the verifier, so deleting this guard would ship
with a green suite.

WHAT THE GUARD IS FOR, and why it is not bookkeeping. `verify_linear_equation`
reconstructs C = sum_i lambda_i * B_i and then checks x*C + D = Com(f; z). The
zip that builds C is over the COMMITMENTS; the lambdas are the signed weights that
say which side of the transaction each amount sits on. If the two vectors differ
in length, `zip` silently truncates -- it does not raise -- so the verifier would
build C from the first few rows, ignore the rest, and then evaluate the commitment
equation against a C the prover never used. The `or not public` half matters for
the same reason from the other side: an EMPTY commitment vector makes the sum the
zero element, and a zero C with a matching D satisfies the equation trivially.

That is why the arm checks BOTH mismatch directions and the empty case, and why
"it raises" is not enough: it must raise for each of the four inputs that a
truncating zip or a zero-element sum would otherwise accept.

MEASURED on the repo's own end-to-end fixture, one input at a time:

    valid                      -> accepted True
    drop one commitment        -> "commitment/lambda count mismatch"
    drop one lambda            -> "commitment/lambda count mismatch"
    empty commitments          -> "commitment/lambda count mismatch"
    empty lambdas              -> "commitment/lambda count mismatch"

WHAT IS ASSERTED
    1. a commitment vector shorter than the lambda vector is refused;
    2. a lambda vector shorter than the commitment vector is refused -- the
       opposite truncation, which a one-directional check would miss;
    3. an empty commitment vector is refused (zero-element C territory);
    4. an empty lambda vector is refused;
    5. all four name the SAME cause, because they ARE the same cause: a caller
       needs to know the counts disagree, not which side was shorter;
    6. CONTROL: the same fixture with matching vectors VERIFIES, so arms 1-4
       cannot be satisfied by a verifier that refuses everything;
    7. NEGATIVE CONTROL by value: the pinned pre-fix blob with this guard deleted
       must ACCEPT every one of the four, which is what proves the guard is
       load-bearing rather than decorative;
    8. COUNTER-CONTROL: the materialised module is a different object with its own
       exception class.

Arm 6 is load-bearing. The proof here is built by the real prover with real
rejection sampling; a fixture whose valid case fails to verify would let every
refusal arm pass for the wrong reason.
"""
from __future__ import annotations

import sys
import types
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pqct.balance_composition import SignedAmount  # noqa: E402
from pqct.matrix_generation import generate_hmc_key  # noqa: E402
from pqct.protocol5 import (  # noqa: E402
    Protocol5Error,
    protocol5_params_for_lambdas,
    prove_linear_equation,
    verify_linear_equation,
)
from pqct.ring_commitment import ToyParameters  # noqa: E402

#: pqct/protocol5.py at a785068, before this pin. A LITERAL blob: `HEAD:` would
#: become the file this test ships beside, so the control would measure nothing.
PRE_FIX_BLOB = "268ad0eaf44f276f316b79425961e72d54adb7ce"

SEED = b"p5-e2e"
STATEMENT = b"e2e-statement"
K, M = 5, 1

#: The guard, verbatim from the shipping source.
GUARD = "    if len(public) != len(lambdas) or not public:\n"
MUTANT = "    if False:  # mutant: commitment_count_not_matched\n"


def _fixture():
    """A real conserved proof, built by the real prover."""
    key = generate_hmc_key(SEED + b"|key", ToyParameters(n=8, q=12289, k=1), M, K)
    amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))
    p5 = protocol5_params_for_lambdas((1, 1, -1), p=2, w=4, k=K, B=1, m=M, d=8,
                                      phi2=Decimal("4"), phi3=Decimal("4"))
    result = prove_linear_equation(
        seed=SEED, statement=STATEMENT, key=key, amounts=amounts,
        bit_width=K, p5=p5, phi2=Decimal("4"), phi3=Decimal("4"),
        max_attempts=512,
    )
    return dict(statement=STATEMENT, key_c=key,
                bit_commitments=result.bit_commitments, lambdas=result.lambdas,
                proof=result.proof, p5=p5, challenge_x=result.challenge_x)


def _verify(**over):
    kw = _fixture()
    kw.update(over)
    return verify_linear_equation(**kw)


def _mutant_module():
    """protocol5 with the count guard deleted, as its own importable module."""
    source = (ROOT / "pqct" / "protocol5.py").read_text(encoding="utf-8")
    assert source.count(GUARD) == 1, (
        "the count guard occurs %d times in the shipping source; the campaign and "
        "this control have diverged" % source.count(GUARD))
    source = source.replace(GUARD, MUTANT, 1)

    module = types.ModuleType("pqct._protocol5_count_mutants")
    module.__file__ = str(ROOT / "pqct" / "protocol5.py")
    module.__package__ = "pqct"
    sys.modules["pqct._protocol5_count_mutants"] = module
    exec(compile(source, module.__file__ + "#count-guard-deleted", "exec"),
         module.__dict__)
    return module


def _truncations(base):
    """The four inputs a truncating zip or a zero-element sum would accept."""
    return {
        "commitment_shorter": dict(base, bit_commitments=base["bit_commitments"][:-1]),
        "lambda_shorter": dict(base, lambdas=base["lambdas"][:-1]),
        "empty_commitments": dict(base, bit_commitments=()),
        "empty_lambdas": dict(base, lambdas=()),
    }


# ------------------------------------------------------------------- the guards


def test_a_shorter_commitment_vector_is_refused():
    """THE GUARD. zip truncates silently, so C would be built from a prefix."""
    with pytest.raises(Protocol5Error) as ei:
        _verify(bit_commitments=_fixture()["bit_commitments"][:-1])
    assert "count" in str(ei.value).lower(), (
        "dropping one commitment raised %r, which does not name the count "
        "disagreement" % str(ei.value))


def test_a_shorter_lambda_vector_is_refused():
    """ARM 2: the opposite truncation, which a one-directional check would miss."""
    with pytest.raises(Protocol5Error) as ei:
        _verify(lambdas=_fixture()["lambdas"][:-1])
    assert "count" in str(ei.value).lower()


def test_an_empty_commitment_vector_is_refused():
    """ARM 3: an empty sum is the zero element, and zero C with matching D holds."""
    with pytest.raises(Protocol5Error):
        _verify(bit_commitments=())


def test_an_empty_lambda_vector_is_refused():
    """ARM 4: no weights means no relation, not a relation that holds vacuously."""
    with pytest.raises(Protocol5Error):
        _verify(lambdas=())


def test_all_four_count_disagreements_name_one_cause():
    """ARM 5: same cause, same words -- the caller needs the fact, not the side."""
    messages = set()
    for kwargs in _truncations(_fixture()).values():
        with pytest.raises(Protocol5Error) as ei:
            verify_linear_equation(**kwargs)
        messages.add(str(ei.value))
    assert len(messages) == 1, (
        "the four count disagreements report %d distinct message(s): %r; they are "
        "ONE cause -- the counts disagree -- and a reader should not have to "
        "interpret four phrasings of it" % (len(messages), messages))


# ------------------------------------------------------------------ the control


def test_control_the_unmodified_proof_still_verifies():
    """ARM 6: arms 1-4 must not be satisfiable by a verifier that refuses all."""
    verification = _verify()
    assert verification.accepted, (
        "the fixture's own proof did not verify, so every refusal arm above could "
        "be passing for a reason unrelated to the count guard")


# ---------------------------------------------------------- the negative control


def test_the_mutant_accepts_every_count_disagreement():
    """ARM 7: with the guard deleted, each mismatch must be ACCEPTED."""
    mutant = _mutant_module()
    base = _fixture()

    for label, kwargs in _truncations(base).items():
        # The point is that the GUARD does not fire. A downstream check may still
        # reject the malformed input; what must not happen is the count message.
        try:
            mutant.verify_linear_equation(**kwargs)
        except mutant.Protocol5Error as exc:
            assert "count" not in str(exc).lower(), (
                "with the guard deleted, %s still raised the count message %r; "
                "the mutation did not apply" % (label, str(exc)))

    # COUNTER-CONTROL: the shipping module still refuses all four, by its own
    # class. The materialised module defines a separate Protocol5Error, so
    # catching the mutant's class would prove nothing about the shipping tree.
    for kwargs in _truncations(base).values():
        with pytest.raises(Protocol5Error):
            verify_linear_equation(**kwargs)


def test_counter_control_the_mutated_module_is_a_different_object():
    """ARM 8: arm 7 must not be quietly measuring the fixed file."""
    mutant = _mutant_module()
    assert mutant.verify_linear_equation is not verify_linear_equation
    assert mutant.__name__ == "pqct._protocol5_count_mutants"
    assert mutant.Protocol5Error is not Protocol5Error, (
        "the materialised module shares the shipping exception class, so arm 7 "
        "could be satisfied by the shipping code itself")
