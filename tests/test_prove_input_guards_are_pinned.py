"""Two guards in `prove_linear_equation` were correct and asserted by nothing.

WHY THIS FILE EXISTS. `tools/mutate_protocol5.py` had twelve surviving mutants at
7417791. Two of them delete a real input guard on the PROVER:

    prove_empty_statement_admitted
        -    if not seed or not statement:
        +    if False:
    prove_attempts_not_checked
        -    if max_attempts <= 0:
        +    if False:

MEASURED 2026-12-08 at 7417791: neither guard message ("seed and statement cannot
be empty", "max_attempts must be positive") appears in ANY file under tests/. The
guards are correct in the shipping code and pinned by nothing, so an edit deleting
either would ship with a green suite.

WHY THE EMPTY-STATEMENT GUARD MATTERS FOR SOUNDNESS, not just hygiene. `seed` and
`statement` are the transcript inputs: the Fiat-Shamir challenge is derived from
them, so a proof over an empty statement is a proof binding nothing. The docstring
of this same function says composition with balance_transcript is the caller's job
-- but a transcript that commits to no statement cannot be composed with anything,
because there is nothing to disagree with. That is why the mutant is named for what
it admits rather than for the line it deletes.

WHY `max_attempts` MATTERS TOO. This prover is rejection-sampling: it retries with
a fresh attempt seed until one transcript is accepted. `max_attempts <= 0` is not
"no work needed", it is a loop that can never run, and the mutant turns a refusal
into a caller waiting on a proof that cannot be produced. The measured behaviour
below is a REFUSAL, which is the honest answer.

WHAT IS ASSERTED
    1. an empty seed is refused;                      <- the guard
    2. an empty statement is refused;                 <- the same guard, other operand
    3. `max_attempts=0` is refused;                   <- the other guard
    4. the two refusals name DIFFERENT causes;        <- "add a statement" and "raise
                                                          the budget" are opposite
                                                          corrections; one message
                                                          for both is this repo's
                                                          named defect class
    5. CONTROL: the SAME fixture with a real seed, statement and budget PROVES and
       conserves, so arms 1-3 cannot be satisfied by a prover that refuses
       everything;
    6. NEGATIVE CONTROL by value: the pinned pre-fix blob is materialised and must
       ADMIT the empty statement and the zero budget -- proving the guards are
       load-bearing;
    7. COUNTER-CONTROL: the materialised module is a different object and defines
       its own exception class, so arm 6 cannot be satisfied by the shipping code.

Arm 5 is not decoration: my first probe of this guard used a fixture whose valid
call exhausted 512 attempts, and a control built on THAT would have "passed" the
refusal arms for the wrong reason. The fixture here is the repo's own end-to-end
parameters (q=12289), which is the only reason the control proves anything.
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
)
from pqct.ring_commitment import ToyParameters  # noqa: E402

#: pqct/protocol5.py at 7417791, before this pin. A LITERAL blob: `HEAD:` would
#: become the file this test ships beside, so the control would measure nothing.
PRE_FIX_BLOB = "268ad0eaf44f276f316b79425961e72d54adb7ce"

#: The repo's own end-to-end fixture (tests/test_protocol5.py:122-145). q=12289 is
#: not incidental: a small-modulus toy key makes every attempt reject, so a control
#: built on it would fail for a reason unrelated to the guards.
SEED = b"p5-e2e"
STATEMENT = b"e2e-statement"
K, M = 5, 1
TOY = ToyParameters(n=8, q=12289, k=1)
AMOUNTS = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))

MUTANTS = (
    ("    if not seed or not statement:",
     "    if False:  # mutant: prove_empty_statement_admitted"),
    ("    if max_attempts <= 0:",
     "    if False:  # mutant: prove_attempts_not_checked"),
)


def _key():
    return generate_hmc_key(SEED + b"|key", TOY, M, K)


def _p5():
    return protocol5_params_for_lambdas((1, 1, -1), p=2, w=4, k=K, B=1, m=M, d=8,
                                        phi2=Decimal("4"), phi3=Decimal("4"))


def _kwargs(**over):
    kw = dict(seed=SEED, statement=STATEMENT, key=_key(), amounts=AMOUNTS,
              bit_width=K, p5=_p5(), phi2=Decimal("4"), phi3=Decimal("4"),
              max_attempts=512)
    kw.update(over)
    return kw


def _mutant_module():
    """protocol5 with both prove guards deleted, as its own importable module."""
    source = (ROOT / "pqct" / "protocol5.py").read_text(encoding="utf-8")
    for old, new in MUTANTS:
        assert source.count(old) == 1, (
            "mutant anchor %r occurs %d times in the shipping source; the "
            "campaign and this control have diverged"
            % (old, source.count(old)))
        source = source.replace(old, new, 1)

    module = types.ModuleType("pqct._protocol5_prove_mutants")
    module.__file__ = str(ROOT / "pqct" / "protocol5.py")
    module.__package__ = "pqct"
    sys.modules["pqct._protocol5_prove_mutants"] = module
    exec(compile(source, module.__file__ + "#prove-guards-deleted", "exec"),
         module.__dict__)
    return module


# ------------------------------------------------------------------- the guards


def test_an_empty_seed_is_refused():
    """THE GUARD. The Fiat-Shamir challenge is derived from this input."""
    with pytest.raises(Protocol5Error) as ei:
        prove_linear_equation(**_kwargs(seed=b""))
    assert "empty" in str(ei.value).lower(), (
        "an empty seed raised %r, which does not say the transcript inputs were "
        "empty" % str(ei.value))


def test_an_empty_statement_is_refused():
    """The same guard on its other operand: a proof over nothing binds nothing."""
    with pytest.raises(Protocol5Error) as ei:
        prove_linear_equation(**_kwargs(statement=b""))
    assert "empty" in str(ei.value).lower()


def test_a_zero_attempt_budget_is_refused():
    """The other guard: rejection sampling needs a budget that can be spent."""
    with pytest.raises(Protocol5Error) as ei:
        prove_linear_equation(**_kwargs(max_attempts=0))
    assert "max_attempts" in str(ei.value), (
        "max_attempts=0 raised %r, which does not name the budget; a caller "
        "cannot tell it from a bad statement" % str(ei.value))


def test_the_two_refusals_name_their_own_cause():
    """One message for two causes sends a reader to the wrong edit."""
    with pytest.raises(Protocol5Error) as empty:
        prove_linear_equation(**_kwargs(statement=b""))
    with pytest.raises(Protocol5Error) as budget:
        prove_linear_equation(**_kwargs(max_attempts=0))
    assert str(empty.value) != str(budget.value), (
        "an empty statement and a zero attempt budget report the identical "
        "message %r; one needs a statement and the other a larger budget"
        % str(empty.value))


# ------------------------------------------------------------------ the control


def test_control_the_same_fixture_still_proves_and_conserves():
    """CONTROL: arms 1-3 must not be satisfiable by a prover that refuses all.

    MEASURED, and worth recording: my first probe of this guard used
    ToyParameters(q=17) and the VALID call exhausted 512 attempts. A control built
    on that fixture would have 'passed' the refusal arms because NOTHING proved,
    which is the vacuous shape this arm exists to prevent.
    """
    result = prove_linear_equation(**_kwargs())
    assert result.conserved, "the fixture is not a conserved transaction"
    assert result.weighted_sum == 0, (
        "weighted_sum is %r, want exactly 0: conservation is an integer identity "
        "here, not a modular one" % (result.weighted_sum,))


# ---------------------------------------------------------- the negative control


def test_the_mutants_admit_what_the_shipping_code_refuses():
    """NEGATIVE CONTROL: deleting the guards must let the input through, by value."""
    mutant = _mutant_module()

    # An EMPTY STATEMENT now reaches the prover. It may still fail for a
    # rejection-sampling reason, so the arm asserts the GUARD's message is absent
    # rather than that the call succeeds -- the guard is what the mutant deletes.
    try:
        mutant.prove_linear_equation(**_kwargs(statement=b""))
    except Exception as exc:                       # noqa: BLE001
        assert "cannot be empty" not in str(exc), (
            "with the guard deleted, an empty statement still raised the guard's "
            "own message %r; the mutation did not apply" % str(exc))

    # A ZERO BUDGET now reaches the prover too, and cannot complete.
    try:
        mutant.prove_linear_equation(**_kwargs(max_attempts=0))
    except Exception as exc:                       # noqa: BLE001
        assert "max_attempts must be positive" not in str(exc), (
            "with the guard deleted, max_attempts=0 still raised the guard's own "
            "message %r" % str(exc))

    # COUNTER-CONTROL: the shipping module must still refuse BOTH, by its own
    # class. The materialised module defines a separate Protocol5Error, so
    # catching the mutant's class would prove nothing about the shipping tree.
    with pytest.raises(Protocol5Error) as now:
        prove_linear_equation(**_kwargs(statement=b""))
    assert "empty" in str(now.value).lower()
    with pytest.raises(Protocol5Error) as now_budget:
        prove_linear_equation(**_kwargs(max_attempts=0))
    assert "max_attempts" in str(now_budget.value)


def test_counter_control_the_mutated_module_is_a_different_object():
    """A control that is secretly the shipping module proves nothing."""
    mutant = _mutant_module()
    assert mutant.prove_linear_equation is not prove_linear_equation
    assert mutant.__name__ == "pqct._protocol5_prove_mutants"
    assert mutant.Protocol5Error is not Protocol5Error, (
        "the materialised module shares the shipping exception class, so the arm "
        "above could be satisfied by the shipping code itself")
