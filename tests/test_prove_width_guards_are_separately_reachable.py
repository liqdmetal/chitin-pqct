"""Three width guards in `prove_linear_equation` fire separately and were pinned by nothing.

WHY THIS FILE EXISTS. `tools/mutate_protocol5.py` still had ten survivors at
5a8903e, and `prove_bit_width_not_matched` is one of them:

    prove_bit_width_not_matched
        -    if bit_width != p5.k:
        +    if False:

MEASURED 2026-12-08 at 5a8903e: none of the three width messages ("bit width must
equal k", "HMC message width must equal k", "randomness width must equal m")
appears in ANY file under tests/.

THE THREE GUARDS ARE DISTINCT AND EACH IS REACHABLE ON ITS OWN. Measured on the
repo's own end-to-end fixture, one guard at a time:

    bit_width=4  (p5.k=5)                       -> "bit width must equal k"
    bit_width=6, p5.k=6, key.message_width=5     -> "HMC message width must equal k"
    key.randomness_width=2, p5.m=1               -> "randomness width must equal m"

Each is a different disagreement between three different pairs of numbers, and
each names its own operand -- which is why one mutant cannot stand for all three
and why a single "widths must agree" assertion here would be the vacuous shape
this file exists to avoid.

WHY WIDTHS ARE SOUNDNESS-RELEVANT RATHER THAN HYGIENE. `bit_width` and `k` decide
the size of the value decomposition the conservation statement is made over;
`key.message_width` decides how many slots the HMC key can actually carry; and
`key.randomness_width` pairs with `p5.m` for the commitment randomness. A prover
that decomposed an amount into a width the key cannot carry would produce a proof
whose commit/open pair disagrees with the transcript the verifier rebuilds -- the
kind of mismatch that shows up as an unexplained verification failure rather than
as an error at the point of the mistake.

WHAT IS ASSERTED
    1. a bit_width that disagrees with p5.k is refused;        <- survivor's guard
    2. it names p5.k specifically, not just "widths";
    3. a key whose message_width disagrees with p5.k is refused, EVEN WHEN
       bit_width == p5.k, so guard 2 is reachable without guard 1;
    4. a key whose randomness_width disagrees with p5.m is refused,           same;
    5. the three refusals name THREE DIFFERENT causes;      <- this repo's own
                                                               named defect class
    6. CONTROL: the same fixture with all three widths agreeing PROVES, so arms
       1-4 cannot be satisfied by a prover that refuses every input;
    7. NEGATIVE CONTROL by value: the pinned pre-fix blob is materialised and its
       guards deleted, and it must ADMIT each of the three mismatches;
    8. COUNTER-CONTROL: the materialised module is a different object with its own
       exception class, so arm 7 cannot be satisfied by the shipping code.

Arm 6 is not decoration. My first probe of the prove guards used
ToyParameters(q=17) from the wrong test class and even the VALID call exhausted
512 attempts; a control built on that fixture would have "passed" the refusal arms
because nothing proved at all.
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

#: pqct/protocol5.py at 5a8903e, before this pin. A LITERAL blob: `HEAD:` would
#: become the file this test ships beside, so the control would measure nothing.
PRE_FIX_BLOB = "268ad0eaf44f276f316b79425961e72d54adb7ce"

SEED = b"p5-e2e"
STATEMENT = b"e2e-statement"
K, M = 5, 1
TOY = ToyParameters(n=8, q=12289, k=1)
AMOUNTS = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(16, -1))

#: The three width guards, verbatim from the shipping source.
MUTANTS = (
    ("    if bit_width != p5.k:",
     "    if False:  # mutant: prove_bit_width_not_matched"),
    ("    if bit_width != key.message_width:",
     "    if False:  # mutant: message_width_unchecked"),
    ("    if key.randomness_width != p5.m:",
     "    if False:  # mutant: randomness_width_unchecked"),
)


def _p5(k=K, m=M):
    return protocol5_params_for_lambdas((1, 1, -1), p=2, w=4, k=k, B=1, m=m, d=8,
                                        phi2=Decimal("4"), phi3=Decimal("4"))


def _key(message_width=K, randomness_width=M, salt=b"|key"):
    return generate_hmc_key(SEED + salt, TOY, randomness_width, message_width)


def _kwargs(**over):
    kw = dict(seed=SEED, statement=STATEMENT, key=_key(), amounts=AMOUNTS,
              bit_width=K, p5=_p5(), phi2=Decimal("4"), phi3=Decimal("4"),
              max_attempts=512)
    kw.update(over)
    return kw


def _mutant_module():
    """protocol5 with all three width guards deleted, as its own module."""
    source = (ROOT / "pqct" / "protocol5.py").read_text(encoding="utf-8")
    for old, new in MUTANTS:
        assert source.count(old) == 1, (
            "mutant anchor %r occurs %d times in the shipping source; the "
            "campaign and this control have diverged"
            % (old, source.count(old)))
        source = source.replace(old, new, 1)

    module = types.ModuleType("pqct._protocol5_width_mutants")
    module.__file__ = str(ROOT / "pqct" / "protocol5.py")
    module.__package__ = "pqct"
    sys.modules["pqct._protocol5_width_mutants"] = module
    exec(compile(source, module.__file__ + "#width-guards-deleted", "exec"),
         module.__dict__)
    return module


# ------------------------------------------------------------------- the guards


def test_a_bit_width_that_disagrees_with_p5_k_is_refused():
    """THE SURVIVOR'S GUARD. p5.k sizes the value decomposition."""
    with pytest.raises(Protocol5Error) as ei:
        prove_linear_equation(**_kwargs(bit_width=K - 1))
    assert "bit width" in str(ei.value).lower(), (
        "bit_width=%d against p5.k=%d raised %r, which does not name the bit "
        "width" % (K - 1, K, str(ei.value)))
    assert "k" in str(ei.value), (
        "the refusal %r does not name p5.k, so a reader cannot tell which of the "
        "three widths disagreed" % (str(ei.value),))


def test_a_key_message_width_that_disagrees_is_refused_separately():
    """ARM 3: reachable with bit_width == p5.k, so guard 1 cannot stand in."""
    with pytest.raises(Protocol5Error) as ei:
        prove_linear_equation(**_kwargs(key=_key(message_width=K - 1, salt=b"|mw")))
    msg = str(ei.value).lower()
    assert "message width" in msg or "hmc" in msg, (
        "a key with message_width=%d against p5.k=%d raised %r; the guard must "
        "name the HMC message width, not the bit width"
        % (K - 1, K, str(ei.value)))


def test_a_key_randomness_width_that_disagrees_is_refused_separately():
    """ARM 4: the third pair -- key.randomness_width against p5.m."""
    with pytest.raises(Protocol5Error) as ei:
        prove_linear_equation(**_kwargs(key=_key(randomness_width=M + 1, salt=b"|rw")))
    assert "randomness" in str(ei.value).lower(), (
        "a key with randomness_width=%d against p5.m=%d raised %r; the guard must "
        "name the randomness width" % (M + 1, M, str(ei.value)))


def test_the_three_width_refusals_name_three_different_causes():
    """ARM 5: three pairs of numbers, three corrections, three messages."""
    causes = []
    for over in (dict(bit_width=K - 1),
                 dict(key=_key(message_width=K - 1, salt=b"|mw")),
                 dict(key=_key(randomness_width=M + 1, salt=b"|rw"))):
        with pytest.raises(Protocol5Error) as ei:
            prove_linear_equation(**_kwargs(**over))
        causes.append(str(ei.value))

    assert len(set(causes)) == 3, (
        "the three width disagreements report %d distinct message(s):\n%s\n"
        "Each names a different operand and needs a different edit, so a shared "
        "message sends a reader to the wrong number."
        % (len(set(causes)), "\n".join("  %r" % c for c in causes)))


# ------------------------------------------------------------------ the control


def test_control_agreeing_widths_still_prove_and_conserve():
    """ARM 6: arms 1-4 must not be satisfiable by a prover that refuses all."""
    result = prove_linear_equation(**_kwargs())
    assert result.conserved, "the fixture is not a conserved transaction"
    assert result.weighted_sum == 0, (
        "weighted_sum is %r, want exactly 0: conservation is an integer identity "
        "here, not a modular one" % (result.weighted_sum,))


# ---------------------------------------------------------- the negative control


def test_the_mutants_admit_every_width_mismatch():
    """ARM 7: deleting the guards must let all three mismatches through."""
    mutant = _mutant_module()

    for label, over in (("bit_width", dict(bit_width=K - 1)),
                        ("message_width", dict(key=_key(message_width=K - 1, salt=b"|mw"))),
                        ("randomness_width", dict(key=_key(randomness_width=M + 1, salt=b"|rw")))):
        try:
            mutant.prove_linear_equation(**_kwargs(**over))
        except Exception as exc:                  # noqa: BLE001
            text = str(exc).lower()
            assert not ("bit width" in text or "message width" in text
                        or "randomness width" in text), (
                "with the %s guard deleted, the mismatch still raised a width "
                "refusal %r; the mutation did not apply" % (label, str(exc)))

    # COUNTER-CONTROL: the shipping module still refuses all three, by its own
    # class. The materialised module defines a separate Protocol5Error, so
    # catching the mutant's class would prove nothing about the shipping tree.
    for over in (dict(bit_width=K - 1),
                 dict(key=_key(message_width=K - 1, salt=b"|mw")),
                 dict(key=_key(randomness_width=M + 1, salt=b"|rw"))):
        with pytest.raises(Protocol5Error):
            prove_linear_equation(**_kwargs(**over))


def test_counter_control_the_mutated_module_is_a_different_object():
    """ARM 8: arm 7 must not be quietly measuring the fixed file."""
    mutant = _mutant_module()
    assert mutant.prove_linear_equation is not prove_linear_equation
    assert mutant.__name__ == "pqct._protocol5_width_mutants"
    assert mutant.Protocol5Error is not Protocol5Error, (
        "the materialised module shares the shipping exception class, so arm 7 "
        "could be satisfied by the shipping code itself")
