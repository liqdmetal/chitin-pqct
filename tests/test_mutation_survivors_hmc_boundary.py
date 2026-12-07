"""TWO hmc survivors are reachable with a WELL-FORMED key, not a malformed one.

WHERE THIS CAME FROM
--------------------
`docs/ROADMAP.md` P4 records campaign eleven (`tools/mutate_hmc.py`,
`pqct/hmc.py`) as MEASURED: 21 mutants applied, 8 killed, 13 survived, score
0.381, control green. The thirteen survivors are recorded as UNTESTED with this
reason, quoted:

    "every current constructor path builds well-formed keys, so reaching them
     means testing the acceptance boundary with a malformed key, which is the
     honest next piece for this campaign and not a claim that the shipped path
     is broken"

This file measures that premise instead of assuming it, and it is WRONG for two
of the thirteen. Both are reachable through the public API with a key that
`HMCKey.__post_init__` accepts and no bypass at all.

The method is this repository's own rule, stated three times in the P4 item: a
survivor is a finding about the TEST SURFACE only after the CODE is measured to
PERMIT A DIFFERENCE. So each mutant is applied to the real source in memory and
required to give a different answer on a well-formed fixture.

SURVIVOR 1 -- `verify_relaxed_accepts_any_scaling`  (an ACCEPTANCE BOUNDARY)
---------------------------------------------------------------------------
    mutant:  return True
    real:    return key.commit(message, randomness) == scaled

MEASURED 2026-12-06, one well-formed key and one well-formed (message,
randomness) pair, no bypass:

    verify_relaxed_opening(key, C,        y, m, r)  shipped False   mutant True
    verify_relaxed_opening(key, y*C,      y, m, r)  shipped False   mutant True

This is the one mutant in the campaign whose whole point is that a verifier
vouches for a commitment the prover never made, and it was not a shape guard.

WHY IT SURVIVED, and the answer is a count rather than a guess: the only
assertion on `verify_relaxed_opening` in the entire tree is
`tests/test_hmc.py:39`,

    self.assertTrue(verify_relaxed_opening(
        self.key, self.commitment, scalar, scaled_message, scaled_randomness))

and `grep -c "assertFalse" tests/test_hmc.py` = 0, `grep -rn
verify_relaxed_opening tests/` = that one positive arm. A verifier asserted only
on its ACCEPTING input is satisfied by `return True`. The strict counterpart
does not have this shape: `test_public_commitment_does_not_recompute_tampered_
opening` asserts False from `verify_opening`, which is why
`verify_opening_accepts_any_commitment` is KILLED and this one is not.

SURVIVOR 2 -- `zero_length_modulus_accepted`  (a REFUSAL CLASS)
---------------------------------------------------------------
    mutant:  if False:                       # the zero-length guard removed
    real:    if length == 0:
                 raise HMCError("HMC header states a zero-length modulus")

MEASURED 2026-12-06 on plain bytes, no key involved:

    decode_header(b"PQCT-HMC-V2" + b"\x00" * 40)
        shipped -> HMCError   (the named refusal)
        mutant  -> IndexError (from `raw_modulus[0]` on an empty slice)

Both refuse, so a test asserting only "it raises" cannot separate them -- which
is exactly why this survived 21 mutants. What changes is whether the refusal is
the module's NAMED class or an unhandled crash, and the decoder's own docstring
promises the former: "Refuses rather than guesses, in the ways the rest of the
codec does". `tests/test_hmc_header_decode.py` has a refusal battery, so the
separation is the CLASS, not the raising.

NOT CLAIMED: the other eleven survivors are not touched here. They need the
malformed-key boundary the roadmap names, and this file does not assert anything
about them. A 0.381 stands and is unchanged by this file.

WHAT THIS FILE ASSERTS, AND THE CONTROL FOR EACH
------------------------------------------------
1. `verify_relaxed_opening` REFUSES a well-formed pair whose y does not match,
   and ACCEPTS the one it does -- so the refusal is not a blanket False.
   Control: `return True` applied to the real source in memory must accept both,
   so the refusing arm fails on it.
2. The same for an UNSCALED commitment, which is the pair the relaxed boundary
   exists to separate from the strict one.
3. `decode_header` refuses a zero-length modulus with `HMCError` by NAME, not
   with whatever `raw_modulus[0]` happens to raise.
   Control: the guard removed in memory must produce a non-HMCError, so the
   arm fails on the mutant rather than passing for a function that raises
   anything.

    python -m pytest tests/test_mutation_survivors_hmc_boundary.py -q
"""

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pqct.hmc import (HMCError, HMCKey, bounded_ring_element,  # noqa: E402
                      decode_header, verify_relaxed_opening)
from pqct.ring_commitment import RingElement, ToyParameters  # noqa: E402

SOURCE_PATH = REPO_ROOT / "pqct" / "hmc.py"

# PART_TWO_APPENDS_HERE
SOURCE = SOURCE_PATH.read_text(encoding="utf-8")

# The two survivor anchors, exactly as `tools/mutate_hmc.py` states them.
RELAXED_ANCHOR = "        return key.commit(message, randomness) == scaled"
RELAXED_MUTANT = "        return True"
ZERO_MOD_ANCHOR = ('    if length == 0:\n'
                   '        raise HMCError("HMC header states a zero-length modulus")')
ZERO_MOD_MUTANT = ('    if False:\n'
                   '        raise HMCError("HMC header states a zero-length modulus")')


def mutate(old: str, new: str) -> str:
    """Apply one campaign mutant to the real source, IN MEMORY.

    The anchor is asserted unique: an anchor matching twice would mutate an
    unintended site, and one matching zero times would make the control below
    silently vacuous — the two ways a by-value control lies.
    """
    assert SOURCE.count(old) == 1, (
        "mutant anchor is absent or ambiguous (count=%d): %r"
        % (SOURCE.count(old), old))
    return SOURCE.replace(old, new, 1)


def load(source: str, name: str):
    """Import a mutated copy of `hmc` without touching the working tree.

    Registered as `pqct.<name>` with `__package__` set, because the module's
    own `from .ring_commitment import ...` needs a package parent.
    """
    import types

    import pqct

    module = types.ModuleType("pqct." + name)
    module.__file__ = str(SOURCE_PATH)
    module.__package__ = "pqct"
    sys.modules["pqct." + name] = module
    setattr(pqct, name, module)
    try:
        exec(compile(source, str(SOURCE_PATH), "exec"), module.__dict__)
    finally:
        sys.modules.pop("pqct." + name, None)
        if hasattr(pqct, name):
            delattr(pqct, name)
    return module


# --------------------------------------------------------------- fixtures
#
# Every fixture here uses a key `HMCKey.__post_init__` ACCEPTS. That is the
# whole point: the roadmap's reason for leaving these thirteen unpinned is
# that reaching them needs a malformed key, and for two of them it does not.

P = ToyParameters(n=4, q=17, k=2)


def _r(values):
    return bounded_ring_element(values, P)


def _key():
    return HMCKey(
        G_r=((_r((1, 0, 1, 0)), _r((0, 1, 0, 1))),
             (_r((2, 1, 0, 0)), _r((0, 0, 1, 2)))),
        G_m=((_r((1, 1, 0, 0)), _r((0, 1, 1, 0))),
             (_r((1, 0, 0, 1)), _r((2, 0, 1, 0)))),
        params=P,
    )


MESSAGE = (_r((1, 0, 0, 0)), _r((0, 1, 0, 0)))
RANDOMNESS = (_r((2, 0, 1, 0)), _r((0, 1, 0, 2)))
SCALAR = _r((2, 0, 0, 0))

ZERO_LENGTH_MODULUS_HEADER = b"PQCT-HMC-V2" + b"\x00" * 40


def _raises(fn):
    """(class name, message) of what `fn` raises, or None if it returns."""
    try:
        fn()
    except BaseException as exc:                     # noqa: BLE001 - measuring
        return (type(exc).__name__, str(exc))
    return None


# ----------------------------------- 1. the relaxed boundary accepts anything


def test_the_relaxed_boundary_refuses_a_pair_it_was_not_given():
    """It must say NO to something. The tree never asked it to.

    The relaxed opening is y*C = Com(m; r). The shipped call with the
    UNSCALED message and randomness under a scalar of 2 is not that statement,
    so it must be refused; `grep -rn verify_relaxed_opening tests/` finds one
    arm and it asserts True.
    """
    key = _key()
    commitment = key.commit(MESSAGE, RANDOMNESS)

    assert verify_relaxed_opening(
        key, commitment, SCALAR, MESSAGE, RANDOMNESS) is False

    # ...and it still accepts the statement it WAS given, so the refusal above
    # is a comparison rather than a blanket False.
    scaled_message = tuple(SCALAR.mul(e) for e in MESSAGE)
    scaled_randomness = tuple(SCALAR.mul(e) for e in RANDOMNESS)
    assert verify_relaxed_opening(
        key, commitment, SCALAR, scaled_message, scaled_randomness) is True


def test_the_relaxed_boundary_refuses_a_commitment_scaled_the_other_way():
    """The other half: y*C on the wrong side. Also refused, also never asked.

    Here the message and randomness ARE the scaled pair, and the commitment is
    pre-scaled as well, so the equality fails by a factor of y. This is the
    asymmetry the relaxation exists to describe, and the tree asserts nothing
    about it.
    """
    key = _key()
    commitment = key.commit(MESSAGE, RANDOMNESS)
    scaled_commitment = tuple(SCALAR.mul(c) for c in commitment)
    scaled_message = tuple(SCALAR.mul(e) for e in MESSAGE)
    scaled_randomness = tuple(SCALAR.mul(e) for e in RANDOMNESS)

    assert verify_relaxed_opening(
        key, scaled_commitment, SCALAR, scaled_message, scaled_randomness) is False


def test_control_the_boundary_arm_fails_on_the_surviving_mutant():
    """The mutant nobody killed: `return True`. This arm must kill it.

    A verifier whose only assertion is its ACCEPTING input is satisfied by a
    constant. Applied to the real source in memory, the two refusing arms above
    must flip to True — if they do not, they were never load-bearing.
    """
    mutant = load(mutate(RELAXED_ANCHOR, RELAXED_MUTANT), "hmc_relaxed_mutant")
    key = mutant.HMCKey.__new__(mutant.HMCKey)
    real_key = _key()
    for field in ("G_r", "G_m", "params"):
        object.__setattr__(key, field, getattr(real_key, field))

    commitment = real_key.commit(MESSAGE, RANDOMNESS)
    scaled_message = tuple(SCALAR.mul(e) for e in MESSAGE)
    scaled_randomness = tuple(SCALAR.mul(e) for e in RANDOMNESS)

    # Both statements the shipped module refuses are ACCEPTED under the mutant.
    assert mutant.verify_relaxed_opening(
        key, commitment, SCALAR, MESSAGE, RANDOMNESS) is True
    scaled_commitment = tuple(SCALAR.mul(c) for c in commitment)
    assert mutant.verify_relaxed_opening(
        key, scaled_commitment, SCALAR, scaled_message, scaled_randomness) is True


# ---------------------------------------- 2. the zero-length modulus refusal


def test_a_zero_length_modulus_is_refused_by_the_modules_own_class():
    """Both trees raise. Only one raises the class the docstring promises.

    `decode_header`'s docstring says it "Refuses rather than guesses, in the
    ways the rest of the codec does". With the guard removed, `raw_modulus[0]`
    indexes an empty slice, so the caller gets an IndexError from deep inside
    instead of the module's named refusal. A refusal battery that asserts only
    "it raises" cannot see that, which is why this survived 21 mutants.
    """
    raised = _raises(lambda: decode_header(ZERO_LENGTH_MODULUS_HEADER))

    assert raised is not None, "the shipped decoder accepted a zero-length modulus"
    assert raised[0] == "HMCError", (
        "the refusal is %r, not the module's own HMCError" % (raised[0],))
    assert "zero-length modulus" in raised[1], (
        "the refusal does not name the cause it refused: %r" % (raised[1],))


def test_control_the_refusal_class_arm_fails_on_the_surviving_mutant():
    """The guard removed in memory must produce a NON-HMCError.

    Both arms raise, so the separation is the class name. If the mutant also
    raised HMCError the arm above would be pinning nothing.
    """
    mutant = load(mutate(ZERO_MOD_ANCHOR, ZERO_MOD_MUTANT), "hmc_zero_mod_mutant")

    raised = _raises(lambda: mutant.decode_header(ZERO_LENGTH_MODULUS_HEADER))

    assert raised is not None, "the mutant accepted a zero-length modulus outright"
    assert raised[0] != "HMCError", (
        "the mutant still refuses with HMCError, so the shipped refusal is not "
        "the class distinction this file claims")
    # What it actually does, recorded so the arm states its own finding.
    assert raised[0] == "IndexError"
