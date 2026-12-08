"""A challenge that is not in C_{w,p} was accepted by the class named for it.

THE DEFECT. `pqct/challenge.py` opens by stating the set it implements:

    This implements the paper's challenge-set shape C_{w,p}: exactly `w`
    nonzero coefficients, each equal to +/-p, with degree exactly n-1.

`SparseChallenge.__post_init__` exists to refuse a non-member, and it checked
four membership properties -- nonzero, unique, sorted, in-range -- plus that the
metadata reconstructs the element. It checked NEITHER half of the shape sentence
it sits under. MEASURED 2026-12-22 at blob 92fef62f on DESKTOP-V52NF2O, through
the public constructor at n=8, q=12289:

    positions=(0,3),  coefficients=(5,5)   ACCEPTED, degree 3
    positions=(3,7),  coefficients=(2,5)   ACCEPTED, |c| in {2,5}
    positions=(),     coefficients=()      ACCEPTED, weight 0

Three separate misses, and each is a different sentence of the module's own
docstring:

  * DEGREE. The paper set requires deg(x) = n-1, i.e. the top coefficient is
    nonzero. The first row has a zero top coefficient and was accepted with
    degree 3 against n=8.
  * MAGNITUDE. "each equal to +/-p" is ONE magnitude. The second row was
    accepted with two. This is not a cosmetic axis: fixing |c| = p is the
    168.00-bit half of the published gap in
    `fiat_shamir_framework.challenge_space_gap_bits`, so an object that mixes
    magnitudes is an element of neither the paper's set nor the sampler's.
  * EMPTINESS. `hamming_weight` reported 0 for a challenge carrying nothing.

WHY IT MATTERS RATHER THAN BEING TIDY. `pqct/ring_challenge.py` builds its
challenge by calling the sampler, but it CONSUMES the object through
`challenge.as_ring_element()`, and `SparseChallenge` is exported from
`pqct/__init__.py`. A non-member therefore flows into the ring element a
verifier is asked to honour, while the class that names the set says nothing.

WHAT IS NOT BROKEN, MEASURED SO THE FIX CANNOT BE READ AS A BEHAVIOUR CHANGE.
The sampler itself never violated any of the three: swept over n in {4,8,16},
every weight in 1..n and bound in 1..3, 84 samples constructed and 0 violations.
The gap is reachable only through the constructor.

THE MAGNITUDE RULE IS ASSERTED AS "ONE SHARED MAGNITUDE", not "== p", because
`SparseChallenge` does not carry `p`. Uniform magnitude is exactly the part of
the C_{w,p} claim that is expressible from the object's own fields, and it is
what the paper set requires; pinning a literal `p` here would mean inventing a
field the class does not have.

GUARDS (fail on the pre-fix blob) / CONTROLS (pass on both)
----------------------------------------------------------
    GUARD   test_a_challenge_whose_top_coefficient_is_zero_is_refused
    GUARD   test_a_challenge_mixing_two_magnitudes_is_refused
    GUARD   test_an_empty_challenge_is_refused
    GUARD   test_every_refusal_names_the_rule_it_broke
    CONTROL test_a_valid_member_is_still_accepted
    CONTROL test_the_sampler_never_builds_a_non_member
    CONTROL test_the_refusals_are_load_bearing_and_not_the_degree_rule

BY VALUE: `test_control_the_pre_fix_blob_accepts_all_three` loads blob 92fef62f
and requires it to ACCEPT every shape this file refuses. If that arm ever goes
green on a construct that refuses, the pin has stopped measuring the fix.
"""
from __future__ import annotations

import os
import subprocess
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from pqct import challenge as shipped_challenge  # noqa: E402
from pqct.challenge import (  # noqa: E402
    ChallengeError,
    sample_sparse_challenge,
)
from pqct.ring_commitment import RingElement, ToyParameters  # noqa: E402

#: `pqct/challenge.py` as it stood at HEAD before this change. PINNED, never
#: HEAD: committing the fix moves HEAD onto the fixed tree, which would leave
#: the control asserting the defect's ABSENCE as though it were its presence.
PRE_FIX_BLOB = "92fef62fe66d1f3145e796f65cff09c7d2f8c659"

PARAMS = ToyParameters(n=8, q=12289, k=2)


def _build(module, positions, coefficients):
    """Construct a challenge through `module`'s own public class."""
    values = [0] * PARAMS.n
    for position, coefficient in zip(positions, coefficients):
        values[position] = coefficient
    return module.SparseChallenge(
        RingElement.from_coeffs(values, PARAMS), tuple(positions),
        tuple(coefficients))


def _pre_fix_module():
    """The pinned blob, exec'd as a module inside the `pqct` package.

    `__package__` is set to `pqct` because the file uses relative imports
    (`from .ring_commitment import ...`) and a module exec'd with no package
    raises ImportError, which would make the control fail for a reason that has
    nothing to do with the defect.
    """
    proc = subprocess.run(["git", "cat-file", "blob", PRE_FIX_BLOB],
                          cwd=ROOT, capture_output=True, check=False)
    if proc.returncode != 0:
        raise unittest.SkipTest(
            "cannot read pre-fix blob %s from this clone" % PRE_FIX_BLOB[:12])
    module = types.ModuleType("pqct_pre_fix_challenge")
    module.__package__ = "pqct"
    module.__file__ = "<pre-fix blob %s>" % PRE_FIX_BLOB[:12]
    sys.modules[module.__name__] = module
    exec(compile(proc.stdout.decode("utf-8", "replace"), module.__file__,
                 "exec"), module.__dict__)
    return module


class AChallengeOutsideTheNamedSetIsRefused(unittest.TestCase):
    """The three shapes the module's docstring forbids and the tree accepted."""

    def test_a_challenge_whose_top_coefficient_is_zero_is_refused(self):
        """deg(x) = n-1 means the TOP coefficient is nonzero.

        Fixture chosen so ONLY the degree rule can refuse it: both coefficients
        already share one magnitude, so the magnitude rule agrees and the
        refusal cannot be credited to it.
        """
        with self.assertRaises(ChallengeError) as caught:
            _build(shipped_challenge, (0, 3), (5, 5))
        self.assertIn("degree", str(caught.exception))

    def test_a_challenge_mixing_two_magnitudes_is_refused(self):
        """'each equal to +/-p' is one magnitude.

        Fixture carries the top slot, so the degree rule is satisfied and ONLY
        the magnitude rule can refuse it. My first draft of this arm used
        (0,3)/(2,5), which the degree rule rejects first -- it would have gone
        green against a tree with no magnitude check at all.
        """
        with self.assertRaises(ChallengeError) as caught:
            _build(shipped_challenge, (3, 7), (2, 5))
        self.assertIn("magnitude", str(caught.exception))

    def test_an_empty_challenge_is_refused(self):
        with self.assertRaises(ChallengeError):
            _build(shipped_challenge, (), ())

    def test_every_refusal_names_the_rule_it_broke(self):
        """A refusal that says only 'invalid' is the shape this tree keeps
        finding: the caller learns nothing and the operator cannot tell three
        rules apart. Each message must name its own axis."""
        messages = {}
        for label, positions, coefficients in (
                ("degree", (0, 3), (5, 5)),
                ("magnitude", (3, 7), (2, 5)),
                ("empty", (), ()),
        ):
            with self.assertRaises(ChallengeError) as caught:
                _build(shipped_challenge, positions, coefficients)
            messages[label] = str(caught.exception)
        self.assertEqual(len(set(messages.values())), 3,
                         "two rules share one message, so a caller cannot tell "
                         "which it broke: %r" % (messages,))


class TheValidSetIsUntouched(unittest.TestCase):
    """Over-reach controls: tightening the validator must not refuse members."""

    def test_a_valid_member_is_still_accepted(self):
        challenge = _build(shipped_challenge, (0, 7), (5, 5))
        self.assertEqual(challenge.positions, (0, 7))
        self.assertEqual(challenge.coefficients, (5, 5))
        self.assertEqual(challenge.hamming_weight, 2)

    def test_the_sampler_never_builds_a_non_member(self):
        """The measured premise: the sampler always complied. If a future
        sampler starts emitting a non-member, this fix would start refusing the
        tree's own output, and this arm is what says so."""
        built = 0
        for degree in (4, 8, 16):
            for weight in range(1, degree + 1):
                for bound in (1, 2, 3):
                    params = ToyParameters(n=degree, q=12289, k=2)
                    try:
                        challenge = sample_sparse_challenge(
                            b"seed", params, weight, bound)
                    except ChallengeError:
                        continue
                    built += 1
                    self.assertEqual(max(challenge.positions), degree - 1)
                    self.assertEqual(
                        len({abs(value) for value in challenge.coefficients}), 1)
        self.assertGreater(built, 0,
                           "the sweep constructed nothing, so the arm measured "
                           "no sampler output at all")

    def test_the_refusals_are_load_bearing_and_not_the_degree_rule(self):
        """The trap this file already fell into once.

        A fixture that breaks two rules at once proves nothing about either.
        This arm asserts the magnitude fixture is a VALID member on every axis
        except magnitude, so the single refusal must be the magnitude rule --
        measured by checking the degree half passes on an equivalent uniform
        fixture of the same positions.
        """
        same_positions_uniform = _build(shipped_challenge, (3, 7), (5, 5))
        self.assertEqual(max(same_positions_uniform.positions), PARAMS.n - 1,
                         "the control fixture does not satisfy the degree rule, "
                         "so it cannot separate the two")
        with self.assertRaises(ChallengeError) as caught:
            _build(shipped_challenge, (3, 7), (5, 5 + 1))
        self.assertIn("magnitude", str(caught.exception))


class ThePreFixTreeHadNoneOfTheseRules(unittest.TestCase):
    """By value: the defect, reproduced on the pinned blob."""

    def test_control_the_pre_fix_blob_accepts_all_three(self):
        pre = _pre_fix_module()
        accepted = []
        for label, positions, coefficients in (
                ("degree", (0, 3), (5, 5)),
                ("magnitude", (3, 7), (2, 5)),
                ("empty", (), ()),
        ):
            try:
                _build(pre, positions, coefficients)
                accepted.append(label)
            except pre.ChallengeError:
                pass
        self.assertEqual(sorted(accepted), ["degree", "empty", "magnitude"],
                         "the pre-fix blob no longer accepts every one of the "
                         "three shapes, so this control measures nothing: "
                         "accepted only %r" % (accepted,))

    def test_control_the_pre_fix_blob_still_accepts_a_valid_member(self):
        """Otherwise the control above could pass on a blob that refuses
        everything, which is not the defect this file records."""
        pre = _pre_fix_module()
        challenge = _build(pre, (0, 7), (5, 5))
        self.assertEqual(challenge.positions, (0, 7))


if __name__ == "__main__":
    unittest.main()
