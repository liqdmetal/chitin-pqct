"""Profile identity must depend on VALUES, not on how a Decimal was spelled.

`VerifierConfig.profile_id` is what a proof and a signature are bound to: a
transaction carries a 32-byte profile id, `decode_transaction` refuses bytes
whose id is not the node's pinned id, and `transaction_statement` mixes the id
into the Fiat-Shamir statement. So the profile id is a security boundary. If two
operators configure the same bounds and derive different ids, they disagree about
which proofs are valid while agreeing about every parameter — a cross-context
failure with no wrong number anywhere to point at.

That was the state before `_decimal_field`: `_policy_fields` serialized every
non-bytes field with `str()`, and `str()` is not canonical for `Decimal`.

    Decimal("10") == Decimal("1E+1")                    -> True
    str(Decimal("10")) == str(Decimal("1E+1"))          -> False   ("10" vs "1E+1")

Measured on the pre-fix tree at HEAD 0a7a0d0: two configs whose `phi2` is the
same number produced profile ids `1ecf575f…` and `37353e49…` — a different
profile for the same profile.

Two properties have to hold at once, and both are asserted here:

  * CANONICAL — equal values give one text form. Otherwise the id is spelling-
    dependent, which is the defect.
  * FAITHFUL — distinct values give distinct forms. A canonicaliser that
    collapsed `4` and `5` would be worse than the bug: it would merge two
    different profiles into one id.

BYTE NEUTRALITY is why this could land without re-pinning vectors: every Decimal
a real constructor produces is already in the form the canonicaliser emits, so
existing profile ids do not move. That is asserted, not assumed, and a real
config's id is pinned so a future drift fails loudly instead of silently
invalidating every stored transaction.

NEGATIVE CONTROL: `test_pre_fix_serializer_would_collide` restates the OLD
serializer test-locally and asserts it DOES produce two ids for one value. It
passes on the pre-fix tree as well, because it never calls the fixed code — it
shows the harness can detect the defect rather than merely failing to look.

WHY THE SERIALISER IS TESTED ON A SYNTHETIC STRUCT: the real profile
constructors validate their fields (`phi2 > 0`, `challenge_weight <= 2`), so a
negative or exponent-form probe value is refused at construction and never
reaches a serialiser. Driving the collision cases through a real config would
therefore test the constructor's validation, not the property. The
profile-id-level tests below use only values the constructors accept.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import unittest
from dataclasses import dataclass
from decimal import Decimal, localcontext

# The precision `pqct` pins for itself at import (gaussian.py:17,
# protocol1_sampling.py:25). Tests that assert byte neutrality state it
# explicitly instead of reading ambient state, so they measure the property and
# not the import order of the suite.
PACKAGE_PRECISION = 80

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol5 import protocol5_params_for_lambdas
from pqct.public_transaction import VerifierConfig, _policy_fields
from pqct.ring_commitment import ToyParameters


def _config(*, phi2=Decimal("4"), key_seed=b"profile|key"):
    params = ToyParameters(n=8, q=12289, k=1)
    key = generate_hmc_key(key_seed, params, 1, 5)
    amounts = (SignedAmount(10, 1), SignedAmount(6, 1), SignedAmount(1, -1))
    signs = tuple(a.sign for a in amounts)
    p1 = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=2, challenge_coefficient_bound=2,
        B=1, p=2, k=5, m=1, d=8, phi1=2, phi2=8,
    )
    p5 = protocol5_params_for_lambdas(
        signs, p=2, w=4, k=5, B=1, m=1, d=8,
        phi2=phi2, phi3=Decimal("4"),
    )
    return VerifierConfig(key, p1, p5, signs, allow_proof_only=True)


@dataclass(frozen=True)
class _Bound:
    """Minimal stand-in so the serialiser can be tested without constructor rules."""
    bound: object


def _serialised(raw):
    """Serialise one arbitrary value exactly as `_policy_fields` would."""
    return _policy_fields(_Bound(raw))["bound"]


def _pre_fix_profile_id(config):
    """The serializer as it stood at HEAD 0a7a0d0, restated test-locally.

    Deliberately independent of the module under test: it must keep reproducing
    the old behaviour after the fix lands, or the control proves nothing.
    """
    def old_fields(value):
        return {f.name: (getattr(value, f.name).hex()
                         if isinstance(getattr(value, f.name), bytes)
                         else str(getattr(value, f.name)))
                for f in dataclasses.fields(value)}

    body = json.dumps(
        {"p1": old_fields(config.p1), "p5": old_fields(config.p5),
         "signs": config.signs, "proof_only": config.allow_proof_only},
        sort_keys=True, separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha3_256(
        b"CHITIN-VERIFIER-PROFILE-V2" + config.key.encode() + body
    ).digest()


# Decimal spellings that denote the same number, split by whether the real
# profile constructors accept the value. Every pair is `==` by Decimal's rule,
# so a faithful serializer must give each pair ONE form.
POSITIVE_SAME_VALUE = (
    ("10", "1E+1"),
    ("10", "1.0E+1"),
    ("4", "4.0"),
    ("4", "4.00"),
    ("100", "1E+2"),
    ("0.1", "0.10"),
    ("0.1", "1E-1"),
)

# Same property, values outside what a profile constructor will hold. These go
# through the serializer directly (see the module docstring for why).
ANY_SAME_VALUE = (
    ("0", "-0"),
    ("-10", "-1E+1"),
    ("-4", "-4.0"),
    ("0", "0.0"),
)

DISTINCT_ANY_VALUES = (
    "0", "0.1", "0.5", "1", "2", "4", "5", "10", "100", "12345.6789",
    "-1", "-10", "-0.5",
)

DISTINCT_POSITIVE_VALUES = ("0.1", "0.5", "1", "2", "4", "5", "10", "100")


class DecimalSerializerTest(unittest.TestCase):
    """The property, at the serializer, on values constructors would refuse."""

    def test_equal_values_in_decimal_are_equal_by_decimal_rule(self):
        """CONTROL: every pair really is one number, so one form is correct."""
        for left, right in POSITIVE_SAME_VALUE + ANY_SAME_VALUE:
            with self.subTest(left=left, right=right):
                self.assertEqual(Decimal(left), Decimal(right))

    def test_equal_spellings_serialise_identically(self):
        """CANONICAL, including values no profile constructor would accept."""
        for left, right in POSITIVE_SAME_VALUE + ANY_SAME_VALUE:
            with self.subTest(left=left, right=right):
                self.assertEqual(
                    _serialised(Decimal(left)), _serialised(Decimal(right))
                )

    def test_distinct_values_serialise_distinctly(self):
        """FAITHFUL: canonicalising must not merge two different numbers."""
        seen = {}
        for text in DISTINCT_ANY_VALUES:
            out = _serialised(Decimal(text))
            with self.subTest(value=text):
                self.assertNotIn(
                    out, seen, f"{text} collides with {seen.get(out)}"
                )
            seen[out] = text

    def test_exponent_forms_stay_bounded(self):
        """A pathological exponent must not materialise a million digits."""
        for text in ("1E+999999", "1E-999999"):
            with self.subTest(value=text):
                self.assertLess(len(_serialised(Decimal(text))), 64)

    def test_non_finite_values_serialise_without_raising(self):
        """sNaN/Infinity have no plain form; they must not explode the hasher."""
        for text in ("Infinity", "-Infinity", "sNaN", "NaN"):
            with self.subTest(value=text):
                self.assertIsInstance(_serialised(Decimal(text)), str)

    def test_bytes_and_ints_still_serialise_as_before(self):
        """CONTROL: the fields the fix did not touch keep their old encoding."""
        self.assertEqual(_serialised(b"\x01\x02"), "0102")
        self.assertEqual(_serialised(7), "7")
        self.assertEqual(_serialised(True), "True")


class ProfileIdTest(unittest.TestCase):
    """The same property at the boundary that matters: the profile id itself."""

    def test_equal_spellings_give_one_profile_id(self):
        """The defect this file exists for: same profile, two profile ids."""
        for left, right in POSITIVE_SAME_VALUE:
            with self.subTest(left=left, right=right):
                self.assertEqual(
                    _config(phi2=Decimal(left)).profile_id,
                    _config(phi2=Decimal(right)).profile_id,
                )

    def test_distinct_values_keep_distinct_profile_ids(self):
        """FAITHFUL at the profile level, using only constructible values."""
        seen = {}
        for text in DISTINCT_POSITIVE_VALUES:
            pid = _config(phi2=Decimal(text)).profile_id
            with self.subTest(value=text):
                self.assertNotIn(
                    pid, seen, f"phi2={text} collides with phi2={seen.get(pid)}"
                )
            seen[pid] = text

    def test_a_different_bound_value_changes_the_profile_id(self):
        """Sanity: the field is load-bearing, not ignored."""
        self.assertNotEqual(
            _config(phi2=Decimal("4")).profile_id,
            _config(phi2=Decimal("6")).profile_id,
        )

    def test_a_different_key_changes_the_profile_id(self):
        self.assertNotEqual(
            _config(key_seed=b"a").profile_id,
            _config(key_seed=b"b").profile_id,
        )

    def test_real_configs_are_byte_neutral(self):
        """WHY THE FIX LANDED WITHOUT RE-PINNING: real bounds do not move.

        Every Decimal a real constructor produces is already in the form the
        canonicaliser emits, so no stored transaction's profile id changes. If
        this ever fails the change is a wire break and needs vectors re-pinned
        — not a tweak.

        Scoped to `prec=80` on purpose: that is the precision `pqct` pins for
        itself (`gaussian.py:17`, `protocol1_sampling.py:25`). Outside it the
        profile id moves for reasons that predate this fix — see
        `PrecisionDependenceTest`.
        """
        with localcontext() as context:
            context.prec = PACKAGE_PRECISION
            cfg = _config()
            for name, sub in (("p1", cfg.p1), ("p5", cfg.p5)):
                fields = _policy_fields(sub)
                for field in dataclasses.fields(sub):
                    raw = getattr(sub, field.name)
                    if isinstance(raw, Decimal):
                        with self.subTest(field=f"{name}.{field.name}"):
                            self.assertEqual(
                                fields[field.name], str(raw),
                                f"{name}.{field.name} would move the profile id",
                            )

    def test_pinned_profile_id_for_a_real_configuration(self):
        """A regression pin: this id must not move without a deliberate decision."""
        with localcontext() as context:
            context.prec = PACKAGE_PRECISION
            self.assertEqual(
                _config().profile_id.hex(),
                "0316a570819c344291f3b44b9db77932bf21f5deee95bf3c1b280fb24e8f5294",
                "profile id moved: this is a wire change, re-pin vectors on purpose",
            )

    def test_pre_fix_serializer_would_collide(self):
        """NEGATIVE CONTROL: the old serializer DOES split one value into two ids.

        This calls the restated pre-fix code, never the fixed path, so it passes
        on the pre-fix tree too. Its job is to prove the property above is not
        vacuous: the same equality question, asked of the old code, comes out
        the other way.
        """
        left = _config(phi2=Decimal("10"))
        right = _config(phi2=Decimal("1E+1"))
        self.assertEqual(left.p5.phi2, right.p5.phi2)
        self.assertNotEqual(
            _pre_fix_profile_id(left), _pre_fix_profile_id(right),
            "control failed: the pre-fix serializer did not collide, so this "
            "file is not measuring the defect it claims to",
        )


class PrecisionDependenceTest(unittest.TestCase):
    """A SECOND defect, PRE-EXISTING, measured and deliberately not fixed here.

    `profile_id` moves with the ambient `Decimal` precision, because the bounds
    are derived through `Decimal.sqrt()` at construction (`from_paper_bounds`,
    `protocol5_params_for_lambdas`) and a different context yields a different
    number of digits. `pqct` pins `prec=80` for itself at import
    (`gaussian.py:17`, `protocol1_sampling.py:25`), so a process that changes
    precision before building a config derives a different profile id for the
    SAME profile — the same class of failure as the spelling bug, one level up.

    NOT FIXED HERE, and the reason is scope, not doubt: the precision has to be
    pinned where the bounds are COMPUTED, in two constructors, which changes
    serialized bytes for every existing fixture. The serializer fix above is
    byte-neutral at the pinned precision, so it could land without that
    decision; this one cannot.

    The control proves the dependence predates the fix: the OLD serializer also
    varies with precision, so this is not a regression introduced here.
    """

    def test_profile_id_moves_with_ambient_precision(self):
        ids = {}
        for precision in (28, 60, PACKAGE_PRECISION):
            with localcontext() as context:
                context.prec = precision
                ids[precision] = _config().profile_id
        self.assertGreater(
            len(set(ids.values())), 1,
            "precision no longer affects the profile id — if this was fixed, "
            "delete this test and say so, do not loosen it",
        )

    def test_the_dependence_is_pre_existing_not_a_regression(self):
        """CONTROL: the serializer as it stood at 0a7a0d0 varies too."""
        ids = {}
        for precision in (28, 60, PACKAGE_PRECISION):
            with localcontext() as context:
                context.prec = precision
                ids[precision] = _pre_fix_profile_id(_config())
        self.assertGreater(
            len(set(ids.values())), 1,
            "the pre-fix serializer looks precision-stable; this control is "
            "no longer measuring the old behaviour",
        )

    def test_the_derived_bound_is_what_moves(self):
        """Name the mechanism rather than asserting the conclusion."""
        with localcontext() as context:
            context.prec = 28
            short = str(_config().p1.g_bound)
        with localcontext() as context:
            context.prec = PACKAGE_PRECISION
            long = str(_config().p1.g_bound)
        self.assertNotEqual(short, long)
        self.assertTrue(long.startswith(short[:20]))


if __name__ == "__main__":
    unittest.main()
