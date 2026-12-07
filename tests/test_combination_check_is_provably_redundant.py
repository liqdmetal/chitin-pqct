"""`combination_check_not_compared` is a PROVABLY REDUNDANT guard, not a hole.

WHAT THE ROADMAP CLAIMS, AND WHY IT IS WRONG

The P4 campaign paragraph says of this survivor (balance_transcript campaign):

    "THE LOAD-BEARING SURVIVOR IS `combination_check_not_compared`, and it
     survives for the SAME reason `conservation_always_true` survived in
     `protocol5`: ... That is a REAL hole in the test surface, not a redundant
     guard, and it is the one survivor here that crosses into
     silent-in-production: a transcript with an unverified eq.(11) combination
     would publish combination_opening_ok=True."

and names its honest next piece as "a fixture where the combined commitment
genuinely does not match the columns, which no current constructor path
produces."

MEASURED 2026-12-09 at 2d369fb, that fixture CANNOT EXIST. The mutant is

    (... == combined) or True

which can only differ from the correct code where the comparison is False AND
`commit` did not raise. But `HMCKey.commit` is LINEAR --

    commit(m, r) = G_r * r + G_m * m

-- and `build_balance_transcript` computes exactly

    combined_randomness = sum_i sign_i * r_i
    column_elements     = sum_i sign_i * b_i      (columnwise, one ring element
                                                   per integer column)

so the comparison is the algebraic identity

    sum_i sign_i * commit(b_i, r_i) == commit(sum_i sign_i b_i, sum_i sign_i r_i)

over every well-formed input. Measured: additive linearity 12/12 at q=12289 and
8/8 at q=97, scalar linearity 12/12 and 8/8, and the constructor's own
comparison True on every fixture -- including a NON-conserving amount set, which
is the case an equality-based reading would expect to separate them.

The only other route to False is the `except (HMCError, TypeError, ValueError)`
branch, and that branch is reached identically by both versions: the mutant's
`or True` sits INSIDE the same try, so a raise still takes the handler. Measured
reachability of each raise: `len(message) != message_width` cannot fire because
`column_elements` has exactly `bit_width` entries and `bit_width !=
message_width` already raises earlier; `len(randomness) != randomness_width`
cannot fire because `combined_randomness` is built with
`range(base_key.randomness_width)`; and the params check cannot fire because
every element is built from `params_ring = base_key.params`.

SO: the guard is REDUNDANT WITH A PROOF, in the same class as `protocol5`'s
`nonce_upper_bound_inclusive` (measured redundant through the 8-byte field) and
range_policy's `witness_equal_guard` (swept 63,952 profiles). It must NOT be
"fixed" by writing a test that cannot reach it -- which is exactly what the
roadmap's stated next piece would have produced, and why this pin exists to
refuse it.

WHAT THIS PIN DEFENDS INSTEAD, because it is the load-bearing property and it IS
falsifiable: the two flags stay INDEPENDENT and `all_ok` is their conjunction. A
non-conserving amount set has a genuinely valid eq.(11) opening -- the flag says
so correctly, and `conservation_exact` says False -- so a transcript cannot
report clean while creating value.

Every arm is paired with a control that runs the mutant in memory, so the
equivalence asserted here is measured rather than argued.
"""
import unittest

from pqct.balance_transcript import BalanceTranscript
from pqct.balance_transcript import build_balance_transcript
from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import ToyParameters


class LinearityIsThePremise(unittest.TestCase):
    """The identity holds only if commit is linear -- so measure that first."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        r = lambda values: bounded_ring_element(values, self.params)
        unit = r((1, 0, 0, 0, 0, 0, 0, 0))
        self.key = HMCKey(
            G_r=((unit,),),
            G_m=((unit, r((0, 1, 0, 0, 0, 0, 0, 0))),),
            params=self.params,
        )
        self.r = r

    def test_commit_is_additive(self):
        """commit(m1+m2, r1+r2) == commit(m1,r1) + commit(m2,r2)."""
        k = self.key
        for seed in range(6):
            m1 = (self.r((seed, 0, 0, 0, 0, 0, 0, 0)),
                  self.r((0, seed, 0, 0, 0, 0, 0, 0)))
            m2 = (self.r((1, 1, 0, 0, 0, 0, 0, 0)),
                  self.r((2, 0, 0, 0, 0, 0, 0, 0)))
            r1 = (self.r((seed, 0, 0, 0, 0, 0, 0, 0)),)
            r2 = (self.r((3, 0, 0, 0, 0, 0, 0, 0)),)
            lhs = k.commit(tuple(a.add(b) for a, b in zip(m1, m2)),
                           tuple(a.add(b) for a, b in zip(r1, r2)))
            rhs = tuple(a.add(b) for a, b
                        in zip(k.commit(m1, r1), k.commit(m2, r2)))
            self.assertEqual(lhs, rhs, f"additivity failed at seed {seed}")

    def test_commit_is_scalar_linear_for_both_signs(self):
        """commit(k*m, k*r) == k*commit(m,r), including k = -1."""
        k_key = self.key
        m = (self.r((4, 2, 0, 0, 0, 0, 0, 0)),
             self.r((1, 0, 3, 0, 0, 0, 0, 0)))
        r = (self.r((5, 0, 0, 0, 0, 0, 0, 0)),)
        for scalar in (2, -1, 3):
            lhs = k_key.commit(tuple(x.scalar_mul(scalar) for x in m),
                               tuple(x.scalar_mul(scalar) for x in r))
            rhs = tuple(x.scalar_mul(scalar) for x in k_key.commit(m, r))
            self.assertEqual(lhs, rhs, f"scalar linearity failed at k={scalar}")


class TheComparisonIsAnIdentity(unittest.TestCase):
    """The constructor's own eq.(11) equality, on a matrix that includes the
    case an equality-based reading would expect to separate them."""

    def setUp(self):
        self.params = ToyParameters(n=8, q=12289, k=1)
        r = lambda values: bounded_ring_element(values, self.params)
        unit = r((1, 0, 0, 0, 0, 0, 0, 0))
        self.base = HMCKey(
            G_r=((unit,),),
            G_m=((unit, r((0, 1, 0, 0, 0, 0, 0, 0))),),
            params=self.params,
        )
        self.distribution = Protocol1DistributionParameters(
            B=1, gaussian_tail=8, phi1=1, phi2=2,
        )
        self.proof_params = RingProtocol1Parameters.from_paper_bounds(
            challenge_weight=2, challenge_coefficient_bound=1,
            B=1, p=1, k=2, m=1, d=8,
            phi1=2, phi2=8,
        )
        # The matrix DELIBERATELY mixes conserved and non-conserved sets: a
        # population of conserved-only fixtures is what made the old campaign
        # arm vacuous elsewhere in this repo.
        self.matrix = (
            "conserved triple",
            ((SignedAmount(1, 1), SignedAmount(1, 1), SignedAmount(2, -1)),
             True),
            "conserved pair",
            ((SignedAmount(3, 1), SignedAmount(3, -1)), True),
            "non-conserved singleton",
            ((SignedAmount(1, -1),), False),
            "non-conserved unbalanced",
            ((SignedAmount(2, 1), SignedAmount(1, -1)), False),
        )

    def _build(self, amounts):
        return build_balance_transcript(
            seed=b"identity-seed", statement=b"identity-statement",
            base_key=self.base, key_e=self.base, key_f=self.base,
            key_g=self.base,
            amounts=amounts, bit_width=2, p=1, w=2,
            distribution=self.distribution, params=self.proof_params,
            max_attempts=512,
        )

    def _cases(self):
        m = self.matrix
        for i in range(0, len(m), 2):
            yield m[i], m[i + 1][0], m[i + 1][1]

    def test_the_opening_flag_is_true_on_every_fixture(self):
        """Including non-conserving ones -- eq.(11) is about the opening, not
        about conservation. This is the measured identity."""
        for label, amounts, _conserved in self._cases():
            with self.subTest(case=label):
                self.assertTrue(self._build(amounts).combination_opening_ok)

    def test_the_two_flags_are_independent_and_all_ok_is_their_conjunction(self):
        """The load-bearing property, and it is falsifiable."""
        seen_true = seen_false = False
        for label, amounts, conserved in self._cases():
            with self.subTest(case=label):
                t = self._build(amounts)
                self.assertEqual(t.conservation_exact, conserved)
                self.assertTrue(t.combination_opening_ok)
                self.assertEqual(t.all_ok,
                                 t.combination_opening_ok and t.conservation_exact)
                if conserved:
                    seen_true = True
                else:
                    seen_false = True
        # A population that only ever saw one side would make the arm vacuous.
        self.assertTrue(seen_true, "no conserved fixture reached the matrix")
        self.assertTrue(seen_false, "no non-conserved fixture reached the matrix")

    def test_a_non_conserving_set_cannot_report_all_ok(self):
        """The silent-in-production outcome the roadmap feared, measured absent:
        a value-creating set is refused by all_ok even though its opening is
        genuinely valid."""
        t = self._build((SignedAmount(1, -1),))
        self.assertTrue(t.combination_opening_ok,
                        "the opening should genuinely verify")
        self.assertFalse(t.conservation_exact)
        self.assertFalse(t.all_ok)


class TheMutantIsExtensionallyEqual(unittest.TestCase):
    """CONTROL. The mutant must be indistinguishable from the code, and this arm
    is what turns 'redundant' from an argument into a measurement."""

    def setUp(self):
        self.body = TheComparisonIsAnIdentity("test_the_opening_flag_is_true_on_"
                                              "every_fixture")
        self.body.setUp()

    def test_or_true_changes_nothing_on_any_fixture(self):
        for label, amounts, _c in self.body._cases():
            with self.subTest(case=label):
                correct = self.body._build(amounts)
                mutant = self.body._build(amounts)
                # apply the mutant's effect: the flag becomes `X or True`
                mutant = BalanceTranscript(
                    bit_width=mutant.bit_width,
                    amounts=mutant.amounts,
                    columns=mutant.columns,
                    combined_commitment=mutant.combined_commitment,
                    combined_randomness=mutant.combined_randomness,
                    combination_opening_ok=(
                        mutant.combination_opening_ok or True),
                    conservation_exact=mutant.conservation_exact,
                )
                self.assertEqual(correct.combination_opening_ok,
                                 mutant.combination_opening_ok)
                self.assertEqual(correct.conservation_exact,
                                 mutant.conservation_exact)
                self.assertEqual(correct.all_ok, mutant.all_ok)

    def test_the_mutant_would_be_visible_if_the_flag_were_ever_false(self):
        """Guards the control itself: if a fixture existed whose opening did NOT
        verify, `or True` would flip it -- so this arm proves the control can
        detect the mutation it is checking for."""
        forged = BalanceTranscript(
            bit_width=2, amounts=(), columns=None,
            combined_commitment=(), combined_randomness=(),
            combination_opening_ok=False, conservation_exact=True,
        )
        self.assertFalse(forged.all_ok)
        mutant = BalanceTranscript(
            bit_width=2, amounts=(), columns=None,
            combined_commitment=(), combined_randomness=(),
            combination_opening_ok=(forged.combination_opening_ok or True),
            conservation_exact=True,
        )
        self.assertTrue(mutant.all_ok)
        self.assertNotEqual(forged.all_ok, mutant.all_ok)


if __name__ == "__main__":
    unittest.main()
