"""Overflow and balance-range policy, stated as bounds rather than adjectives.

WHY THIS MODULE EXISTS
----------------------
Roadmap P1 carried "Define overflow and balance-range policy" as an open item. A
policy that says "reject overflow" without naming the bound is not a policy: two
independent implementations cannot agree on it, so it cannot be tested. This
module names every bound the conservation path actually relies on, in one place,
and exposes them as predicates so a profile can be checked against them.

THE THREE BOUNDS, AND WHAT ENFORCES EACH TODAY
----------------------------------------------
1. PER-AMOUNT RANGE — 0 <= v < 2^k, where k is the profile's bit width
   (`p5.k` == `key.message_width`, bounded 1..64 by VerifierConfig). Enforced by
   `relations.decompose_unsigned`, which raises when a value does not fit.

2. EXACT-INTEGER CONSERVATION — sum_i sign_i * v_i == 0 over Z, evaluated as
   sum_j 2^j * c_j == 0 where c_j is the signed bit-column sum. This is an
   INTEGER identity, deliberately not a mod-q one. See `conservation_is_exact`
   and the counterfeiting test: a mod-q check would be forgeable.

3. MODULUS COVERAGE — whether 2^k <= q. This is NOT enforced anywhere, and it
   must not be, because the paper profile itself declares 64-bit amounts against
   a 49-bit q. What it gates is a *different* question: whether an amount is
   representable as a single ring element. It is reported, never silently
   assumed, because the two cases need different downstream treatment.

THE COUNTERFEIT THIS POLICY CLOSES
----------------------------------
For the toy profile (q = 12289, 14 bits), at any width >= 14 the pair
(credit 4094, debit 4094 + q) fits the per-amount range and both values are the
SAME element of Z_q. A conservation check performed mod q would accept it: the
debits then meet the credits and value appears from nowhere. The exact-integer
check rejects it, because the weighted sum is -q, not 0.

That is why bound 2 is stated as "over Z" and not "mod q", and why the test
suite pins the difference rather than only pinning the accept path.
"""

from __future__ import annotations

MAX_BIT_WIDTH = 64
MIN_BIT_WIDTH = 1


class RangePolicyError(ValueError):
    """A profile or amount violates the stated range policy."""


def amount_upper_bound(bit_width: int) -> int:
    """Exclusive upper bound on an amount at this bit width: 2^k.

    Exclusive, not inclusive: a 64-bit amount field holds values strictly below
    2^64, and treating the bound as inclusive is an off-by-one that admits a
    value needing 65 bits.
    """
    if not isinstance(bit_width, int) or isinstance(bit_width, bool):
        raise RangePolicyError("bit width must be an integer")
    if not MIN_BIT_WIDTH <= bit_width <= MAX_BIT_WIDTH:
        raise RangePolicyError(
            f"bit width must be within {MIN_BIT_WIDTH}..{MAX_BIT_WIDTH}")
    return 1 << bit_width


def amount_fits(value: int, bit_width: int) -> bool:
    """Whether a nonnegative amount is inside 0 <= v < 2^bit_width."""
    if not isinstance(value, int) or isinstance(value, bool):
        return False
    if value < 0:
        return False
    return value < amount_upper_bound(bit_width)


def modulus_covers_amounts(bit_width: int, q: int) -> bool:
    """Whether every amount at this width is a distinct element of Z_q.

    True when 2^bit_width <= q. When False, two different amounts can be the
    same element mod q, so an amount must not be used as a single ring element
    without an explicit statement about which representative is meant. This is a
    REPORT, not a rejection: the paper profile is legitimately in the False case.
    """
    if not isinstance(q, int) or isinstance(q, bool) or q <= 2:
        raise RangePolicyError("modulus must be an integer greater than two")
    return amount_upper_bound(bit_width) <= q


def collision_witness(bit_width: int, q: int):
    """A (small, large) pair that is distinct as integers but equal mod q.

    Returns None when the modulus covers the width, so no such pair exists.
    Offered deliberately: a bound is only meaningful if the thing it excludes can
    be exhibited. Callers and tests use this to prove the exclusion is real
    rather than describing a hypothetical.

    WHEN COVERAGE FAILS, A WITNESS ALWAYS EXISTS, and returning None otherwise
    was a defect. This used to try (1, 1+q) and return None when that pair fell
    outside the range. That happens for exactly one family of moduli --
    q = 2^k - 1, where 1+q == 2^k -- and it is not an edge case: it is every
    width from 2 through 11 in the sweep the tests run. In each of those
    profiles a collision provably exists, because q < 2^k whenever coverage
    fails, so (0, q) is distinct as integers, equal mod q, and inside [0, 2^k).
    None therefore collapsed two different states -- "the modulus covers the
    width" and "the first pair I tried was out of range" -- which is the same
    defect shape as a corrupt store read as an empty one: an absence that means
    two things cannot be acted on.

    The witness is now total. It prefers 1 as the small value, because a
    counterfeiting argument wants to exhibit a nonzero amount, and falls back to
    0 exactly when 1+q no longer fits.
    """
    if modulus_covers_amounts(bit_width, q):
        return None
    small = 1 if amount_fits(1 + q, bit_width) else 0
    large = small + q
    if not (amount_fits(small, bit_width) and amount_fits(large, bit_width)):
        raise RangePolicyError(          # pragma: no cover - invariant
            f"no in-range collision witness for width {bit_width}, q {q}")
    if small == large:                   # pragma: no cover - invariant
        raise RangePolicyError(
            f"modulus {q} cannot produce a distinct witness")
    return small, large


#: The profile the exactness probe runs on. Exactness is a property of the
#: CODE, not of a profile, so one profile answers it -- but it must be one where
#: a collision provably exists, or an exact check and a mod-q one are
#: indistinguishable and the probe would report whichever it liked.
PROBE_BIT_WIDTH = 15
PROBE_MODULUS = 12289


def conservation_probe(bit_width: int = PROBE_BIT_WIDTH,
                       q: int = PROBE_MODULUS) -> dict:
    """Run the shipped conservation relation over a pair that must be refused.

    The pair is distinct as integers and equal mod q, so an exact-integer
    check refuses it and a mod-q check accepts it. Everything the figure rests
    on is returned, so the number can be checked rather than trusted.

    Raises for a profile where no such pair exists (`modulus_covers_amounts`
    True means 2^k <= q): the two implementations are indistinguishable there,
    and reporting a figure would answer a question the profile cannot ask.
    """
    from . import relations          # local: relations imports this module

    if modulus_covers_amounts(bit_width, q):
        raise RangePolicyError(
            "profile q=%d covers width %d, so no two in-range amounts are "
            "congruent and an exact check cannot be told from a mod-q one; "
            "probe a narrower width or a smaller modulus" % (q, bit_width))
    small, large = collision_witness(bit_width, q)
    values, weights = (small, large), (1, -1)
    exact_sum = relations.weighted_relation(values, weights, bit_width)
    packed_sum = relations.packed_bit_relation(values, weights, bit_width)

    # THE REFUSAL DIRECTION ALONE IS NOT THE QUESTION, and testing only it was a
    # defect. MEASURED 2026-12-20 at f750eae on this box: replacing both
    # relations with `lambda v, w, bw: 999` -- a function that evaluates to a
    # NONZERO constant for every input, including a genuinely conserved set --
    # still published
    #
    #     conservation_probe()['exact']  ->  True
    #     conservation_is_exact()        ->  True
    #
    # because `exact` was `exact_sum != 0 and packed_sum != 0`. "Refuses the
    # counterfeiting pair" and "accepts a conserved pair" are two facts, and a
    # constant satisfies the first while denying conservation entirely: under
    # that mutant `weighted_relation((5, 5), (1, -1), 8)` returned 999 instead of
    # 0, so EVERY amount set would be reported as creating value, and the
    # figure meant to certify "this check is exact over Z" certified a check
    # that refuses everything.
    #
    # So the conserved pair is measured too, on both relations, and `exact`
    # requires both halves. The pair is (1, 1) at weight (1, -1) because 1 sits
    # inside [0, 2^k) for every k in 1..64, so the accept arm is reachable at
    # every profile the range allows rather than only at the widths large enough
    # to hold the collision witness.
    conserved_values, conserved_weights = (1, 1), (1, -1)
    conserved_weighted = relations.weighted_relation(
        conserved_values, conserved_weights, bit_width)
    conserved_packed = relations.packed_bit_relation(
        conserved_values, conserved_weights, bit_width)
    refused_pair = exact_sum != 0 and packed_sum != 0
    accepted_pair = conserved_weighted == 0 and conserved_packed == 0
    return {
        'available': True,
        'bit_width': bit_width,
        'q': q,
        'pair': [small, large],
        'distinct_as_integers': small != large,
        'equal_mod_q': (small - large) % q == 0,
        'weighted_relation': exact_sum,
        'packed_bit_relation': packed_sum,
        'exact': refused_pair and accepted_pair,
        # The two halves are published separately so a False says WHICH half
        # failed: a check that accepts the counterfeiting pair is not exact, and
        # neither is a check that refuses a conserved one. Collapsing them into
        # one boolean is the defect this measurement closed, and it would close
        # it again one level up if only the conjunction were reported.
        'refuses_collision_pair': refused_pair,
        'accepts_conserved_pair': accepted_pair,
        'conserved_pair': [1, 1],
        'conserved_weighted_relation': conserved_weighted,
        'conserved_packed_relation': conserved_packed,
    }


def conservation_is_exact(bit_width: int = PROBE_BIT_WIDTH,
                          q: int = PROBE_MODULUS) -> bool:
    """Is the conservation relation evaluated over Z rather than mod q?

    DERIVED, NOT DECLARED -- and this function used to declare it. It was
    `return True`, a frozen literal publishing a property of code it never
    read. MEASURED 2026-12-19 at 103d8c6a: appending `% 12289` to
    `relations.packed_bit_relation` makes the counterfeiting pair from this
    module's own header (credit 4094, debit 4094+q) evaluate to 0 -- a
    value-creating amount set reported as conserved -- and this function still
    returned True, and `describe()` still published True beside it. A figure
    that cannot move when the code it describes is inverted is not a
    measurement of that code.

    So it now runs the relation and reports whether the shipped path refused
    the pair. BOTH the exact weighted sum and the packed bit-column relation
    are asked, because a profile can be exact in one and mod-q in the other.
    """
    return conservation_probe(bit_width, q)['exact']


def describe(bit_width: int, q: int) -> dict:
    """The policy, evaluated for one (bit_width, q) profile, as data.

    THE EXACTNESS FIGURE THIS RECORD PUBLISHES IS NOT ABOUT THE PROFILE IT IS
    HANDED, AND THE RECORD DID NOT SAY SO.

    `conservation_is_exact()` is called with no arguments, so it measures the
    FIXED probe profile (`PROBE_BIT_WIDTH`, `PROBE_MODULUS`) no matter which
    profile the caller asked about. That is correct in itself -- exactness is a
    property of the CODE, and the probe profile is where an exact check and a
    mod-q one are distinguishable at all. What was missing is the attribution,
    and the omission is measurable because this module's own sibling REFUSES to
    answer for the covering case:

    MEASURED 2026-12-22 on this box, three profiles:

      profile          covers   top-level exact   conservation_probe(profile)
      (15, 12289)      False    True              ANSWERS
      (8, 1000003)     True     True              REFUSES
      (1, 3)           True     True              REFUSES

    `conservation_probe` raises for every covering profile, and its own message
    gives the reason: 2^k <= q means no two in-range amounts are congruent, so
    "an exact check cannot be told from a mod-q one" and "reporting a figure
    would answer a question the profile cannot ask". The record then reported
    just such a figure at the top level, with nothing to distinguish it from a
    figure measured on the caller's own profile -- and the only hint was the
    nested `conservation_probe` sub-record, which a reader has to know to look
    inside and compare.

    So the record now states which profile the figure is about, and states
    separately that for a covering profile it cannot be measured here at all.

    The figure's VALUE is deliberately unchanged (`True` is a true statement
    about the code in every case). Flipping it to None for covering profiles
    would break three existing pins and would be the wrong repair anyway: the
    code has not stopped being exact, the reader has simply never been told
    which question the number answers.
    """
    covers = modulus_covers_amounts(bit_width, q)
    witness = collision_witness(bit_width, q)
    # ONE call, and the record keeps its own copy of what it measured on. Calling
    # `conservation_is_exact()` and `conservation_probe()` separately would run
    # the relation twice and could in principle report two different figures in
    # one record.
    probe = conservation_probe()
    probe_profile = (probe['bit_width'], probe['q'])
    about_this_profile = probe_profile == (bit_width, q)
    # For a covering profile the probe is IMPOSSIBLE rather than merely untaken,
    # and saying which of those it is matters: a reader can act on "this was
    # measured elsewhere" and cannot act on silence.
    if about_this_profile:
        not_measurable_here = None
    elif covers:
        not_measurable_here = (
            'q=%d covers width %d, so no two in-range amounts are congruent '
            'and an exact check cannot be told from a mod-q one at this '
            'profile; the exactness figure above was measured on the fixed '
            'probe profile (%d, %d)'
            % (q, bit_width, probe_profile[0], probe_profile[1]))
    else:
        not_measurable_here = (
            'the exactness figure above was measured on the fixed probe '
            'profile (%d, %d), not on this profile (%d, %d)'
            % (probe_profile[0], probe_profile[1], bit_width, q))
    return {
        'bit_width': bit_width,
        'amount_upper_bound': amount_upper_bound(bit_width),
        'modulus': q,
        'modulus_bits': q.bit_length(),
        'modulus_covers_amounts': covers,
        'amount_is_single_ring_element': covers,
        'collision_witness': witness,
        # Redundant with (not covers), and recorded anyway: a record claiming
        # coverage failed while offering no witness was the visible symptom of
        # the witness answering None for two different questions, so the two
        # facts that must agree now sit side by side where a reader compares
        # them instead of trusting the note.
        'collision_exists': not covers,
        'conservation_is_exact': probe['exact'],
        # WHICH PROFILE THE FIGURE ABOVE IS ABOUT. A reader comparing this
        # record to their own profile needs this to be a field rather than an
        # inference from the nested sub-record, and a covering profile needs to
        # be told the figure cannot be measured there at all.
        'conservation_is_exact_about_this_profile': about_this_profile,
        'conservation_is_exact_measured_on': {
            'bit_width': probe_profile[0], 'q': probe_profile[1]},
        'conservation_is_exact_not_measurable_here': not_measurable_here,
        # The figure is a property of the CODE, so the profile it was
        # measured on is carried beside it rather than left to be assumed.
        'conservation_probe': probe,
        'note': (
            'amounts are distinct elements of Z_q'
            if covers else
            'amounts may share a residue class mod q; conservation must be '
            'checked over Z, and an amount must not be treated as a single '
            'ring element without naming its representative'
        ),
    }
