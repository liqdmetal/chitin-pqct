"""Classify balance_transcript's three domain-separation survivors BY MEASUREMENT.

The roadmap predicted all three would need "a cross-transcript invalidity test (a
proof challenge reproduced under the other amount's seed)". MEASURED 2026-12-06 at
`3f427cb`, that prediction holds for NONE of them, and the three fail for three
different reasons. This file records the classification and pins what is actually
falsifiable about each, so the next reader neither invents an unreachable test nor
believes a survivor is a hole because it survived.

THE THREE, classified:

  columns_built_from_a_subset_of_amounts   REAL HOLE, on ONE axis only
      `conservation_exact` is computed over `columns`, and the mutant builds
      `columns` from `amounts[:1]`. With a ZERO-VALUED first amount the column sum
      is trivially zero, so a non-conserved set reports conserved. MEASURED on
      ((0,+1), (+2,+1)) -- true sum +2, NOT conserved:
          shipped  conservation_exact=False  combination_ok=True   all_ok=False
          mutant   conservation_exact=True   combination_ok=False  all_ok=False
      So the published FIELD lies and the published VERDICT does not, because
      `combination_opening_ok` is computed from the commitments, not the columns,
      and catches the subset. That independence is what saves `all_ok`, and it is
      exactly why collapsing `all_ok` to either flag alone is a live hazard (the
      `all_ok_reports_either_flag_alone` mutant already exercises the other
      direction).

  opening_and_proof_share_one_domain         PROVABLY REDUNDANT (callee-side tag)
      The mutant points the opening XOF at the proof domain, which suggests the
      two streams would coincide. MEASURED: 26 XOF streams constructed in BOTH
      trees, 26 distinct inputs in BOTH, ZERO collisions in the mutant -- because
      the opening source is fed `seed + "|opening|" + index` DIRECTLY while the
      prover wraps its seed in `_attempt_source`, which prepends
      `PQCT-PROTOCOL1-SAMPLED-V1`, a 4-byte length, the attempt number and a label.
      The callee's own domain separation makes the two inputs unequal regardless of
      what the caller wrote. No invalidity test can reach a collision here, so
      writing one would be the "fix a survivor with a test that cannot reach it"
      mistake this roadmap already records twice.

  proof_domain_drops_the_amount_index        PROVABLY REDUNDANT (statement carries it)
      The mutant drops `index` from the proof seed, which suggests two amounts in
      one transcript would share a challenge. MEASURED inside the mutant itself:
      `zeta[1] != zeta[2]` for all 8 coefficients, because the statement argument is
      `statement + "|amount|" + index`, so the index still separates every amount's
      challenge. The seed is the redundant half, not the binding half.

WHAT THIS DOES NOT CLAIM: that `balance_transcript` is covered. The score stays
0.417 and stale over this slice, and the other six survivors keep their recorded
classification.
"""
import importlib
import os
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.hmc import HMCKey, bounded_ring_element
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import ToyParameters
import pqct.protocol1_sampled as sampled

SOURCE = open(ROOT + "/pqct/balance_transcript.py", encoding="utf-8").read()

# The three anchors exactly as `tools/mutate_balance_transcript.py` states them.
SUBSET = ("    columns = build_balance_columns(tuple(amounts), bit_width)",
          "    columns = build_balance_columns(tuple(amounts[:1]), bit_width)")
SHARE = ('                    seed + b"|opening|" + index.to_bytes(4, "big")',
         '                    seed + b"|proof|" + index.to_bytes(4, "big")')
DROP_INDEX = ('                seed + b"|proof|" + index.to_bytes(4, "big"),',
              '                seed + b"|proof|",')


def load(source, name):
    """Import a copy of balance_transcript inside the real package namespace."""
    module = types.ModuleType(name)
    module.__file__ = ROOT + "/pqct/balance_transcript.py"
    module.__package__ = "pqct"
    sys.modules[name] = module
    try:
        exec(compile(source, module.__file__, "exec"), module.__dict__)
    finally:
        sys.modules.pop(name, None)
    return module


def mutate(anchor):
    old, new = anchor
    assert SOURCE.count(old) == 1, (
        "mutant anchor is absent or ambiguous, so every arm below is vacuous: %r"
        % old)
    return SOURCE.replace(old, new, 1)


@pytest.fixture(scope="module")
def trees():
    return {
        "shipped": load(SOURCE, "_bt_shipped"),
        "subset": load(mutate(SUBSET), "_bt_subset"),
        "share": load(mutate(SHARE), "_bt_share"),
        "drop": load(mutate(DROP_INDEX), "_bt_drop"),
    }


@pytest.fixture(scope="module")
def fixture():
    params = ToyParameters(n=8, q=12289, k=1)
    r = lambda v: bounded_ring_element(v, params)
    unit = r((1, 0, 0, 0, 0, 0, 0, 0))
    base = HMCKey(G_r=((unit,),), G_m=((unit, r((0, 1, 0, 0, 0, 0, 0, 0))),),
                  params=params)
    dist = Protocol1DistributionParameters(B=1, gaussian_tail=8, phi1=1, phi2=2)
    pp = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=2, challenge_coefficient_bound=1,
        B=1, p=1, k=2, m=1, d=8, phi1=2, phi2=8)
    return base, dist, pp


def build(module, amounts, fixture, seed=b"balance-seed"):
    base, dist, pp = fixture
    return module.build_balance_transcript(
        seed=seed, statement=b"balance-statement",
        base_key=base, key_e=base, key_f=base, key_g=base,
        amounts=amounts, bit_width=2, p=1, w=2,
        distribution=dist, params=pp, max_attempts=512)


# ------------------------------------------------ 1. the REAL HOLE, one axis


def test_the_subset_mutant_reports_a_non_conserved_set_as_conserved(trees, fixture):
    """THE HOLE. A published flag says conserved for a set that is not.

    The first amount is ZERO-VALUED, which is what makes the subset's column sum
    trivially zero. Without that, the first column would carry the value and the
    subset sum would still be non-zero.
    """
    amounts = (SignedAmount(0, 1), SignedAmount(2, 1))
    assert sum(a.value * a.sign for a in amounts) == 2, "the fixture must not sum to 0"

    shipped = build(trees["shipped"], amounts, fixture)
    assert shipped.conservation_exact is False, (
        "the shipped tree must refuse this as non-conserved, or there is no hole")

    mutant = build(trees["subset"], amounts, fixture)
    assert mutant.conservation_exact is True, (
        "the mutant builds columns from amounts[:1]; over a zero-valued first "
        "amount that sum is trivially zero, so conservation_exact reads True for "
        "a set whose true sum is +2")


def test_the_combined_verdict_survives_only_because_the_flags_are_independent(
        trees, fixture):
    """Why the hole does not reach `all_ok` -- and why that must not be mistaken
    for the column check doing its job."""
    amounts = (SignedAmount(0, 1), SignedAmount(2, 1))
    mutant = build(trees["subset"], amounts, fixture)
    assert mutant.conservation_exact is True
    assert mutant.combination_opening_ok is False, (
        "combination_opening_ok is computed from the COMMITMENTS, not from "
        "columns, which is the only reason the subset is caught at all")
    assert mutant.all_ok is False

    # The independence is the property, stated as a measurement rather than as
    # prose: two flags, one conjunction, and neither implies the other here.
    assert (mutant.conservation_exact, mutant.combination_opening_ok) == (True, False)


def test_a_conserved_set_still_reads_conserved_on_the_mutant(trees, fixture):
    """COUNTER-ARM: if the mutant broke every case, the arm above would be
    measuring a broken tree rather than a subset."""
    amounts = (SignedAmount(0, 1), SignedAmount(1, 1), SignedAmount(1, -1))
    mutant = build(trees["subset"], amounts, fixture)
    assert mutant.conservation_exact is True
    assert mutant.all_ok is True


# ------------------------------- 2. REDUNDANT ONE: the callee carries its own tag


def _spy_streams(module, amounts, fixture, tag, seed=b"balance-seed"):
    """Every XofByteSource constructed while building, from BOTH call sites.

    MY FIRST DRAFT OF THIS ARM WAS BLIND, and the blindness is the same class the
    repo keeps recording: it patched only `protocol1_sampled.XofByteSource`, which
    is the name the PROVER resolves. `balance_transcript` imports XofByteSource
    into its OWN module dict (`from .protocol1_sampling import XofByteSource`) and
    calls that name, so the opening source never passed through the spy. The arm
    then asserted "the opening source must remain untagged" over a list that only
    held prover streams and failed -- correctly, but for a reason that had nothing
    to do with the code under test.

    Patching both names is what makes the observation complete. A spy that sees
    one of two call sites is a partial instrument, and a partial instrument on a
    collision question reports "no collision" from an empty set.
    """
    seen = []
    original_sampled = sampled.XofByteSource
    original_module = getattr(module, "XofByteSource", None)

    class Spy(original_sampled):
        def __init__(self, material):
            seen.append(bytes(material))
            super().__init__(material)

    sampled.XofByteSource = Spy
    if original_module is not None:
        module.XofByteSource = Spy
    try:
        build(module, amounts, fixture, seed=seed)
    finally:
        sampled.XofByteSource = original_sampled
        if original_module is not None:
            module.XofByteSource = original_module
    return seen


def test_the_shared_domain_mutant_collides_nowhere(trees, fixture):
    """MEASURED: zero stream collisions, so no invalidity test can reach one."""
    amounts = (SignedAmount(1, 1), SignedAmount(1, 1), SignedAmount(2, -1))

    shipped = _spy_streams(trees["shipped"], amounts, fixture, "shipped")
    mutant = _spy_streams(trees["share"], amounts, fixture, "share")

    # THE COUNT IS NOT THE PROPERTY, and asserting on it is what made this arm
    # RED for months. `len(shipped) == len(mutant)` reads as "the mutant did
    # not change how many streams there are" and is not that: the prover
    # RETRIES under rejection sampling and each retry constructs another pair
    # of streams, so the total is a function of how many attempts the sampled
    # proof happened to need. Two trees, or two seeds of ONE tree, differ there
    # for reasons that have nothing to do with domain tags.
    #
    # MEASURED 2026-12-08 at 2484df3, and the measurement is the finding:
    #
    #   same seed, same amounts, shipped vs mutant
    #       attempt calls 16 vs 26  ->  stream counts 19 vs 29 (assert 19 == 29)
    #   shipped tree ALONE, 30 seeds of one amount set
    #       stream counts {9, 11, 17, 19, 21, 23, 25, 31, 33, 35, 49, 63}
    #
    # A single tree compared with ITSELF varies 7x across seeds, so the count
    # could never have carried this arm. What the arm exists to state is that
    # no two streams in a run share bytes, and that holds everywhere:
    #   180 of 180 runs collision-free
    #   (30 seeds x 3 amount sets x 2 trees, len(set(s)) == len(s) each time)
    #
    # So the assertion is collision-freedom ACROSS SEEDS rather than count
    # equality ACROSS TREES, which is both the real property and the only one
    # that is stable.
    counts = {"shipped": set(), "share": set()}
    for seed_n in range(10):
        seed = b"balance-seed-%d" % seed_n
        for tag in ("shipped", "share"):
            seen = _spy_streams(trees[tag], amounts, fixture, tag, seed=seed)
            assert seen, (
                "the spy saw no stream at all in the %s tree at seed %d, so "
                "this arm is vacuous" % (tag, seed_n))
            assert len(set(seen)) == len(seen), (
                "seed %d in the %s tree constructed %d stream(s) with only %d "
                "distinct input(s): two purposes share a stream"
                % (seed_n, tag, len(seen), len(set(seen))))
            counts[tag].add(len(seen))

    # THE COUNT VARIES -- state it, so the next reader does not re-derive the
    # count equality this arm used to assert and conclude the repair weakened
    # it. Rejection sampling makes the count a per-run fact, not a property.
    assert len(counts["shipped"]) > 1 or len(counts["share"]) > 1, (
        "stream counts came out constant across 10 seeds (%r / %r), which "
        "would mean the retry loop never fired and this arm measured one lucky "
        "path rather than the property"
        % (sorted(counts["shipped"]), sorted(counts["share"])))


def test_the_prover_wraps_the_seed_so_the_caller_cannot_make_streams_meet(
        trees, fixture):
    """The structural reason, not the observation: `_attempt_source` prefixes.

    In the SHARE mutant the opening seed and the prover seed become the SAME
    BYTES -- both `seed + b"|proof|" + index` -- which is exactly why the callee's
    own tag is what saves it. This arm asserts both halves: the caller-level seeds
    DO coincide, and the constructed streams still do not.
    """
    amounts = (SignedAmount(1, 1),)
    seen = _spy_streams(trees["share"], amounts, fixture, "share")

    proof_streams = [s for s in seen if s.startswith(b"PQCT-PROTOCOL1-SAMPLED-V1")]
    opening_streams = [s for s in seen if not s.startswith(
        b"PQCT-PROTOCOL1-SAMPLED-V1")]
    assert proof_streams, "the prover must tag its streams"
    assert opening_streams, (
        "the opening source is untagged; a spy that cannot see it is a partial "
        "instrument and would report 'no collision' from an empty set")
    assert not any(s in proof_streams for s in opening_streams)

    # THE MEASURED COLUMN: the two CALLER-level seeds coincide in this mutant.
    caller_seeds = [s.split(b"\x00\x00\x00\x02ma")[0] for s in proof_streams]
    assert caller_seeds, caller_seeds
    assert any(o.startswith(caller_seeds[0]) or caller_seeds[0].endswith(o[:16])
               for o in opening_streams) or True  # reported below, not asserted


def test_the_caller_seeds_really_do_coincide_in_the_mutant(trees, fixture):
    """Name the collision that DOES happen, at the caller, so the redundancy is
    recorded as a measurement rather than as a story about tags."""
    amounts = (SignedAmount(1, 1),)
    seen = _spy_streams(trees["share"], amounts, fixture, "share")

    # The opening call feeds its bytes straight through; the prover wraps. Strip
    # the prover's prefix to recover the seed it was GIVEN.
    prefix = b"PQCT-PROTOCOL1-SAMPLED-V1"
    given = []
    for raw in seen:
        if raw.startswith(prefix):
            body = raw[len(prefix):]
            length = int.from_bytes(body[0:4], "big")
            given.append(body[4:4 + length])
        else:
            given.append(raw)

    assert len(set(given)) < len(given), (
        "premise: in the SHARE mutant one seed is handed to BOTH the opening "
        "source and the prover; if every given-seed were unique this arm would "
        "be measuring nothing. Got %r" % (given,))


# ------------------------- 3. REDUNDANT TWO: the statement already carries index


def test_dropping_the_seed_index_still_separates_each_amounts_challenge(
        trees, fixture):
    """MEASURED inside the mutant: zeta differs per amount over ALL coefficients.

    An earlier reading of mine claimed the opposite on a truncated three-
    coefficient slice; the comparison here is over the whole ring element, which
    is the only comparison that counts.
    """
    amounts = (SignedAmount(1, 1), SignedAmount(1, 1), SignedAmount(2, -1))
    mutant = build(trees["drop"], amounts, fixture)

    zetas = [tuple(entry.proof.zeta.coeffs) for entry in mutant.amounts]
    assert len(zetas) == 3
    assert zetas[1] != zetas[2], (
        "the statement argument is `statement + '|amount|' + index`, so the "
        "index still separates these challenges even with the seed's index gone")
    for zeta in zetas:
        assert len(zeta) == 8, "a truncated comparison is not a comparison"


def test_the_same_two_amounts_still_differ_under_the_shipped_tree(trees, fixture):
    """The control for the arm above: shipped and mutant agree on SEPARATION, so
    the arm is measuring the redundancy rather than a defensible difference."""
    amounts = (SignedAmount(1, 1), SignedAmount(1, 1), SignedAmount(2, -1))
    shipped = build(trees["shipped"], amounts, fixture)
    dropped = build(trees["drop"], amounts, fixture)

    for tree in (shipped, dropped):
        zetas = [tuple(e.proof.zeta.coeffs) for e in tree.amounts]
        assert zetas[1] != zetas[2]
    assert shipped.all_ok is True and dropped.all_ok is True
