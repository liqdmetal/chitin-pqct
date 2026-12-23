"""The two mutants the `special_soundness` campaign left alive, each now killed.

`tools/mutate_special_soundness.py` measured 2026-12-23: 21 mutants, 19 killed,
2 survived. Both are the COLLISION rule, and no adversary in the suite reaches
it: every inconsistent triple the suite builds is also rejected by the verifier,
so no outcome ever has a collision to report.

The rule has two halves, and the module docstring states both (Step 2):
  * an ACCEPTED triple that is cross-inconsistent is two openings of one
    commitment, i.e. an HMC collision, and that is a valid extractor output;
  * a triple the verifier REJECTED proves nothing about binding, so it must not
    be reported as a collision. The report publishes `collision_surfaced`, and a
    reader takes a True there as an M-SIS solution.
"""
from __future__ import annotations

import pqct.special_soundness as S


def outcome(*, accepted: bool, witness: bool, collision: bool) -> S.AdversaryOutcome:
    return S.AdversaryOutcome("probe", accepted, True, witness, collision, False, "")


def test_a_surfaced_collision_is_a_valid_extractor_output() -> None:
    assert outcome(accepted=True, witness=False, collision=True).special_soundness_holds
    # ...and an accepted triple that yields neither is still a counterexample.
    assert not outcome(accepted=True, witness=False, collision=False).special_soundness_holds


def test_a_rejected_inconsistent_triple_is_not_called_a_collision() -> None:
    by_name = {o.name: o for o in S.adversary_suite()}
    spliced = by_name["spliced transcript from other witness"]
    assert spliced.extractor_ran and not spliced.all_accepted
    assert "consistent=False" in spliced.detail       # inconsistent, so the
    assert spliced.collision_surfaced is False        # acceptance is what decides
    report = S.special_soundness_report()
    assert not any(a["collision_surfaced"] for a in report["adversaries"])
