"""Three prose sites still called 6 sigma the CURRENT sampler tail at 13 sigma.

THE DEFECT, MEASURED 2026-12-22 at 97ea020:

    ZK_TAIL_SIGMAS (pqct/protocol1_sampling.py)      == 13
    security_budget loss "ZK leak".bits              == 13.954  (13 sigma)
    security_budget loss "ZK leak".basis             said "CURRENT 6-sigma
                                                     default this is 2^-15"
    shvzk_bound.assessment()["finding"]              said "At the 6-sigma
                                                     default ... 2^-15"
    fiat_shamir_framework transcript-simulation-shvzk
        evidence                                     said "at the codebase's
                                                     6-sigma sampler tail ...
                                                     2^-15"

So the budget published correctly computed bits from the shipped 13-sigma
tail BESIDE prose saying the code still ran the old 6-sigma default and the
bound was 2^-15. The two statements cannot both describe one tree: at 13
sigma the composed SHVZK bound is 2^-86 (the Lemma-6 floor), at 6 it was
2^-15 (truncation-dominated). A reader of the basis alone would conclude
the ZK leak was 85 bits of budget when the computed line said 14.

THE FIX derives every quoted figure from protocol1_sampling.ZK_TAIL_SIGMAS
at call time (shvzk_bound.shipped_tail_sigmas, security_budget.
_zk_leak_figures, fiat_shamir_framework._shvzk_evidence) and names 6 sigma
only as the OLD toy tail.

WHAT IS PINNED
  1. Every one of the three published strings names the shipped sigma and
     the distance that sigma actually produces.
  2. The pre-fix phrases ("CURRENT 6-sigma default" and "codebase's
     6-sigma sampler tail") are gone from pqct/.
  3. NEGATIVE CONTROL: with ZK_TAIL_SIGMAS patched to a different value,
     all three strings MOVE to the new sigma, so the pin is on the
     derivation and not on a lucky literal 13.
  4. NEGATIVE CONTROL BY VALUE: the pre-fix sentence fails the same
     predicate the fixed sentence passes.
"""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pqct.protocol1_sampling as protocol1_sampling
from pqct.fiat_shamir_framework import _shvzk_evidence
from pqct.security_budget import _zk_leak_figures, default_losses
from pqct.shvzk_bound import assessment, paper_profile_bound, shipped_tail_sigmas

PQCT = Path(__file__).resolve().parent.parent / "pqct"


def _loss_basis() -> str:
    loss = next(
        l for l in default_losses() if "ZK leak" in l.name
    )
    return loss.basis


def _published_strings() -> dict:
    return {
        "shvzk_bound.assessment()['finding']": assessment()["finding"],
        "security_budget ZK leak basis": _loss_basis(),
        "fiat_shamir_framework SHVZK evidence": _shvzk_evidence(),
    }


def test_every_published_string_names_the_shipped_sigma_and_distance():
    sigma = protocol1_sampling.ZK_TAIL_SIGMAS
    assert sigma == shipped_tail_sigmas()
    shipped = paper_profile_bound(float(sigma)).total_log2
    for where, text in _published_strings().items():
        assert f"{sigma}-sigma" in text, (where, text)
        assert f"2^{shipped:.0f}" in text, (where, text, shipped)
        assert "OLD 6-sigma" in text, (where, text)


def test_budget_bits_and_prose_agree_on_the_same_tail():
    figures = _zk_leak_figures()
    basis = _loss_basis()
    assert f"{figures['shipped_sigma']}-sigma" in basis
    assert f"2^{figures['shipped_log2']:.0f}" in basis
    leak = next(l for l in default_losses() if "ZK leak" in l.name)
    assert leak.bits == figures["leak_bits"]
    # The pre-fix prose quoted 2^-15 beside 13.95 bits: 100-15 == 85.
    assert "2^-15 --" not in basis
    assert "CURRENT 6-sigma" not in basis


def test_prefix_phrases_are_gone_from_pqct_sources():
    offenders = []
    for path in sorted(PQCT.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for needle in ("CURRENT 6-sigma", "codebase's 6-sigma sampler tail",
                       "with_codebase_default_tail_6sigma"):
            if needle in text:
                offenders.append((path.name, needle))
    assert offenders == []


def test_negative_control_a_different_tail_moves_all_three_strings():
    """Patch the shipped constant: the prose must follow it, not the literal."""
    with mock.patch.object(protocol1_sampling, "ZK_TAIL_SIGMAS", 17):
        assert shipped_tail_sigmas() == 17
        moved = paper_profile_bound(17.0).total_log2
        for where, text in _published_strings().items():
            assert "17-sigma" in text, (where, text)
            assert f"2^{moved:.0f}" in text, (where, text)
            assert "13-sigma" not in text, (where, text)
        basis = _loss_basis()
        leak = next(l for l in default_losses() if "ZK leak" in l.name)
        assert f"2^{moved:.0f}" in basis
        assert leak.bits == max(0.0, 100.0 + moved)


def test_negative_control_the_pre_fix_sentence_fails_the_same_predicate():
    old_sentence = (
        "At the codebase's CURRENT 6-sigma default this is 2^-15 -- a real "
        "ZK leak"
    )
    sigma = protocol1_sampling.ZK_TAIL_SIGMAS
    shipped = paper_profile_bound(float(sigma)).total_log2
    assert f"{sigma}-sigma" not in old_sentence
    assert f"2^{shipped:.0f}" not in old_sentence
    # ...while the fixed sentence passes the identical checks (above), so the
    # predicate discriminates on content rather than passing everything.
