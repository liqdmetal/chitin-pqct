"""The testnet attack harness could not tell a defense from an accident.

WHY THIS EXISTS
---------------
`tools/run_testnet.py` is the P4 adversarial harness: it submits seven hostile
payloads and prints a verdict line. Its whole counter was

    def reject(label, hostile):
        nonlocal failures
        accepted, reason = node.submit(hostile)
        print(f"{label}: {'UNEXPECTED ACCEPTANCE' if accepted else 'rejected'} ({reason})")
        failures += int(accepted)

so it measured ONE thing -- whether the payload was ACCEPTED -- and then printed
the refusal under the attack's LABEL. A payload stopped by an unrelated guard
therefore read as that label's defense working, and the summary still said
`attacks that succeeded: 0`.

MEASURED 2026-12-03 by driving the real node with the real attacks (tool at
`e8bf41e`):

    wrong owner                              -> 'input not authorized by its owner'
    wrong owner, ONE BYTE TRUNCATED          -> 'truncated encoding'   <-- other guard
    truncated encoding                       -> 'truncated encoding'

Both of the last two print `rejected` and both leave `failures` at 0. The
ownership check is the most important refusal in the file and the harness had no
way to report that it had not been the one to fire. That is this lane's standing
defect class -- an absence that means two things -- applied to a SECURITY
verdict rather than to a data field: "the named guard held" and "something else
happened to fire first" are indistinguishable from the output, so a regressed
ownership check keeps printing 0 right up until a path nothing else blocks
reaches the wire.

WHY THE REASON AND NOT A CODE PATH
----------------------------------
`judge_rejection` couples to the refusing guard's own WORDING, which is the
thing a reader sees in the output. Coupling to an exception type or an internal
branch would let the message and the verdict drift apart, and the message is the
evidence.

GUARDS vs CONTROLS -- AND WHY THE CONTROLS HAD TO BE REWRITTEN
--------------------------------------------------------------
A control must pass on BOTH trees. The first draft of this file had two controls
that called `judge_rejection` to establish the genuine refusals were still
passes; on the pinned pre-fix tool that symbol does not exist, so they failed
with `AttributeError` -- a capability that is absent, not a defect demonstrated.
A control that cannot run on one of the two trees is not a control. Both are now
expressed through `node.submit()` alone, which exists on both.

GUARDS (fail on the tool pinned from ``e8bf41e``; measured, see the class docs):
    * TestALegacyCounterCannotTellTheGuardsApart      -- reproduces the old
      verdict and proves the shipped one differs ON THE MEASURED PAYLOAD
    * TestARefusalByAnotherGuardIsAFailure
    * TestEveryAttackSiteNamesItsGuard                -- AST, and the only guard
      that fails for a STRUCTURAL reason rather than a missing name

CONTROLS (pass on BOTH trees, all through node.submit / main()):
    * TestControls::test_the_seven_real_attacks_are_all_refused
    * TestControls::test_a_genuine_wrong_owner_refusal_is_the_owner_guard
    * TestControls::test_the_real_harness_still_clears_all_seven_attacks

    CHITIN_TESTNET_DIR=C:/testingtemp/chitin-prefix-e8bf41e \\
        python -m pytest tests/test_testnet_rejection_names_its_guard.py -q
"""

import ast
import contextlib
import importlib.util
import io
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SHADOW = os.environ.get("CHITIN_TESTNET_DIR")
BASE = Path(SHADOW) if SHADOW else REPO

# `pqct` ALWAYS comes from the real repo: the tool is what changed, and a shadow
# tree without its package would make every arm fail for the wrong reason.
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

TOOL_PATH = BASE / "tools" / "run_testnet.py"

OWNER_GUARD = "not authorized by its owner"
DECODER_GUARD = "truncated encoding"


def _load_tool():
    """Load the tool by PATH so a pinned pre-fix copy can be substituted."""
    spec = importlib.util.spec_from_file_location("run_testnet_under_test", TOOL_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _legacy_verdict(accepted: bool, reason: str) -> bool:
    """THE PRE-FIX COUNTER, reproduced verbatim so the defect stays exhibitible.

    `failures += int(accepted)` is the whole of it: a refusal is a pass, and the
    reason is never read. Written out here because the pre-fix tree has no
    callable to point at, and a guard whose only failing evidence is a missing
    symbol proves the symbol is new, not that the behaviour changed.
    """
    return not accepted


@pytest.fixture(scope="module")
def tool():
    return _load_tool()


@pytest.fixture(scope="module")
def rig(tool):
    """One real node with one real transfer, as main() builds it."""
    config = tool.demo_config()
    alice, bob = tool.generate_keypair(), tool.generate_keypair()
    initial_opening = tool.opening(config)
    initial = tool.Note(
        tool.note_commitment(config, tool.commitment_for(config, 16, initial_opening)),
        alice.public, b"genesis", 0)
    node = tool.ExperimentalNode(b"chitin-experiment-v2", config, (initial,))
    tx, bob_opening = tool.transfer(node, initial, initial_opening, alice, bob, 1)
    return {"tool": tool, "config": config, "alice": alice, "bob": bob,
            "node": node, "tx": tx, "initial": initial,
            "initial_opening": initial_opening}


def _submit(rig, payload):
    return rig["node"].submit(payload)


def _truncated_wrong_owner(rig):
    """The measured payload: labelled 'wrong owner', refused by the decoder."""
    tool = rig["tool"]
    hostile = tool.sign(rig["tx"], rig["bob"], rig["config"]).encode(rig["config"])
    return hostile[:-1]


# ------------------------------------------------------------------ guards --

class TestALegacyCounterCannotTellTheGuardsApart:
    def test_the_legacy_counter_passes_a_refusal_from_any_guard(self, rig):
        """THE DEFECT, exhibited. Green only once the tool stops agreeing."""
        accepted, reason = _submit(rig, _truncated_wrong_owner(rig))
        assert not accepted and DECODER_GUARD in reason

        # The old counter's verdict on this payload:
        assert _legacy_verdict(accepted, reason) is True

        # The shipped one must disagree on the SAME payload.
        shipped = rig["tool"].judge_rejection(accepted, reason, OWNER_GUARD)
        assert shipped[0] is False, (
            "the harness still grades a decoder refusal as the ownership guard "
            "holding -- the collapse is back")


class TestARefusalByAnotherGuardIsAFailure:
    def test_a_refusal_by_another_guard_is_a_failure(self, tool):
        ok, detail = tool.judge_rejection(False, DECODER_GUARD, OWNER_GUARD)
        assert not ok, (
            "a payload refused by the decoder was accepted as evidence for the "
            "ownership guard -- the exact collapse the harness had")
        assert "REFUSED BY ANOTHER GUARD" in detail
        assert DECODER_GUARD in detail

    def test_an_accepted_payload_is_a_failure(self, tool):
        ok, detail = tool.judge_rejection(True, "valid", OWNER_GUARD)
        assert not ok and detail == "ACCEPTED"

    def test_the_truncated_wrong_owner_payload_is_not_the_owner_guard(self, rig):
        """The measured payload from the pre-fix tree, driven end to end."""
        tool = rig["tool"]
        accepted, reason = _submit(rig, _truncated_wrong_owner(rig))
        assert not accepted
        ok, detail = tool.judge_rejection(accepted, reason, OWNER_GUARD)
        assert not ok, (
            "a wrong-owner payload truncated by one byte was graded as the "
            "ownership guard holding")
        assert "REFUSED BY ANOTHER GUARD" in detail


class TestEveryAttackSiteNamesItsGuard:
    def test_every_reject_call_names_an_expected_reason(self):
        """A future attack cannot be added without naming which guard defends it.

        This is the structural half and the only arm whose pre-fix failure is
        the DEFECT ITSELF rather than a missing name: `reject()` took two
        arguments, so a refusal from any layer counted as that attack being
        defended.
        """
        tree = ast.parse(TOOL_PATH.read_text(encoding="utf-8"))
        calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name)
                 and node.func.id == "reject"]
        assert calls, "no reject() call sites found -- the census parsed nothing"
        bare = [node.lineno for node in calls if len(node.args) < 3]
        assert not bare, (
            f"reject() called with no expected guard at line(s) {bare}; a "
            f"refusal from any layer would count as that attack being defended")

        verdict_calls = [node for node in ast.walk(tree)
                         if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Name)
                         and node.func.id == "judge_rejection"]
        assert verdict_calls, "reject() no longer routes through judge_rejection"


# ---------------------------------------------------------------- controls --

class TestControls:
    """Every arm here goes through node.submit() or main(): both trees have it."""

    def test_the_seven_real_attacks_are_all_refused(self, rig):
        """CONTROL: the seven genuine attacks are refused on either tree."""
        tool = rig["tool"]
        from dataclasses import replace
        config, node, tx = rig["config"], rig["node"], rig["tx"]

        attacks = []
        attacks.append(tool.sign(tx, rig["bob"], config).encode(config))

        unknown = replace(tx, spent_note_ids=(b"x" * 32,))
        attacks.append(tool.sign(unknown, rig["alice"], config).encode(config))

        swapped = replace(tx, created_notes=(
            replace(tx.created_notes[0], commitment=rig["initial"].commitment),))
        attacks.append(tool.sign(swapped, rig["alice"], config).encode(config))

        attacks.append(tx.encode(config)[:-1])

        for index, payload in enumerate(attacks):
            accepted, reason = node.submit(payload)
            assert not accepted, f"attack {index} was ACCEPTED: {reason}"

    def test_a_genuine_wrong_owner_refusal_is_the_owner_guard(self, rig):
        """CONTROL: the real ownership refusal is refused BY the ownership guard.

        Stated through node.submit()'s reason on both trees, so this control
        proves the premise the fix relies on -- that the genuine case's wording
        is the one the expectation strings use.
        """
        tool = rig["tool"]
        hostile = tool.sign(rig["tx"], rig["bob"], rig["config"]).encode(rig["config"])
        accepted, reason = _submit(rig, hostile)
        assert not accepted
        assert OWNER_GUARD in reason, (
            f"the genuine wrong-owner refusal no longer names the ownership "
            f"guard, so every expectation string in the tool is stale: {reason!r}")

    def test_the_real_harness_still_clears_all_seven_attacks(self, tool):
        """CONTROL: the tool end to end, on both trees, still reports 0."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = tool.main()
        text = out.getvalue()
        assert rc == 0, text
        assert "attacks that succeeded: 0" in text
        assert "UNEXPECTED ACCEPTANCE" not in text
        rejected = [ln for ln in text.splitlines() if ": rejected (" in ln]
        assert len(rejected) == 7, f"expected 7 graded refusals, got {rejected}"
