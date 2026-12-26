"""Pins the verifier CHECK ORDER that ``docs/SIX_FIELD_BINDING.md`` §8 states.

WHY THIS EXISTS
---------------
§8 is titled *"What a verifier should check, in the order the node does"* and
lists six numbered steps. The word "order" is load-bearing: steps 1, 2 and 4 are
all cheap field comparisons, so an implementation that runs them in a different
order still accepts and rejects the same SET of transactions -- it just names a
different reason first. Nothing else in this suite can see that.

Every individual refusal is already pinned:
``tests/test_experimental_node.py`` has ``test_wrong_chain_is_rejected``,
``test_exact_replay_is_rejected``, ``test_stale_state_root_is_rejected`` and so
on. Each of those builds a transaction that fails EXACTLY ONE check, which is
precisely what makes them blind to order: a single-failure transaction is
rejected identically under every permutation.

So this file is the instrument for the ordering claim and nothing else. Two
parts, because they fail differently:

  (a) A SOURCE CENSUS: the ordered list of ``NodeError`` reasons raised inside
      ``ExperimentalNode._verify``, read from the AST in line order, must agree
      with the step numbers the document assigns. This catches a reordering that
      changed nothing observable in the single-failure tests.

  (b) A BEHAVIOURAL ARM: a transaction that fails TWO checks at once must name
      the EARLIER step's reason. This catches a reordering of the executed code
      that the AST would show but that never reaches the wire -- and it is the
      only arm that proves the ordering is real rather than documented.

WHAT IS AND IS NOT CLAIMED
--------------------------
Claimed and pinned: the refusal reasons appear in step order, and a
multi-failure transaction reports the earliest applicable step.

NOT claimed: that this order is optimal, that a node MUST reject in this order
to be correct, or anything about the order of the six checks INSIDE step 5. Step
5 is a group; its internal order is not pinned here and is not something §8
specifies.
"""
from __future__ import annotations

import ast
import inspect
import sys
import unittest
from pathlib import Path

from pqct import experimental_node

# The node fixture helpers live in a SIBLING test module, which is importable
# only with this directory on the path. Same shim `test_amount_bound_site_count`
# uses at :63; named rather than invented so the next reader sees the pattern.
_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
from pqct.experimental_node import ExperimentalNode

# ---------------------------------------------------------------------------
# The document's mapping, transcribed. Each entry is the ordered tuple of
# refusal reasons that step may produce; step 5 legitimately raises several.
# ---------------------------------------------------------------------------
DOCUMENTED_STEPS = (
    (1, ("wrong chain",)),
    (2, ("expired transaction",)),
    (3, ("replay: transaction already accepted",)),
    (4, ("stale state root",)),
    (5, (
        # No "duplicate output note": two outputs can never share an id, since
        # the codec pins each output's index (hashed into the id) to its
        # position, so the node no longer carries that unreachable check.
        "duplicate input note",
        "input note is not the commitment proved by this transaction",
        "input not authorized by its owner",
        "output note is not the commitment proved by this transaction",
        "output note already exists",
        "output commitment already held by an unspent note",
    )),
    (6, ("proof rejected",)),
)

#: reason -> the step number §8 assigns it.
REASON_TO_STEP = {
    reason: step for step, reasons in DOCUMENTED_STEPS for reason in reasons
}


def read_refusal_order(source: str) -> list[tuple[int, str]]:
    """Ordered ``(lineno, reason)`` for every ``raise NodeError("...")`` in
    ``_verify``, as the source text declares them.

    A pure function of the source STRING, so the control below can hand it a
    mutated copy and require it to notice. It reads the AST rather than grepping
    so a mention of a reason in a comment or docstring cannot count as a check.
    """
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef) and node.name == "_verify"):
            continue
        found: list[tuple[int, str]] = []
        for inner in ast.walk(node):
            if not (isinstance(inner, ast.Raise) and isinstance(inner.exc, ast.Call)):
                continue
            func = inner.exc.func
            if not (isinstance(func, ast.Name) and func.id == "NodeError"):
                continue
            if not (inner.exc.args and isinstance(inner.exc.args[0], ast.Constant)):
                continue
            value = inner.exc.args[0].value
            if isinstance(value, str):
                found.append((inner.lineno, value))
        return sorted(found)
    raise AssertionError(
        "no _verify function found in the source given to the order reader"
    )


def step_sequence(source: str) -> list[int]:
    """The §8 step number of each refusal in source order."""
    return [REASON_TO_STEP[reason] for _, reason in read_refusal_order(source)]


def source_of_verify() -> str:
    """The module source, read once so the census and the AST agree."""
    return inspect.getsource(experimental_node)


class RefusalOrderCensusTests(unittest.TestCase):
    """(a) The source declares refusals in the order §8 states."""

    def test_every_refusal_reason_is_documented(self):
        """A reason §8 does not list is an undocumented check."""
        undocumented = [
            (line, reason)
            for line, reason in read_refusal_order(source_of_verify())
            if reason not in REASON_TO_STEP
        ]
        self.assertEqual(
            undocumented, [],
            "these checks refuse with a reason docs/SIX_FIELD_BINDING.md §8 "
            "does not list, so the document no longer describes the verifier: "
            f"{undocumented}",
        )

    def test_every_documented_step_is_implemented(self):
        """A step §8 lists with no matching refusal is a specification of
        something the node does not do."""
        implemented = {reason for _, reason in read_refusal_order(source_of_verify())}
        missing = [
            (step, reason)
            for step, reasons in DOCUMENTED_STEPS
            for reason in reasons
            if reason not in implemented
        ]
        self.assertEqual(
            missing, [],
            "docs/SIX_FIELD_BINDING.md §8 specifies these checks but the node "
            f"raises no matching reason: {missing}",
        )

    def test_refusals_are_raised_in_step_order(self):
        """THE ORDER ARM: the step numbers must be non-decreasing."""
        steps = step_sequence(source_of_verify())
        self.assertEqual(
            steps, sorted(steps),
            "ExperimentalNode._verify raises its refusals out of the order "
            f"docs/SIX_FIELD_BINDING.md §8 states (got steps {steps}). The "
            "single-failure tests cannot see this: a transaction that fails one "
            "check is rejected identically under every permutation, and only "
            "the reason NAME changes",
        )

    def test_the_order_reader_sees_every_step(self):
        """A reader that saw one step would satisfy the sorted() arm vacuously."""
        steps = set(step_sequence(source_of_verify()))
        self.assertEqual(
            steps, {1, 2, 3, 4, 5, 6},
            f"the census saw steps {sorted(steps)}, so its order arm bounded "
            "less than the whole verifier",
        )


class MultiFailureBehaviourTests(unittest.TestCase):
    """(b) A transaction failing two checks names the EARLIER step's reason."""

    def _node(self):
        # Local import keeps this module importable without the heavy fixture
        # helpers, and the base class supplies the pinned parameters.
        from test_experimental_node import NodeTestBase

        base = NodeTestBase(methodName="runTest")
        base.setUp()
        return base

    def test_wrong_chain_beats_expiry(self):
        """Step 1 before step 2: both fail, chain is named."""
        base = self._node()
        envelope, proof = base.build_tx(
            nonce=10, chain_id=b"chitin-testnet-1", expiry=0
        )
        ok, reason = base.submit(envelope, proof)
        self.assertFalse(ok, "a transaction on the wrong chain AND expired was accepted")
        self.assertIn(
            "wrong chain", reason,
            "both step 1 and step 2 fail here; §8 puts chain first, but the "
            f"node reported {reason!r}",
        )

    def test_expiry_beats_a_stale_state_root(self):
        """Step 2 before step 4: both fail, expiry is named."""
        base = self._node()
        envelope, proof = base.build_tx(nonce=11, state_root=b"\x00" * 32, expiry=0)
        ok, reason = base.submit(envelope, proof)
        self.assertFalse(ok, "a transaction that is expired AND stale was accepted")
        self.assertIn(
            "expired transaction", reason,
            "both step 2 and step 4 fail here; §8 puts expiry first, but the "
            f"node reported {reason!r}",
        )


class ControlTests(unittest.TestCase):
    """The controls, without which both arms above could be vacuous."""

    def test_control_a_single_failure_is_reported_as_itself(self):
        """If a lone expiry did not say 'expired', the ordering arm above would
        pass for the wrong reason (an instrument that always answers the same
        thing looks consistent)."""
        from test_experimental_node import NodeTestBase

        base = NodeTestBase(methodName="runTest")
        base.setUp()
        envelope, proof = base.build_tx(nonce=12, expiry=0)
        ok, reason = base.submit(envelope, proof)
        self.assertFalse(ok)
        self.assertIn("expired transaction", reason)

    def test_control_a_single_stale_root_is_reported_as_itself(self):
        from test_experimental_node import NodeTestBase

        base = NodeTestBase(methodName="runTest")
        base.setUp()
        envelope, proof = base.build_tx(nonce=13, state_root=b"\x00" * 32)
        ok, reason = base.submit(envelope, proof)
        self.assertFalse(ok)
        self.assertIn("stale state root", reason)

    def test_control_the_order_reader_catches_a_swapped_pair(self):
        """THE NEGATIVE CONTROL: the SAME reader must fail on a reordered source.

        Without this, ``assertEqual(steps, sorted(steps))`` could be vacuous --
        a reader that always returned ``[1, 2, 3]`` would satisfy it on any
        tree. Swapping the two reason strings leaves every reason PRESENT and
        every single-failure test green, and changes only the order the
        requirements appear in: exactly the defect the guard exists for.
        """
        source = source_of_verify()
        before = step_sequence(source)
        self.assertEqual(before, sorted(before), "the unmutated source must be ordered")

        # Swap step 1's and step 2's reason text. Both remain present; only
        # their order changes.
        mutated = source.replace(
            'raise NodeError("wrong chain")', '__SWAP_A__', 1
        ).replace(
            'raise NodeError("expired transaction")',
            'raise NodeError("wrong chain")', 1
        ).replace(
            "__SWAP_A__", 'raise NodeError("expired transaction")', 1
        )
        self.assertNotEqual(mutated, source, "the mutation did not apply")

        after = step_sequence(mutated)
        self.assertEqual(
            sorted(after), sorted(before),
            "the mutation changed WHICH reasons exist, so it tests nothing "
            "about order",
        )
        self.assertNotEqual(
            after, sorted(after),
            "the order reader did NOT notice a swapped step 1 and step 2, so "
            "the census in this file measures nothing",
        )

    def test_control_the_reader_ignores_a_reason_named_only_in_prose(self):
        """A comment naming a reason is not a check."""
        source = source_of_verify()
        baseline = read_refusal_order(source)
        noisy = source.replace(
            "class ExperimentalNode",
            '# a comment mentioning "wrong chain" and "proof rejected"\n'
            "class ExperimentalNode",
            1,
        )
        # Compare the SEQUENCE OF REASONS, not (lineno, reason) pairs: inserting
        # one comment shifts every later line number, and that is a fact about
        # the fixture rather than about what the census read.
        self.assertEqual(
            [reason for _, reason in read_refusal_order(noisy)],
            [reason for _, reason in baseline],
            "the census counted a reason named in a comment, so it is grepping "
            "rather than reading the code",
        )


if __name__ == "__main__":
    unittest.main()
