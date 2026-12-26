"""Limit pins: the six findings left OPEN by design, checked as they stand.

`docs/finding-groups-status-20261226.md`, section "Findings still OPEN (all by
design)", lists six documented limits that the CODE FINDINGS sweep left
unchanged on purpose. Each test below is a LIMIT PIN: it asserts today's exact
behaviour, with the numbers that doc row gives, and the source line the row
cites. A future fix that removes a limit makes its pin fail. That failure is
the signal to update the doc row and this pin together. It is not a
regression to suppress.
"""

import inspect
import unittest
from collections import Counter
from decimal import Decimal

import pqct.experimental_node as node_module
import pqct.lattice_estimate as lattice_module
import pqct.protocol1_rejection_audit as audit_module
import pqct.protocol1_shvzk_compare as compare_module
import pqct.protocol5_integer_trace as trace_module
import pqct.simulator_rejection as simrej_module
from pqct.lattice_estimate import estimate_sis_hardness
from pqct.protocol1_sampling import RejectionPolicy, XofByteSource
from pqct.protocol5_integer_trace import Observation
from pqct.simulator_rejection import (SimulatorRejectionError,
                                      simulate_rejection,
                                      simulator_acceptance_probability)

# Imported as modules, not as names: a TestCase class bound at module level
# here would be collected and run a second time from this file.
import tests.test_mutation_survivors_experimental_node as node_fixture
import tests.test_mutation_survivors_protocol1_shvzk_compare as compare_fixture
import tests.test_protocol1_rejection_audit as audit_fixture


def setUpModule():
    if not node_fixture.F:
        node_fixture.setUpModule()


def line(module, number):
    """The stripped source line `number` of `module`, as the doc row cites it."""
    return inspect.getsource(module).splitlines()[number - 1].strip()


class ByDesignLimitPins(unittest.TestCase):

    def test_experimental_node_121_expiry_gate_cannot_fire_at_seal(self):
        """LIMIT PIN, doc row `456336a` (experimental_node:121).

        The expiry gate in `_verify` (:121) cannot fire when `seal_block`
        (:245) re-validates the mempool, because `_drop_unincluded_expiries`
        (:248, loop at :233) has already dropped every entry expired at
        that height.
        """
        self.assertEqual(line(node_module, 121), "if envelope.is_expired(height):")
        self.assertEqual(line(node_module, 233), "if not pending.envelope.is_expired(height):")
        self.assertEqual(line(node_module, 245), "def seal_block(self) -> Block:")
        self.assertEqual(line(node_module, 248), "self._drop_unincluded_expiries()")

        F = node_fixture.F
        for order, survivors in (((F["p2"], F["p1"]), 0), ((F["p1"], F["p2"]), 1)):
            with self.subTest(survivors=survivors):
                node = node_fixture.plain()
                for payload in order:
                    self.assertEqual(node.submit(payload)[0], True)
                node.height = 1  # every entry with expiry 1 is now stale at 2
                seen = []
                original = node._verify

                def recording(payload, registry, txids, height, _original=original):
                    try:
                        return _original(payload, registry, txids, height)
                    except node_module.NodeError as exc:
                        seen.append(str(exc))
                        raise

                node._verify = recording
                block = node.seal_block()
                # The drop fired; the gate at :121 never did.
                self.assertEqual(len(node.rejections), 1)
                self.assertIn("expired before inclusion", node.rejections[0])
                self.assertEqual(seen, [])
                self.assertEqual(len(block.txids), survivors)

    def test_lattice_estimate_163_beta_bound_one_caps_every_instance(self):
        """LIMIT PIN, doc row `78221e3` (lattice_estimate:163).

        `beta_bound=1` makes `required_delta` exactly 1.0, so the
        `delta_from_beta(max_beta)` cap returns block size 200000 with
        `is_lower_bound=True` for every instance. The doc's probe is
        `estimate_sis_hardness(4, 64, 12289, 1)` -> `200000.0 True 1.0`.
        """
        self.assertEqual(line(lattice_module, 163),
                         "if required_delta <= delta_from_beta(max_beta):")
        for n, d, q in ((4, 64, 12289), (3, 5, 257), (1, 1, 3), (8, 256, 8380417)):
            with self.subTest(n=n, d=d, q=q):
                e = estimate_sis_hardness(n, d, q, 1)
                self.assertEqual((e.bkz_blocksize, e.is_lower_bound, e.required_delta),
                                 (200000.0, True, 1.0))

    def test_protocol1_rejection_audit_67_t_r_f_r_t_are_shape_only(self):
        """LIMIT PIN, doc row `a95dd1f` (protocol1_rejection_audit:67).

        `t`, `r_f` and `r_t` are checked only for shape and ring parameters
        and never enter either tuple: new values leave the audit unchanged,
        and a wrong shape is still refused.
        """
        self.assertEqual(
            line(audit_module, 67),
            "``t``, ``r_f`` and ``r_t`` are checked only for shape and ring parameters:")
        base = audit_fixture.Protocol1RejectionAuditTests("test_second_shift_uses_ring_products_and_per_index_zb")
        base.setUp()
        before = base._audit()
        r = base.r
        for scale in (1, 7, 300):
            with self.subTest(scale=scale):
                base.t = ((r((scale, 2, 0, 0)), r((0, scale, 3, 0))),
                          (r((5, 0, scale, 0)), r((0, 0, 1, scale))))
                base.r_f = (r((scale, scale, 0, 0)),)
                base.r_t = ((r((0, 0, scale, 0)),), (r((0, 0, 0, scale)),))
                self.assertEqual(base._audit(), before)
        base.r_t = ((r((1, 0, 0, 0)),),)  # one row for two bits: a shape error
        with self.assertRaises(audit_module.RejectionAuditError):
            base._audit()

    def test_protocol5_integer_trace_158_overflowed_is_not_in_window(self):
        """LIMIT PIN, doc row `574b016` (protocol5_integer_trace:158).

        `overflowed` is defined as `not self.in_window` (:161): an alias, not
        an independent check.
        """
        self.assertEqual(line(trace_module, 158), "def overflowed(self) -> bool:")
        self.assertEqual(line(trace_module, 161), "return not self.in_window")
        for q in (16, 17):
            for value in range(-q, q + 1):
                o = Observation("v", (value,), (value % q,), q)
                self.assertIs(o.overflowed, not o.in_window)
        # At q = 17 the window is -8..8, at q = 16 it is -7..8.
        self.assertEqual([Observation("v", (v,), (v,), 17).overflowed for v in (-9, -8, 8, 9)],
                         [True, False, False, True])
        self.assertEqual([Observation("v", (v,), (v,), 16).overflowed for v in (-8, -7, 8, 9)],
                         [True, False, False, True])

    def test_protocol1_shvzk_compare_334_conditioned_distance_is_one(self):
        """LIMIT PIN, doc row `8941c79` (protocol1_shvzk_compare:334).

        `_conditioned_tv` is an exact-histogram distance. At these sizes the
        accepted honest and simulator encodings never coincide, so both
        conditioned distances are 1. The doc's probe: disjoint supports
        give 1.
        """
        self.assertTrue(line(compare_module, 334).startswith("def _conditioned_tv("))
        self.assertEqual(compare_module._conditioned_tv(
            Counter({b"a": 5}), Counter({b"b": 5}), 5, 5), Decimal(1))
        got = compare_fixture.run(b"limit-pin", 48, compare_fixture.WIDE)
        self.assertGreater(got.honest_accepts, 0)
        self.assertGreater(got.simulator_accepts, 0)
        reject = compare_module._REJECT
        for kind in ("response", "transcript"):
            with self.subTest(kind=kind):
                honest = {k for k, _ in getattr(got, f"honest_conditioned_{kind}_histogram")} - {reject}
                simulator = {k for k, _ in getattr(got, f"simulator_conditioned_{kind}_histogram")} - {reject}
                self.assertTrue(honest and simulator)
                self.assertEqual(honest & simulator, set())
                self.assertEqual(getattr(got, f"conditioned_{kind}_tv"), Decimal(1))

    def test_simulator_rejection_105_gate_is_guard_only(self):
        """LIMIT PIN, doc row `d42e31b` (simulator_rejection:105).

        The `0 < probability <= 1` gate in `simulate_rejection` is
        unreachable for any real `RejectionPolicy`: phi > 0 gives mu >= 1,
        phi = 1e90 gives probability exactly 1, and a phi small enough to
        overflow is refused earlier, at :96. It fires only for a
        duck-typed policy whose mu is below 1.
        """
        self.assertEqual(line(simrej_module, 105),
                         "if not Decimal(0) < probability <= Decimal(1):")
        self.assertIn("mu(phi) overflows at phi=", line(simrej_module, 96))
        for phi in ("0.0005", "0.01", "1", "10", "1e90"):
            with self.subTest(phi=phi):
                policy = RejectionPolicy(phi=Decimal(phi), T=Decimal(1))
                p = simulator_acceptance_probability(policy)
                self.assertTrue(Decimal(0) < p <= Decimal(1))
                simulate_rejection(XofByteSource(b"pin"), policy)
        self.assertEqual(simulator_acceptance_probability(
            RejectionPolicy(phi=Decimal("1e90"), T=Decimal(1))), Decimal(1))
        with self.assertRaisesRegex(SimulatorRejectionError, "^mu\\(phi\\) overflows"):
            simulate_rejection(XofByteSource(b"pin"),
                               RejectionPolicy(phi=Decimal("0.0001"), T=Decimal(1)))

        class BelowOne:
            phi = Decimal(1)
            mu = Decimal("0.5")

        with self.assertRaisesRegex(SimulatorRejectionError, r"outside \(0,1\]"):
            simulate_rejection(XofByteSource(b"pin"), BelowOne())


if __name__ == "__main__":
    unittest.main()
