"""`ReplayGuard` accepted every chain by default and said only "accepted".

MEASURED 2026-12-06 at `9fedc07`, driving the real class:

    g = ReplayGuard()                      # chain_id defaults to b""
    g.check_and_record(env(b"chainA"), 1)   -> (True, 'accepted')
    g.check_and_record(env(b"chainB"), 1)   -> (True, 'accepted')   # same nonce 7
    g.check_and_record(env(b"chainC"), 1)   -> (True, 'accepted')   # same nonce 7

while the class docstring's first sentence promises it "Rejects duplicate
(chain_id, nonce) pairs". Chain scoping was OPTIONAL and nothing said so: the
guard's `chain_id` is the same `b""` in both modes, no attribute distinguished
them, and the accept reason was the bare string `'accepted'` either way. A
caller who constructed `ReplayGuard()` and read `(True, 'accepted')` had no way
to tell a chain-bound admission from a chain-blind one.

WHY `b""` IS UNAMBIGUOUS RATHER THAN MERELY BLANK. `TransactionEnvelope`'s own
`__post_init__` refuses an empty chain id -- `EnvelopeError("chain_id must not
be empty (no domain separation)")` -- so no envelope on the wire can carry the
empty chain. `b""` therefore cannot mean "the chain whose id is empty"; it can
only be the unscoped sentinel. The defect was not ambiguity in the value, it was
that the meaning was unpublished and the accept reason hid it.

WHAT IS NOT BROKEN. The store key is `(envelope.chain_id, nonce)`, which still
carries the ENVELOPE's own chain, so an unscoped guard never merges two chains
into one namespace: chain A nonce 7 and chain B nonce 7 are separately stored
and each is replay-refused on its second presentation. What an unscoped guard
skips is the wrong-chain REFUSAL, not the store separation. Both halves are
pinned below, because "it accepts every chain" and "it conflates every chain"
are different claims and only the first is true.

PRODUCTION REACH. None: `ExperimentalNode` validates `1 <= len(chain_id) <= 64`
before it constructs its guard (`pqct/experimental_node.py`), so the wildcard is
a test-side convenience. It is stated rather than removed, because removing the
default would be a wire-adjacent API change while the honest defect here is an
undocumented fail-open with a self-concealing accept reason.

WHAT THIS PIN HOLDS:

1. `chain_scoped` is `False` for the default and `True` for a bound guard, so
   the mode is ASKABLE rather than inferred from `chain_id == b""`.
2. The unscoped accept reason names the wildcard; the scoped one stays the exact
   `'accepted'` string every existing caller already matches.
3. An unscoped guard still refuses a replay of the same (chain, nonce) -- the
   fix must not have loosened the store.
4. An unscoped guard keeps two chains in separate namespaces rather than
   conflating them, so this pin cannot be read as "the fix made it strict".
5. A bound guard still refuses a wrong chain with the same words as before.
6. An empty chain id cannot be an envelope's own, so the sentinel is sound.

NEGATIVE CONTROL by value: the pre-fix source is loaded from a frozen snapshot
of the pinned commit's blob (tests/fixtures/prefix/, hash-checked by
tests/prefix_snapshots.py) and must accept three chains under one guard while
publishing the bare `'accepted'` reason and having no `chain_scoped` attribute
at all. A control that cannot do that is not looking at the pre-fix source, and
it raises rather than skipping -- a control that skips measures nothing.
"""
import importlib.util
import pathlib
import sys

import pytest

from pqct.tx_envelope import EnvelopeError, ReplayGuard, TransactionEnvelope
from tests import prefix_snapshots

ROOT = pathlib.Path(__file__).resolve().parents[1]

#: The commit the snapshot was taken from. The commit itself is not reachable
#: from any ref (so absent in a fresh clone); the snapshot's blob id is checked
#: against the original by tests/prefix_snapshots.py.
PRE_FIX_COMMIT = "9fedc07"
PRE_FIX_PATH = "pqct/tx_envelope.py"

ROOT_HASH = b"\x00" * 32


def _env(chain, nonce=7, height=100):
    return TransactionEnvelope(chain_id=chain, prev_state_root=ROOT_HASH,
                               nonce=nonce, expiry_height=height)


# --------------------------------------------------------------------------
# 1-2. the mode is askable, and the reason says which mode answered
# --------------------------------------------------------------------------

def test_the_default_guard_reports_itself_unscoped():
    guard = ReplayGuard()
    assert guard.chain_scoped is False, (
        "an unscoped guard reports itself as chain-bound, so the fail-open "
        "default is undiscoverable again")


def test_a_bound_guard_reports_itself_scoped():
    guard = ReplayGuard(chain_id=b"chainA")
    assert guard.chain_scoped is True


def test_the_unscoped_accept_reason_names_the_wildcard():
    ok, reason = ReplayGuard().check_and_record(_env(b"chainA"), 1)
    assert ok is True
    assert reason != "accepted", (
        "an unscoped admission published the same reason as a chain-bound one, "
        "so a caller cannot tell which check ran: %r" % (reason,))
    assert "unscoped" in reason
    assert "chain_id was not supplied" in reason


def test_the_scoped_accept_reason_is_unchanged():
    """Every existing caller matches this exact string; the fix may not move it."""
    ok, reason = ReplayGuard(chain_id=b"chainA").check_and_record(
        _env(b"chainA"), 1)
    assert (ok, reason) == (True, "accepted")


# --------------------------------------------------------------------------
# 3-5. what the unscoped mode does and does not give up
# --------------------------------------------------------------------------

def test_an_unscoped_guard_still_refuses_a_replay():
    guard = ReplayGuard()
    assert guard.check_and_record(_env(b"chainA"), 1)[0] is True
    ok, reason = guard.check_and_record(_env(b"chainA"), 1)
    assert ok is False, (
        "the unscoped mode stopped refusing a duplicate (chain, nonce) pair, "
        "so the fix loosened the store it was only supposed to describe")
    assert "replay" in reason and "7" in reason


def test_an_unscoped_guard_keeps_two_chains_in_separate_namespaces():
    """The store was never the defect: the key carries the ENVELOPE's chain."""
    guard = ReplayGuard()
    assert guard.check_and_record(_env(b"chainA", 7), 1)[0] is True
    assert guard.check_and_record(_env(b"chainB", 7), 1)[0] is True, (
        "an unscoped guard conflated two chains in one namespace -- that is a "
        "different defect from the one this pin records")
    assert sorted(guard.seen) == [(b"chainA", 7), (b"chainB", 7)], (
        "the two chains did not reach the store as two distinct keys: %r"
        % (sorted(guard.seen),))


def test_a_bound_guard_still_refuses_a_wrong_chain():
    ok, reason = ReplayGuard(chain_id=b"chainA").check_and_record(
        _env(b"chainB"), 1)
    assert ok is False
    assert reason == ("wrong chain: envelope b'chainB' != node b'chainA'")


# --------------------------------------------------------------------------
# 6. the sentinel is sound because an envelope cannot carry an empty chain
# --------------------------------------------------------------------------

def test_an_envelope_cannot_carry_the_unscoped_sentinel():
    with pytest.raises(EnvelopeError):
        _env(b"")
    # ...so `b""` on a GUARD can only mean "no scope", never a real chain.
    assert _env(b"x").chain_id != b""


# --------------------------------------------------------------------------
# NEGATIVE CONTROL -- by value, on the pinned pre-fix source
# --------------------------------------------------------------------------

def _pre_fix_module(tmp_path):
    source = prefix_snapshots.read_text(PRE_FIX_COMMIT, PRE_FIX_PATH)
    if not source.strip():
        raise AssertionError(
            "pre-fix snapshot %s:%s is empty, so this control would "
            "measure nothing" % (PRE_FIX_COMMIT, PRE_FIX_PATH))
    # The pre-fix source uses RELATIVE imports (`from .wire_codec import ...`),
    # so it must be exec'd as a member of the real package or it dies with
    # "attempted relative import with no known parent package" -- a packaging
    # failure that reads as "the control does not apply" while measuring
    # nothing. The name carries the package; `__package__` is set explicitly
    # because a file loaded from a path has no parent inferred.
    path = tmp_path / "_prefix_tx_envelope.py"
    path.write_text(source, encoding="utf-8", newline="\n")
    name = "pqct._prefix_tx_envelope"
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "pqct"
    # `@dataclass` resolves `cls.__module__` through `sys.modules`, so a module
    # exec'd from a path but never registered raises AttributeError inside
    # dataclasses itself -- a load failure that reads as "the control does not
    # apply" while measuring nothing. Register it, and remove it afterwards so
    # nothing later in the session can import the pre-fix source by accident.
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def test_control_the_pre_fix_guard_accepts_every_chain(tmp_path):
    pre = _pre_fix_module(tmp_path)
    guard = pre.ReplayGuard()
    verdicts = [guard.check_and_record(
        pre.TransactionEnvelope(c, ROOT_HASH, 7, 100), 1) for c in
        (b"chainA", b"chainB", b"chainC")]
    assert [ok for ok, _ in verdicts] == [True, True, True], (
        "the pinned pre-fix source no longer accepts three chains under one "
        "default guard, so it is not the source this fix is measured "
        "against: %r" % (verdicts,))


def test_control_the_pre_fix_accept_reason_is_the_bare_word(tmp_path):
    pre = _pre_fix_module(tmp_path)
    ok, reason = pre.ReplayGuard().check_and_record(
        pre.TransactionEnvelope(b"chainA", ROOT_HASH, 7, 100), 1)
    assert (ok, reason) == (True, "accepted"), (
        "the pinned pre-fix source already distinguishes its modes in the "
        "reason: %r" % (reason,))


def test_control_the_pre_fix_source_has_no_chain_scoped(tmp_path):
    pre = _pre_fix_module(tmp_path)
    assert not hasattr(pre.ReplayGuard(), "chain_scoped"), (
        "the pinned source already publishes `chain_scoped`, so it is not the "
        "pre-fix source")


def test_the_fix_changes_what_a_caller_can_tell_apart():
    """Not a relabel: the unscoped and scoped reasons must now DIFFER."""
    unscoped = ReplayGuard().check_and_record(_env(b"chainA"), 1)[1]
    scoped = ReplayGuard(chain_id=b"chainA").check_and_record(
        _env(b"chainA"), 1)[1]
    assert unscoped != scoped
