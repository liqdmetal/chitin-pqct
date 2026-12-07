"""The refusal reason did not state which store refused, or that nothing calls it.

MEASURED 2026-12-22 at `b1738c5`, driving the real class::

    g = ReplayGuard(chain_id=b"chainA")
    g.check_and_record(env(nonce=7), 1)   -> (True,  'accepted')
    g.check_and_record(env(nonce=7), 1)   -> (False, 'replay: nonce 7 already used')

That refusal string is the only thing a caller reads, and it states enforcement.
The fact LIMITATIONS 3 publishes is the opposite: ``ReplayGuard.check_and_record``
has ZERO production callers, and the node's replay key is ``(chain_id, txid)``,
not this store. So a caller handed ``(False, 'replay: nonce 7 already used')``
cannot tell whether the NODE refused the transaction or a guard with no callers
did -- which is exactly the class this module keeps finding, a published fact
that the value a caller reads does not carry.

THE ASYMMETRY IS THE FINDING AND IT WAS ONE HALF OF A REPAIR. On 2026-12-16
(``9fedc07``) the ACCEPT reason was repaired to state its own scope -- an
unscoped guard now returns ``'accepted (guard is unscoped: chain_id was not
supplied, so no envelope was checked against a chain)'`` so a caller who forgot
the argument cannot read a clean verdict as a chain-bound one. The refusal half
was left as the bare phrase, in the same function, ten lines above. Pinning the
accept half alone let the asymmetry ship.

WHAT THIS PIN HOLDS, and why each arm is a distinct claim:

1. The refusal reason names the store that refused.
2. The refusal reason states that the store has no production caller.
3. The refusal reason names the node's real replay key, ``(chain_id, txid)``.
4. The refusal reason STILL contains ``nonce 7 already used``, so every caller
   already matching that substring keeps working. This arm exists because a fix
   that rewrote the phrase would be a behaviour change wearing a doc fix.

NEGATIVE CONTROL by value: the pinned pre-fix blob ``63b1ea4e`` is exec'd inside
the real package and must return the BARE reason -- no store sentence, no caller
sentence -- so arm 1 is demonstrably able to fail. A control that cannot do that
is not looking at the pre-fix source, and it raises rather than skipping.
"""
import importlib.util
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pqct.tx_envelope import ReplayGuard, TransactionEnvelope  # noqa: E402

#: The blob as it stood at ``b1738c5``, BEFORE this fix. A literal sha rather
#: than ``HEAD~1``: a relative revision stops meaning "the pre-fix source" the
#: moment anything else lands, and a control pinned to it measures a different
#: file without saying so.
PRE_FIX_BLOB = "63b1ea4e706e6b711a827be0bbabe227a5d863cb"
PRE_FIX_PATH = "pqct/tx_envelope.py"
ROOT_HASH = b"\x00" * 32


def _env(chain=b"chainA", nonce=7):
    return TransactionEnvelope(chain, ROOT_HASH, nonce, 100)


def _refusal():
    """Drive the real guard to a duplicate and return its refusal reason."""
    guard = ReplayGuard(chain_id=b"chainA")
    first = guard.check_and_record(_env(), 1)
    assert first[0] is True, "premise: the first presentation must be accepted"
    ok, reason = guard.check_and_record(_env(), 1)
    assert ok is False, "premise: the duplicate must be refused"
    return reason


# -- the guard ------------------------------------------------------------


def test_the_refusal_reason_names_the_store_that_refused():
    reason = _refusal()
    assert "guard's own nonce store" in reason, (
        "the refusal reason does not say which store refused, so a caller "
        "cannot tell a node refusal from a test-side guard's: %r" % (reason,))


def test_the_refusal_reason_states_that_nothing_production_calls_it():
    reason = _refusal()
    assert "no production caller" in reason, (
        "the refusal reason states enforcement without stating that nothing "
        "in production calls this guard: %r" % (reason,))


def test_the_refusal_reason_names_the_nodes_real_replay_key():
    reason = _refusal()
    assert "(chain_id, txid)" in reason, (
        "the refusal reason does not name the key the node actually uses, so "
        "a reader is left with the wrong one: %r" % (reason,))


def test_the_refusal_still_carries_the_substring_callers_match():
    """A fix that rewrote the phrase would be a behaviour change, not a doc fix.

    ``tests/test_binding_spec.py`` matches ``nonce 5 already used`` and is
    deliberately not relaxed by this change.
    """
    reason = _refusal()
    assert "nonce 7 already used" in reason, (
        "the refusal reason lost the substring existing callers match, which "
        "is a behaviour change: %r" % (reason,))


def test_the_scope_and_the_store_are_different_statements():
    """So this pin cannot be satisfied by the accept-reason repair alone.

    The 2026-12-16 repair fixed the UNSCOPED accept reason; a chain-bound guard
    still returns the bare ``'accepted'`` every existing caller matches, and
    that is pinned separately. This arm uses the unscoped guard for the accept
    side because that is the only reason carrying the scope statement, and
    asserts the refusal side does NOT carry it -- a refusal is about the store,
    not about which chains the guard watches.
    """
    accept = ReplayGuard().check_and_record(_env(), 1)[1]
    refuse = _refusal()
    assert "unscoped" in accept, (
        "premise: the unscoped accept reason must state its scope, or this "
        "arm measures nothing: %r" % (accept,))
    assert "unscoped" not in refuse, (
        "the refusal reason repeats the scope statement instead of naming the "
        "store, so it is not a statement of its own: %r" % (refuse,))


# -- negative control by value -------------------------------------------


def _pre_fix_module(tmp_path):
    blob = subprocess.run(
        ["git", "cat-file", "blob", PRE_FIX_BLOB],
        capture_output=True, cwd=str(ROOT))
    if blob.returncode != 0 or not blob.stdout.strip():
        raise AssertionError(
            "pre-fix blob %s is unavailable, so this control would measure "
            "nothing: %s" % (PRE_FIX_BLOB, blob.stderr.decode("utf-8", "replace")))
    path = tmp_path / "_prefix_tx_envelope.py"
    # newline='' on write so the bytes stay as git stored them; the pre-fix
    # module must be the file that shipped, not a re-wrapped copy of it.
    with open(path, "wb") as fh:
        fh.write(blob.stdout)
    name = "pqct._prefix_refusal_tx_envelope"
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    # The pre-fix source uses relative imports, so it must be exec'd as a
    # member of the real package; `__package__` is set because a module loaded
    # from a path has no parent inferred. `@dataclass` resolves
    # `cls.__module__` through sys.modules, so it is registered for the exec
    # and removed afterwards.
    module.__package__ = "pqct"
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def test_control_the_pre_fix_refusal_is_the_bare_phrase(tmp_path):
    pre = _pre_fix_module(tmp_path)
    try:
        guard = pre.ReplayGuard(chain_id=b"chainA")
        envelope = pre.TransactionEnvelope(b"chainA", ROOT_HASH, 7, 100)
        assert guard.check_and_record(envelope, 1)[0] is True
        ok, reason = guard.check_and_record(envelope, 1)
        assert ok is False, "the pinned blob no longer refuses a duplicate"
        assert reason == "replay: nonce 7 already used", (
            "the pinned pre-fix blob does not carry the bare refusal reason, "
            "so it is not the source this fix is measured against: %r"
            % (reason,))
        # And it must MISS every sentence the fix adds, or arm 1 could not
        # have been failing before the change.
        for phrase in ("guard's own nonce store", "no production caller",
                       "(chain_id, txid)"):
            assert phrase not in reason, (
                "the pre-fix reason already carries %r, so the corresponding "
                "arm cannot be a measurement of this fix: %r"
                % (phrase, reason))
    finally:
        sys.modules.pop("pqct._prefix_refusal_tx_envelope", None)


if __name__ == "__main__":
    unittest.main()
