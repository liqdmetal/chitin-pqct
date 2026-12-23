"""Two mutants that no BEHAVIOURAL test noticed, found by the 2026-12-23 audit.

`tools/audit_behavioural_kills.py` applies a mutant at import and leaves the file
on disk pristine, so a test that only reads source text cannot object to it.

* `wire_codec`'s `matrix_row_cap_removed` was scored KILLED. Its only killer was
  `test_control_the_mutant_loader_refuses_a_non_unique_anchor`, which counts how
  often a line occurs in the source. Nothing tested the matrix row cap.
* `balance_transcript`'s `combination_failure_fails_open` survives. No amount set
  reaches that `except` branch, so the failure is injected here.
"""
from __future__ import annotations

import pytest

from pqct import balance_transcript as B
from pqct.balance_composition import SignedAmount
from pqct.binary_protocol1_ring import RingProtocol1Parameters
from pqct.hmc import HMCError, HMCKey
from pqct.matrix_generation import generate_hmc_key
from pqct.protocol1_sampling import Protocol1DistributionParameters
from pqct.ring_commitment import ToyParameters
from pqct.wire_codec import CodecError, _Reader, decode_matrix

RING = ToyParameters(n=8, q=12289, k=1)


@pytest.mark.parametrize("count, message", [
    (1_000_000, "truncated"), (1_000_001, "implausible matrix row count"),
    (2 ** 32 - 1, "implausible matrix row count")])
def test_the_matrix_row_cap_refuses_by_name(count: int, message: str) -> None:
    """At the cap the read runs out of bytes; past it the cap speaks first."""
    with pytest.raises(CodecError, match=message):
        decode_matrix(_Reader(count.to_bytes(4, "big")), RING)


def test_a_combination_that_cannot_be_evaluated_did_not_hold(monkeypatch) -> None:
    key = generate_hmc_key(b"fails-closed", RING, 1, 5)
    params = RingProtocol1Parameters.from_paper_bounds(
        challenge_weight=4, challenge_coefficient_bound=2,
        B=1, p=2, k=5, m=1, d=8, phi1=2, phi2=8)
    calls, fail_at = [0], [None]
    shipped = HMCKey.commit

    def commit(self, message, randomness):
        calls[0] += 1
        if calls[0] == fail_at[0]:
            raise HMCError("injected")
        return shipped(self, message, randomness)

    def build():
        calls[0] = 0
        return B.build_balance_transcript(
            seed=b"s", statement=b"t", base_key=key, key_e=key, key_f=key, key_g=key,
            amounts=(SignedAmount(5, 1), SignedAmount(5, -1)), bit_width=5,
            p=2, w=4,
            distribution=Protocol1DistributionParameters(
                B=1, gaussian_tail=8, phi1=1, phi2=2),
            params=params)

    monkeypatch.setattr(HMCKey, "commit", commit)
    assert build().all_ok
    fail_at[0] = calls[0]           # the combination is the last commit made
    failed = build()
    assert calls[0] == fail_at[0]
    assert failed.conservation_exact
    assert not failed.combination_opening_ok and not failed.all_ok
