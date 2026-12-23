"""Frozen pre-fix sources for the negative-control tests.

Several tests drive the code as it stood BEFORE a fix, by value, so a guard
that could pass on the unfixed tree is caught. They used to load that source
with ``git show <commit>:<path>``. The pinned commits are reachable from no
branch, tag or remote, so ``git show`` fails in a fresh clone and every
control went red (or errored) for a missing subject rather than a claim.

Each snapshot here is the exact blob from the pinned commit, carried under
``tests/fixtures/prefix/`` so it travels with a clone. A git blob id depends
only on the bytes, so the recorded sha1 is a check on the snapshot itself:
``read_text`` raises if the file no longer hashes to the pre-fix blob, and the
control therefore cannot silently measure different code.

Line endings are normalised to LF before hashing because git may check a text
file out with CRLF on Windows; the recorded ids were computed over the LF
blobs, none of which contained a carriage return.
"""
from __future__ import annotations

import hashlib
import pathlib

FIXTURE_DIR = pathlib.Path(__file__).resolve().parent / "fixtures" / "prefix"

#: (pinned commit, repo-relative path) -> (snapshot filename, blob sha1)
SNAPSHOTS = {
    ("9fedc07", "pqct/tx_envelope.py"): (
        "tx_envelope_9fedc07.py.snapshot",
        "f38f6912af891191c25dd2db9653d5d4962d545d",
    ),
    ("9fedc07", "pqct/security_budget.py"): (
        "security_budget_9fedc07.py.snapshot",
        "1422e6a5ee4c12127369896d2e41653125305a8e",
    ),
    ("96399aa", "tools/bench_protocol1.py"): (
        "bench_protocol1_96399aa.py.snapshot",
        "1f574f03c3c26f0d2335225f05226ba85308798d",
    ),
    ("a41a70f", "pqct/fiat_shamir_framework.py"): (
        "fiat_shamir_framework_a41a70f.py.snapshot",
        "b6293f9d205d0ccf58cf0aa0ca011de0f23a0637",
    ),
    (
        "7faca6c6c3f864d553e22885705d9c0923e282fd",
        "tests/test_asset_and_epoch_are_absent.py",
    ): (
        "test_asset_and_epoch_are_absent_7faca6c.py.snapshot",
        "9d235212db78beabbcf156aa595f4d4701137bba",
    ),
    (
        "e8ea0ca",
        "tests/test_nonce_is_not_described_as_replay_protection.py",
    ): (
        "test_nonce_is_not_described_as_replay_protection_e8ea0ca.py.snapshot",
        "2056c379ddbc06b370f8d76f2556c93cbaa6486e",
    ),
    (
        "74c5c5e9f21a1b246433e51471cd3b231004b928",
        "tools/bench_protocol1.py",
    ): (
        "bench_protocol1_74c5c5e.py.snapshot",
        "dba170c69bd8b47b4917dd2cc75325e2d9f24ade",
    ),
    ("265733b", "docs/CONSTANT_TIME_BOUNDARY.md"): (
        "CONSTANT_TIME_BOUNDARY_265733b.md.snapshot",
        "aa696efe056244b43b4171b51b58baec4cee09d2",
    ),
    ("f1ec3fb", "pqct/forking_bound.py"): (
        "forking_bound_f1ec3fb.py.snapshot",
        "fcc63dd0556b10b74b895c45f65e27d9465ce95d",
    ),
}


def blob_sha1(data: bytes) -> str:
    """Git's object id for `data`, without needing the object in a repo."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def read_bytes(commit: str, path: str) -> bytes:
    """Exact LF-normalised bytes of `path` at `commit`, hash-checked."""
    try:
        filename, expected = SNAPSHOTS[(commit, path)]
    except KeyError:
        raise AssertionError(
            "no frozen snapshot is recorded for %s:%s, so this control has "
            "nothing to load" % (commit, path)
        )
    snapshot = FIXTURE_DIR / filename
    if not snapshot.is_file():
        raise AssertionError(
            "snapshot %s for %s:%s is missing, so this control would measure "
            "nothing" % (snapshot, commit, path)
        )
    data = snapshot.read_bytes().replace(b"\r\n", b"\n")
    actual = blob_sha1(data)
    if actual != expected:
        raise AssertionError(
            "snapshot %s hashes to blob %s, not the recorded pre-fix blob %s "
            "for %s:%s, so the snapshot is not the source this control claims"
            % (snapshot.name, actual, expected, commit, path)
        )
    return data


def read_text(commit: str, path: str) -> str:
    """`read_bytes` decoded as UTF-8."""
    return read_bytes(commit, path).decode("utf-8")
