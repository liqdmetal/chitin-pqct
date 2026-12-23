"""Every frozen pre-fix snapshot is the blob its control claims to measure.

The negative-control tests load pre-fix sources from ``tests/fixtures/prefix/``
instead of ``git show <commit>:<path>``, because those commits are reachable
from no ref and a fresh clone cannot resolve them. A snapshot is only the
pre-fix source if its bytes hash to the recorded git blob id -- so this guard
checks that for every recorded snapshot, and proves the check bites by
corrupting a copy.
"""
import pathlib

import pytest

from tests import prefix_snapshots as ps


def test_every_recorded_snapshot_matches_its_blob():
    assert ps.SNAPSHOTS, "no snapshots recorded, so the controls read nothing"
    for (commit, path), (filename, blob) in ps.SNAPSHOTS.items():
        data = (ps.FIXTURE_DIR / filename).read_bytes()
        assert ps.blob_sha1(data) == blob, (
            "snapshot %s for %s:%s is not the recorded pre-fix blob %s"
            % (filename, commit, path, blob))


def test_a_snapshot_that_does_not_match_its_blob_is_refused(tmp_path, monkeypatch):
    """Anti-vacuity: the hash check must raise, not warn and continue."""
    key = ("9fedc07", "pqct/tx_envelope.py")
    filename, _blob = ps.SNAPSHOTS[key]
    original = (ps.FIXTURE_DIR / filename).read_bytes()
    (tmp_path / filename).write_bytes(original + b"\n# tampered\n")
    monkeypatch.setattr(ps, "FIXTURE_DIR", tmp_path)
    with pytest.raises(AssertionError):
        ps.read_text(*key)


def test_a_missing_snapshot_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(ps, "FIXTURE_DIR", pathlib.Path(tmp_path))
    with pytest.raises(AssertionError):
        ps.read_text("9fedc07", "pqct/tx_envelope.py")


def test_an_unrecorded_source_is_refused():
    with pytest.raises(AssertionError):
        ps.read_text("9fedc07", "pqct/not_recorded.py")
