"""Check event membership and batch receipts across the Python/native boundary."""
import os
from pathlib import Path

import pytest

from shilu import Memory, ShiluError


@pytest.fixture
def memory(tmp_path):
    binary = os.getenv("SHILU_TEST_BINARY", Path(__file__).resolve().parents[3] / "target/release/shilu")
    with Memory(tmp_path, binary=binary) as session:
        yield session


def test_reopen_authority_with_original_change_bounds(memory):
    original = memory.ingest("old basis")
    cut, w = original["committed_s"], original["witness"]
    action = memory.confirm(witness=w, scope="team", subject="orchid", key="release")
    bounds = dict(after_seq=cut, revocation_epoch=0)
    directory = memory.changes_since(**bounds)
    event, = directory["evidence"]
    assert event["event"] == "authority" and event["w"] == w
    frame = memory.open(w, changes_since=bounds, cursor=directory["cursor"])
    row, = frame["evidence"]
    assert row["text"] == "old basis" and row["seq"] == action["committed_s"]
    assert row["event"] == "authority" and frame["read_sigma"]["authorized"] == [w]
    with pytest.raises(ShiluError):
        memory.open(w, changes_since=bounds, known_at=cut)


def test_denied_batch_never_certifies_requested_ids(memory):
    w = memory.ingest("visible")["witness"]
    hidden = memory.ingest("hidden", namespace="clip")["witness"]
    for rejected in (hidden, 999):
        frame = memory._frame("open", witnesses=[w, rejected], namespaces=["file"])
        sigma = frame["read_sigma"]
        assert sigma["requested"] == [w, rejected]
        assert all(not sigma[key] for key in ("located", "authorized", "opened", "selected", "delivered"))
        assert sigma["missing_ranges"] == [[w, 0, None], [rejected, 0, None]]
