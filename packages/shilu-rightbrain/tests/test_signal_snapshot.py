"""A canonical erasure while waiting for the policy lock must veto delivery."""

from contextlib import contextmanager

import pytest

from shilu_rightbrain import signals


@pytest.mark.parametrize("change", ["erase", "unavailable", "stable"])
def test_snapshot_rechecked_inside_claim_lock(store, tmp_path, monkeypatch, change):
    path = tmp_path / "policy"
    row = store.evidence(1)
    event = signals.EventSignal(
        "handoff", "owner", "work", "release", "previous", 100, 1,
        row["quote_sha256"], "owner", "self", "direct", 1, cwd_root="repo",
    )
    proof = dict(row, domain_id="owner", scope="work", topic="release", observed_us=100,
                 actor="owner", audience_ref="self", forward_origin="direct", cwd_root="repo")
    locked = signals._locked
    checks = []
    inside = False

    @contextmanager
    def track(target):
        nonlocal inside
        if checks == [False] and change == "erase":
            store.forget(1)
        with locked(target) as state:
            inside = True
            try:
                yield state
            finally:
                inside = False

    def gate():
        checks.append(inside)
        if inside and change == "unavailable":
            raise RuntimeError("canonical snapshot unavailable")
        return bool(store.client._run("open", "1")["evidence"])

    monkeypatch.setattr(signals, "_locked", track)
    engine = signals.SignalEngine(path)
    args = dict(now_us=101, scope="work", topic="release", session_id="next", turn_index=0,
                cwd_root="repo", open_witness=lambda _: proof, before_claim=gate)
    messages = engine.offer([event], **args)
    assert checks == [False, True]
    assert bool(messages) == (change == "stable")
    assert path.exists() == (change == "stable")
    if change == "unavailable":
        assert engine.offer([event], **dict(args, before_claim=lambda: True))
    elif change == "stable":
        assert not engine.offer([event], **args)
