from datetime import UTC, datetime

import pytest
from shilu_rightbrain.incognito import is_incognito_active, private_lease
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.query import execute_query
from shilu_rightbrain.scheduler import track_progress
from shilu_rightbrain.stop_gate import _last
from test_agentic import Native


def test_read_process_exact_packet_and_variants(store):
    for i in range(12):
        store.run(
            "clip",
            f"Harbor budget forecast {i} " + "季报" * 70,
            "--namespace",
            "work",
            "--source",
            f"p{i}",
        )

    def run(host):
        q = "summarize Harbor budget forecast"
        now = datetime(2026, 12, 25, tzinfo=UTC)
        result = execute_query(host, q, now=now, namespaces=["work"])
        return result["packet"], result["left_witnesses"]

    reference = run(Native(store))
    with NativeReader(store.binary, store.db, store.trust, ["work"]) as host:
        assert run(host) == reference
        assert host.calls > 3
        with pytest.raises(PermissionError):
            host.internal("open", witness=1, namespaces=["public"])
        store.forget(2)
        assert not host.internal("open", witness=2)["evidence"]
    assert host.process.poll() is not None


def test_scoped_lease_policy_and_memo_stall():
    start = 10**18
    forever = dict(incognito=True, saved_at_ns=start)
    assert is_incognito_active(forever)
    assert not private_lease(forever, start + 86400 * 10**9)
    assert private_lease(dict(private_turn=True, saved_at_ns=start), start + 299 * 10**9)
    assert not private_lease(dict(private_turn=True, saved_at_ns=start), start + 300 * 10**9)
    prior = {}
    for i in range(24):
        prior = track_progress(dict(memo_status="foreground", status="ok"), prior, i)
    assert prior["status"] == "degraded" and prior["foreground_deferrals"] == 24
    advanced = track_progress(dict(memo_status="completed", sealed=1), prior, 30)
    assert advanced["last_progress_at"] == 30 and not advanced["foreground_deferrals"]


def test_large_transcript_discards_partial_initial_line(tmp_path):
    path = tmp_path / "transcript.jsonl"
    path.write_text("x" * 145000 + '\n{"type":"PLANNER_RESPONSE","content":"safe"}\n')
    assert _last(path, tmp_path)["content"] == "safe"
    path.write_text("x" * 145000 + '\n{"type":"ignored"}\n')
    assert _last(path, tmp_path) == {}


def test_failed_open_never_becomes_zero_delta(tmp_path):
    from contextlib import nullcontext
    from types import SimpleNamespace

    from shilu_rightbrain.config import RightBrainConfig
    from shilu_rightbrain.scheduler import seal_tick, settings

    def fail(*a, **kw):
        raise TimeoutError

    host = SimpleNamespace(coordinates=lambda: dict(revocation_epoch=1), internal=fail)
    binding = SimpleNamespace(host=lambda **kw: host, root=tmp_path, namespaces=("work",))
    store = SimpleNamespace(lock=nullcontext, load=lambda: None)
    now = 1800000000000000
    result = seal_tick(
        binding,
        config=RightBrainConfig(),
        cfg=settings({}),
        workspace=tmp_path,
        pending=lambda *a, **k: [(1, now - 10**11)],
        weekly=fail,
        store=store,
        load_cursor=fail,
        save_cursor=fail,
        reindex=fail,
        make_runner=lambda **kw: SimpleNamespace(),
        foreground_busy=lambda: False,
        now_us=now,
    )
    assert result["status"] == "degraded" and result["memo_status"] == "failed_open"
    assert result["failed_open_count"] == 1 and result["last_witness_w"] == 0


def test_urgent_and_explicit_deliver_together():
    from threading import RLock

    from shilu_rightbrain.turn_pulse import TurnPulse

    saved = []
    lock = RLock()
    pulse = TurnPulse(lambda: lock, lambda: saved[-1] if saved else {}, saved.append)
    pulse.publish("work", "a", 4)
    pulse.publish("repo", "b", "correction")
    line = pulse.deliver("work", "c", lambda x: x, repository="repo")
    assert "紧急纠偏" in line and "w=4" in line
    assert pulse.deliver("work", "c", lambda x: x, repository="repo") is None
