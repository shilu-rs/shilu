from datetime import UTC, datetime

import pytest
from shilu_rightbrain.incognito import is_incognito_active, private_lease
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.query import execute_query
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


def test_scoped_lease_policy():
    start = 10**18
    forever = dict(incognito=True, saved_at_ns=start)
    assert is_incognito_active(forever)
    assert not private_lease(forever, start + 86400 * 10**9)
    assert private_lease(dict(private_turn=True, saved_at_ns=start), start + 299 * 10**9)
    assert not private_lease(dict(private_turn=True, saved_at_ns=start), start + 300 * 10**9)
