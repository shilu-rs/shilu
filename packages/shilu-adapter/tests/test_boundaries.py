import hashlib
import io
import json
import sqlite3
import subprocess
from contextlib import closing
import sys

import pytest

from shilu_adapter import LocalProtocolClient, OpenAITransport, ProtocolError


def test_counter_search_cannot_escape_event_window(store):
    store.add("Orchid cancelled")
    new = store.add("Orchid approved")
    bounds = dict(after_seq=1, revocation_epoch=0)
    adapter = store.adapter()
    assert adapter.read("Orchid", changes_since=bounds)["ledger"]["opened"] == [new]
    with pytest.raises(ProtocolError, match="changes_since"):
        adapter.read("Orchid", path="thin+counterevidence", changes_since=bounds)


@pytest.mark.parametrize("mode", ["cli", "serve"])
def test_hot_links_report_truncation_and_advance(store, mode):
    ids = [store.add(f"Orchid {n}", references=[f"<ref-{i}>" for i in range(96)]) for n in range(5)]
    bounds = dict(after_seq=0, revocation_epoch=0)
    seen = []
    with store.connect(mode) as client:
        args = dict(changes_since=bounds)
        while True:
            frame = client.locate(**args)
            assert frame["evidence"]
            for row in frame["evidence"]:
                assert row["anchor_links_truncated"] and row["anchor_links_total"] >= 96
                assert 0 < len(row["anchor_links"]) <= 16
                seen.append(row["w"])
            assert len(seen) <= len(ids)
            start = frame["next_start"]
            if start is None:
                break
            sigma = frame["read_sigma"]
            assert start == len(seen) and ids[start] in sigma["opened"]
            assert ids[start] not in sigma["delivered"]
            assert [ids[start], 0, None] in sigma["missing_ranges"]
            args.update(cursor=frame["cursor"], start=start)
        assert seen == ids
        opened = client.open(ids[0], changes_since=bounds)["evidence"][0]
        assert opened["text"] == "Orchid 0" and opened["anchor_links_truncated"]
        # Indexed lookup still sees an edge omitted from the directory preview.
        shown = {value for kind, value in opened["anchor_links"] if kind == "mail_thread"}
        refs = (f"<ref-{i}>" for i in range(96))
        omitted = next(ref for ref in refs if hashlib.sha256(ref.encode()).hexdigest() not in shown)
        assert client.locate(anchor_kind="mail_thread", anchor_value=omitted)["evidence"]


def test_native_alias_guard_runs_before_canonicalization(store):
    alias = store.root / "old.db"
    alias.symlink_to(store.paths[1])
    (store.root / "old.db.read").mkdir()
    with pytest.raises(ProtocolError):
        LocalProtocolClient(store.paths[0], alias, store.paths[2], allow=["file"])


@pytest.mark.parametrize("short", [True, False])
def test_waterline_rollback_is_structured(store, short):
    store.add("Orchid")
    pins = store.paths[2] / "waterline"
    data = pins.read_bytes()
    pins.write_bytes(data[:-32] if short else data[:-1] + bytes([data[-1] ^ 1]))
    with pytest.raises(ProtocolError) as error:
        store.client.verify(op="check", records=[])
    assert error.value.reason == "waterline_rollback"


def test_stalled_stdio_is_reaped_and_lock_released(store):
    client = store.client
    client.close()
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    client._process = child
    client.timeout = 0.1
    with pytest.raises(ProtocolError, match="MCP timeout"):
        client.locate(query="orchid")
    assert child.poll() is not None and client._process is None
    client.timeout = 120
    assert client.locate(query="orchid")["evidence"] == []


@pytest.mark.parametrize("stream", [True, False])
def test_length_finish_never_returns_a_complete_answer(monkeypatch, stream):
    from http.client import HTTPConnection
    choice = dict(finish_reason="length", delta=dict(content="partial"), message=dict(content="partial"))
    data = json.dumps(dict(choices=[choice])).encode()
    reply = io.BytesIO(b"data: " + data + b"\n\ndata: [DONE]\n" if stream else data)
    reply.status = 200
    monkeypatch.setattr(HTTPConnection, "request", lambda *a, **kw: None)
    monkeypatch.setattr(HTTPConnection, "getresponse", lambda self: reply)
    reader = OpenAITransport("http://localhost", "reader", stream=stream)
    with pytest.raises(ProtocolError, match="truncated"):
        reader([], lambda _: pytest.fail("terminal fragment"))


@pytest.mark.parametrize("change", ["observed_us=123", "occurred_from=124", "occurred_to=125", "date_precision='day'"])
def test_native_verify_rejects_clock_tampering(store, change):
    store.add("Orchid")
    store.client.index()
    assert store.client.verify().startswith("PASS")
    with closing(sqlite3.connect(store.root / "canonical.db.read/read.db")) as projection:
        projection.execute("UPDATE doc SET " + change)
        projection.commit()
    with pytest.raises(ProtocolError):
        store.client.verify()
