import json
import sqlite3
import time
from contextlib import closing

import pytest
from sync_cluster import invoke, process

from shilu_sync.primary import anchor, readonly
from shilu_sync.satellite import Satellite
from shilu_sync.transport import Remote

KEY = "ad" * 16
NEW = {"key": KEY, "expected_head_w": 0, "expected_sha256": None}


def guard(row):
    return {
        "key": row["key"],
        "expected_head_w": row["w"],
        "expected_sha256": row["sha256"],
    }


def test_background_reconnect_and_restart(cluster):
    c = cluster
    text = "离线 Δ\nfirst record 🧭"
    invoke(c.a, "put", dict(NEW, text=text))
    assert invoke(c.a, "query", {"query": "Δ"})[0]["text"] == text
    assert text.encode() not in (c.a / "satellite.sqlite").read_bytes()
    a = Satellite(c.a, c.client)
    with process(c.a, "run") as agent:
        time.sleep(1.4)
        assert agent.poll() is None and a.status()["pending_outbox"] == 1
        start = time.monotonic()
        with process(c.host, "serve"):
            while not a.status()["last_success"] and time.monotonic() - start < 10:
                time.sleep(0.05)
            elapsed = time.monotonic() - start
            print(f"offline to committed, pulled and acknowledged in {elapsed:.3f}s")
            assert elapsed < 10
            assert a.status()["pending_outbox"] == 0
            receipt = a.status()["last_receipt"]
            with readonly(c.db) as db:
                assert anchor(db) == {
                    k: receipt[k] for k in ("committed_s", "chain_root")
                }
            assert receipt["committed_s"] == 1
            invoke(c.b, "once")
            assert invoke(c.b, "query", {"query": "first"}) == a.query()
            assert a.query()[0]["text"] == text
    assert "live=1" in c.rust("verify")


def test_concurrent_branches_stale_forget_and_tombstone(cluster):
    c = cluster
    a, b = (Satellite(x, c.client) for x in (c.a, c.b))
    a.enqueue("put", **NEW, text="base")
    with process(c.host, "serve"):
        a.cycle()
        b.cycle()
        old = guard(a.query()[0])
        a.enqueue("put", **old, text="left")
        a.cycle()
        b.enqueue("put", **old, text="right")
        assert {r["text"] for r in b.query()} == {"base", "right"}
        b.cycle()
        a.cycle()
        assert [r["text"] for r in a.query("left")] == ["left", "right"]
        assert all(r["conflict"] for r in b.query())
        b.enqueue("forget", **old)
        b.cycle()
        assert all(r["forget_conflict"] for r in b.query())
        newest = guard(a.query()[-1])
        a.enqueue("forget", **dict(newest, expected_sha256="00" * 32))
        a.cycle()
        assert len(a.query()) == 2
        b.enqueue("put", **newest, text="offline stale")
        a.enqueue("forget", **newest)
        a.cycle()
        assert not a.query()
        receipt = a.status()["last_receipt"]
        with readonly(c.db) as db:
            assert anchor(db) == {k: receipt[k] for k in ("committed_s", "chain_root")}
            assert receipt["committed_s"] == 4
        b.cycle()
        assert not b.query() and b.status()["pending_outbox"] == 0
        assert b.status()["erased_tombstones"] == 1
        with pytest.raises(ValueError):
            b.enqueue("put", **NEW, text="resurrection")
        assert "live=0" in c.rust("verify")


def test_memo_only_sealed_and_external_erasure(cluster):
    c = cluster
    a = Satellite(c.a, c.client)
    a.enqueue("put", **NEW, text="original")
    with process(c.host, "serve"):
        a.cycle()
        memo = {
            "theta": "aa" * 32,
            "result_kind": "fact",
            "witnesses": [1],
            "text": "hidden memo",
        }
        c.rust("memo", "seal", "--json", "-", data=memo)
        c.rust("memo", "reindex")

        def cache():
            a.cycle()
            with closing(sqlite3.connect(a.path)) as db:
                (sealed,) = db.execute("SELECT sealed FROM sealed_cache").fetchone()
                assert b"hidden memo" not in sealed
                assert set(json.loads(sealed)) == {
                    "memo_id",
                    "theta",
                    "merkle_root",
                    "nonce",
                    "ciphertext",
                    "result_kind",
                }
                return bytes.fromhex(json.loads(sealed)["ciphertext"])

        first = cache()
        with readonly(c.host / "memo.db") as db:
            assert (
                first == db.execute("SELECT ciphertext FROM sealed_memo").fetchone()[0]
            )
        c.rust("memo", "seal", "--json", "-", data=memo)
        assert first != cache()
        with readonly(c.db) as db:
            tag = db.execute("SELECT hex(logical_record) FROM unit").fetchone()[0]
        backup = (c.host / "memo.db").read_bytes()
        cmd = ["forget", "--logical", tag]
        plan = c.rust(*cmd).split("plan=")[1].strip()
        c.rust(*cmd, "--expected", plan)
        # Restore only an obsolete sealed cache in this disposable store.
        (c.host / "memo.db").write_bytes(backup)
        a.cycle()
        assert not a.query() and not a.status()["sealed_cache"]


def test_same_operation_after_response_loss_and_expired_permit(cluster):
    c = cluster
    remote = Remote(c.a, c.client)
    with process(c.host, "serve"):

        def call(action, **kw):
            return remote.call(dict(owner_id=c.owner, action=action, **kw))

        def permit():
            return call("purge", after=[0, 0])["permit"]

        op = dict(NEW, action="put", op="cc" * 16, text="payload")
        first = call("push", operation=op, permit=permit())
        assert first == call("push", operation=op, permit=permit())
        with pytest.raises(ConnectionError):
            call("push", operation=dict(op, text="changed"), permit=permit())
        stale = permit()
        rev = dict(
            guard(call("pull", after=0, epoch=0)["records"][0]),
            action="forget",
            op="dd" * 16,
        )
        assert call("push", operation=rev, permit=permit())["status"] == "erased"
        assert call("push", operation=op, permit=stale)["retry"]
        assert call("push", operation=op, permit=permit())["status"] == "erased"
        with readonly(c.db) as db:
            assert anchor(db)["committed_s"] == 2


def test_simultaneous_writers_and_partial_tombstone_pages(cluster):
    from concurrent.futures import ThreadPoolExecutor

    c = cluster
    a, b = (Satellite(x, c.client) for x in (c.a, c.b))
    a.enqueue("put", **NEW, text="one")
    b.enqueue("put", **NEW, text="two")
    with process(c.host, "serve"), ThreadPoolExecutor(2) as pool:
        writers = [pool.submit(x.cycle) for x in (a, b)]
        for future in writers:
            future.result(timeout=15)
        a.cycle()
        assert {r["text"] for r in a.query("one")} == {"one", "two"}
        assert [r["committed_s"] for r in a.query()] == [1, 2]
        remote = Remote(c.a, c.client)

        def call(action, **kw):
            return remote.call(dict(owner_id=c.owner, action=action, **kw))

        for i in range(63):
            op = dict(NEW, action="put", op=f"{i:032x}", text=f"revision {i}")
            permit = call("purge", after=[0, 0])["permit"]
            assert call("push", operation=op, permit=permit)["committed_s"] == i + 3
        a.cycle()
        assert len(a.query()) == 65
        b.enqueue("put", **NEW, text="queued offline")
        a.enqueue("forget", **guard(a.query()[-1]))
        a.cycle()
        first = call("purge", after=[0, 0])
        assert first["more"] and "permit" not in first
        assert len(first["erased_tombstones"]) == 64
        b.cycle()
        assert b.query() == [] and not b.status()["pending_outbox"]
        assert b.status()["anchor"]["committed_s"] == 66


def test_unicode_roundtrip_and_guard_mismatch(cluster):
    c = cluster
    a = Satellite(c.a, c.client)
    text = "语" * 1364 + "🌻"
    with pytest.raises(ValueError):
        a.enqueue("put", **NEW, text=text + "x")
    with process(c.host, "serve"):
        a.enqueue("put", **NEW, text=text)
        a.cycle()
        assert a.query()[0]["text"] == text
        wrong = dict(guard(a.query()[0]), expected_sha256="ff" * 32)
        a.enqueue("put", **wrong, text="different")
        a.cycle()
        assert [r["text"] for r in a.query("different")] == [text, "different"]
        a.enqueue("put", **guard(a.query()[-1]), text="next")
        a.cycle()
        assert [r["text"] for r in a.query()] == [text, "next"]


def test_memo_pagination_and_namespace_exclusion(cluster):
    c = cluster
    c.rust(
        "clip", "outside sync", "--namespace", "file", "--source", "other", allow="file"
    )
    a = Satellite(c.a, c.client)
    a.enqueue("put", **NEW, text="inside sync")
    with process(c.host, "serve"):
        a.cycle()
        assert [r["text"] for r in a.query()] == ["inside sync"]
        for n in range(10):
            c.rust(
                "memo",
                "seal",
                "--json",
                "-",
                data={
                    "theta": f"{n + 1:064x}",
                    "result_kind": "fact",
                    "witnesses": [2],
                    "text": f"secret-{n}",
                },
            )
        a.cycle()
        assert a.status()["sealed_cache"] == 10
        a.cycle()
        assert a.status()["sealed_cache"] == 10


def test_primary_serializes_with_the_canonical_writer(cluster):
    import fcntl
    import threading

    from shilu_sync.primary import Primary

    service = Primary(cluster.binary, cluster.host, cluster.owner)
    entered = threading.Event()

    def acquire():
        with service.writer_gate():
            entered.set()

    with (cluster.host / ".writer.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        thread = threading.Thread(target=acquire)
        thread.start()
        assert not entered.wait(0.1)
    thread.join(timeout=3)
    assert entered.is_set()
