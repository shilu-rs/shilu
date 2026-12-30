"""Failure boundaries for synthetic sync peers and disposable Rust stores."""

import fcntl
import json
import sqlite3
from contextlib import closing

import pytest
from sync_cluster import Cluster

from shilu_sync import primary, satellite, transport
from shilu_sync.common import digest
from shilu_sync.primary import readonly
from shilu_sync.satellite import Satellite, get
from shilu_sync.transport import Remote, Service
from shilu_sync.wire import Device

PUT = dict(
    key="aa" * 16,
    op="bb" * 16,
    action="put",
    text="synthetic",
    expected_head_w=0,
    expected_sha256=None,
)


def call(service, cluster, action, **args):
    sender = Device.load(cluster.a)
    peer = service.device.public
    request = dict(owner_id=cluster.owner, action=action, **args)
    nonce, packet = sender.seal(peer, request)
    return sender.open(service.handle(packet), {peer}, nonce)[2]


def push(service, cluster, operation):
    permit = call(service, cluster, "purge", after=[0, 0])["permit"]
    return call(service, cluster, "push", permit=permit, operation=operation)


def test_pull_opens_outside_journal_and_discards_moved_head(cluster, monkeypatch):
    c = cluster
    service = Service(c.host, c.server)
    push(service, c, PUT)
    run = service.primary.run
    opened = []

    def probe(*args, **kwargs):
        with (c.host / "trust" / "journal").open("rb") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = run(*args, **kwargs)
        opened.append(args[:2])
        if args[:2] == ("open", "1"):
            c.rust("clip", "moved", "--namespace", "file", allow="file")
        return result

    monkeypatch.setattr(service.primary, "run", probe)
    page = call(service, c, "pull", after=0, epoch=0)
    assert page["retry"] and "records" not in page
    assert opened == [("open", "0"), ("open", "1"), ("open", "0")]


def test_head_must_still_match_after_open(cluster, monkeypatch):
    c = cluster
    host = Service(c.host, c.server).primary
    run = host.run

    def race(*args):
        result = run(*args)
        c.rust("clip", "concurrent", "--namespace", "file", allow="file")
        return result

    monkeypatch.setattr(host, "run", race)
    with readonly(c.db) as db, pytest.raises(RuntimeError, match="unverified"):
        with host.checked_head(db):
            pytest.fail("stale frame accepted")


@pytest.mark.parametrize("name", ["trust/journal", ".writer.lock"])
def test_busy_gate_times_out_without_issuing_permit(cluster, monkeypatch, name):
    c = cluster
    service = Service(c.host, c.server)
    monkeypatch.setattr(primary, "LOCK_TIMEOUT", 0)
    if name == "trust/journal":
        frame = service.primary.run("open", "0")
        monkeypatch.setattr(service.primary, "run", lambda *_: frame)
    with (c.host / name).open("ab") as gate:
        fcntl.flock(gate, fcntl.LOCK_EX)
        with pytest.raises(TimeoutError):
            call(service, c, "purge", after=[0, 0])
    with readonly(service.state) as db:
        assert db.execute("SELECT count(*) FROM permits").fetchone() == (0,)


def test_lost_import_response_rechecks_witness_without_reimport(cluster, monkeypatch):
    c = cluster
    service = Service(c.host, c.server)
    run = service.primary.run
    imports = []

    def timeout(*args, **kwargs):
        result = run(*args, **kwargs)
        if args[0] == "import":
            imports.append(args)
            raise TimeoutError()
        return result

    monkeypatch.setattr(service.primary, "run", timeout)
    with pytest.raises(TimeoutError):
        push(service, c, PUT)
    receipt = push(service, c, PUT)
    assert receipt["status"] == "stored" and receipt["w"] == 1
    with pytest.raises(ValueError):
        push(service, c, dict(PUT, text="changed"))
    assert len(imports) == 1


def test_old_primary_binding_upgrades_once_without_losing_replay_state(cluster):
    c = cluster
    service = Service(c.host, c.server)
    push(service, c, PUT)
    push(service, c, dict(
        key=PUT["key"], op="cc" * 16, action="forget",
        expected_head_w=1, expected_sha256=digest(PUT["text"]),
    ))
    with closing(sqlite3.connect(service.state)) as db, db:
        db.execute("ALTER TABLE binding DROP COLUMN cleaned_s")
        old = db.execute("SELECT * FROM binding").fetchone()
        seen = set(db.execute("SELECT peer,nonce FROM seen"))
    calls = []
    for _ in range(2):
        svc = Service(c.host, c.server, post_forget=lambda: calls.append(True))
        page = call(svc, c, "purge", after=[0, 0])
        assert page["epoch"] == page["erased_tombstones"][0]["epoch"] == 1
        assert page["erased_tombstones"][0]["committed_s"] == 2
    assert calls == [True]
    with closing(sqlite3.connect(service.state)) as db:
        assert db.execute("SELECT * FROM binding").fetchone() == (*old, 2)  # put s=1, forget s=2
        assert seen and seen <= set(db.execute("SELECT peer,nonce FROM seen"))


def test_post_forget_cleanup_retried_on_purge_after_restart(cluster):
    c = cluster
    calls = []

    def cleanup():
        with (c.host / ".writer.lock").open("rb") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
        calls.append(json.loads(c.rust("open", "1"))["evidence"])
        if len(calls) == 1:
            raise RuntimeError("cleanup interrupted")

    service = Service(c.host, c.server, post_forget=cleanup)
    push(service, c, PUT)
    forget = dict(
        key=PUT["key"],
        op="cc" * 16,
        action="forget",
        expected_head_w=1,
        expected_sha256=digest(PUT["text"]),
    )
    with pytest.raises(RuntimeError, match="cleanup interrupted"):
        push(service, c, forget)
    service = Service(c.host, c.server, post_forget=cleanup)
    page = call(service, c, "purge", after=[0, 0])
    assert page["erased_tombstones"][0]["key"] == PUT["key"]
    assert push(service, c, forget)["status"] == "erased"
    assert calls == [[], []]


def cache(client):
    with closing(sqlite3.connect(client.path)) as db:
        ids = db.execute("SELECT memo_id FROM sealed_cache ORDER BY 1").fetchall()
        return get(db, "generation"), ids


@pytest.mark.parametrize("fault", ["reseal", "timeout"])
def test_memo_refresh_is_atomic_and_retry_is_visible(cluster, monkeypatch, fault):
    c = cluster
    client = Satellite(c.a, c.client)
    old, new = "01" * 32, "02" * 32
    phase = "seed"

    def reply(_remote, request):
        body = dict(owner_id=c.owner, anchor={"committed_s": 1}, epoch=0, more=False)
        if request["action"] == "pull":
            return dict(body, records=[])
        if request["action"] == "purge":
            return dict(body, erased_tombstones=[], permit="unused")
        assert request["action"] == "memos"
        if phase == "seed":
            return dict(body, generation=old, sealed=[dict(memo_id=7)])
        if not request["after"]:
            assert request["known"] == old
            return dict(body, generation=new, more=True, sealed=[dict(memo_id=1)])
        assert request["after"] == 1 and request["known"] is None
        assert cache(client) == (old, [(7,)])
        if phase == "timeout":
            raise TimeoutError("private detail")
        stamp = old if phase == "reseal" else new
        return dict(body, generation=stamp, sealed=[dict(memo_id=2)])

    monkeypatch.setattr(Remote, "call", reply)
    client.cycle()
    phase = fault
    with pytest.raises((TimeoutError, ConnectionError)):
        client.cycle()
    assert cache(client) == (old, [(7,)])
    status = client.status()
    assert status["consecutive_failures"] == 1
    assert status["last_error"]["kind"] in {"TimeoutError", "ConnectionError"}
    assert "private detail" not in str(status)
    phase = "ready"
    client.cycle()
    assert cache(client) == (new, [(1,), (2,)])
    assert client.status()["consecutive_failures"] == 0


def test_background_retry_logs_only_exception_type(cluster, monkeypatch, caplog):
    client = Satellite(cluster.a, cluster.client)

    def fail():
        raise TimeoutError("private detail")

    def stop(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(client, "cycle", fail)
    monkeypatch.setattr(satellite.time, "sleep", stop)
    with pytest.raises(KeyboardInterrupt):
        client.run()
    assert "TimeoutError" in caplog.text and "private detail" not in caplog.text


@pytest.mark.parametrize("action", ["pull", "memos", "push", "purge"])
def test_connect_and_reply_timeouts_are_separate(cluster, monkeypatch, action):
    seen = []

    class Connection:
        def __init__(self, *args, timeout, **kwargs):
            seen.append(timeout)
            self.sock = self

        def settimeout(self, timeout):
            seen.append(timeout)

        def request(self, *_):
            pass

        def getresponse(self):
            raise TimeoutError()

        def close(self):
            seen.append("closed")

    monkeypatch.setattr(transport.http.client, "HTTPSConnection", Connection)
    with pytest.raises(TimeoutError):
        Remote(cluster.a, cluster.client).call(dict(action=action))
    assert seen == [3, 30, "closed"]


def test_owner_domain_and_role_pinned_to_home(cluster):
    c = cluster
    Service(c.host, c.server)
    Satellite(c.a, c.client)
    with pytest.raises(ValueError):
        Service(c.host, dict(c.server, domain="partner"))
    with pytest.raises(ValueError):
        Satellite(c.a, dict(c.client, role="primary"))
    with pytest.raises(ValueError):
        Satellite(c.host, dict(c.client, primary=Device.load(c.b).public))
    with pytest.raises(ValueError):
        Service(c.a, dict(c.server, devices=[Device.load(c.b).public]))
    assert not (c.host / "satellite.sqlite").exists()
    assert not (c.a / "requests.sqlite").exists()


def test_slow_pull_returns_a_resumable_page(cluster, monkeypatch):
    c = cluster
    service = Service(c.host, c.server)
    push(service, c, PUT)
    push(service, c, dict(PUT, key="ee" * 16, op="ff" * 16))
    with monkeypatch.context() as patch:
        patch.setattr(primary, "_remaining", lambda: 8)
        page = call(service, c, "pull", after=0, epoch=0)
    assert page["more"] and [r["w"] for r in page["records"]] == [1]
    page = call(service, c, "pull", after=1, epoch=0)
    assert not page["more"] and [r["w"] for r in page["records"]] == [2]


def test_expired_command_budget_does_not_poison_next_request(cluster, monkeypatch):
    c = cluster
    service = Service(c.host, c.server)
    with monkeypatch.context() as patch:
        patch.setattr(primary, "COMMAND_BUDGET", 0)
        with pytest.raises(TimeoutError, match="budget exhausted"):
            call(service, c, "purge", after=[0, 0])
    assert call(service, c, "purge", after=[0, 0])["permit"]


def test_primary_home_cannot_switch_owner_stores(cluster, tmp_path, monkeypatch):
    c = cluster
    Service(c.host, c.server)
    root = tmp_path / "other"
    root.mkdir(mode=0o700)
    other = Cluster(root)

    def unexpected_open(*args):
        pytest.fail("opened the new store before checking the home binding")

    monkeypatch.setattr(transport, "Primary", unexpected_open)
    with pytest.raises(ValueError):
        Service(c.host, dict(c.server, owner_root=other.host, owner_id=other.owner))
