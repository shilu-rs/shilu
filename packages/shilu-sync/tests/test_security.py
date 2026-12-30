import asyncio
import base64
import http.client
import json
import sqlite3
import ssl
import time

import pytest
from nacl.exceptions import BadSignatureError
from sync_cluster import certificates, process

from shilu_sync.__main__ import execute
from shilu_sync.common import encode, local
from shilu_sync.satellite import Satellite
from shilu_sync.transport import Remote, Service, endpoint, serve
from shilu_sync.wire import Device


def test_signed_private_relay_and_durable_replay_rejection(cluster):
    c = cluster
    a, b, host = map(Device.load, (c.a, c.b, c.host))
    service = Service(c.host, c.server)
    request = {"action": "purge", "owner_id": c.owner, "after": [0, 0]}
    nonce, packet = a.seal(host.public, request)
    assert c.owner.encode() not in packet
    damaged = json.loads(packet)
    raw = bytearray(base64.b64decode(damaged["sealed"]))
    raw[-1] ^= 1
    damaged["sealed"] = base64.b64encode(raw).decode()
    with pytest.raises(BadSignatureError):
        service.handle(encode(damaged))
    with pytest.raises(BadSignatureError):
        service.handle(encode(dict(json.loads(packet), device=b.public)))
    response = service.handle(packet)
    assert a.open(response, {host.public}, nonce)[2]["permit"]
    with pytest.raises(ValueError):
        a.open(response, {host.public}, "aa" * 16)
    with pytest.raises(sqlite3.IntegrityError):
        Service(c.host, c.server).handle(packet)
    with pytest.raises(ValueError):
        Service(c.host, dict(c.server, devices=[b.public])).handle(packet)


def test_untrusted_tls_and_cleartext(cluster):
    c = cluster
    certificates(c.b)
    (c.b / "ca.pem").write_bytes((c.b / "cert.pem").read_bytes())
    with process(c.host, "serve"):
        with pytest.raises(ssl.SSLCertVerificationError):
            Remote(c.b, c.client).call({})
        url = endpoint(c.server["sync_url"])
        connection = http.client.HTTPConnection(url.hostname, url.port, timeout=2)
        try:
            with pytest.raises((OSError, http.client.HTTPException)):
                connection.request("POST", url.path, b"{}")
                connection.getresponse()
        finally:
            connection.close()


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:3000",
        "https://user@example.org/",
        "https://x/#fragment",
        "https://x/?token=bad",
    ],
)
def test_reject_ambiguous_or_insecure_target(url):
    with pytest.raises(ValueError):
        endpoint(url)


def test_no_insecure_startup(cluster):
    c = cluster
    with pytest.raises(ValueError):
        asyncio.run(serve(c.host, dict(c.server, devices=[], bind="0.0.0.0")))
    with pytest.raises(ValueError):
        asyncio.run(serve(c.host, dict(c.server, devices=["00" * 32], bind="0.0.0.0")))
    (c.host / "tls.key").unlink()
    with pytest.raises(FileNotFoundError):
        asyncio.run(serve(c.host, dict(c.server, bind="0.0.0.0")))
    with pytest.raises(FileExistsError):
        execute(c.host, "keygen")


def test_domain_pins_and_links(cluster, tmp_path):
    c = cluster
    with pytest.raises(ValueError):
        Service(c.host, dict(c.server, owner_id="aa" * 64))
    Satellite(c.a, c.client)
    with pytest.raises(ValueError):
        Satellite(c.a, dict(c.client, primary="bb" * 32))
    (c.a / "sync.json").write_bytes(encode(dict(c.client, domain="partner")))
    with pytest.raises(ValueError):
        execute(c.a, "status")
    with pytest.raises(ValueError):
        local(tmp_path / "PARTNER" / "data", optional=True)
    hardlink = tmp_path / "hardlinked-bin"
    hardlink_src = tmp_path / "real-bin"
    hardlink_src.write_bytes(b"bin")
    try:
        hardlink.hardlink_to(hardlink_src)
    except OSError:
        pass
    else:
        with pytest.raises(ValueError):
            local(hardlink)
        assert local(hardlink, allow_hardlinks=True) == hardlink
    try:
        (tmp_path / "alias").symlink_to(c.host, target_is_directory=True)
    except OSError:
        return
    with pytest.raises(ValueError):
        local(tmp_path / "alias" / "canonical.db")


def test_timestamp_and_store_rollback(cluster, monkeypatch):
    c = cluster
    service = Service(c.host, c.server)
    device = Device.load(c.a)
    req = {"action": "purge", "owner_id": c.owner, "after": [0, 0]}
    now = time.time()
    with monkeypatch.context() as m:
        m.setattr(time, "time", lambda: now - 1000)
        _, packet = device.seal(service.device.public, req)
    with pytest.raises(ValueError):
        service.handle(packet)
    req["anchor"] = {"committed_s": 1, "chain_root": "00" * 32}
    with pytest.raises(ValueError):
        service.handle(device.seal(service.device.public, req)[1])


@pytest.mark.parametrize("action", ["purge", "memos", "pull"])
def test_pending_intent_denies_non_body_reads_and_permits(cluster, action):
    c = cluster
    service = Service(str(c.host), c.server)
    satellite = Satellite(str(c.a), c.client)
    assert not satellite.query()
    peer = Device.load(c.a)
    args = {
        "owner_id": c.owner,
        "action": action,
        "epoch": 0,
        "after": [0, 0] if action == "purge" else 0,
        "known": None,
    }
    _, packet = peer.seal(Device.load(c.host).public, args)
    (c.host / "trust" / "intent").write_bytes(b"interrupted")
    with pytest.raises(RuntimeError, match="pending erasure"):
        service.handle(packet)
    with sqlite3.connect(c.host / "requests.sqlite") as db:
        assert db.execute("select count(*) from permits").fetchone()[0] == 0


def test_binary_device_key_roundtrip_with_linefeeds(tmp_path, monkeypatch):
    import os

    from shilu_sync import wire

    home = tmp_path / "device"
    home.mkdir(mode=0o700)
    raw = bytes(range(64))
    monkeypatch.setattr(wire.secrets, "token_bytes", lambda size: raw)
    device = Device.load(home, create=True)
    assert (home / "device.key").read_bytes() == raw
    assert Device.load(home).public == device.public
    if os.name == "nt":
        assert os.O_BINARY


def test_invalid_port_and_insecure_private_key(cluster):
    with pytest.raises(ValueError):
        asyncio.run(serve(cluster.host, dict(cluster.server, port=0)))
    (cluster.host / "tls.key").chmod(0o644)
    with pytest.raises(ValueError):
        asyncio.run(serve(cluster.host, cluster.server))


@pytest.mark.parametrize("file", ["journal", "checkpoint", "waterline"])
def test_running_service_rechecks_rust_trust_state(cluster, file):
    import subprocess

    c = cluster
    service = Service(c.host, c.server)
    sender = Device.load(c.a)
    request = {"owner_id": c.owner, "action": "purge", "after": [0, 0]}
    _, packet = sender.seal(Device.load(c.host).public, request)
    path = c.host / "trust" / file
    with path.open("ab") as stream:
        stream.write(b"uncommitted")
    with pytest.raises((RuntimeError, subprocess.CalledProcessError)):
        service.handle(packet)
    with sqlite3.connect(c.host / "requests.sqlite") as db:
        assert db.execute("SELECT COUNT(*) FROM permits").fetchone()[0] == 0
