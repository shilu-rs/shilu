"""Satellite-only checks. Run unmodified on Windows and macOS without the kernel."""

import json
import subprocess
from pathlib import Path

import pytest
from sync_cluster import cli, invoke

from shilu_sync.common import encode
from shilu_sync.transport import endpoint
from shilu_sync.wire import Device


def test_portable_device_cli_persistence_and_interop(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    home = tmp_path / "非 ASCII directory"
    host = tmp_path / "server"
    for directory in home, host:
        directory.mkdir(mode=0o700)
    peer = invoke(host, "keygen")["public"]
    own = invoke(home, "keygen")["public"]
    url = "https://[::1]:8443/relay/path"
    assert endpoint(url).hostname == "::1"
    config = {
        "role": "satellite",
        "sync_url": url,
        "domain": "owner",
        "primary": peer,
        "owner_id": "ab" * 64,
    }
    (home / "sync.json").write_bytes(encode(config))
    data = {
        "key": "ef" * 16,
        "expected_head_w": 0,
        "expected_sha256": None,
        "text": "折行\r\n🌙 Straße",
    }
    result = invoke(home, "put", data)
    status = invoke(home, "status")
    assert status["pending_outbox"] == 1 and status["anchor"] is None
    (item,) = invoke(home, "query", {"query": "STRASSE"})
    assert item["op"] == result["op"] and item["text"] == data["text"]
    device = Device.load(home)
    nonce, packet = device.seal(peer, data)
    assert data["text"].encode() not in packet
    assert Device.load(host).open(packet, {own}) == (own, nonce, data)
    assert set(json.loads(packet)) == {"device", "sealed"}
    bad = subprocess.run(
        cli(home, "put"),
        input=encode(dict(data, domain="partner")),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert bad.returncode != 0 and data["text"].encode() not in bad.stderr
    assert invoke(home, "status")["pending_outbox"] == 1


@pytest.mark.parametrize(
    "target",
    [
        "http://[::1]/",
        "https://host/\r\nX:",
        "https://host:0/path",
        "https://host//path",
    ],
)
def test_unsafe_endpoint_rejected(target):
    with pytest.raises(ValueError):
        endpoint(target)
