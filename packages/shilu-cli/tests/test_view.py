"""Exercise CLI and HTTP handlers without a listening socket or real user paths."""

import io
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from shilu_cli import main, ui
from shilu_cli.build import build_wheel
from shilu_rightbrain.memo import MemoClient


@pytest.fixture
def native(tmp_path):
    default = Path(__file__).resolve().parents[3] / "target/release/shilu"
    binary = Path(os.environ.get("SHILU_TEST_BINARY", default)).resolve()
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    prefix = [str(binary), "--db", str(db), "--trust", str(trust), "--allow=public"]
    subprocess.run([*prefix, "init"], capture_output=True, check=True, env={"PATH": os.defpath})
    clip = subprocess.run(
        [*prefix, "clip", "synthetic evidence", "--namespace", "public"],
        capture_output=True,
        check=True,
        text=True,
        env={"PATH": os.defpath},
    )
    text = "合成 <script>doNotRun()</script>"
    client = MemoClient(binary, db, trust, ("public",))
    client.seal("09" * 32, "summary", [1], text)
    return SimpleNamespace(
        binary=binary,
        db=db,
        trust=trust,
        logical=clip.stdout.split("logical=")[1].strip(),
        client=client,
        args=["--binary", *prefix],
    )


def test_cli_returns_only_scoped_native_json(native, capsys):
    assert main(["view", *native.args, "--query", "合成", "--limit", "1"]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == native.client.view()
    assert main(["view", *native.args[:-1], "--allow=other"]) == 0
    assert json.loads(capsys.readouterr().out)["items"] == []


def test_cli_never_echoes_failed_native_output_or_query(native, capsys, monkeypatch):
    def failure(*args, **kwargs):
        return subprocess.CompletedProcess([], 0, "private diagnostic", "private error")

    monkeypatch.setattr(subprocess, "run", failure)
    assert main(["view", *native.args, "--query", "private request"]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err and "private" not in err


@pytest.mark.parametrize("command", ["view", "ui"])
def test_grants_are_required_before_startup(command):
    with pytest.raises(SystemExit) as error:
        main([command, "--db", "db", "--trust", "trust"])
    assert error.value.code == 2


def test_ui_erase_uses_rust_receipt_and_preserves_unrelated_files(native, tmp_path):
    workbench = ui.Workbench(native.binary, native.db, native.trust, ("public",))
    unrelated = tmp_path / "unrelated.txt"
    unrelated.write_text("other data")
    assert workbench.overview() == native.client.view()
    preview = workbench.erase_preview(native.logical)
    assert preview["target_count"] == 1
    with pytest.raises(RuntimeError):
        workbench.erase_confirm(native.logical, "0" * 64)
    assert workbench.overview()["items"]
    result = workbench.erase_confirm(native.logical, preview["plan"])
    assert "revoked" in result["receipt"] and result["verify"]
    assert workbench.overview()["items"] == []
    assert unrelated.read_text() == "other data"


@pytest.fixture
def request_ui(native, monkeypatch, request):
    def server_factory(address, handler):
        return SimpleNamespace(server_port=8765, handler=handler)

    monkeypatch.setattr(ui, "ThreadingHTTPServer", server_factory)
    server = ui.serve(native.binary, native.db, native.trust, namespaces=getattr(request, "param", ("public",)))
    authority = "127.0.0.1:8765"

    def request(path, payload=None, host=authority, origin="http://" + authority):
        body = b"" if payload is None else json.dumps(payload).encode()
        method = "GET" if payload is None else "POST"
        headers = (
            f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode()
        handler = server.handler.__new__(server.handler)
        handler.server = server
        handler.rfile = io.BytesIO(headers + body)
        handler.wfile = io.BytesIO()
        handler.handle_one_request()
        head, data = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
        assert b"Cache-Control: no-store" in head
        return int(head.split()[1]), data.decode()

    return request


def test_ui_delivers_fresh_views_and_cannot_widen_grants(request_ui, native):
    status, html = request_ui("/")
    assert status == 200 and "textContent" in html and "innerHTML" not in html
    assert "doNotRun" not in html
    status, data = request_ui("/api/overview")
    assert status == 200 and json.loads(data) == native.client.view()
    status, data = request_ui("/api/view", {"query": "absent", "limit": 1})
    assert status == 200 and json.loads(data)["items"] == []
    assert request_ui("/api/view", {"allow": "other"})[0] == 400
    assert request_ui("/api/view", {"limit": True})[0] == 400
    assert request_ui("/api/s3/decide", {"status": "approve"})[0] == 404
    assert request_ui("/api/view", origin="http://foreign.example")[0] == 403
    assert request_ui("/api/view", host="foreign.example:8765")[0] == 403
    assert request_ui("/api/view", {}, origin="null")[0] == 403
    assert "doNotRun" not in request_ui("/api/events")[1]


def test_cli_wheel_advertises_view_dependency(tmp_path):
    with ZipFile(tmp_path / build_wheel(tmp_path)) as wheel:
        metadata = wheel.read(next(name for name in wheel.namelist() if name.endswith("/METADATA")))
        assert b"Provides-Extra: view" in metadata
        assert b"Requires-Dist: shilu-rightbrain; extra == 'view'" in metadata


def test_erase_checks_payload_before_launch(request_ui, monkeypatch):
    def no_command(*args, **kwargs):
        raise AssertionError("unsafe erasure parameters reached the binary")

    monkeypatch.setattr("shilu_cli.ui.run_shilu", no_command)
    digest = "ab" * 32
    for payload in ({"logical": "--help"}, {"logical": digest, "extra": False}, {"logical": 7}):
        assert request_ui("/api/erase/preview", payload)[0] == 400
    for payload in ({"logical": digest}, {"logical": digest, "plan": "--help"},
                    {"logical": digest, "plan": digest, "unexpected": []}):
        assert request_ui("/api/erase/confirm", payload)[0] == 400


def test_inbox_and_muted_permissions(request_ui, native):
    from shilu_rightbrain.signals import SignalEngine

    disabled = {"enabled": False, "items": []}
    assert json.loads(request_ui("/api/inbox")[1]) == disabled
    assert json.loads(request_ui("/api/mutes")[1]) == {"muted": [], "backed_off": []}
    engine = SignalEngine(native.db.parent / ".signal-feedback")
    engine.feedback("handoff", "dismiss", now_us=10)
    assert json.loads(request_ui("/api/mutes")[1])["muted"] == ["handoff"]
    for payload in ({"kind": "x"}, {"kind": []}, {"kind": "all", "extra": 1}, {}):
        assert request_ui("/api/mutes/restore", payload)[0] == 400
    for path, body in (("/api/mutes/restore", {"kind": "all"}), ("/api/inbox", {}), ("/api/mutes", None)):
        assert request_ui(path, body, origin="null")[0] == 403
    assert engine.status()["muted"] == ["handoff"]
    assert json.loads(request_ui("/api/mutes/restore", {"kind": "handoff"})[1])["muted"] == []
    assert not engine.status()["muted"]


@pytest.mark.parametrize("request_ui", [("inbox",)], indirect=True)
def test_inbox_erases_tags_and_body(request_ui, native):
    from shilu_cli.drop import drop_item

    receipt = drop_item(native.binary, native.db, native.trust, "safe synthetic", tags=["review"])
    assert request_ui("/api/inbox", {"limit": True})[0] == 400
    assert request_ui("/api/inbox", {"allow": "public"})[0] == 400
    for payload in (None, {"query": "synthetic", "limit": 20}):
        result = json.loads(request_ui("/api/inbox", payload)[1])
        item, = result["items"]
        assert result["enabled"] and item["tags"] == ["review"] and item["text"] == "safe synthetic"
        assert all(item[k] == v for k, v in receipt.items())
    target = {"logical": receipt["logical"]}
    plan = json.loads(request_ui("/api/erase/preview", target)[1])
    assert plan["target_count"] >= 2
    assert request_ui("/api/erase/confirm", dict(target, plan=plan["plan"]))[0] == 200
    assert json.loads(request_ui("/api/inbox")[1])["items"] == []
