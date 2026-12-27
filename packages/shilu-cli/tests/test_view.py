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
        assert b"X-Frame-Options: DENY" in head
        assert b"Content-Security-Policy: default-src 'none'" in head
        assert f"script-src 'sha256-{ui.SCRIPT_HASH}'".encode() in head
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
    payload = dict(target, plan=plan["plan"])
    result = _request(request_ui, "erase/confirm", payload)
    assert result["verified"] and result["erased_count"] == plan["target_count"]
    assert len(result["witnesses"]) >= 2
    assert _request(request_ui, "erase/verify", payload)["bytes_decryptable"] == 0
    assert json.loads(request_ui("/api/inbox")[1])["items"] == []


def _request(request_ui, path, payload=None):
    status, data = request_ui("/api/" + path, payload)
    assert status == 200, data
    return json.loads(data)


def test_timeline_scoped_bytes_and_safe_rendering(native, request_ui):
    import hashlib

    board = ui.Workbench(native.binary, native.db, native.trust, ("public",))
    sample = "字" * 700 + '</script><img src=x onerror="doNotRun()">'
    board._command("clip", sample, "--namespace", "public")
    page = _request(request_ui, "timeline", {"limit": 1})
    item, = page["items"]
    assert item["text"] == sample and item["actions"] == []
    assert item["namespace"] == "public" and item["recorded_us"] > 0
    assert len(item["source"]) == len(item["logical"]) == 64
    assert item["start_byte"] == 0 and item["end_byte"] == len(sample.encode())
    assert item["quote_sha256"] == hashlib.sha256(sample.encode()).hexdigest()
    older = _request(request_ui, "timeline", {"start": page["next_start"]})
    assert older["next_start"] is None and older["items"][0]["logical"] == native.logical
    assert _request(request_ui, "timeline", {"query": "synthetic"})["items"] == older["items"]
    assert _request(request_ui, "timeline", {"query": "absent"})["items"] == []
    assert ui.Workbench(native.binary, native.db, native.trust, ("other",)).timeline()["items"] == []
    assert len(_request(request_ui, "timeline")["items"]) == 2
    html = request_ui("/")[1]
    assert "doNotRun" not in html and "innerHTML" not in html and "insertAdjacentHTML" not in html
    assert "node('p',item.text,'quote')" in html and "el.textContent = text" in html
    assert "http://" not in html and "https://" not in html
    assert html.count("data-view=") == 4 and "Timeline &amp; Proof" in html
    assert "0 Write Tokens" in html and "0 Text Vectors" in html
    assert "Local Only (No Instruction Authority)" in html and "Revocation Epoch" in html


def test_erase_and_requery_verify_retirement_against_native_state(native, request_ui):
    board = ui.Workbench(native.binary, native.db, native.trust, ("public",))
    address = dict(scope="demo", subject="Orchid", key="launch")
    board._command("remember", "--json", json.dumps(dict(address, witness=1)))
    newer = board._command("clip", "new launch date", "--namespace", "public")
    logical = newer.split("logical=")[1].strip()
    board._command("remember", "--json", json.dumps(dict(address, witness=2, op="SUPERSEDE", expected_head_w=1)))
    current, previous = _request(request_ui, "timeline")["items"]
    assert [a["op"] for a in current["actions"]] == ["RETIRE", "ASSERT"]
    assert current["actions"][0]["target"] == 1 and current["actions"][1]["state"] == "active"
    assert previous["actions"][0]["state"] == "retired"
    assert _request(request_ui, "status")["revocation_epoch"] == 0
    preview = _request(request_ui, "erase/preview", {"logical": logical})
    assert preview["target_count"] == 1
    payload = dict(logical=logical, plan=preview["plan"])
    assert request_ui("/api/erase/verify", payload)[0] == 502
    assert request_ui("/api/erase/confirm", dict(payload, plan="f" * 64))[0] == 502
    assert _request(request_ui, "timeline")["items"] == [current, previous]
    result = _request(request_ui, "erase/confirm", payload)
    assert result["verified"] and result["bytes_decryptable"] == 0
    assert result["revocation_epoch"] == result["erased_count"] == 1
    assert result["verify"].startswith("PASS seq=")
    assert f"epoch=1 journal={result['journal']}" in result["receipt"]
    assert _request(request_ui, "status")["revocation_epoch"] == 1
    assert request_ui("/api/erase/verify", dict(payload, logical=native.logical))[0] == 502
    assert request_ui("/api/erase/verify", dict(payload, plan="0" * 64))[0] == 502
    board._command("index", "--rebuild")
    checked = _request(request_ui, "erase/verify", payload)
    assert checked["verified"] and checked["witnesses"] == [2] and checked["bytes_decryptable"] == 0
    assert checked["retired_actions"] == [1]
    assert _request(request_ui, "timeline")["items"] == [previous]
    resolved = json.loads(board._command("resolve", "--json", json.dumps(address)))
    assert resolved["evidence"] == [] and resolved["unknown_after_erasure"]
    assert "synthetic" not in json.dumps(checked) and "new launch" not in json.dumps(checked)
    denied = ui.Workbench(native.binary, native.db, native.trust, ("other",))
    with pytest.raises(RuntimeError):
        denied.erase_verify(**payload)


def test_committed_receipt_survives_failed_proof_and_cannot_fake_zero(native, request_ui, monkeypatch):
    preview = _request(request_ui, "erase/preview", dict(logical=native.logical))
    payload = dict(logical=native.logical, plan=preview["plan"])
    original = ui.Workbench._frame

    def broken(*args, **kwargs):
        raise RuntimeError("sensitive diagnostic")

    with monkeypatch.context() as context:
        context.setattr(ui.Workbench, "_frame", broken)
        result = _request(request_ui, "erase/confirm", payload)
        assert "revoked seq=" in result["receipt"] and result["verified"] is False
        assert "bytes_decryptable" not in result
        status, error = request_ui("/api/erase/verify", payload)
        assert status == 502 and "sensitive diagnostic" not in error

    def leaked(*args, **kwargs):
        return dict(original(*args, **kwargs), body_bytes_decrypted=1)

    with monkeypatch.context() as context:
        context.setattr(ui.Workbench, "_frame", leaked)
        assert request_ui("/api/erase/verify", payload)[0] == 502
    assert _request(request_ui, "erase/verify", payload)["verified"]


def test_new_routes_validate_scope_origin_and_input(native, request_ui, monkeypatch):
    with pytest.raises(ValueError):
        ui.serve(native.binary, native.db, native.trust, host="0.0.0.0", namespaces=("public",))
    for path in ("/api/status", "/api/timeline", "/api/erase/verify"):
        assert request_ui(path, host="attacker.example")[0] == 403
        assert request_ui(path, {}, origin="null")[0] == 403
    monkeypatch.setattr(ui, "run_shilu", lambda *a, **kw: pytest.fail("unexpected launch"))
    for payload in ({"query": []}, {"limit": True}, {"limit": 65}, {"start": -1},
                    {"query": "文" * 2000}, {"namespaces": ["other"]}, {"query": "\0"}):
        assert request_ui("/api/timeline", payload)[0] == 400
    for payload in ({}, {"logical": native.logical}, {"logical": native.logical, "plan": 0},
                    {"logical": native.logical, "plan": "a" * 64, "w": 1}):
        assert request_ui("/api/erase/verify", payload)[0] == 400


def test_frontend_preserves_receipt_and_renders_requery(request_ui, native):
    """Exercise the shipped receipt renderer with a tiny text-only DOM, if Node is available."""
    import shutil

    html = request_ui("/")[1]
    assert "api('erase/preview'" in html and "api('erase/confirm'" in html
    assert "showReceipt(data);" in html and "Verify Post-Erasure Re-Query" in html
    assert "api('erase/verify'" in html and "data.receipt" in html and "data.verify" in html
    assert "bytes decryptable" in html and "Verification pending" in html
    if not shutil.which("node"):
        return
    preview = _request(request_ui, "erase/preview", dict(logical=native.logical))
    payload = dict(logical=native.logical, plan=preview["plan"])
    result = _request(request_ui, "erase/confirm", payload)
    proof = _request(request_ui, "erase/verify", payload)
    script = html.split("<script>")[1].split("</script>")[0]
    helpers = script[script.index("function node("):script.index("async function api(")]
    render = script[script.index("function showReceipt("):script.index("$('#cancel').onclick")]
    harness = """
const assert = require('node:assert/strict');
const document = {createElement(tag) {return {
  tag, textContent:'', children:[], isConnected:true, focus(){},
  append(...x){this.children.push(...x)}, replaceChildren(...x){this.children=x},
  text(){return [this.textContent,...this.children.map(c=>c.text())].join(' ')}
}}};
const receipt=node('section'), notice=node('p');
const [data, proof, target] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
async function api(path,body) {
  assert.equal(path,'erase/verify');
  assert.deepEqual(body,target);
  return proof;
}
(async () => {
  showReceipt({...data,verified:false});
  assert(receipt.text().includes(data.receipt) && !receipt.text().includes('0 bytes decryptable'));
  showReceipt(data);
  for (const value of [data.receipt,data.verify,'0 bytes decryptable','Revocation Epoch 0 → 1'])
    assert(receipt.text().includes(value));
  await receipt.children.find(x=>x.tag==='button').onclick();
  assert(receipt.text().includes('Re-query passed') && receipt.text().includes(data.receipt));
})().catch(err=>{console.error(err);process.exitCode=1});
"""
    subprocess.run(["node", "-e", helpers + render + harness], check=True, text=True,
                   input=json.dumps([result, proof, payload]), timeout=10)


def test_timeline_rejects_mismatched_evidence(native, request_ui, monkeypatch):
    original = ui.Workbench._frame

    def altered(*args, **kwargs):
        frame = original(*args, **kwargs)
        frame["evidence"][0]["quote_sha256"] = "0" * 64
        return frame

    monkeypatch.setattr(ui.Workbench, "_frame", altered)
    status, body = request_ui("/api/timeline")
    assert status == 502 and "synthetic" not in body


def test_retirement_verification_fails_closed_on_active_projection(native, request_ui, monkeypatch):
    board = ui.Workbench(native.binary, native.db, native.trust, ("public",))
    address = dict(scope="demo", subject="Orchid", key="launch")
    board._command("remember", "--json", json.dumps(dict(address, witness=1)))
    retire = dict(address, text="retire plan", op="RETIRE", target=1, namespace="public")
    logical = json.loads(board._command("remember", "--json", json.dumps(retire)))["logical"]
    plan = _request(request_ui, "erase/preview", {"logical": logical})["plan"]
    receipt = _request(request_ui, "erase/confirm", dict(logical=logical, plan=plan))
    assert receipt["retired_actions"] == [1]
    monkeypatch.setattr(ui, "_active", lambda *args: "active")
    assert request_ui("/api/erase/verify", dict(logical=logical, plan=plan))[0] == 502
