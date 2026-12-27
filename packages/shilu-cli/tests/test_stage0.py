"""Offline first-minute acceptance using real native receipts and in-memory ZIPs."""

import io
import json
import stat
import subprocess
import zipfile

import pytest
from shilu_cli import importers, main
from shilu_cli.host_wiring import DEFAULT_GRANTS, HOSTS, wire_hosts
from test_capture import export, store as store


def archive(tmp_path, members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for name, content in members:
            bundle.writestr(name, content)
    path = tmp_path / "export.ZIP"
    path.write_bytes(buffer.getvalue())
    return path


@pytest.mark.parametrize("service", ["chatgpt", "claude"])
def test_zip_roundtrip_with_default_mcp_grants(store, tmp_path, service):
    export(tmp_path, service)
    path = archive(tmp_path, [
        ("export/conversations.json", b"\xef\xbb\xbf" + (tmp_path / "conversations.json").read_bytes()),
        ("export/memories.json", (tmp_path / "memories.json").read_bytes()),
        ("../stray.txt", b"never extract"),
        ("assets/photo.png", b"\xff\x00"),
        ("user.json", b"not a chat"),
    ])
    importer = getattr(importers, "import_" + service)
    receipt = importer(*store, path)
    assert receipt["inserted"] == 4
    assert importer(*store, path.rename(tmp_path / "renamed"))["inserted"] == 0
    assert importer(*store, tmp_path / "conversations.json")["skipped_idempotent"] == 2
    assert not (tmp_path / "export").exists() and not (tmp_path.parent / "stray.txt").exists()
    binary, db, trust = store
    home = tmp_path / "home"
    results = wire_hosts(home, list(HOSTS), str(binary), db, trust)
    assert [r.mode for r in results] == ["automatic"] * 5 + ["snippet"]
    snippet = results[-1]
    assert not snippet.files and not (home / ".openclaw").exists()
    command = snippet.snippet["mcp"]["servers"]["shilu"]
    assert DEFAULT_GRANTS in command["args"] and "--allow-write" not in command["args"]
    windsurf = json.loads((home / ".codeium/windsurf/mcp_config.json").read_bytes())
    assert windsurf["mcpServers"]["shilu"] == command
    requests = [("locate", {"query": "hello"}), ("open", {"witness": receipt["witness_ids"][0]})]
    payload = "".join(json.dumps(dict(jsonrpc="2.0", id=i, method="tools/call",
                                      params=dict(name=name, arguments=fields))) + "\n"
                      for i, (name, fields) in enumerate(requests, 1))
    replies = subprocess.check_output([command["command"], *command["args"]], input=payload,
                                      encoding="utf-8", timeout=10).splitlines()
    assert len(replies) == 2
    for line in replies:
        row, = json.loads(line)["result"]["structuredContent"]["evidence"]
        assert row["namespace"] == service and "hello" in row["text"] and "hidden" not in row["text"]


@pytest.mark.parametrize("name", ["../conversations.json", "/memories.json", r"..\memories.json",
                                  "C:/conversations.json", "nested/../memories.json", "ignored.json"])
def test_zip_rejects_unusable_members(tmp_path, name):
    path = archive(tmp_path, [(name, "[]")])
    with pytest.raises(ValueError):
        importers.import_chatgpt(None, None, None, path)


def test_zip_fails_before_import(tmp_path, monkeypatch):
    link = zipfile.ZipInfo("conversations.json")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    monkeypatch.setattr(importers, "import_jsonl", lambda *_: pytest.fail("partial write"))
    for members in ([(link, "target")], [("memories.json", '["valid"]'), ("sub/memories.json", "[]")],
                    [("conversations.json", "[]"), ("memories.json", "{")]):
        with pytest.raises(ValueError):
            importers.import_claude(None, None, None, archive(tmp_path, members))
    path = archive(tmp_path, [("memories.json", '["valid"]')])
    monkeypatch.setattr(importers, "_MAX_EXPORT_BYTES", 3)
    with pytest.raises(ValueError, match="512 MiB"):
        importers.import_claude(None, None, None, path)
    path.write_bytes(b"PK\x03\x04\xff")
    with pytest.raises(ValueError, match="ZIP"):
        importers.import_chatgpt(None, None, None, path)


def test_demo(store, tmp_path, capsys, monkeypatch):
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    before = set(tmp_path.iterdir())
    assert main(["demo", "--binary", str(store[0])]) == 0
    out = capsys.readouterr().out
    for text in ("SHA-256 verified", "Approved A", "Replaced A with B", "B decrypted 0 bytes",
                 "unknown_after_erasure", "A remains history only"):
        assert text in out
    assert set(tmp_path.iterdir()) == before


def test_legacy_generated_grants_upgrade_but_custom_scope_survives(tmp_path):
    args = (tmp_path, ["claude-code"], "/bin/shilu", tmp_path / "db", tmp_path / "trust")
    result, = wire_hosts(*args)
    assert result.mode == "automatic"
    config = tmp_path / ".claude.json"
    for grant in ("file,clip,obsidian,session,decisions", "clip"):
        old = config.read_text().replace(DEFAULT_GRANTS, grant)
        config.write_text(old)
        if grant == "clip":
            with pytest.raises(ValueError):
                wire_hosts(*args)
            assert config.read_text() == old
        else:
            updated, = wire_hosts(*args)
            assert len(updated.backups) == 1 and DEFAULT_GRANTS in config.read_text()


def test_demo_rejects_false_zero_byte_claim(store, monkeypatch, capsys):
    from importlib import import_module
    demo = import_module("shilu_cli.demo")
    real_run = demo.run_shilu

    def faulty_read(binary, db, trust, args):
        result = real_run(binary, db, trust, args)
        if args[0] == "open":
            frame = json.loads(result.stdout)
            if not frame["evidence"]:
                result.stdout = json.dumps(dict(frame, body_bytes_decrypted=1))
        return result

    monkeypatch.setattr(demo, "run_shilu", faulty_read)
    assert main(["demo", "--binary", str(store[0])]) == 2
    assert "B decrypted 0 bytes" not in capsys.readouterr().out
