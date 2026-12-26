import hashlib
import io
import json
import os
import sys
from pathlib import Path

import pytest
from shilu_cli import drop, importers, main, ui
from shilu_cli.process import require_success, run_shilu


@pytest.fixture
def store(tmp_path):
    binary = os.environ.get("SHILU_TEST_BINARY", Path(__file__).resolve().parents[3] / "target/release/shilu")
    args = binary, tmp_path / "db", tmp_path / "trust"
    require_success(run_shilu(*args, ["init"]))
    return args


def export(tmp_path, namespace):
    if namespace == "chatgpt":
        def node(parent, role, content, **metadata):
            return {"parent": parent, "message": {"author": {"role": role}, "create_time": 2.125,
                                                   "content": content, "metadata": metadata}}
        mapping = {
            "root": node(None, "system", {"text": "ignored"}),
            "a": node("root", "user", {"parts": ["hello", {"text": "<private>hidden</private>"}]}),
            "b": node("a", "assistant", {"text": "goodbye api_key=hidden"}),
            "other": node("a", "assistant", {"text": "off branch"}),
            "c": node("b", "assistant", {"text": "hidden"}, is_visually_hidden_from_conversation=True),
        }
        conv = {"id": "one", "title": "api_key=hidden", "current_node": "c", "mapping": mapping}
        memories = {"memories": ["alpha <private>hidden", {"id": "m", "memory": "beta token=hidden"}]}
    else:
        conv = {"uuid": "one", "name": "<private>hidden</private>", "chat_messages": [
            {"uuid": "b", "sender": "assistant", "created_at": "1970-01-01T00:00:03Z",
                 "content": [{"type": "text", "text": "goodbye token=hidden"}, {"type": "tool", "text": "hidden"}]},
            {"uuid": "a", "sender": "human", "created_at": "1970-01-01T00:00:02.125Z",
                 "text": "hello <private>hidden</private>"},
            {"sender": "system", "text": "hidden"}, None,
        ]}
        memories = [{"conversations_memory": "alpha <private>hidden",
                         "project_memories": {"proj": "beta token=hidden"}}]
    for name, value in (("conversations", [conv, None, {}]), ("memories", memories), ("ignored", ["unrelated"])):
        (tmp_path / f"{name}.json").write_text(json.dumps(value))
    return conv


@pytest.mark.parametrize("namespace", ["chatgpt", "claude"])
def test_export_replay_and_revocation(store, tmp_path, namespace, monkeypatch):
    export(tmp_path, namespace)
    importer = getattr(importers, "import_" + namespace)
    with monkeypatch.context() as m:
        m.setattr(importers, "import_jsonl", lambda *a: a[-1])
        rows = importer(*store, tmp_path)
    assert len(rows) == 4 and "hidden" not in json.dumps(rows)
    assert [r["source"] for r in rows[:2]] == [f"{namespace}:one:{k}" for k in "ab"]
    assert [r["private_meta"]["actor"] for r in rows] == ["owner", "assistant", "owner", "owner"]
    assert rows[0]["occurred_from"] == 2125000
    assert all(r["auto_parent"] for r in rows[2:])
    receipt = importer(*store, tmp_path)
    assert receipt["inserted"] == 4 and importer(*store, tmp_path)["inserted"] == 0
    assert importer(*store, tmp_path / "memories.json")["skipped_idempotent"] == 2
    wb = ui.Workbench(*store, (namespace,))
    for logical in set(receipt["logical_tags"]):
        wb.erase_confirm(logical, wb.erase_preview(logical)["plan"])
    with pytest.raises(RuntimeError, match="erased|revoked"):
        importer(*store, tmp_path)
    for w in receipt["witness_ids"]:
        result = run_shilu(*store, ["--allow", namespace, "open", str(w)])
        assert result.returncode or not json.loads(result.stdout)["evidence"]


def test_partial_exports_and_cli(store, tmp_path, capsys):
    conv = export(tmp_path, "chatgpt")
    del conv["current_node"]
    del conv["mapping"]["other"]
    (tmp_path / "conversations.json").write_text(json.dumps([conv]))
    (tmp_path / "memories.json").write_text("[{")
    binary, db, trust = map(str, store)
    assert main(["import", "--binary", binary, "--db", db, "--trust", trust, "--chatgpt", str(tmp_path)]) == 0
    result = json.loads(capsys.readouterr().out)["chatgpt"]
    assert result["inserted"] == 2 and result["unreadable"] == ["memories.json"]


def test_init_all(tmp_path, store, capsys):
    for name in ("chatgpt", "claude"):
        (tmp_path / name).mkdir()
        export(tmp_path / name, name)
    assert main(["init", "--binary", str(store[0]), "--db", str(tmp_path / "fresh"),
                 "--trust", str(tmp_path / "fresh-trust"), "--home", str(tmp_path), "--hosts", "",
                 "--import", "all", "--chatgpt", str(tmp_path / "chatgpt"),
                 "--claude", str(tmp_path / "claude")]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["claude"]["inserted"] == result["chatgpt"]["inserted"] == 4


def test_drop_modes_and_long_capture(store, tmp_path, monkeypatch, capsys):
    binary, db, trust = map(str, store)
    cli = ["drop", "--binary", binary, "--db", db, "--trust", trust]
    assert main([*cli, "--json", "hello", "api_key=hidden"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    wb = ui.Workbench(*store, ("inbox",))
    item, = wb.inbox()["items"]
    assert all(item[k] == v for k, v in receipt.items()) and "hidden" not in item["text"]
    assert receipt["quote_sha256"] == hashlib.sha256(item["text"].encode()).hexdigest()
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin <private>hidden</private>"))
    assert main([*cli, "--stdin"]) == 0
    assert "w=2 q#" in capsys.readouterr().out
    monkeypatch.setattr(drop, "clipboard_text", lambda: "clipboard token=hidden")
    assert main([*cli, "--clipboard"]) == 0
    file = tmp_path / "sample.md"
    file.write_text("测试!" * 1000)
    proofs = drop.drop_item(*store, file=file, scope="work", tags=["one", "two"])["proofs"]
    assert len(proofs) == 2
    file.write_bytes(b"\0hidden")
    drop.drop_item(*store, file=file)
    items = wb.inbox()["items"]
    assert "hidden" not in json.dumps(items) and "sample.md" in items[0]["text"]
    assert items[1]["tags"] == ["one", "two"]
    assert main([*cli, "--stdin", "conflicting"]) == 2
    assert main([*cli, "x" * 65537]) == 2


def test_drop_rejects_symlink_lock(store, tmp_path):
    (tmp_path / ".writer.lock").symlink_to(tmp_path / "foreign")
    with pytest.raises(OSError):
        drop.drop_item(*store, "safe")
    assert not (tmp_path / "foreign").exists()


def test_capture_masks_nested_and_quoted_fields():
    for value in ('{"api_key":"hidden value"}', "<private>outer <private>x</private>hidden",
                  "Authorization: Bearer hidden", "token='hidden field'"):
        assert "hidden" not in importers.clean_text(value)


def test_document_parser_and_fallback(store, tmp_path):
    import zipfile

    pytest.importorskip("shilu_parsers")
    path = tmp_path / "sample.pptx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("ppt/slides/slide1.xml", "<s><p><t>Visible slide api_key=hidden</t></p></s>")
    drop.drop_item(*store, file=path)
    wb = ui.Workbench(*store, ("inbox",))
    item, = wb.inbox()["items"]
    assert "Visible slide" in item["text"] and "hidden" not in item["text"]
    path.write_bytes(b"bad archive")
    drop.drop_item(*store, file=path)
    assert "sample.pptx" in wb.inbox()["items"][0]["text"]


@pytest.mark.parametrize("namespace", ["chatgpt", "claude"])
def test_renamed_export_and_single_file_boundaries(store, tmp_path, namespace, capsys):
    export(tmp_path, namespace)
    importer = getattr(importers, "import_" + namespace)
    renamed = tmp_path / f"{namespace}-export-2026.json"
    (tmp_path / "conversations.json").rename(renamed)
    binary, db, trust = map(str, store)
    args = ["import", "--binary", binary, "--db", db, "--trust", trust, "--" + namespace, str(renamed)]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)[namespace]["inserted"] == 2
    memories = tmp_path / "notes.json"
    (tmp_path / "memories.json").rename(memories)
    assert importer(*store, memories)["inserted"] == 2
    link = tmp_path / "conversations.json"
    link.symlink_to(renamed)
    with pytest.raises(PermissionError):
        importer(*store, link)
    assert importer(*store, tmp_path)["inserted"] == 0
    renamed.write_text("[{")
    with pytest.raises(ValueError):
        importer(*store, renamed)
    assert main(args) == 2


def test_import_observes_writer_lock(store, tmp_path):
    (tmp_path / ".writer.lock").symlink_to(tmp_path / "foreign")
    export(tmp_path, "claude")
    with pytest.raises(OSError):
        importers.import_claude(*store, tmp_path)
    assert not (tmp_path / "foreign").exists()


def test_inbox_reassembles_whole_note_before_limiting(store):
    wb = ui.Workbench(*store, ("inbox",))
    text = "开头 abc " * 1050 + "UniqueMiddleMatch " + "结尾 def " * 1100
    receipt = drop.drop_item(*store, text, tags=[" review ", "  ", "work"])
    assert len(receipt["proofs"]) > 3
    for query in ("", "UniqueMiddleMatch"):
        item, = wb.inbox(query)["items"]
        assert item["text"] == text and item["tags"] == ["review", "work"]
        assert all(item[k] == v for k, v in receipt.items())
        assert item["tag_proof"]["w"] > item["proofs"][-1]["w"]
    newer = drop.drop_item(*store, text + "another chunk")
    assert [row["w"] for row in wb.inbox(limit=2)["items"]] == [newer["w"], receipt["w"]]
    plan = wb.erase_preview(receipt["logical"])
    wb.erase_confirm(receipt["logical"], plan["plan"])
    remaining, = wb.inbox()["items"]
    assert remaining["logical"] == newer["logical"]


def test_whitespace_tags_do_not_create_a_witness(store):
    first = drop.drop_item(*store, "first", tags=["", " \t "])
    second = drop.drop_item(*store, "second")
    assert second["w"] == first["w"] + 1
    _, original = ui.Workbench(*store, ("inbox",)).inbox()["items"]
    assert original["tags"] == [] and "tag_proof" not in original


def test_inbox_never_returns_partial_notes(store, monkeypatch):
    from shilu_cli import inbox

    receipt = drop.drop_item(*store, "multiple chunks " * 1000, tags=["example"])
    original = inbox.open_item
    seen = []

    def missing(binary, db, trust, w, cursor=None, **kwargs):
        seen.append(cursor)
        if w == receipt["proofs"][2]["w"]:
            return None, cursor
        return original(binary, db, trust, w, cursor, **kwargs)

    monkeypatch.setattr(inbox, "open_item", missing)
    assert inbox.inbox(*store) == []
    assert seen[0] is None and seen[1] and seen[1] == seen[2]


def test_renamed_wrapped_conversations(store, tmp_path):
    conv = export(tmp_path, "claude")
    path = tmp_path / "renamed.json"
    path.write_text(json.dumps({"conversations": [conv]}))
    assert importers.import_claude(*store, path)["inserted"] == 2
    path.write_text(json.dumps([{"conversations": [conv]}]))
    assert importers.import_claude(*store, path)["skipped_idempotent"] == 2
