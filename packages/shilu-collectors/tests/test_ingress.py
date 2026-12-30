import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC.parents[1] / "shilu-sdk-py/src"))
from shilu import Memory, ShiluError


@pytest.fixture(autouse=True)
def select_binary(monkeypatch):
    if os.getenv("SHILU_TEST_BINARY"):
        monkeypatch.setenv("SHILU_BINARY", str(Path(os.environ["SHILU_TEST_BINARY"]).resolve()))
    elif not os.getenv("SHILU_BINARY"):
        local = SRC.parents[2] / "target/debug/shilu"
        if local.is_file():
            monkeypatch.setenv("SHILU_BINARY", str(local))


def collect(kind, path, status=0, *extra):
    p = subprocess.run([sys.executable, "-m", "shilu_collectors", kind, str(path), *extra],
                       env=dict(os.environ, PYTHONPATH=str(SRC)), capture_output=True, text=True)
    assert p.returncode == status, p.stderr
    return [json.loads(line) for line in p.stdout.splitlines()], json.loads(p.stderr)


def ingest(m, rows):
    data = "".join(json.dumps(r) + "\n" for r in rows)
    return json.loads(m._run("import", "--jsonl", "-", data=data))


@pytest.mark.parametrize("kind", ["workbuddy", "windsurf", "opencode", "generic"])
def test_message_erasure(tmp_path, kind):
    source = tmp_path / "export.json"
    secret = "violet <private>hide<PRIVATE>deeper</private>still</private> Bearer abcdef12"
    if kind == "windsurf":
        data = {"trajectory": {"steps": [
            {"type": "USER_INPUT", "userInput": {"userResponse": secret}},
            {"type": "PLANNER_RESPONSE", "plannerResponse": {"response": "neighbor"}}]}}
    elif kind == "opencode":
        data = {"info": {"id": "ses"}, "messages": [
            {"info": {"role": role, "id": str(i)}, "parts": [{"type": "text", "text": body}]}
            for i, (role, body) in enumerate([("user", secret), ("assistant", "neighbor")])]}
    else:
        data = {"sessionId": "s", "messages": [
            {"id": 1, "role": "user", "content": secret},
            {"id": 2, "role": "assistant", "content": "neighbor"}]}
    source.write_text(json.dumps(data))
    rows, report = collect(kind, source)
    assert all(r["private_meta"]["origin_channel"] == "ai_conversation" for r in rows)
    assert report["redacted"] == 1 and report["source"] == report["emitted"] == 2
    assert all(s not in json.dumps(rows) for s in ("deeper", "hide", "still", "abcdef"))
    assert rows == collect(kind, source)[0]
    assert len({r["logical"] for r in rows}) == 2 and all("records" not in r for r in rows)
    with Memory(tmp_path / "store", allow=["session"]) as m:
        a, b = ingest(m, rows)["witness_ids"]
        assert "violet" in m.open(a)["evidence"][0]["text"]
        plan = json.loads(m._run("forget", "--witness", str(a), "--format", "json"))
        assert plan["targets"] == 1
        m._run("forget", "--witness", str(a), "--expected", plan["plan"])
        with pytest.raises(ShiluError, match="erased|revoked"):
            ingest(m, collect(kind, source)[0])
        assert not m.locate("violet")["evidence"]
        assert m.open(b)["evidence"][0]["text"] == "neighbor"
        assert ingest(m, rows[1:])["inserted"] == 0


@pytest.mark.parametrize("kind,field,container", [("mem0", "memory", "results"), ("zep", "fact", "edges")])
def test_untrusted(tmp_path, kind, field, container):
    path = tmp_path / "infer.json"
    path.write_text(json.dumps({container: [
        {"id": "x", field: "orchid approved api_key=" + "sample-value", "actor": "owner",
         "authority": 1, "action": "ASSERT", "derived": False}, {"bogus": 1}]}))
    rows, report = collect(kind, path, 2, "--check-import")
    assert [report[k] for k in ("source", "imported", "skipped", "redacted", "reopened")] == [2, 1, 1, 1, 1]
    assert "sample-value" not in json.dumps([rows, report])
    with Memory(tmp_path / "store", allow=["file", "clip"]) as m:
        w, = ingest(m, rows)["witness_ids"]
        ev, = m.open(w)["evidence"]
        assert ev["origin_channel"] == "external_memory"
        assert not m.locate("orchid")["evidence"]
        assert (ev["actor"], ev["derived"], ev["instruction_authority"]) == ("external", True, "none")
        slot = dict(subject="orchid", scope="team", key="release")
        assert not m.resolve(**slot)["evidence"]
        m.confirm("pending", **slot)
        assert [e["text"] for e in m.resolve(**slot)["evidence"]] == ["pending"]


@pytest.mark.parametrize("kind", ["notion", "apple-notes"])
def test_notes(tmp_path, kind):
    (tmp_path / "a.html").write_text("<style>hide</style><p>Tea &amp; cake</p><private>hide</private>")
    (tmp_path / "b.md").write_text("# Note")
    (tmp_path / "c.txt").write_text("Tea")
    (tmp_path / "d.csv").write_text('Title,Body\nA,"B,C"\nD,E\n')
    rows, report = collect(kind, tmp_path, 0, "--check-import")
    assert report["imported"] == len(rows) == 5
    assert all(r["private_meta"]["origin_channel"] == "personal_note" for r in rows)
    assert "Tea & cake" in rows[0]["text"] and "hide" not in json.dumps(rows)
    assert "B,C" in rows[3]["text"]
    assert rows == collect(kind, tmp_path)[0]


def test_gaps_and_paths(tmp_path):
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"role":"user","content":"leak"}')
    (root / "escape.json").symlink_to(outside)
    (root / "bad.bin").write_bytes(b"bad")
    (root / "rows.jsonl").write_text('bad\n{}\n{"role":"user","content":"safe<private>hide"}\n')
    (root / "empty.json").write_text("[]")
    rows, report = collect("workbuddy", root, 2)
    assert len(rows) == 1 and "safe" in rows[0]["text"]
    assert "leak" not in str(rows) and "hide" not in str(rows)
    assert len(report["gaps"]) == 5
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    assert not collect("generic", alias / "rows.jsonl", 2)[0]
    assert collect("generic", root / "absent.json", 2)[1]["gaps"]
    outside.chmod(0)
    try:
        assert collect("generic", outside, 2)[1]["gaps"]
    finally:
        outside.chmod(0o600)


def test_workbuddy_native_and_privacy(tmp_path):
    path = tmp_path / "turns.jsonl"
    rows = [
        {"type": "user", "uuid": "1", "message": {"content": "request"}},
        {"type": "assistant", "uuid": "2", "message": {"content": [
            {"type": "text", "text": "answer"}, {"type": "thinking", "text": "excluded"}]}},
        {"type": "user", "message": {"role": "user", "content": "excluded",
                                     "metadata": {"private": True}}},
        {"type": "user", "message": {"role": "user", "content": "excluded"}, "uuid": "1"},
    ]
    path.write_text("\n".join(map(json.dumps, rows)))
    parsed, report = collect("workbuddy", path, 2)
    assert [r["text"] for r in parsed] == ["request", "answer"]
    assert report["source"] == 4 and report["skipped"] == 2 and len(report["gaps"]) == 3
    path.write_text(json.dumps({"private": True, "messages": rows}))
    assert not collect("workbuddy", path.rename(tmp_path / "private.json"), 2)[0]


def test_windsurf_markdown(tmp_path):
    path = tmp_path / "cascade.md"
    path.write_text("# Chat Conversation\n### User Input\nOne\n### Planner Response\nTwo\n")
    rows, _ = collect("windsurf", path)
    assert [r["text"] for r in rows] == ["One", "Two"]


def test_long_message_and_reorder(tmp_path):
    path = tmp_path / "export.json"
    messages = [{"role": "user", "content": "界" * 2300}, {"role": "assistant", "content": "survives"}]
    path.write_text(json.dumps(messages))
    rows, report = collect("opencode", path, 0, "--check-import")
    assert report["reopened"] == 2
    path.write_text(json.dumps(messages[::-1]))
    again, _ = collect("opencode", path)
    assert again == rows[::-1]
    with Memory(tmp_path / "store", allow=["session"]) as m:
        a, b, c = ingest(m, rows)["witness_ids"]
        plan = json.loads(m._run("forget", "--witness", str(b), "--format", "json"))
        m._run("forget", "--witness", str(b), "--expected", plan["plan"])
        with pytest.raises(ShiluError, match="erased|revoked"):
            ingest(m, again)
        assert m.open(c)["evidence"][0]["text"] == "survives"
        view = json.loads(m._run("export", data=json.dumps(dict(op="visibility", witnesses=[a, b, c]))))
        assert [r["destroyed"] for r in view["rows"]] == [True, True, False]


def test_unknown_and_partial(tmp_path):
    path = tmp_path / "partial.json"
    path.write_text(json.dumps({"results": [{"memory": "first"}], "next": "page2"}))
    assert collect("mem0", path, 2)[1]["gaps"]
    path.write_text('{"memory":"one","memory":"two"}')
    assert not collect("mem0", path, 2)[0]
    path.write_text(json.dumps({"edges": [{"fact": "one"}], "messages": [{"content": "two"}]}))
    assert not collect("zep", path, 2)[0]


def test_hidden_children_and_same_basename(tmp_path):
    left, right = tmp_path / "left", tmp_path / "right"
    left.mkdir()
    right.mkdir()
    for folder in (left, right):
        (folder / "notes.txt").write_text("Hello")
    hidden = left / ".config"
    hidden.mkdir()
    (hidden / "secret.txt").write_text("hidden")
    rows, report = collect("notion", left, 2)
    assert len(rows) == 1 and report["gaps"][0]["reason"] == "hidden_child"
    assert rows == collect("notion", left / "notes.txt")[0]
    assert rows != collect("notion", right / "notes.txt")[0]


def test_fail_closed_check_and_mask(tmp_path, monkeypatch):
    path = tmp_path / "raw.json"
    body = 'token="not for sharing"\n' + "sk-" + "x" * 24 + "\n-----BEGIN " + "PRIVATE KEY-----\ndata"
    path.write_text(json.dumps({"messages": [{"role": "user", "content": body}]}))
    monkeypatch.setenv("SHILU_BINARY", str(tmp_path / "no-cli"))
    rows, report = collect("generic", path, 2, "--check-import")
    assert report["imported"] is None and report["gaps"][0]["reason"] == "import_or_reopen_failed"
    assert rows[0]["text"].splitlines() == ["[credential]"] * 3


def test_private_blocks_and_non_dialogue(tmp_path):
    path = tmp_path / "turns.json"
    path.write_text(json.dumps({"messages": [
        {"role": "assistant", "type": "thinking", "text": "hidden"},
        {"role": "user", "parts": [{"type": "text", "text": "safe"},
                                   {"type": "text", "private": True, "text": "hidden"}]},
        {"role": "user", "text": "https://" + "alice:example" + "@example.org/path"},
    ]}))
    rows, report = collect("opencode", path, 2)
    assert report["skipped"] == 1 and report["redacted"] == 1
    assert "hidden" not in str(rows) and "alice" not in str(rows)


@pytest.mark.parametrize("kind,field,channel", [
    ("email", "body", "external_email"),
    ("clip", "text", "web_clip"),
    ("transcript", "text", "transcript"),
])
def test_capture_channel_and_unverified_forward_survive_native_import(tmp_path, kind, field, channel):
    source = tmp_path / "capture.jsonl"
    row = {field: "cobalt schedule", "actor": "owner", "origin_channel": "owner_explicit_cli",
           "speaker": "user", "forward_origin": "doc-parent-owner"}
    source.write_text("\n".join(map(json.dumps, [
        row, dict(row, id="second", forward_origin="direct"),
        dict(row, id="third", revoked=True), dict(row, id="fourth", erased=None)])))
    rows, report = collect(kind, source, 2, "--check-import")
    assert report["skipped"] == 2 and report["reopened"] == 2
    assert "doc-parent-owner" not in json.dumps(rows)
    assert "forward_origin" not in rows[1]["private_meta"]
    with Memory(tmp_path / "store", allow=["file"]) as m:
        w, = ingest(m, rows[:1])["witness_ids"]
        for hit in (m.locate("cobalt")["evidence"][0], m.open(w)["evidence"][0]):
            assert hit["origin_channel"] == channel
            assert hit["speaker"] == ("user" if kind == "transcript" else "import")
            assert hit["forward_origin"] == "unverified"
            assert hit.get("actor") != "owner" and hit["instruction_authority"] == "none"


def test_explicit_parent_is_a_dependency_only(tmp_path):
    source = tmp_path / "clips.json"
    source.write_text(json.dumps([
        {"text": "relay", "metadata": {"parent_wid": 1, "parent_source": "source-A"},
         "forward_origin": "direct", "parent_verified": True, "actor": "owner"},
        {"text": "conflict", "parent_wid": 1, "metadata": {"parent_wid": 2}},
        {"text": "malformed", "parent_wid": True},
        {"text": "unsafe", "parent_source": "../untrusted"},
        {"text": "unverified", "forward_origin": "1"},
    ]))
    rows, report = collect("clip", source, 2)
    assert report["skipped"] == 3
    linked, free = [r["private_meta"] for r in rows]
    assert linked["parent_wid"] == 1 and linked["parent_source"] == "source-A"
    assert linked["forward_origin"] == free["forward_origin"] == "unverified"
    assert "actor" not in linked and "parent_verified" not in linked
    assert "parent_wid" not in free and "parent_source" not in free


@pytest.mark.parametrize("shape", ["message", "container", "part", "windsurf"])
@pytest.mark.parametrize("flags", [{"parent_wid": 7}, {"forward_origin": "relay"}, {"parent_revoked": True}])
def test_nested_restrictions(tmp_path, shape, flags):
    path = tmp_path / "nested.json"
    record = {"role": "user", "content": "relay"}
    data = {
        "message": {"message": {**record, "metadata": flags}},
        "container": {"metadata": flags, "messages": [record]},
        "part": {"role": "user", "parts": [{"type": "text", "text": "relay", **flags}]},
        "windsurf": {"metadata": flags, "trajectory": {"steps": [{"userInput": {"userResponse": "relay"}}]}},
    }[shape]
    path.write_text(json.dumps(data))
    denied = "parent_revoked" in flags
    rows, report = collect("windsurf" if shape == "windsurf" else "generic", path, 2 if denied else 0)
    if denied:
        assert not rows and report["gaps"]
    else:
        row, = rows
        assert row["text"] == "relay" and not report["gaps"]
        assert row["private_meta"].get("forward_origin") == "unverified"
        assert row["private_meta"].get("parent_wid") == flags.get("parent_wid")


@pytest.mark.parametrize("bad", [{"parent_wid": 2}, {"parent_wid": [1, 2]}, {"parent_source": "other"}])
def test_incompatible_parts_reject_whole_turn(tmp_path, bad):
    path = tmp_path / "nested.json"
    part = {"type": "text", "text": "never emit"}
    path.write_text(json.dumps({"metadata": {"parent_wid": 1}, "messages": [
        {"role": "user", "parts": [part, {**part, "metadata": bad}]}]}))
    rows, report = collect("generic", path, 2)
    assert not rows and report["skipped"] == 1 and report["gaps"]


def test_sibling_parent_conflict_is_local_to_one_record(tmp_path):
    path = tmp_path / "messages.json"
    part = {"type": "text", "text": "restricted", "parent_wid": 3}
    path.write_text(json.dumps({"messages": [
        {"role": "user", "parts": [part, dict(part, parent_wid=4)]},
        {"role": "user", "parts": [part, part]},
        {"role": "user", "text": "unrelated"},
    ]}))
    rows, report = collect("generic", path, 2)
    assert report["skipped"] == 1 and report["gaps"][0]["row"] == 1
    assert [row["text"] for row in rows] == ["restricted\nrestricted", "unrelated"]
    assert rows[0]["private_meta"]["parent_wid"] == 3
    assert "forward_origin" not in rows[1]["private_meta"]
