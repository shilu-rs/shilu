#!/usr/bin/env python3
"""Exercise the public binary using only synthetic data and a disposable store."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from bare_mcp_acceptance import ROOT, Room


def smoke(binary, root):
    def run(*args, data="", success=True):
        p = subprocess.run(
            [binary, "--db", "canonical.db", "--trust", "trust", *args],
            cwd=root, input=data, capture_output=True, encoding="utf-8", timeout=30,
        )
        if (p.returncode == 0) != success:
            raise RuntimeError(f"{args}: exit {p.returncode}: {p.stderr}")
        return p.stdout

    def read(*args):
        return json.loads(run(*args))["evidence"]

    run("init")
    note = "Orchid ships on Friday."
    clip = run("clip", note, "--source", "schedule")
    tag = clip.split("logical=")[1].strip()
    (root / "notes.md").write_text("Harbor picnic in June.", encoding="utf-8")
    assert "committed_s=2" in run("import", "notes.md")
    line = json.dumps({"namespace": "file", "source": "log", "text": "Snow in Oslo.", "private_meta": {"event_thread": "weather"}})
    receipt = json.loads(run("import", "--jsonl", "-", data=line))
    assert receipt["inserted"] == 1
    assert json.loads(run("import", "--jsonl", "-", data=line))["skipped_idempotent"] == 1
    if os.name == "posix":
        for path in [root / "trust", root / "canonical.db.read"]:
            assert path.stat().st_mode & 0o777 == 0o700
        for path in [root / "canonical.db", *(root / "trust").iterdir()]:
            assert path.stat().st_mode & 0o777 == 0o600

    w = read("locate", "Orchid")[0]["w"]
    assert read("collect", "Oslo")[0]["w"] == receipt["witness_ids"][0]
    assert read("locate", "--json", '{"anchor_kind":"event_thread","anchor_value":"weather"}')[0]["w"] == receipt["witness_ids"][0]
    state = {"scope": "team", "subject": "Orchid", "key": "launch", "witness": w}
    action = json.loads(run("remember", "--json", json.dumps(state)))["action"]
    resolved = read("resolve", "Orchid", "--scope", "team", "--key", "launch")
    assert resolved[0]["action"] == action
    quote = read("open", str(w))[0]
    assert quote["text"] == note
    assert quote["range_sha256"] == hashlib.sha256(note.encode()).hexdigest()

    plan = run("forget", "--logical", tag)
    assert "targets=1" in plan
    digest = plan.split("plan=")[1].strip()
    run("forget", "--logical", tag, "--expected", "wrong", success=False)
    assert read("open", str(w))[0]["text"] == note
    assert "revoked seq=" in run("forget", "--logical", tag, "--expected", digest)
    verified = run("verify")
    assert verified.startswith("PASS ") and "erased=1" in verified
    run("index", "--rebuild")
    assert run("verify") == verified
    assert not read("locate", "Orchid")
    print("PASS CLI, JSONL replay, anchors, state, erasure, rebuild and verify")

    calls = [
        ("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "smoke", "version": "1"}}),
        ("tools/list", {}),
        ("tools/call", {"name": "locate", "arguments": {"query": "Harbor"}}),
    ]
    stdin = "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p}) + "\n"
                    for i, (m, p) in enumerate(calls, 1))
    replies = [json.loads(line) for line in run("serve", "--stdio", "--mcp-structured", data=stdin).splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3]
    init, listing, located = [r["result"] for r in replies]
    assert init["protocolVersion"] == "2025-06-18"
    assert {t["name"] for t in listing["tools"]} == {"locate", "resolve", "collect", "open"}
    assert located["structuredContent"]["evidence"][0]["text"] == "Harbor picnic in June."
    text_replies = run("serve", "--stdio", data=stdin).splitlines()
    result = json.loads(text_replies[2])["result"]
    assert "structuredContent" not in result and result["content"][0]["type"] == "text"
    assert json.loads(result["content"][0]["text"])["evidence"][0]["text"] == "Harbor picnic in June."
    print("PASS MCP initialize, tools/list and locate in structured and text-only modes")


def sessions(binary, root):
    room = Room(root, binary)
    codex = [
        {"type": "event_msg", "payload": {"type": "user_message", "message": "Deploy Orchid?"}},
        {"type": "response_item", "payload": {"type": "message", "role": "user",
         "content": [{"type": "input_text", "text": "Deploy Orchid?"}]}},
        {"type": "response_item", "payload": {"type": "function_call_output", "output": "secret"}},
    ]
    claude = [
        {"type": "user", "message": {"role": "user", "content": "Where?"}},
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "secret"}, {"type": "text", "text": "杭州"}]}},
        {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "content": "secret"}]}},
    ]
    for path, rows in [("rollout.jsonl", codex), ("chat.jsonl", claude)]:
        (root / path).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (root / "minutes.md").write_bytes(b"# Decision\r\nWait.")
    sources = ["--source", "codex:rollout.jsonl", "--source", "claude-code:chat.jsonl",
               "--source", "markdown:minutes.md"]
    preview = room.host("onboard", "--no-schedule", "--dry-run", *sources)
    assert preview["dry_run"] and not (root / ".shilu").exists()
    assert "Orchid" not in json.dumps(preview)
    counts = preview["sync"]["namespaces"]
    assert counts["session"]["scanned"] == 2 and counts["file"]["scanned"] == 1
    first = room.host("onboard", "--no-schedule", *sources)["sync"]["namespaces"]
    assert first["session"]["imported"] == 3 and first["file"]["imported"] == 1

    def locate(query, **options):
        data = json.dumps(dict(query=query, **options))
        return json.loads(room.command("locate", "--json", "-", data=data, allow="file,session"))["evidence"]

    def samples():
        found = []
        for query, text, actor in [("Orchid", "Deploy Orchid?", "user"), ("Where", "Where?", "user"),
                                   ("杭州", "杭州", "assistant"), ("Wait", "# Decision\r\nWait.", None)]:
            row, = locate(query)
            assert row["text"] == text and row.get("actor") == actor, row
            found.append((row["source"], row["w"]))
        assert not locate("secret")
        return found

    filtered, = locate("orchid", namespaces=["session"], limit=1)
    assert filtered["actor"] == "user" and filtered["text"] == "Deploy Orchid?"
    full = samples()
    assert (filtered["source"], filtered["w"]) == full[0]
    replay = room.host("sync")["sync"]["namespaces"]
    assert replay["session"]["unchanged"] == 2 and replay["file"]["unchanged"] == 1
    assert not any(v["imported"] or v["errors"] for v in replay.values())
    assert samples() == full
    assert json.loads(room.command("waterline", "--format", "json", allow="file,session"))["visible_units"] == 4
    print("PASS session preview, samples, filters, Codex, Claude Code, Markdown, import and replay")


def connectors(binary, root):
    import tomllib
    if sys.platform == "darwin":
        claude_desktop = "Library/Application Support/Claude/claude_desktop_config.json"
    elif os.name == "nt":
        claude_desktop = "AppData/Roaming/Claude/claude_desktop_config.json"
    else:
        claude_desktop = ".config/Claude/claude_desktop_config.json"
    hosts = {
        "codex": (".codex/config.toml", ".codex"),
        "antigravity": (".gemini/config/mcp_config.json", ".gemini/config"),
        "workbuddy": (".workbuddy/mcp.json", ".workbuddy"),
        "claude-code": (".claude.json", ".claude"),
        "cursor": (".cursor/mcp.json", ".cursor"),
        "claude-desktop": (claude_desktop, None),
        "windsurf": (".codeium/windsurf/mcp_config.json", None),
        "opencode": (".config/opencode/opencode.json", None),
    }
    for host, (config, base) in hosts.items():
        home = root / host
        room = Room(home, binary)
        home.mkdir()

        def report(command, *args):
            data = room.host(command, *args)
            return next(h for h in data["hosts"] if h["host"] == host)

        def connect(*args):
            return report("connect", "--host", host, *args)

        def handshake(args):
            assert room.host("status")["store"]["ok"]
            assert json.loads(room.run([binary, *args[:args.index("serve")], "waterline",
                                        "--format", "json"]))["visible_units"] == 0
            room.rpc([str(binary), *args], client=host)
            assert report("status")["status"] == "handshaken"
            room.rpc([str(binary), *args], ("locate", {"query": "probe"}), client=host)
            assert report("status")["status"] == "connected_verified"

        assert connect("--dry-run")["config_changed"] and not list(home.iterdir())
        assert "status" not in report("status")
        path = home / config
        skill = home / base / "skills/shilu-memory/SKILL.md" if base else None
        path.parent.mkdir(parents=True, exist_ok=True)
        if host == "codex":
            initial = b'# keep\n[mcp_servers.other]\ncommand = "test"\n[settings]\nx = 42\n'
            parse, key = tomllib.loads, "mcp_servers"
        elif host == "opencode":
            initial = b'{"mcp":{"other":{"type":"local","command":["test"]}},"settings":{"x":42}}'
            parse, key = json.loads, "mcp"
        else:
            initial = b'{"mcpServers":{"other":{"command":"test"}},"settings":{"x":42}}'
            parse, key = json.loads, "mcpServers"
        path.write_bytes(initial)
        assert connect("--dry-run")["config_changed"] and path.read_bytes() == initial
        assert not list(path.parent.glob(path.name + ".*.bak"))
        assert (skill is None or not skill.exists()) and not (home / ".shilu").exists()
        report("onboard", "--host", host, "--no-schedule")
        backups = list(path.parent.glob(path.name + ".*.bak"))
        assert len(backups) == 1 and backups[0].read_bytes() == initial
        if skill is not None:
            assert skill.read_bytes() == (ROOT / "skills/shilu-memory/SKILL.md").read_bytes()
        assert (home / ".shilu/canonical.db").is_file()
        assert report("status")["status"] == "awaiting_host_restart"
        doc = parse(path.read_text(encoding="utf-8"))
        entry = doc[key].pop("shilu")
        assert doc == parse(initial.decode())
        def argv(server):
            if host == "opencode":
                assert server["type"] == "local" and server["enabled"] and server["command"][0] == str(binary)
                return server["command"][1:]
            assert server["command"] == str(binary)
            return server["args"]
        assert argv(entry) == ["--db", str(home / ".shilu/canonical.db"),
                                 "--trust", str(home / ".shilu/trust"),
                                 "--allow", "", "serve", "--stdio", "--mcp-text-only"]
        handshake(argv(entry))
        connect("--allow-write", "--allow", "clip")
        args = argv(parse(path.read_text(encoding="utf-8"))[key]["shilu"])
        assert args[-5:] == ["clip", "serve", "--stdio", "--mcp-text-only", "--allow-write"]
        handshake(args)
        connect("--disconnect")
        assert parse(path.read_text(encoding="utf-8")) == parse(initial.decode())
        assert (skill is None or not skill.exists()) and (home / ".shilu/canonical.db").exists()
        assert "status" not in report("status")
        if host == "codex":
            assert path.read_bytes() == initial
        # A fresh host with no prior configuration must also round-trip.
        path.unlink()
        connect()
        assert parse(path.read_text(encoding="utf-8"))[key]["shilu"] == entry
        connect("--disconnect")
        assert not parse(path.read_text(encoding="utf-8")) and (skill is None or not skill.exists())
    host = "openclaw"
    manual = connect("--dry-run")
    assert manual["readable_namespaces"] == [] and manual["egress_disclosure"]["may_leave_device"] is True
    assert manual["snippet"]["mcp"]["servers"]["shilu"]["args"][5] == ""
    explicit = connect("--dry-run", "--allow", "chatgpt,claude")
    assert explicit["readable_namespaces"] == ["chatgpt", "claude"]
    assert "chatgpt,claude" in explicit["snippet"]["mcp"]["servers"]["shilu"]["args"][5]
    assert manual["cli_command"][:4] == ["openclaw", "mcp", "add", "shilu"]
    assert report("status")["connect"] == "cli_command" and "status" not in report("status")
    print("PASS eight automatic connectors and OpenClaw manual snippet")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run Python without optimization to enable smoke checks")
    with tempfile.TemporaryDirectory(prefix="shilu-smoke-") as tmp:
        binary = Path(sys.argv[1]).resolve(strict=True)
        root = Path(tmp).resolve()
        smoke(binary, root)
        sessions(binary, root)
        connectors(binary, root)
