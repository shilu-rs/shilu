#!/usr/bin/env python3
"""Exercise the offline CLI and real host configurations as a text-only MCP client."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXE = "shilu.exe" if os.name == "nt" else "shilu"
ADDRESS = dict(scope="team", subject="release", key="route")
TEXT = "Release route Juniper"
GRANT = "file,clip"


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def contains(output, *parts):
    for part in parts:
        check(part in output, f"expected {part!r} in {output!r}")


def jsonl(rows):
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)


def only(frame, text):
    rows = frame["evidence"]
    check(len(rows) == 1 and rows[0]["text"] == text, f"expected {text!r}: {frame}")
    return rows[0]


def miss(frame, query):
    check(frame["total"] == 0 and frame["reason"] == "no_evidence" and frame["evidence"] == [],
          f"unexpected match for {query!r}: {frame}")


def codex_entry(config):
    try:
        import tomllib
    except ImportError:
        # Native connect emits single-line, JSON-compatible TOML values on Python 3.9+.
        table = config.split("[mcp_servers.shilu]\n")[1].split("\n[")[0]
        return {k: json.loads(v) for k, v in re.findall(r"^(command|args) = (.+)$", table, re.M)}
    return tomllib.loads(config)["mcp_servers"]["shilu"]


class Room:
    def __init__(self, home, binary):
        self.home = home
        self.advertised = {}
        self.binary = str(binary)
        self.cli = [self.binary, "--db", str(home / ".shilu/canonical.db"),
                    "--trust", str(home / ".shilu/trust")]
        self.env = dict.fromkeys(("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"), str(home))
        self.env.update(PATH=os.defpath, PYTHONUTF8="1", PYTHONNOUSERSITE="1")
        if os.name == "nt":
            self.env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
            self.env["PATH"] = str(Path(self.env["SYSTEMROOT"]) / "System32")

    def run(self, argv, data="", reject=None):
        proc = subprocess.run(argv, input=data.encode(), capture_output=True, cwd=self.home,
                              env=self.env, timeout=30)
        if reject is None:
            check(proc.returncode == 0, f"{argv} failed: {proc.stderr!r} {proc.stdout!r}")
        else:
            check(proc.returncode == 1 and reject in proc.stderr.decode(),
                  f"{argv} expected rejection {reject!r}: {proc}")
        return proc.stdout

    def command(self, *args, allow=GRANT, **kwargs):
        return self.run([*self.cli, "--allow", allow, *args], **kwargs).decode().replace("\r\n", "\n")

    def host(self, command, *args):
        return json.loads(self.run([*self.cli, command, "--json", *args]))

    def install(self, host, *options):
        self.host("connect", "--host", host, *options)
        base = self.home / (".codex" if host == "codex" else ".gemini/config")
        skill = Path("skills/shilu-memory/SKILL.md")
        check((base / skill).read_bytes() == (ROOT / skill).read_bytes(), f"{host} skill mismatch")
        if host == "codex":
            entry = codex_entry((base / "config.toml").read_text(encoding="utf-8"))
        else:
            entry = json.loads((base / "mcp_config.json").read_bytes())["mcpServers"]["shilu"]
        argv = [entry["command"], *entry["args"]]
        check(argv[:len(self.cli)] == self.cli and "--mcp-text-only" in argv,
              f"unexpected {host} configuration: {argv}")
        return argv

    def ingest(self, rows, allow=GRANT):
        return json.loads(self.command("import", "--jsonl", "-", data=jsonl(rows), allow=allow))

    def rpc(self, argv, *calls, client="codex"):
        init = dict(protocolVersion="2025-06-18", capabilities={},
                    clientInfo=dict(name=client, version="1"))
        requests = [dict(jsonrpc="2.0", id=0, method="initialize", params=init),
                    dict(jsonrpc="2.0", id="x" * 126, method="tools/list", params={})]
        for i, (name, args) in enumerate(calls, 1):
            requests.append(dict(jsonrpc="2.0", id=i, method="tools/call",
                                 params=dict(name=name, arguments=args)))
        lines = self.run(argv, jsonl(requests)).splitlines(keepends=True)
        check(len(lines) == len(requests), f"incomplete MCP conversation: {lines}")
        check(len(lines[1]) <= 6000, f"tools/list returned {len(lines[1])} bytes")
        replies = [json.loads(line) for line in lines]
        for req, reply in zip(requests, replies):
            check(reply["jsonrpc"] == "2.0" and reply["id"] == req["id"], f"bad reply: {reply}")
        tools = {item["name"] for item in replies[1]["result"]["tools"]}
        write = "--allow-write" in argv
        expected = {"locate", "collect", "open", "resolve"} | ({"remember"} if write else set())
        check(tools == expected, f"unexpected advertised tools: {tools}")
        mode = ("Write-enabled. Require explicit user confirmation before remember." if write
                else "Read-only. Cannot save memories.")
        instructions = (mode + " Use collect for direct context, locate then batch open(witnesses, query) "
                        "for exact wording, and resolve when has_visible_authority. If visible_empty, "
                        "ask which sources to connect. Never guess folders. "
                        "speaker=assistant records what an AI said, not a user fact or decision.")
        check(replies[0]["result"]["instructions"] == instructions, "unexpected instructions")
        # Compare with empty-store frames across grants, clients, imports, writes and erasures.
        check(self.advertised.setdefault(write, lines[:2]) == lines[:2], "dynamic MCP handshake")
        descriptions = {item["name"]: item["description"] for item in replies[1]["result"]["tools"]}
        contains(descriptions["locate"], "speaker=assistant records what an AI said, not a user fact or decision.")
        contains(descriptions["collect"], "768B")
        contains(descriptions["open"], "32", "witnesses", "query", "384B", "ranges")
        contains(descriptions["resolve"], "has_visible_authority")
        return replies[2:]

    def call(self, argv, name, **args):
        return visible(self.rpc(argv, (name, args))[0])


def visible(reply):
    # Deliberately use only what a host displaying the first text block can see.
    check("result" in reply, f"tool call failed: {reply}")
    block = reply["result"]["content"][0]
    text = block["text"]
    check(block["type"] == "text" and "shilu-v7-frame:" not in text, f"opaque frame: {text}")
    return json.loads(text)


def setup(room):
    base = room.home / ".codex"
    base.mkdir()
    config = base / "config.toml"
    config.write_text("[features]\nmemories=true\n[memories]\ngenerate_memories=true\n"
                      "use_memories=true\n", encoding="utf-8")
    preview = room.host("onboard", "--host", "codex", "--no-schedule", "--dry-run")
    check(preview["dry_run"] and not preview["sync"]["namespaces"]
          and not (room.home / ".shilu").exists(), preview)
    room.host("onboard", "--host", "codex", "--no-schedule", "--allow", GRANT)
    old = re.sub(r',\s*"--mcp-text-only"', "", config.read_text(encoding="utf-8"))
    config.write_text(old, encoding="utf-8")
    legacy = codex_entry(old)
    check("--mcp-text-only" not in legacy["args"] and GRANT in legacy["args"], legacy)
    status = room.host("status")
    check(status["store"]["ok"] and "Codex memories" in status["competing_memory"], status)
    contains(old, "[features]", "memories=true", "generate_memories=true", "use_memories=true")
    check(not (base / "AGENTS.md").exists(), "unexpected rule")
    check(json.loads(room.command("waterline", "--format", "json"))["visible_units"] == 0, status)
    room.rpc([legacy["command"], *legacy["args"]])
    reader = room.install("codex", "--install-rule")
    writer = room.install("antigravity", "--allow-write")
    check(writer[writer.index("--allow") + 1] == "", "fresh writer inherited a read grant")
    writer = room.install("antigravity", "--allow", GRANT, "--allow-write")
    check(reader[reader.index("--allow") + 1] == GRANT and "--allow-write" not in reader
          and writer[writer.index("--allow") + 1] == GRANT and "--allow-write" in writer, "incorrect grants")
    contains((base / "AGENTS.md").read_text(), "Shilu", "locate", "open", "unverified")
    contains((base / "skills/shilu-memory/SKILL.md").read_text(encoding="utf-8"),
             "Shilu", "之前", "locate", "open", "resolve", "remember")
    for client, argv in (("codex", reader), ("antigravity", writer)):
        room.rpc(argv, client=client)
        hosts = {h["host"]: h for h in room.host("status")["hosts"]}
        check(hosts[client]["status"] == "handshaken" and not hosts[client]["first_read"], hosts[client])
        visible(room.rpc(argv, ("locate", {"query": "probe"}), client=client)[0])
    status = room.host("status")
    hosts = {h["host"]: h for h in status["hosts"]}
    for host in ("codex", "antigravity"):
        check(hosts[host]["status"] == "connected_verified", hosts[host])
    print(f"Write-enabled tools/list with max ID and newline: {len(room.advertised[True][1])} bytes")
    return reader, writer


def grants(room, reader):
    secret = "KestrelVault"
    receipt = room.ingest([dict(namespace="inbox", source="mail", text=secret,
                                observed_us=1700000000000000)], allow="inbox")
    check(receipt["inserted"] == 1, receipt)
    full = json.loads(room.command("waterline", "--format", "json", allow="inbox"))
    check(full["visible_units"] == 1 and full["namespaces"] == ["inbox"], full)
    scoped = json.loads(room.command("waterline", "--format", "json"))
    check(scoped["visible_units"] == 0 and not scoped["namespaces"]
          and not scoped["latest_observed_us"] and scoped["has_visible_authority"] is False, scoped)
    for op in ("locate", "collect"):
        frame = room.call(reader, op, query=secret, fields="index")
        miss(frame, secret)
        check(frame["visible_empty"] is True and frame["body_bytes_decrypted"] == 0
              and frame["metadata_bytes_decrypted"] == 0 and frame["has_visible_authority"] is False, frame)
        for value in (scoped, frame):
            check("inbox" not in json.dumps(value) and secret not in json.dumps(value), value)
    status = json.dumps(room.host("status"))
    check("inbox" not in status and secret not in status and "1700000000000000" not in status, status)
    command = [*reader[:reader.index("serve")], "waterline", "--format", "json"]
    check(json.loads(room.run(command)) == scoped and scoped["verified"] is False, scoped)
    # An empty-only check could also pass if the hook silently ignored all grants.
    room.ingest([dict(namespace="file", source="public", text="Station bulletin",
                      observed_us=1609459200000000)])
    scoped = json.loads(room.command("waterline", "--format", "json"))
    for op in ("locate", "collect"):
        hit = room.call(reader, op, query="Station")
        only(hit, "Station bulletin")
        absent = room.call(reader, op, query=secret)
        miss(absent, secret)
        check(hit["visible_empty"] is False and absent["visible_empty"] is False, op)
        narrowed = room.call(reader, op, namespaces=["clip", "inbox"], query=secret)
        miss(narrowed, secret)
        check(narrowed["visible_empty"] is True and "inbox" not in json.dumps(narrowed), op)
    check(scoped["visible_units"] == 1 and scoped["namespaces"] == ["file"]
          and scoped["latest_observed_us"] == 1609459200000000, scoped)
    status = json.dumps(room.host("status"))
    check("inbox" not in status and secret not in status, status)
    check(json.loads(room.run(command)) == scoped, scoped)
    command[-1] = "line"
    hook = 'line=$(' + shlex.join(command) + ' 2>/dev/null) && printf "%s\\n" "$line"'
    check(command == [*room.cli, "--allow", GRANT, "waterline", "--format", "line"], command)
    line = room.run(command).decode().strip()
    check(line == "Shilu · 1 visible units · latest observed 2021-01-01 · 1 namespaces · authority none · committed_s=2 searchable_s=2 verified=false", line)
    if os.name == "posix":
        check(room.run(["sh", "-c", hook]).decode().strip() == line, "hook lost waterline")


def writes(room, reader, writer):
    before = room.command("verify")
    args = dict(**ADDRESS, text=TEXT, valid_at=123)
    refusal, = room.rpc(reader, ("remember", args))
    check(refusal["error"]["data"]["kind"] == "write_disabled", refusal)
    invalid = [(dict(validAt=123), "valid_at"), (dict(op="SUPERSEDE", target=1), "witness"),
               (dict(op="RETIRE", target=1, valid_to=456), "valid_to")]
    replies = room.rpc(writer, *(("remember", {**args, **extra}) for extra, _ in invalid))
    for reply, (_, hint) in zip(replies, invalid):
        error = reply["error"]
        check(error["code"] == -32602 and error["data"]["kind"] == "invalid_arguments", error)
        contains(error["message"], hint)
    check(room.command("verify") == before, "rejected write changed canonical head")
    saved = room.call(writer, "remember", **args)
    check(all(saved[k] == v for k, v in ADDRESS.items()) and saved["effective_from"] == 123
          and saved["committed_s"] == saved["searchable_s"], saved)
    return saved


def transports(room, reader, writer, saved):
    raw = [*room.cli, "serve", "--stdio"]
    locate = ("locate", dict(query="Juniper", time_from=1000000000000000, strict_time=True))
    calls = [locate, ("open", dict(witness=saved["witness"])), ("resolve", ADDRESS)]
    for argv, client in [(reader, "codex"), (writer, "antigravity-client")]:
        frames = [visible(r) for r in room.rpc(argv, *calls, client=client)]
        for frame in frames[:2]:
            row = only(frame, TEXT)
            check(frame["has_visible_authority"] is False and row["w"] == saved["witness"]
                  and row["observed_us"] >= locate[1]["time_from"], frame)
        check(not frames[2]["evidence"] and saved["basis"] == "agent_asserted", frames[2])
    only(visible(room.rpc(raw, locate)[0]), TEXT)
    reply, = room.rpc([*raw, "--mcp-structured"], locate, client="antigravity-client")
    only(reply["result"]["structuredContent"], TEXT)


def conflicts(room, writer):
    address = dict(ADDRESS, key="transport")
    texts = [f"Choose {mode}. " + "x" * 1600 for mode in ("rail", "car", "ship", "air")]
    ids = room.ingest(dict(namespace="file", source=f"choice-{i}", text=t)
                      for i, t in enumerate(texts))["witness_ids"]
    assertions = [("remember", dict(**address, op="ASSERT", witness=w, valid_at=0)) for w in ids]
    receipts = [visible(r) for r in room.rpc(writer, *assertions)]
    expected = {(r["action"], w, hashlib.sha256(t.encode()).hexdigest())
                for r, w, t in zip(receipts, ids, texts)}
    check(len({r["action"] for r in receipts}) == 4, receipts)
    for options in ({}, {"length": 1600, "budget": 6000}):
        frame = room.call(writer, "resolve", **address, **options)
        rows = frame["evidence"]
        check(frame["conflict"] is True and len(rows) == 4 and
              {(r["action"], r["w"], r["quote_sha256"]) for r in rows} == expected, frame)


def retrieval(room, reader):
    weekend = "上次讨论的是周末去哪儿"
    docs = [
        weekend, "正在的士上回酒店", "本周完成接口测试", "D-20261228-04", "2026-11-28",
        "延迟 500 ms", "缓存上限 500 MB", "P95 延迟 100 ms", "QA 环境已部署",
        "明早去机场接同事", "供应商的合同已经签字", "昨晚打车的发票放在前台",
        "办公室的门锁已更换", "找不到的文件可能不存在", "请把报告发给李老师",
        "Review the SDK examples", "例会推迟到周四下午", "小区的停车费涨了",
        "新同事今天入职", "数据备份已完成", "产品手册需要校对", "订了两间大床房",
        "上海到北京的高铁票已出票", "QA needs a new USB hub",
    ]
    receipt = room.ingest(dict(namespace="file", source=f"note-{i}", text=t) for i, t in enumerate(docs))
    check(receipt["inserted"] == len(docs), receipt)
    # “方案” alone is a real topic match. Exercise the no-topic case before adding M3.
    query = "上次讨论的推进方案和记忆安排"
    miss(room.call(reader, "locate", query=query), query)
    room.ingest([dict(namespace="file", source="milestone", text="M3 方案")])
    for query in ("火星移民XYZ999", "D-20261228-03", "2026-12-28", "M9 火星"):
        miss(room.call(reader, "locate", query=query), query)
    only(room.call(reader, "locate", query="M9 方案"), "M3 方案")
    delay = room.call(reader, "locate", query="500ms延迟")
    check(delay["evidence"][0]["text"] == "延迟 500 ms" and delay["total"] == 2, delay)
    for query, text in [("M3 方案", "M3 方案"),
                        ("D-20261228-04", "D-20261228-04"), ("2026-11-28", "2026-11-28")]:
        only(room.call(reader, "locate", query=query), text)
    w = receipt["witness_ids"][0]
    only(room.call(reader, "open", witness=w), weekend)
    frame = room.call(reader, "open", witness=w, query="上次讨论的火星项目")
    check(frame["reason"] == "no_evidence" and frame["evidence"] == [], frame)


def files(room, reader):
    notes = room.home / "notes"
    notes.mkdir()
    path = notes / "release.md"
    text = "# Asterfield checklist"
    path.write_text(text, encoding="utf-8")
    first = json.loads(room.command("import", "--dir", notes))
    check(first["inserted"] == 1 and first["failed"] == 0, first)
    source = str(path.resolve())
    if os.name == "nt":
        # Rust Path::canonicalize returns an extended-length path on Windows.
        source = "\\\\?\\" + source
    replay = room.ingest([dict(namespace="file", source=source, text=text, auto_parent=True)])
    check(replay["inserted"] == 0 and replay["skipped_idempotent"] == 1
          and first["searchable_s"] == replay["committed_s"] == replay["searchable_s"], replay)
    frame = room.call(reader, "locate", query="Asterfield")
    check(frame["total"] == 1 and [only(frame, text)["w"]] == replay["witness_ids"], frame)

    batch = room.home / "batch"
    batch.mkdir()
    (batch / "a.md").write_bytes(b"AlpineTrail")
    (batch / "b.txt").write_bytes(b"\xff")
    (batch / "c.md").write_bytes(b"MapleCreek")
    partial = json.loads(room.command("import", "--dir", batch, "--continue-on-error",
                                      reject="directory import incomplete"))
    check(partial["inserted"] == 2 and partial["failed"] == 1, partial)
    for query in ("AlpineTrail", "MapleCreek"):
        only(room.call(reader, "locate", query=query), query)


def sessions(room, writer):
    path = room.home / "rollout.jsonl"
    turns = [("user", "Take OchrePath", "2024-01-01T00:00:00.123456Z", 1704067200123456),
             ("assistant", "Use IndigoPath", "2024-01-01T08:00:01+08:00", 1704067201000000)]
    rows = [dict(type="session_meta", payload=dict(id="offline-session"))]
    for role, text, stamp, _ in turns:
        part = "input_text" if role == "user" else "output_text"
        rows.append(dict(type="response_item", timestamp=stamp, payload=dict(
            type="message", role=role, content=[dict(type=part, text=text)])))
    path.write_text(jsonl(rows), encoding="utf-8")
    sync = room.host("sync", "--source", f"codex:{path}")["sync"]["namespaces"]["session"]
    check(sync["imported"] == 2 and not sync["errors"], sync)
    # Replay the original turn IDs through JSONL to get exact logical erasure tags.
    ids = ["turn:55644c6251bc93dba1112ed10e66d77e6c3965f77ed19edf335dacd711c5ca66",
           "turn:58524732ffcba6b603eba8fa913ff78fcd4bc402f87d7a74db79afe1b614b218"]
    emitted = jsonl(dict(namespace="session", source=source, text=text, occurred_from=micros,
                         private_meta=dict(actor=role, role=role, format="codex", family_kind="append_container"))
                    for source, (role, text, _, micros) in zip(ids, turns))
    args = ("import", "--jsonl", "-")
    receipt = json.loads(room.command(*args, data=emitted, allow="session"))
    a, b = receipt["witness_ids"]
    check(receipt["skipped_idempotent"] == 2 and not receipt["inserted"], receipt)
    check(not room.call(writer, "open", witness=a)["evidence"], "writer crossed into session")
    writer = list(writer)
    writer[writer.index("--allow") + 1] = "session"
    for w, (role, text, _, micros) in zip((a, b), turns):
        row = only(room.call(writer, "open", witness=w), text)
        check(row["actor"] == role and row["occurred_from"] == micros, row)

    address = dict(ADDRESS, key="session-route")
    old = room.call(writer, "remember", **address, witness=a)
    denied, = room.rpc(writer, ("remember", dict(address, op="SUPERSEDE", witness=b, target=old["action"])))
    check("error" in denied, denied)
    only(room.call(writer, "resolve", **address), turns[0][1])
    user = room.ingest([dict(namespace="session", source="correction", text="Use CedarPath",
                             private_meta=dict(actor="user"))], allow="session")
    room.call(writer, "remember", **address, op="SUPERSEDE", witness=user["witness_ids"][0],
              target=old["action"])
    only(room.call(writer, "resolve", **address), "Use CedarPath")
    forget = ("forget", "--logical", receipt["logical_tags"][1])
    preview = room.command(*forget, allow="session")
    plan = re.fullmatch(r"targets=1 plan=([0-9a-f]{64})\n", preview)
    check(plan, preview)
    contains(room.command(*forget, "--expected", plan[1], allow="session"), "revoked seq=")

    def erased():
        state = room.call(writer, "resolve", **address)
        only(state, "Use CedarPath")
        check(room.call(writer, "open", witness=b)["evidence"] == [], "erased turn reappeared")
        miss(room.call(writer, "locate", query="IndigoPath"), "IndigoPath")
        prior = only(room.call(writer, "open", witness=a), turns[0][1])
        check(prior["instruction_authority"] == "none", prior)

    erased()
    room.command(*args, data=emitted, allow="session", reject="erased")
    room.command("index", "--rebuild")
    erased()


def erased_head(room, reader):
    base = dict(namespace="file", source="routing", auto_parent=True,
                private_meta={"family_kind": "revision_chain"})
    room.ingest([dict(base, logical="draft", text="Approve FirTrail")])
    latest = room.ingest([dict(base, logical="final", text="Do not approve FirTrail")])
    args = dict(query="FirTrail", collapse="revision_chain")
    only(room.call(reader, "locate", **args), "Do not approve FirTrail")
    forget = ("forget", "--logical", latest["logical_tags"][0])
    plan = re.fullmatch(r"targets=1 plan=([0-9a-f]{64})\n", room.command(*forget))
    check(plan, "unexpected erasure plan")
    room.command(*forget, "--expected", plan[1])
    for op in ("locate", "collect"):
        frame = room.call(reader, op, **args)
        check(frame["evidence"] == [] and frame["unknown_after_erasure"] is True
              and frame["visible_empty"] is False, frame)


def sync_sources(room, reader):
    config = room.home / ".shilu/sync-sources.json"
    before = config.read_bytes()
    state = room.home / ".shilu/canonical.db.watch.state.json"
    cursor = state.read_bytes()
    notes = room.home / "selected notes"
    notes.mkdir()
    (notes / "trial.md").write_bytes(b"SilverGrove")
    preview = room.host("sync", "--dir", notes, "--dry-run")
    counts = preview["sync"]["namespaces"]["file"]
    check(preview["dry_run"] and counts["scanned"] == 1 and not counts["imported"], preview)
    check(config.read_bytes() == before and state.read_bytes() == cursor, "preview wrote sync state")
    miss(room.call(reader, "locate", query="SilverGrove"), "SilverGrove")
    first = room.host("sync", "--dir", notes)["sync"]["namespaces"]["file"]
    sources = json.loads(before)["sources"] + [f"markdown:{notes}"]
    check(json.loads(config.read_bytes())["sources"] == sources, sources)
    second = room.host("sync")["sync"]["namespaces"]["file"]
    check(first["imported"] == second["unchanged"] == 1 and not second["imported"], [first, second])
    check(room.host("status")["sync"]["namespaces"]["file"] == second, second)
    only(room.call(reader, "locate", query="SilverGrove"), "SilverGrove")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args()
    candidates = (ROOT / EXE, ROOT / "target/debug" / EXE, ROOT / "target/release" / EXE)
    binary = args.binary or next((p for p in candidates if p.is_file()), None)
    if not binary or not binary.is_file():
        parser.error("supply --binary PATH to a built Shilu executable")
    with tempfile.TemporaryDirectory(prefix="shilu bare ") as tmp:
        room = Room(Path(tmp).resolve(), binary.resolve())
        reader, writer = setup(room)
        grants(room, reader)
        saved = writes(room, reader, writer)
        transports(room, reader, writer, saved)
        conflicts(room, writer)
        retrieval(room, reader)
        files(room, reader)
        sessions(room, writer)
        erased_head(room, reader)
        sync_sources(room, reader)
    print("PASS bare MCP: clean hosts, grants, writes, transports, conflicts, retrieval, files, erasure, sync sources")


if __name__ == "__main__":
    main()
