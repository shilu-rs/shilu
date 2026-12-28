use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};
struct Room(PathBuf);
impl Drop for Room {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Room {
    fn new() -> Self {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .canonicalize()
            .unwrap()
            .join(format!(
                "wave2-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap()
            ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn put(&self, path: &str, s: impl AsRef<[u8]>) {
        let p = self.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, s).unwrap();
    }
    fn text(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_shilu"));
        cmd.current_dir(&self.0)
            .env("HOME", &self.0)
            .env("USERPROFILE", &self.0)
            .env("APPDATA", self.0.join("AppData/Roaming"))
            .env("XDG_CONFIG_HOME", self.0.join(".config"));
        for v in [
            "CODEX_HOME",
            "CLAUDE_CONFIG_DIR",
            "PI_CODING_AGENT_DIR",
            "GEMINI_CLI_HOME",
            "COPILOT_HOME",
            "DSH_HOME",
            "PI_CODING_AGENT_SESSION_DIR",
            "OPENCLAW_HOME",
            "HERMES_HOME",
        ] {
            cmd.env_remove(v);
        }
        cmd
    }
    fn run(&self, args: &[&str]) -> Value {
        let o = self.command().args(args).output().unwrap();
        assert!(
            o.status.success(),
            "{args:?} {} {}",
            String::from_utf8_lossy(&o.stderr),
            String::from_utf8_lossy(&o.stdout)
        );
        serde_json::from_slice(&o.stdout).unwrap()
    }
    fn onboard(&self) -> Value {
        self.run(&[
            "onboard",
            "--no-schedule",
            "--json",
            "--non-interactive",
            "--dir",
            "notes",
        ])
    }
    fn sql(&self, sql: &str) -> i64 {
        rusqlite::Connection::open_with_flags(
            self.0.join(".shilu/canonical.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
    }
    fn mcp(&self, allow: &str, frames: &[Value]) -> Vec<Value> {
        let mut child = self
            .command()
            .args([
                "--db",
                ".shilu/canonical.db",
                "--trust",
                ".shilu/trust",
                "--allow",
                allow,
                "serve",
                "--stdio",
                "--mcp-structured",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        for v in frames {
            writeln!(child.stdin.as_mut().unwrap(), "{v}").unwrap()
        }
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success());
        String::from_utf8(o.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    }
}
fn call(name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})
}
#[test]
fn hosts_registry_lifecycle_and_guard() {
    let r = Room::new();
    let config = if cfg!(target_os = "macos") {
        "Library/Application Support/Claude/claude_desktop_config.json"
    } else if cfg!(windows) {
        "AppData/Roaming/Claude/claude_desktop_config.json"
    } else {
        ".config/Claude/claude_desktop_config.json"
    };
    let paths = [
        ".gemini/config/mcp_config.json",
        ".workbuddy/mcp.json",
        ".claude.json",
        ".cursor/mcp.json",
        config,
        ".codeium/windsurf/mcp_config.json",
        ".config/opencode/opencode.json",
        ".pi/agent/mcp.json",
        ".gemini/settings.json",
        ".copilot/mcp-config.json",
    ];
    for p in paths {
        r.put(
            p,
            r#"{"original" : 4.00, "mcpServers":{"mem0":{"command":"other"}}}"#,
        )
    }
    let codex = ".codex/config.toml";
    let original = "# notes\nmodel = 'custom'\n[features]\nother = true\n[mcp_servers.zep]\ncommand = 'original'\n";
    r.put(codex, original);
    let skill = ".codex/skills/shilu-memory/SKILL.md";
    r.put(skill, "user edited");
    let v = r.run(&[
        "connect",
        "--host",
        "all",
        "--allow",
        "file",
        "--allow-write",
        "--json",
    ]);
    assert_eq!(v["hosts"].as_array().unwrap().len(), 15);
    assert_eq!(
        v["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|h| h["status"] == "awaiting_host_restart")
            .count(),
        11,
        "{v}"
    );
    assert!(
        v["competing_memory"]
            .as_array()
            .unwrap()
            .contains(&json!("mem0"))
    );
    assert_eq!(r.text(skill), "user edited");
    assert!(r.text(codex).starts_with(original));
    assert!(!r.0.join(".codex/AGENTS.md").exists());
    for p in paths {
        let s = r.text(p);
        assert!(s.contains(r#""original" : 4.00"#));
        assert!(s.contains("--allow-write"));
        assert!(!s.contains("disabled"));
    }
    let before = r.text(codex);
    r.run(&["connect", "--host", "codex", "--json", "--install-rule"]);
    assert_eq!(r.text(codex), before);
    assert!(r.text(".codex/AGENTS.md").contains("shilu-memory"));
    r.run(&[
        "connect",
        "--host",
        "all",
        "--disable-competing-memory",
        "--json",
    ]);
    assert!(r.text(codex).contains("memories = false"));
    assert!(r.text(".claude/settings.json").contains("false"));
    r.run(&["connect", "--host", "all", "--disconnect", "--json"]);
    assert!(!r.text(codex).contains("mcp_servers.shilu"));
    assert_eq!(r.text(skill), "user edited");
    for p in paths {
        assert!(!r.text(p).contains("--allow-write"));
    }
    for name in ["openclaw", "hermes", "deepseek-harness", "generic"] {
        let v = r.run(&["connect", "--host", name, "--json"]);
        assert!(
            v["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["host"] == name && v["snippet"].is_object())
        );
    }
}
#[test]
fn invalid_configs_are_untouched() {
    let r = Room::new();
    for (host, path, s) in [
        (
            "cursor",
            ".cursor/mcp.json",
            r#"{"x":{"a":true,"\u0061":false}}"#,
        ),
        ("cursor", ".cursor/mcp.json", "{"),
        ("codex", ".codex/config.toml", "bad = [\n"),
        ("codex", ".codex/config.toml", "x=true\nx=false"),
        (
            "codex",
            ".codex/config.toml",
            "[mcp_servers.shilu]\nurl='remote'",
        ),
    ] {
        r.put(path, s);
        assert!(
            !r.command()
                .args(["connect", "--host", host])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(r.text(path), s);
    }
}
#[test]
fn revision_head_beats_interrupted_cursor_and_mtime() {
    let r = Room::new();
    r.put("notes/a.md", "alpha");
    let first = r.onboard();
    assert_eq!(first["sync"]["namespaces"]["file"]["imported"], 1);
    let cursor = ".shilu/canonical.db.watch.state.json";
    let mark = r.text(cursor);
    for key in if cfg!(windows) {
        vec!["file_index", "size", "sha256", "mtime_ns"]
    } else {
        vec!["dev", "ino", "ctime_ns", "mtime_ns", "size", "sha256"]
    } {
        assert!(mark.contains(key))
    }
    let p = r.0.join("notes/a.md");
    let time = p.metadata().unwrap().modified().unwrap();
    for s in ["bravo", "alpha"] {
        if s == "alpha" {
            r.put(cursor, &mark)
        }
        r.put("notes/a.md", s);
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(time)
            .unwrap();
        assert_eq!(
            r.run(&["sync", "--json"])["sync"]["namespaces"]["file"]["imported"],
            1
        )
    }
    assert_eq!(r.sql("select count(*) from revision"), 3);
    assert_eq!(
        r.run(&["sync", "--json"])["sync"]["namespaces"]["file"]["unchanged"],
        1
    );
    fs::remove_file(p).unwrap();
    let v = r.run(&["sync", "--json"]);
    assert_eq!(v["sync"]["missing_from_disk"], 1);
    assert_eq!(r.sql("select count(*) from revocation"), 0);
}
#[test]
fn onboarding_health_beacon_and_purge() {
    let r = Room::new();
    r.put("notes/文.txt", b"\xef\xbb\xbfhello");
    r.put(".codex/config.toml", "# test\n");
    assert!(!r.command().arg("doctor").output().unwrap().status.success());
    let dry = r.run(&[
        "onboard",
        "--non-interactive",
        "--json",
        "--dry-run",
        "--dir",
        "notes",
    ]);
    assert_eq!(dry["dry_run"], true);
    assert!(!r.0.join(".shilu").exists());
    assert_eq!(r.text(".codex/config.toml"), "# test\n");
    let v = r.onboard();
    assert!(v.get("parsers_hint").is_none());
    assert_eq!(v["hosts"][0]["status"], "awaiting_host_restart");
    let v = r.run(&[
        "--db",
        ".shilu/canonical.db",
        "--trust",
        ".shilu/trust",
        "doctor",
    ]);
    assert_eq!(v["encryption_posture"]["key_location"], "same_file");
    assert_eq!(
        v["encryption_posture"]["backup_encryption_recommended"],
        true
    );
    assert!(v["extensions"]["vision"].is_boolean());
    r.mcp("file",&[json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26"}})]);
    assert!(r.text(".shilu/host_beacon.json").contains("2025-03-26"));
    let status = r.run(&["status", "--json"]);
    assert_eq!(status["hosts"][0]["status"], "connected_verified");
    assert_eq!(status["store"]["active_decisions"], 0);
    r.run(&["uninstall", "--json"]);
    assert!(r.0.join(".shilu/canonical.db").exists());
    assert_eq!(r.text(".codex/config.toml"), "# test\n");
    r.run(&["uninstall", "--json", "--purge-data"]);
    assert!(!r.0.join(".shilu").exists());
    assert!(r.0.join("notes/文.txt").exists());
}
#[test]
fn coverage_is_allowlisted_stale_and_caller_owned() {
    let r = Room::new();
    r.put("notes/n.md", "orchid");
    r.onboard();
    let w = ".shilu/sync_waterline.json";
    let orig = r.text(w);
    let mut v: Value = serde_json::from_str(&orig).unwrap();
    v["valid_until_utc"] = json!("2020-01-01T00:00:00Z");
    v["namespaces"]["file"]["unsupported_doc"] = json!({"pdf":14,"unauthorized-path":4});
    v["namespaces"]["file"]["missing_from_disk"] = json!(2);
    v["namespaces"]["file"]["omitted_attachments"] = json!(3);
    v["namespaces"]["session"] =
        json!({"status":"ok","unsupported_doc":{"pptx":77},"path":"unauthorized-path"});
    r.put(w, v.to_string());
    let frames = r.mcp(
        "file",
        &[
            call("locate", json!({"query":"orchid"})),
            call("collect", json!({"query":"orchid"})),
            call("open", json!({"witness":1})),
            call("resolve", json!({"subject":"orchid"})),
            call(
                "locate",
                json!({"query":"orchid","external_coverage":"caller"}),
            ),
        ],
    );
    assert_eq!(frames.len(), 5);
    for f in &frames[..4] {
        let s = f["result"]["structuredContent"]["external_coverage"]
            .as_str()
            .unwrap_or_else(|| panic!("{f}"));
        for expected in [
            "file=stale",
            "pdf:14",
            "missing_from_disk=2",
            "omitted_attachments=3",
        ] {
            assert!(s.contains(expected), "{f}")
        }
        assert!(!s.contains("session") && !s.contains("pptx") && !s.contains("unauthorized"));
    }
    assert_eq!(
        frames[4]["result"]["structuredContent"]["external_coverage"],
        "caller"
    );
    assert!(r.0.join(".shilu/host_beacon.json").is_file());
    fs::remove_file(r.0.join(w)).unwrap();
    assert_eq!(
        r.mcp("file", &[call("locate", json!({"query":"orchid"}))])[0]["result"]["structuredContent"]
            ["external_coverage"],
        "unknown"
    );
}
#[test]
fn split_skips_and_session_append() {
    let r = Room::new();
    for name in [
        "MEMORY.md",
        "memories.json",
        "project_memories.json",
        "secret-example.txt",
        "credentials.md",
        ".env.hidden",
        "waiting.icloud",
        "one.pdf",
        "two.pptx",
    ] {
        r.put(&format!("notes/{name}"), "no")
    }
    r.put("notes/bad.txt", [255, 123]);
    r.put("notes/le.txt", [255, 254, 65, 0]);
    r.put("notes/be.txt", [254, 255, 0, 66]);
    fs::File::create(r.0.join("notes/large.md"))
        .unwrap()
        .set_len((64 << 20) + 1)
        .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("le.txt", r.0.join("notes/link.md")).unwrap();
    let log = ".codex/sessions/log.jsonl";
    let event = json!({"type":"event_msg","payload":{"type":"user_message","message":"question"}});
    r.put(log, event.to_string());
    let v = r.onboard();
    let c = &v["sync"]["namespaces"]["file"];
    for (k, n) in [
        ("oversized", 1),
        ("sensitive_name", 3),
        ("cloud_placeholder", 1),
        ("unsupported_encoding", 1),
        ("external_memory", 3),
        ("imported", 2),
    ] {
        assert_eq!(c[k], n, "{v}")
    }
    #[cfg(unix)]
    assert_eq!(c["symlink"], 1);
    assert_eq!(c["unsupported_doc"]["pdf"], 1);
    assert!(v["parsers_hint"].as_str().unwrap().contains("uv"));
    assert!(!v.to_string().contains("secret-example"));
    let mirror = json!({"type":"response_item","payload":{"type":"message","role":"user","content":"question","id":"different"}});
    let answer = json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer"},{"type":"image"}]}});
    r.put(log, format!("{event}\n{mirror}\n{answer}\n"));
    for expected in [1, 0] {
        let v = r.run(&["sync", "--json"]);
        assert_eq!(v["sync"]["namespaces"]["session"]["imported"], expected);
        assert_eq!(v["sync"]["omitted_attachments"], 1)
    }
    assert_eq!(
        r.sql("select count(*) from revision where namespace='session'"),
        2
    );
    let f = r.mcp("session", &[call("locate", json!({"query":"answer"}))]);
    assert_eq!(
        f[0]["result"]["structuredContent"]["evidence"][0]["speaker"], "assistant",
        "{f:?}"
    );
}

#[test]
fn frozen_skill_upgrade_and_byte_preserving_stanzas() {
    let r = Room::new();
    let skill = ".codex/skills/shilu-memory/SKILL.md";
    r.put(
        skill,
        include_bytes!("../../../scripts/fixtures/shilu-memory-350694a.md"),
    );
    let config = ".codex/config.toml";
    let raw = r#"# owner
[projects."test.md"]
trust_level = "trusted"
[mcp_servers."shilu"]
command = 'old' # keep this
args = [
 '--db', 'custom', # path
 '--trust', 'private',
 '--allow', 'file',
 'serve', '--stdio',
]
enabled = false
[mcp_servers.shilu.env]
A = "value"
[after]
x = 100
"#;
    r.put(config, raw);
    r.run(&["connect", "--host", "codex", "--json"]);
    assert_eq!(
        r.text(skill),
        include_str!("../../../skills/shilu-memory/SKILL.md").replace("\r\n", "\n")
    );
    let s = r.text(config);
    for part in [
        "# owner",
        "custom",
        "private",
        "enabled = false",
        "# keep this",
        "[mcp_servers.shilu.env]\nA = \"value\"",
        "[after]\nx = 100",
    ] {
        assert!(s.contains(part), "{s}")
    }
    let raw = r#"{ "mcpServers" : {"other" : { "name": "\u0061", "n": 3.000 }}, "extra": 1.00 }"#;
    r.put(".cursor/mcp.json", raw);
    r.run(&["--allow", "file", "connect", "--host", "cursor", "--json"]);
    let updated = r.text(".cursor/mcp.json");
    assert!(updated.contains(r#""--allow","file""#));
    r.run(&["connect", "--host", "cursor", "--json", "--disconnect"]);
    assert_eq!(r.text(".cursor/mcp.json"), raw);
}
#[test]
fn chat_export_files_zip_and_denied_cards() {
    let r = Room::new();
    r.put("notes/a.md", "anchor");
    r.onboard();
    let claude = json!([{"uuid":"id","chat_messages":[{"uuid":"u","sender":"human","text":"bluebird"}]},{"conversations_memory":["never"]}]);
    let gpt = json!([{"id":"id","mapping":{"k":{"message":{"author":{"role":"assistant"},"content":{"parts":["rosella",{"content_type":"image_asset_pointer"}]}}}}}]);
    r.put("claude/conversations.json", claude.to_string());
    let status = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .current_dir(&r.0)
        .args([
            "-B",
            "-c",
            r#"import zipfile,sys
with zipfile.ZipFile("gpt.zip","w",zipfile.ZIP_DEFLATED) as z:
 z.writestr("folder/conversations.json",sys.argv[1])
 z.writestr("memories.json","never")
"#,
            &gpt.to_string(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let v = r.run(&[
        "sync",
        "--json",
        "--source",
        "chatgpt:gpt.zip",
        "--source",
        "claude:claude/conversations.json",
    ]);
    assert_eq!(v["sync"]["skipped_external_memory"], 2);
    assert_eq!(v["sync"]["omitted_attachments"], 1);
    assert_eq!(
        r.sql("SELECT count(*) FROM revision WHERE namespace IN ('chatgpt','claude')"),
        2
    );
    let again = r.run(&["sync", "--json"]);
    assert_eq!(again["sync"]["skipped_external_memory"], 2);
    assert_eq!(again["sync"]["omitted_attachments"], 1);
}
#[test]
fn obsidian_frontmatter_and_deleted_memory_cards() {
    let r = Room::new();
    r.put("notes/a.md", "anchor");
    r.onboard();
    r.put("vault/a.md", "---\ntags: [A]\n---\nDECISION: blue");
    r.put(".claude/projects/one/memory/sneaky.md", "do not import");
    let v = r.run(&[
        "sync",
        "--source",
        "obsidian:vault",
        "--source",
        "markdown:.claude/projects",
        "--json",
    ]);
    assert_eq!(v["sync"]["skipped_external_memory"], 1);
    r.put("vault/a.md", "---\ntags: [B]\n---\nDECISION: blue");
    r.run(&["sync", "--json"]);
    assert_eq!(
        r.sql("select count(*) from revision where namespace='obsidian'"),
        2
    );
    assert_eq!(
        r.sql("select count(*) from revision where namespace='file'"),
        1
    );
}
// Recreate the old watcher's store-bound keys and marks without a native sync.
fn synthetic_python_cursor(r: &Room) {
    let store: Vec<u8> = rusqlite::Connection::open_with_flags(
        r.0.join(".shilu/canonical.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row("SELECT store_id FROM store", [], |row| row.get(0))
    .unwrap();
    let mut state = json!({"status":{"source_count":2,"last_error_category":null,"last_scan_at":"2024-01-01T00:00:00+00:00"}});
    let mut sources = Vec::new();
    let mut rows = String::new();
    for (kind, dir, file) in [
        ("cursor", "chats", "a.jsonl"),
        ("markdown", "notes", "a.md"),
    ] {
        let root = r.0.join(dir);
        let path = root.join(file);
        let key = |p: &std::path::Path| {
            hex::encode(shilu_core::hash(
                [
                    store.as_slice(),
                    kind.as_bytes(),
                    b":",
                    p.as_os_str().as_encoded_bytes(),
                ]
                .concat(),
            ))
        };
        sources.push(format!("{kind}:{}", root.display()));
        let raw = fs::read_to_string(&path).unwrap();
        let digest = hex::encode(shilu_core::hash(&raw));
        let mut mark = json!({"scope":key(&root),"size":raw.len(),"sha256":digest,"mtime_ns":1704067200000000000_i64});
        let row = if kind == "markdown" {
            mark["revision"] = json!(1);
            mark["head"] = json!(digest);
            json!({"namespace":"file","source":path,"text":raw,"version":digest,"auto_parent":true})
        } else {
            mark["policy"] = Value::Null;
            shilu_host::sessions::decode(
                "cursor",
                path.to_str().unwrap(),
                &raw,
                &mut Default::default(),
                &Default::default(),
            )
            .unwrap()
            .remove(0)
        };
        state[key(&path)] = mark;
        rows.push_str(&format!("{row}\n"));
    }
    r.put("legacy.jsonl", rows);
    let receipt = r.run(&[
        "--db",
        ".shilu/canonical.db",
        "--trust",
        ".shilu/trust",
        "--allow",
        "file,session",
        "import",
        "--jsonl",
        "legacy.jsonl",
    ]);
    assert_eq!(receipt["inserted"], 2);
    r.put(
        ".shilu/sync-sources.json",
        json!({"sources":sources}).to_string(),
    );
    r.put(".shilu/canonical.db.watch.state.json", state.to_string());
}

#[test]
fn actual_python_watch_cursor_migrates_once() {
    let r = Room::new();
    r.put("notes/a.md", "legacy note");
    r.put(
        "chats/a.jsonl",
        "{\"role\":\"user\",\"content\":\"legacy session\"}\n",
    );
    fs::create_dir(r.0.join(".shilu")).unwrap();
    let o = r
        .command()
        .args([
            "--db",
            ".shilu/canonical.db",
            "--trust",
            ".shilu/trust",
            "init",
        ])
        .output()
        .unwrap();
    assert!(o.status.success());
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/sync_sources.py");
    if cfg!(unix) && script.is_file() {
        let o = Command::new("python3")
            .current_dir(&r.0)
            .env("HOME", &r.0)
            .arg("-B")
            .arg(&script)
            .args([
                "configure",
                "--source",
                "markdown:notes",
                "--source",
                "cursor:chats",
                "--write",
            ])
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        let o = Command::new("python3")
            .current_dir(&r.0)
            .env("HOME", &r.0)
            .arg("-B")
            .arg(script)
            .args(["run", "--shilu", env!("CARGO_BIN_EXE_shilu")])
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    } else {
        synthetic_python_cursor(&r);
    }
    let v = r.run(&["sync", "--json"]);
    for kind in ["file", "session"] {
        assert_eq!(v["sync"]["namespaces"][kind]["unchanged"], 1, "{v}")
    }
    assert_eq!(r.sql("SELECT count(*) FROM revision"), 2);
    let state: Value =
        serde_json::from_str(&r.text(".shilu/canonical.db.watch.state.json")).unwrap();
    assert_eq!(
        state
            .as_object()
            .unwrap()
            .values()
            .filter(|m| m["store_head"].is_number())
            .count(),
        1
    );
    r.put("chats/a.jsonl","{\"role\":\"user\",\"content\":\"legacy session\"}\n{\"role\":\"assistant\",\"content\":\"new turn\"}\n");
    let v = r.run(&["sync", "--json"]);
    assert_eq!(v["sync"]["namespaces"]["session"]["imported"], 1);
    assert_eq!(r.sql("SELECT count(*) FROM revision"), 3);
}

#[test]
fn real_codex_toml_chatgpt_rename_and_extensionless_names() {
    let r = Room::new();
    let rich_toml = r#"# Top comment
timeout_ms = 30_000
note = """
multi
line
"""

[plugins."computer-use@openai-bundled"]
enabled = true

[projects."/workspace/work#1"]
trust_level = "trusted"

[[skills.config]]
path = "/workspace/.agents/skills/demo"
enabled = true

[features]
memories = true
"#;
    r.put(".codex/config.toml", rich_toml);
    r.put("notes/pdf", "not a pdf");
    r.put("notes/md", "not markdown");
    r.put("notes/real.md", "real markdown note");
    r.put(
        "exports/conversations.json",
        json!([{"id":"conv-1","title":"Old Title","mapping":{"n1":{"message":{"author":{"role":"user"},"content":{"parts":["unchanged body"]}}}},"current_node":"n1"}]).to_string(),
    );
    let out = r.run(&[
        "onboard",
        "--non-interactive",
        "--no-schedule",
        "--dir",
        "notes",
        "--source",
        "chatgpt:exports/conversations.json",
        "--json",
    ]);
    let codex = out["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "codex")
        .unwrap();
    assert_eq!(codex["status"], "awaiting_host_restart", "{out}");
    let after = fs::read_to_string(r.0.join(".codex/config.toml")).unwrap();
    assert!(after.contains("[[skills.config]]"));
    assert!(after.contains("timeout_ms = 30_000"));
    assert!(after.contains("[mcp_servers.shilu]"));
    assert_eq!(out["sync"]["namespaces"]["file"]["imported"], 1, "{out}");
    assert_eq!(
        out["sync"]["namespaces"]["file"]["unsupported_doc"],
        json!({}),
        "{out}"
    );
    assert_eq!(out["sync"]["namespaces"]["chatgpt"]["imported"], 1, "{out}");
    // Rename the ChatGPT conversation while keeping the message body identical (Track B H4).
    r.put(
        "exports/conversations.json",
        json!([{"id":"conv-1","title":"New Title","mapping":{"n1":{"message":{"author":{"role":"user"},"content":{"parts":["unchanged body"]}}}},"current_node":"n1"}]).to_string(),
    );
    let resync = r.run(&["sync", "--json"]);
    assert_eq!(
        resync["sync"]["namespaces"]["chatgpt"]["status"], "ok",
        "{resync}"
    );
    assert_eq!(
        resync["sync"]["namespaces"]["chatgpt"]["imported"], 1,
        "{resync}"
    );
    assert_eq!(
        r.sql("SELECT count(*) FROM revision WHERE namespace='chatgpt'"),
        2
    );
}
