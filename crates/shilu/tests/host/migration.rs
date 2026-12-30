use super::*;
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
        let root = r.0.join(dir).canonicalize().unwrap();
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

#[test]
fn targeted_antigravity_does_not_revive_deleted_turns() {
    let r = Room::new();
    let file = ".gemini/antigravity/sessions/chat.jsonl";
    let first = r#"{"role":"user","id":"a","text":"orchid"}
{"role":"assistant","id":"b","text":"harbor"}"#;
    r.put(file, first);
    r.put(".gemini/antigravity/other/private.jsonl", first);
    r.put(".gemini/antigravity/sessions/.hidden/chat.jsonl", first);
    r.put(".gemini/antigravity/sessions/nested/chat.jsonl", first);
    r.run(&["onboard", "--no-schedule", "--non-interactive", "--json"]);
    assert_eq!(r.sql("SELECT count(*) FROM unit"), 2);
    let args = [
        "--db",
        ".shilu/canonical.db",
        "--trust",
        ".shilu/trust",
        "--allow",
        "session",
        "forget",
        "--witness",
        "1",
        "--format",
        "json",
    ];
    let plan = r.run(&args);
    r.run(&[&args[..], &["--expected", plan["plan"].as_str().unwrap()]].concat());
    r.put(
        file,
        format!(
            "{first}\n{}\n",
            r#"{"role":"user","id":"c","text":"new turn"}"#
        ),
    );
    r.run(&["sync", "--json"]);
    assert_eq!(r.sql("SELECT count(*) FROM unit_key WHERE status=0"), 2);
    assert_eq!(r.sql("SELECT count(*) FROM unit_key WHERE status=1"), 1);
}
