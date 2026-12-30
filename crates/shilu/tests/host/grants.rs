use super::*;
#[test]
fn dual_host_least_privilege_blocks_unauthorized_read_and_discloses_egress() {
    let r = Room::new();
    r.put(".codex/config.toml", "# codex\n");
    r.put(".cursor/mcp.json", "{}");
    r.put(".claude.json", "{}");
    r.put("notes/public.md", "public-harbor-note");
    r.put("vault/roadmap.md", "orchid-vault-memo");
    fs::create_dir_all(r.0.join(".shilu")).unwrap();
    assert!(
        r.command()
            .args([
                "--db",
                ".shilu/canonical.db",
                "--trust",
                ".shilu/trust",
                "init",
            ])
            .status()
            .unwrap()
            .success()
    );
    r.run(&[
        "sync",
        "--dir",
        "notes",
        "--source",
        "obsidian:vault",
        "--json",
    ]);
    // 1. Default connect starts from empty grant (zero readable namespaces) and discloses egress risk.
    let c1 = r.run(&["connect", "--host", "codex", "--json"]);
    let find_host = |doc: &Value, name: &str| {
        doc["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["host"] == name)
            .unwrap()
            .clone()
    };
    let codex = find_host(&c1, "codex");
    assert_eq!(codex["readable_namespaces"], json!([]));
    assert_eq!(codex["egress_disclosure"]["may_leave_device"], true);
    assert_eq!(codex["egress_disclosure"]["model_locality"], "unverified");
    // 2. Second host explicitly granted only `file`; third host explicitly granted `obsidian`.
    let c2 = r.run(&["connect", "--host", "cursor", "--allow", "file", "--json"]);
    assert_eq!(
        find_host(&c2, "cursor")["readable_namespaces"],
        json!(["file"])
    );
    let c3 = r.run(&[
        "connect",
        "--host",
        "claude-code",
        "--allow",
        "obsidian",
        "--json",
    ]);
    assert_eq!(
        find_host(&c3, "claude-code")["readable_namespaces"],
        json!(["obsidian"])
    );
    // 3. Same-machine dual-host MCP verification using the ACTUAL generated host config files & distinct client names.
    let run_configured_mcp = |cmd: &str,
                              args: &[String],
                              client: &str,
                              frames: &[Value]|
     -> Vec<Value> {
        let mut child = Command::new(cmd)
            .args(args)
            .current_dir(&r.0)
            .env("HOME", &r.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":client},"protocolVersion":"2025-03-26"}});
        writeln!(child.stdin.as_mut().unwrap(), "{init}").unwrap();
        for f in frames {
            writeln!(child.stdin.as_mut().unwrap(), "{f}").unwrap();
        }
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success(), "mcp failed for {client}");
        String::from_utf8(o.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    };
    let parse_json_host = |rel: &str| -> (String, Vec<String>) {
        let doc: Value = serde_json::from_str(&fs::read_to_string(r.0.join(rel)).unwrap()).unwrap();
        let entry = &doc["mcpServers"]["shilu"];
        (
            entry["command"].as_str().unwrap().to_string(),
            serde_json::from_value(entry["args"].clone()).unwrap(),
        )
    };
    let parse_codex_toml = || -> (String, Vec<String>) {
        let raw = fs::read_to_string(r.0.join(".codex/config.toml")).unwrap();
        let mut cmd = String::new();
        let mut args = vec![];
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("command = ") {
                cmd = serde_json::from_str(rest).unwrap();
            } else if let Some(rest) = line.strip_prefix("args = ") {
                args = serde_json::from_str(rest).unwrap();
            }
        }
        assert!(!cmd.is_empty() && !args.is_empty());
        (cmd, args)
    };
    let (codex_cmd, codex_args) = parse_codex_toml();
    let (cursor_cmd, cursor_args) = parse_json_host(".cursor/mcp.json");
    let (claude_cmd, claude_args) = parse_json_host(".claude.json");

    // First verify authorized claude-code can locate AND open the protected witness, extracting its exact witness ID.
    let locate_vault = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"locate","arguments":{"query":"orchid-vault-memo"}}});
    let claude_loc = run_configured_mcp(
        &claude_cmd,
        &claude_args,
        "claude-code",
        std::slice::from_ref(&locate_vault),
    );
    let loc_text = claude_loc[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        loc_text.contains("orchid-vault-memo"),
        "authorized locate failed: {loc_text}"
    );
    let loc_doc: Value = serde_json::from_str(loc_text).unwrap();
    let protected_w = loc_doc["evidence"][0]["w"].as_i64().unwrap();
    let open_protected = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"open","arguments":{"witness":protected_w}}});
    let claude_open = run_configured_mcp(
        &claude_cmd,
        &claude_args,
        "claude-code",
        std::slice::from_ref(&open_protected),
    );
    assert!(
        claude_open[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("orchid-vault-memo"),
        "authorized open failed: {:?}",
        claude_open[1]
    );

    // Neither default-empty codex nor file-only cursor can locate OR open the protected obsidian witness.
    for (client, cmd, args) in [
        ("codex", &codex_cmd, &codex_args),
        ("cursor", &cursor_cmd, &cursor_args),
    ] {
        let out = run_configured_mcp(
            cmd,
            args,
            client,
            &[locate_vault.clone(), open_protected.clone()],
        );
        assert_eq!(out.len(), 3);
        for resp in &out[1..] {
            assert!(
                resp.get("error").is_none(),
                "unexpected rpc error for {client}: {resp}"
            );
            assert_ne!(
                resp["result"]["isError"], true,
                "tool error for {client}: {resp}"
            );
            let body: Value =
                serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(
                body["evidence"].as_array().unwrap().len(),
                0,
                "unexpected evidence for {client}: {body}"
            );
            let txt = json!(resp["result"]).to_string();
            assert!(
                !txt.contains("orchid-vault-memo"),
                "leaked to {client}: {txt}"
            );
        }
    }
}

#[test]
fn legacy_host_and_onboard_grant_invariants_and_chatgpt_sync_disclosure() {
    let r = Room::new();
    r.put("notes/a.md", "plain markdown note");
    r.put(
        "gpt/conversations.json",
        json!([{
            "id": "c-mix",
            "current_node": "n2",
            "mapping": {
                "n1": {"parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["q1"]}}},
                "n2": {"parent": "n1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["selected"]}}},
                "n3": {"parent": "n1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["side-draft"]}}}
            }
        }])
        .to_string(),
    );
    fs::create_dir_all(r.0.join("gpt_empty")).unwrap();
    fs::create_dir_all(r.0.join(".cursor")).unwrap();
    fs::create_dir_all(r.0.join(".codex/sessions")).unwrap();
    // 1. Legacy stanza with NO --allow must report ["clip","file"] in status (matching server startup).
    let legacy = json!({
        "mcpServers": {
            "shilu": {
                "type": "stdio",
                "command": env!("CARGO_BIN_EXE_shilu"),
                "args": [
                    "--db", r.0.join(".shilu/canonical.db"),
                    "--trust", r.0.join(".shilu/trust"),
                    "serve", "--stdio"
                ]
            }
        }
    });
    r.put(".cursor/mcp.json", legacy.to_string());
    let st = r.run(&["status", "--json"]);
    let cursor = st["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "cursor")
        .unwrap();
    assert_eq!(cursor["readable_namespaces"], json!(["clip", "file"]));

    // 2. Restrict cursor to empty grant, then onboard with invalid/skipped/missing sources:
    //    every one must fail BEFORE modifying host config or granting namespace access.
    r.run(&["connect", "--host", "cursor", "--allow", "", "--json"]);
    r.put(".ssh/conversations.json", "[]");
    r.put("credentials.json", "[]");
    let before = fs::read_to_string(r.0.join(".cursor/mcp.json")).unwrap();
    for bad in [
        "chatgpt:",
        "chatgpt:   ",
        "chatgpt:missing.json",
        "chatgpt:.ssh/conversations.json",
        "chatgpt:credentials.json",
    ] {
        assert!(
            !r.command()
                .args([
                    "onboard",
                    "--host",
                    "codex",
                    "--source",
                    bad,
                    "--no-schedule",
                    "--dry-run"
                ])
                .status()
                .unwrap()
                .success(),
            "should reject ineligible onboard source: {bad}"
        );
        assert!(
            !r.command()
                .args([
                    "onboard",
                    "--host",
                    "cursor",
                    "--source",
                    bad,
                    "--no-schedule"
                ])
                .status()
                .unwrap()
                .success(),
            "should reject ineligible live onboard source: {bad}"
        );
    }
    assert_eq!(
        fs::read_to_string(r.0.join(".cursor/mcp.json")).unwrap(),
        before
    );
    assert!(!r.0.join(".codex/config.toml").exists());

    // 3. Onboard with valid chatgpt source MUST preserve cursor's existing --allow "" restriction,
    //    while a fresh host with --source markdown:notes/a.md gets ["file"], and --source codex:... does NOT auto-grant session.
    let ob = r.run(&[
        "onboard",
        "--host",
        "cursor",
        "--source",
        "chatgpt:gpt/conversations.json",
        "--no-schedule",
        "--json",
    ]);
    let cursor_after = ob["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "cursor")
        .unwrap();
    assert_eq!(cursor_after["readable_namespaces"], json!([]));
    assert_eq!(
        ob["sync"]["chatgpt_branch_scope"]["status"],
        "side_branches_omitted_in_export"
    );
    assert_eq!(
        ob["sync"]["chatgpt_branch_scope"]["omitted_branch_nodes"],
        1
    );

    let fresh_md = r.run(&[
        "onboard",
        "--host",
        "codex",
        "--source",
        "markdown:notes/a.md",
        "--source",
        "codex:.codex/sessions",
        "--no-schedule",
        "--dry-run",
        "--json",
    ]);
    let codex_fresh = fresh_md["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "codex")
        .unwrap();
    assert_eq!(codex_fresh["readable_namespaces"], json!(["file"]));

    // 4. Legacy pre-patch cursor (missing branch_meta_v) re-decodes and preserves side_branches_omitted_in_export;
    //    human-readable sync output also prints chatgpt branch_scope.
    let state_path = r.0.join(".shilu/canonical.db.watch.state.json");
    let mut state: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    for v in state.as_object_mut().unwrap().values_mut() {
        if let Some(obj) = v.as_object_mut() {
            obj.remove("branch_meta_v");
            obj.remove("chatgpt_omitted_branch_nodes");
            obj.remove("chatgpt_conversations_with_omitted_branches");
            obj.remove("chatgpt_single_branch_conversations");
        }
    }
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let human = r.command().args(["sync"]).output().unwrap();
    assert!(human.status.success());
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(
        stdout.contains("chatgpt branch_scope=side_branches_omitted_in_export"),
        "missing human branch scope: {stdout}"
    );

    // 5. Empty ChatGPT directory reports uninspected_or_no_conversations (not single_branch).
    drop(r);
    let r2 = Room::new();
    fs::create_dir_all(r2.0.join("gpt_empty")).unwrap();
    let empty_ob = r2.run(&[
        "onboard",
        "--host",
        "codex",
        "--source",
        "chatgpt:gpt_empty",
        "--no-schedule",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(
        empty_ob["sync"]["chatgpt_branch_scope"]["status"],
        "uninspected_or_no_conversations"
    );
}
