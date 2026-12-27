use std::{fs, process::Command};

#[test]
fn stable_text_import_clip_preview_and_confirm() {
    let root = std::env::temp_dir().join(format!("shilu-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let run = |args: &[&str], ok: bool| {
        let result = Command::new(env!("CARGO_BIN_EXE_shilu"))
            .current_dir(&root)
            .args(["--db", "canonical.db", "--trust", "trust"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            ok,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    };
    run(&["init"], true);
    run(&["init"], false);
    fs::write(root.join("text"), "证据".repeat(1100)).unwrap();
    let a = run(&["import", "text"], true);
    assert_eq!(a, run(&["import", "text"], true));
    let clip = run(&["clip", "sample"], true);
    let tag = clip.split_once("logical=").unwrap().1.trim();
    let ranges = run(
        &[
            "open",
            "--json",
            r#"{"ranges":[{"w":3,"offset":1,"length":3}]}"#,
        ],
        true,
    );
    let v: serde_json::Value = serde_json::from_str(&ranges).unwrap();
    assert_eq!(v["evidence"][0]["text"], "amp");
    let query = run(&["open", "3", "--json", r#"{"query":"sample"}"#], true);
    let v: serde_json::Value = serde_json::from_str(&query).unwrap();
    assert_eq!(v["evidence"][0]["text"], "sample");
    for op in ["spans", "scan", "outline"] {
        run(&[op], false);
    }
    run(&["--allow=file", "clip", "sample"], false);
    run(&["--allow=clip", "import", "text"], false);
    run(&["--allow=file", "forget", "--logical", tag], false);
    let plan = run(&["forget", "--logical", tag], true);
    run(
        &[
            "--allow=file",
            "forget",
            "--logical",
            tag,
            "--expected",
            plan.split_once("plan=").unwrap().1.trim(),
        ],
        false,
    );
    assert!(run(&["verify"], true).contains("live=2 erased=0 quotes=3"));
    run(&["forget", "--logical", tag, "--expected", "wrong"], false);
    run(
        &[
            "forget",
            "--logical",
            tag,
            "--expected",
            plan.split_once("plan=").unwrap().1.trim(),
        ],
        true,
    );
    assert!(run(&["verify"], true).contains("live=1 erased=1 quotes=2"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn stdio_tool_policy_and_frame_recovery() {
    use serde_json::{Value, json};
    use std::{io::Write, process::Stdio};
    let root = std::env::temp_dir().join(format!("shilu-stdio-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let cmd = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_shilu"));
        c.current_dir(&root)
            .args(["--db", "canonical.db", "--trust", "trust"]);
        c
    };
    assert!(cmd().arg("init").status().unwrap().success());
    assert!(
        cmd()
            .args(["clip", "范围M2识别"])
            .output()
            .unwrap()
            .status
            .success()
    );
    for write in [false, true] {
        for text_only in [false, true] {
            let mut c = cmd();
            c.args(["serve", "--stdio"]);
            if write {
                c.arg("--allow-write");
            }
            if text_only {
                c.arg("--mcp-text-only");
            }
            let mut child = c
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut pipe = child.stdin.take().unwrap();
            let rpc = |name: &str, args: Value| json!({"jsonrpc":"2.0","method":"tools/call","id":3,"params":{"name":name,"arguments":args}});
            for msg in [
                rpc("locate", json!({"query":"界".repeat(2100)})),
                json!({"jsonrpc":"2.0","method":"tools/list","id":"x".repeat(126)}),
                rpc(
                    "remember",
                    json!({"witness":1,"scope":"user","subject":"self","key":"sample"}),
                ),
                rpc(
                    "locate",
                    json!({"query":"范围M2","external_coverage":"gap"}),
                ),
                rpc("open", json!({"witnesses":[1],"query":"M2"})),
                rpc("open", json!({"ranges":[{"w":1,"offset":6,"length":2}]})),
                rpc("spans", json!({"witness":1,"query":"M2"})),
                json!({"id":4,"method":"tools/list","jsonrpc":"1.0"}),
                json!({"id":5,"method":"tools/list","jsonrpc":"2.0"}),
            ] {
                writeln!(pipe, "{msg}").unwrap();
            }
            drop(pipe);
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let resp: Vec<Value> = out
                .stdout
                .split_inclusive(|&b| b == b'\n')
                .map(|b| {
                    assert!(b.len() <= 6000);
                    serde_json::from_slice(b).unwrap()
                })
                .collect();
            assert_eq!(resp.len(), 9);
            assert_eq!(resp[7]["id"], 4);
            assert_eq!(resp[7]["error"]["code"], -32602);
            assert_eq!(resp[8]["id"], 5);
            assert_eq!(resp[8]["result"]["tools"], resp[1]["result"]["tools"]);
            let tools = resp[1]["result"]["tools"].as_array().unwrap();
            for (i, name) in ["locate", "resolve", "collect", "open", "remember"]
                .iter()
                .enumerate()
            {
                let tool = tools.iter().find(|tool| tool["name"] == *name);
                let read = i < 4;
                if !read && !write {
                    assert!(tool.is_none());
                    continue;
                }
                let tool = tool.unwrap();
                assert!(!tool["description"].as_str().unwrap().trim().is_empty());
                assert_eq!(
                    tool["annotations"],
                    json!({"readOnlyHint": read, "idempotentHint":read,
                    "destructiveHint":false,"openWorldHint":false})
                );
            }
            let open = tools.iter().find(|tool| tool["name"] == "open").unwrap();
            for key in ["query", "ranges", "page_token"] {
                assert!(open["inputSchema"]["properties"][key].is_object());
            }
            for (slot, text) in [(4, "范围M2识别"), (5, "M2")] {
                let result = &resp[slot]["result"];
                let frame: Value = if text_only {
                    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
                } else {
                    result["structuredContent"].clone()
                };
                let row = &frame["evidence"][0];
                assert_eq!(row["text"], text);
                assert_eq!(row["range_sha256"], hex::encode(shilu_read::hash(text)));
                assert_eq!(
                    row["quote_sha256"],
                    hex::encode(shilu_read::hash("范围M2识别"))
                );
            }
            assert!(resp[6]["error"].is_object());
            assert!(resp[0]["error"].is_object());
            assert_eq!(
                resp[1]["result"]["tools"].as_array().unwrap().len(),
                4 + usize::from(write)
            );
            if write {
                let remember = &resp[1]["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|tool| tool["name"] == "remember")
                    .unwrap()["inputSchema"];
                assert!(
                    remember["properties"]["op"]["enum"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| v == "SUPERSEDE")
                );
                for field in ["valid_at", "valid_to", "expected_head_w", "expected_sha256"] {
                    assert!(
                        remember["properties"].get(field).is_some(),
                        "missing {field}"
                    );
                }
            }
            assert_eq!(resp[2]["error"].is_object(), !write);
            if text_only {
                assert!(resp[3]["result"].get("structuredContent").is_none());
                let body: Value =
                    serde_json::from_str(resp[3]["result"]["content"][0]["text"].as_str().unwrap())
                        .unwrap();
                assert_eq!(body["external_coverage"], "gap");
                assert_eq!(body["evidence"][0]["text"], "范围M2识别");
            } else {
                assert!(
                    resp[3]["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .starts_with("shilu-v7-frame:")
                );
                assert!(
                    !resp[3]["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains("范围M2识别")
                );
                assert_eq!(
                    resp[3]["result"]["structuredContent"]["external_coverage"],
                    "gap"
                );
                assert_eq!(
                    resp[3]["result"]["structuredContent"]["evidence"][0]["text"],
                    "范围M2识别"
                );
            }
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn stdio_cached_pages_reopen_after_rebuild_and_revoke() {
    use serde_json::{Value, json};
    use std::{
        io::{BufRead, BufReader, Write},
        process::Stdio,
    };
    let root = std::env::temp_dir().join(format!("shilu-session-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let cmd = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_shilu"));
        c.current_dir(&root)
            .args(["--db", "canonical.db", "--trust", "trust"]);
        c
    };
    let run = |args: &[&str]| {
        let out = cmd().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["init"]);
    run(&["clip", "garden first"]);
    let receipt = run(&["clip", "garden second"]);
    let tag = receipt.split_once("logical=").unwrap().1.trim();
    let mut child = cmd()
        .args(["serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut pipe = child.stdin.take().unwrap();
    let mut page = |cursor: Option<&Value>| {
        let mut args = json!({"query":"garden","order":"scan","fields":"index","limit":1});
        if let Some(c) = cursor {
            args["cursor"] = c.clone();
            args["start"] = json!(1);
        }
        let rpc = json!({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"locate","arguments":args}});
        writeln!(pipe, "{rpc}").unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()["result"]["structuredContent"].clone()
    };
    let first = page(None);
    assert_eq!(first["total"], 2);
    let next = page(Some(&first["cursor"]));
    assert_eq!(next["evidence"][0]["w"], 2);
    run(&["index", "--rebuild"]);
    assert_eq!(next, page(Some(&first["cursor"])));
    let preview = run(&["forget", "--logical", tag]);
    run(&[
        "forget",
        "--logical",
        tag,
        "--expected",
        preview.split_once("plan=").unwrap().1.trim(),
    ]);
    let denied = page(Some(&first["cursor"]));
    assert_eq!(denied["reason"], "blocked_by_policy_or_conflict");
    assert_eq!(denied["evidence"], json!([]));
    let current = page(None);
    assert_eq!(current["total"], 1);
    assert_eq!(current["revocation_epoch"], 1);
    drop(pipe);
    assert!(child.wait().unwrap().success());
    fs::remove_dir_all(root).unwrap();
}
