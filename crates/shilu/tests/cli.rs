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
    run(&["index"], true);
    let read = rusqlite::Connection::open(root.join("canonical.db.read/read.db")).unwrap();
    assert_eq!(
        read.execute("DELETE FROM terms WHERE rowid=1", []).unwrap(),
        1
    );
    drop(read);
    assert!(run(&["verify"], false).is_empty());
    run(&["index", "--rebuild"], true);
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
    assert!(
        !cmd()
            .args(["serve", "--stdio", "--mcp-text-only", "--mcp-structured"])
            .output()
            .unwrap()
            .status
            .success()
    );
    for write in [false, true] {
        for (version, flag, text_only) in [
            ("", "", true),
            ("2025-06-18", "--mcp-text-only", true),
            ("2024-11-05", "", true),
            ("2025-03-26", "", true),
            ("2025-03-26", "--mcp-structured", false),
            ("2025-06-18", "", true),
            ("2025-06-18", "--mcp-structured", false),
            ("future", "", true),
        ] {
            let mut c = cmd();
            c.args(["serve", "--stdio"]);
            if write {
                c.arg("--allow-write");
            }
            if !flag.is_empty() {
                c.arg(flag);
            }
            let mut child = c
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut pipe = child.stdin.take().unwrap();
            if !version.is_empty() {
                let init = json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":version,"capabilities":{},"clientInfo":{"name":"reader","version":"1"}}});
                writeln!(pipe, "{init}").unwrap();
            }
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
            writeln!(pipe, "{{").unwrap();
            for msg in [
                json!({}),
                json!({"jsonrpc":"2.0","id":1.5,"method":"tools/list"}),
                json!({"jsonrpc":"2.0","id":6,"method":"unknown"}),
                rpc("open", json!([])),
                json!({"jsonrpc":"2.0","id":7,"method":"ping"}),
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
            if !version.is_empty() {
                let negotiated = if version == "future" {
                    "2025-06-18"
                } else {
                    version
                };
                assert_eq!(resp[0]["result"]["protocolVersion"], negotiated);
                let guidance = resp[0]["result"]["instructions"].as_str().unwrap();
                assert_eq!(guidance.starts_with("Read-only."), !write);
                assert_eq!(
                    guidance.contains("explicit user confirmation before remember"),
                    write
                );
                for hint in [
                    "collect",
                    "locate",
                    "open(witnesses, query)",
                    "resolve",
                    "has_visible_authority",
                    "visible_empty",
                ] {
                    assert!(guidance.contains(hint));
                }
            }
            let resp = &resp[usize::from(!version.is_empty())..];
            assert_eq!(resp.len(), 15);
            for (frame, (id, code)) in resp[9..14].iter().zip([
                (Value::Null, -32700),
                (Value::Null, -32600),
                (Value::Null, -32600),
                (json!(6), -32601),
                (json!(3), -32602),
            ]) {
                assert_eq!(frame["id"], id);
                assert_eq!(frame["error"]["code"], code);
                assert!(frame.get("result").is_none());
            }
            assert_eq!(resp[14], json!({"jsonrpc":"2.0","id":7,"result":{}}));
            assert_eq!(resp[7]["id"], 4);
            assert_eq!(resp[7]["error"]["code"], -32600);
            assert_eq!(resp[8]["id"], 5);
            assert_eq!(resp[8]["result"]["tools"], resp[1]["result"]["tools"]);
            // Include the newline, maximum encoded id and optional write schema.
            let list_bytes = serde_json::to_vec(&resp[1]).unwrap().len() + 1;
            assert!(list_bytes <= 6000, "tools/list frame is {list_bytes} bytes");
            let tools = resp[1]["result"]["tools"].as_array().unwrap();
            let props = |name: &str| {
                &tools.iter().find(|t| t["name"] == name).unwrap()["inputSchema"]["properties"]
            };
            for name in ["locate", "collect", "open", "resolve"] {
                for key in [
                    "origin_channel",
                    "authority_tier",
                    "date_precision",
                    "budget",
                    "valid_at",
                ] {
                    assert!(props(name)[key].is_object());
                }
                for key in ["anchor_kind", "anchor_value"] {
                    assert_eq!(props(name)[key].is_object(), name != "resolve");
                }
                if !write {
                    for key in ["observed_us", "occurred_from"] {
                        assert_eq!(props(name)[key]["type"], "integer");
                    }
                }
            }
            assert!(
                props("locate")["order"]["enum"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "scan")
            );
            for name in ["locate", "collect"] {
                for key in ["subject", "key", "scope", "offset", "witness", "ranges"] {
                    assert!(props(name).get(key).is_none());
                }
                for key in ["time_from", "time_to"] {
                    let desc = props(name)[key]["description"].as_str().unwrap();
                    assert!(desc.contains("UTC Unix microseconds") && desc.contains("strict_time"));
                }
                for key in ["strict_time", "fields"] {
                    assert!(props(name)[key]["description"].is_string());
                }
            }
            for key in [
                "query",
                "offset",
                "candidate_pool",
                "time_from",
                "time_to",
                "strict_time",
                "start",
                "fields",
                "order",
            ] {
                assert!(props("resolve").get(key).is_none());
            }
            for key in ["subject", "scope", "key", "valid_at"] {
                assert!(props("resolve")[key]["description"].is_string());
                if write {
                    assert!(props("remember")[key]["description"].is_string());
                }
            }
            assert!(props("resolve")["known_at"]["description"].is_string());
            for key in ["witness", "offset", "length", "ranges"] {
                assert!(props("open")[key]["description"].is_string());
            }
            for name in ["locate", "resolve", "collect", "open", "remember"] {
                let tool = tools.iter().find(|tool| tool["name"] == name);
                if name == "remember" && !write {
                    assert!(tool.is_none());
                } else {
                    assert_eq!(
                        tool.unwrap()["annotations"]["readOnlyHint"],
                        name != "remember"
                    );
                }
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
            if !write {
                assert_eq!(resp[2]["error"]["data"]["kind"], "write_disabled");
                assert!(
                    resp[2]["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("cannot save memories")
                );
            }
            if write {
                let result = &resp[2]["result"];
                assert_eq!(result.get("structuredContent").is_none(), text_only);
                let text = result["content"][0]["text"].as_str().unwrap();
                if text_only {
                    assert!(serde_json::from_str::<Value>(text).unwrap()["action"].is_number());
                } else {
                    assert!(text.starts_with("shilu-v7-frame:"));
                }
            }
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
        .args(["serve", "--stdio", "--mcp-structured"])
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
    assert_eq!(denied["error_code"], "stale_cursor");
    assert_eq!(denied["evidence"], json!([]));
    let current = page(None);
    assert_eq!(current["total"], 1);
    assert_eq!(current["revocation_epoch"], 1);
    drop(pipe);
    assert!(child.wait().unwrap().success());
    fs::remove_dir_all(root).unwrap();
}
