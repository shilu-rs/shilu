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
    let plan = run(&["forget", "--logical", tag], true);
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
            .args(["clip", "范围A9识别"])
            .output()
            .unwrap()
            .status
            .success()
    );
    for write in [false, true] {
        let mut c = cmd();
        c.args(["serve", "--stdio"]);
        if write {
            c.arg("--allow-write");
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
            json!({"jsonrpc":"2.0","method":"tools/list","id":2}),
            rpc(
                "remember",
                json!({"witness":1,"scope":"user","subject":"self","key":"sample"}),
            ),
            rpc(
                "locate",
                json!({"query":"范围A9","external_coverage":"gap"}),
            ),
        ] {
            writeln!(pipe, "{msg}").unwrap();
        }
        let key = json!({"scope":"dev","subject":"db","key":"cleanup"});
        let mut approve = key.clone();
        approve["text"] = json!("approve A");
        let mut retire = key.clone();
        retire["text"] = json!("retire A");
        retire["op"] = json!("RETIRE");
        retire["target"] = json!(2);
        for msg in [
            rpc("remember", approve),
            rpc("resolve", key.clone()),
            rpc("remember", retire),
            rpc("resolve", key),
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
        assert_eq!(resp.len(), 8);
        if write {
            let props = &resp[1]["result"]["tools"][4]["inputSchema"]["properties"];
            for field in [
                "text",
                "source",
                "namespace",
                "valid_at",
                "valid_to",
                "scope",
                "subject",
                "key",
                "op",
                "target",
                "witness",
            ] {
                assert!(props[field].is_object());
            }
            let result = |i: usize| &resp[i]["result"]["structuredContent"];
            assert_eq!(result(4)["action"], 2);
            assert_eq!(result(4)["witness"], 2);
            assert_eq!(result(5)["evidence"][0]["text"], "approve A");
            assert_eq!(result(6)["action"], 3);
            assert_eq!(result(6)["witness"], 3);
            assert_eq!(result(7)["evidence"], json!([]));
            assert_eq!(result(7)["reason"], "no_evidence");
        } else {
            assert!(resp[4]["error"].is_object() && resp[6]["error"].is_object());
        }
        assert!(resp[0]["error"].is_object());
        assert_eq!(
            resp[1]["result"]["tools"].as_array().unwrap().len(),
            4 + usize::from(write)
        );
        assert_eq!(resp[2]["error"].is_object(), !write);
        assert_eq!(
            resp[3]["result"]["structuredContent"]["external_coverage"],
            "gap"
        );
        assert_eq!(
            resp[3]["result"]["structuredContent"]["evidence"][0]["text"],
            "范围A9识别"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn remember_atomicity_and_valid_time() {
    use serde_json::{Value, json};
    use std::time::{SystemTime, UNIX_EPOCH};
    let root = std::env::temp_dir().join(format!("shilu-remember-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let run = |args: &[&str], ok| {
        let out = Command::new(env!("CARGO_BIN_EXE_shilu"))
            .current_dir(&root)
            .args(["--db", "canonical.db", "--trust", "trust"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), ok, "{args:?} {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["init"], true);
    let base = json!({"scope":"dev","subject":"app","key":"deploy"});
    let remember = |extra: Value, ok| {
        let mut args = base.clone();
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        run(&["remember", "--json", &args.to_string()], ok)
    };
    let initial = run(&["verify"], true);
    for bad in [
        json!({"text":"unauthorized","namespace":"other"}),
        json!({"text":"  "}),
        json!({"text":"bad","witness":1}),
        json!({"text":"bad","valid_at":null}),
        json!({"text":"bad","valid_to":0}),
        json!({"text":"bad","op":"RETIRE","target":999}),
    ] {
        remember(bad, false);
        assert_eq!(run(&["verify"], true), initial);
    }
    let read = |time: u128| {
        let mut args = base.clone();
        args["valid_at"] = json!(time);
        let body: Value =
            serde_json::from_str(&run(&["resolve", "--json", &args.to_string()], true)).unwrap();
        body["evidence"].clone()
    };
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros()
    };
    let before = now();
    let receipt: Value = serde_json::from_str(&remember(json!({"text":"deploy A"}), true)).unwrap();
    assert_eq!(receipt["committed_s"], receipt["searchable_s"]);
    assert_eq!(read(before - 1), json!([]));
    assert_eq!(read(now())[0]["w"], receipt["witness"]);
    let replay: Value = serde_json::from_str(&remember(
        json!({"text":"deploy A","valid_at":0,"valid_to":1}),
        true,
    ))
    .unwrap();
    assert_eq!(receipt["witness"], replay["witness"]);
    assert_eq!(read(0)[0]["action"], replay["action"]);
    assert_eq!(read(1), json!([]));
    assert!(run(&["verify"], true).contains("revisions=1"));

    let mut project = json!({"scope":"dev","subject":"app","key":"region"});
    let query = project.to_string();
    project["namespace"] = json!("review");
    project["source"] = json!("meeting");
    project["text"] = json!("west");
    let authorized = |cmd: &str, args: &str| -> Value {
        serde_json::from_str(&run(&["--allow", "review", cmd, "--json", args], true)).unwrap()
    };
    let decision = authorized("remember", &project.to_string());
    project["target"] = decision["action"].clone();
    for (op, disputed) in [("CHALLENGE", true), ("REINSTATE", false)] {
        project["op"] = json!(op);
        project["text"] = json!(format!("{op} west"));
        authorized("remember", &project.to_string());
        let state = authorized("resolve", &query);
        assert_eq!(state["conflict"], disputed);
        assert_eq!(state["evidence"][0]["w"], decision["witness"]);
    }
    assert!(run(&["verify"], true).contains("revisions=4"));
    fs::remove_dir_all(root).unwrap();
}
