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
        assert_eq!(resp.len(), 4);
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
