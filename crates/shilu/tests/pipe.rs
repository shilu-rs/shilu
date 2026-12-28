use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

struct Db(PathBuf);
impl Drop for Db {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Db {
    fn run(&self, args: &[&str], stdin: &str, ok: bool) -> String {
        let mut child = Command::new(env!("CARGO_BIN_EXE_shilu"))
            .current_dir(&self.0)
            .args(["--db", "store.db", "--trust", "trust"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        assert_eq!(
            o.status.success(),
            ok,
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }
    fn json(&self, args: &[&str], stdin: &str) -> Value {
        serde_json::from_str(&self.run(args, stdin, true)).unwrap()
    }
    fn forget(&self, tag: &Value) {
        let tag = tag.as_str().unwrap();
        let plan = self.run(&["forget", "--logical", tag], "", true);
        assert!(plan.contains("targets=1 "));
        self.run(
            &[
                "forget",
                "--logical",
                tag,
                "--expected",
                plan.split_once("plan=").unwrap().1.trim(),
            ],
            "",
            true,
        );
    }
}
#[test]
fn import_refresh_and_forget() {
    let d = Db(std::env::temp_dir().join(format!("shilu-pipe-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    let pipe = ["import", "--jsonl", "-"];
    let pending = ["index", "--pending-vectors"];
    assert!(d.run(&pending, "", true).is_empty());
    assert!(!d.0.join("store.db.read").exists());
    let a = json!({"namespace":"file","source":"A","version":"r1","text":"北海Project复盘","logical":"msg1","family":"room",
        "idempotency_key":"1","bindings":[{"subject":"one","role":1},{"subject":"two","grade":2}],"private_meta":{"s":"never index"}});
    let b = json!({"namespace":"file","source":"B","text":"保留Keep内容","logical":"msg2","family":"room"});
    let c = json!({"namespace":"other","source":"C","text":"未授权"});
    let e = json!({"namespace":"file","source":"D","access":"hidden","text":"隐藏"});
    let data = format!("{a}\n{b}\n{c}\n{e}\n");
    fs::write(d.0.join("input"), &data).unwrap();
    d.run(&["import", "--jsonl", "input", "--dir", "."], "", false);
    d.run(&["import", "--jsonl", "input", "input"], "", false);
    d.run(&pipe, &format!("{a}\n{{"), false);
    d.run(&pipe, &data, false);
    assert!(d.run(&["verify"], "", true).contains("seq=0 "));
    let receipt = d.json(&["--allow=file,other", "import", "--jsonl", "-"], &data);
    assert_eq!(receipt["committed_s"], receipt["searchable_s"]);
    assert_eq!(receipt["inserted"], 4);
    assert_eq!(receipt["witness_ids"], json!([1, 2, 3, 4]));
    let retry = d.json(&["--allow=file,other", "import", "--jsonl", "input"], "");
    assert_eq!(retry["inserted"], 0);
    assert_eq!(retry["skipped_idempotent"], 4);
    assert_eq!(retry["witness_ids"], receipt["witness_ids"]);
    assert_eq!(retry["committed_s"], receipt["committed_s"]);
    d.run(&pipe, &a.to_string().replace("复盘", "变更"), false);
    let locate = |q: &str| d.json(&["locate", q], "")["evidence"].clone();
    assert_eq!(locate("北海Project")[0]["w"], 1);
    assert_eq!(locate("never index"), json!([]));
    assert!(d.run(&["verify"], "", true).contains("bindings=2"));
    let missing = || {
        d.run(&pending, "", true)
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect::<Vec<_>>()
    };
    let initial = missing();
    assert_eq!(initial.len(), 2);
    assert_eq!(initial[0]["witness_id"], 1);
    assert_eq!(initial[0]["end_byte"], "北海Project复盘".len());
    let first_pending = d.run(&["index", "--pending-vectors", "--limit", "1"], "", true);
    assert_eq!(first_pending.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(first_pending.trim()).unwrap()["witness_id"],
        1
    );
    assert_eq!(
        d.json(&["--allow", "other", "index", "--pending-vectors"], "")["witness_id"],
        3
    );
    let push = [
        "index",
        "--vectors",
        "vectors.jsonl",
        "--vector-profile",
        "wem",
    ];
    let feed = |data: &str, ok| {
        fs::write(d.0.join("vectors.jsonl"), data).unwrap();
        d.run(&push, "", ok)
    };
    let v = |w| json!({"witness_id":w,"vector":[1.,2.]}).to_string();
    for denied in [3, 4, 99] {
        feed(&format!("{}\n{}", v(1), v(denied)), false);
    }
    assert_eq!(missing(), initial);
    feed(&v(1), true);
    assert_eq!(missing(), initial[1..]);
    let path = d.0.join("store.db.read/vector");
    let first = fs::read_dir(path.join("delta"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let before = fs::read(&first).unwrap();
    feed(&v(1), true);
    feed(r#"{"witness_id":2,"vector":[1]}"#, false);
    d.run(
        &[
            "index",
            "--vectors",
            "vectors.jsonl",
            "--vector-profile",
            "other",
        ],
        "",
        false,
    );
    feed(&v(2), true);
    assert_eq!(fs::read(&first).unwrap(), before);
    assert_eq!(fs::read_dir(path.join("delta")).unwrap().count(), 2);
    assert!(missing().is_empty());
    assert_eq!(
        d.json(&["locate", "--json", r#"{"vector":[1,2]}"#], "")["evidence"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let hybrid = ["locate", "--json", "-"];
    let body = r#"{"query":"nomatch987","vector":[1,2],"namespaces":["file"]}"#;
    let result = d.json(&hybrid, body);
    assert_eq!(result["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(result["revocation_epoch"], 0);
    assert_eq!(
        d.json(&["--allow", "other", "locate", "--json", "-"], body)["evidence"],
        json!([])
    );
    d.run(&hybrid, &format!("{body}{}", " ".repeat(256 * 1024)), false);
    d.forget(&receipt["logical_tags"][0]);
    d.run(&hybrid, body, false);
    feed(&v(2), true);
    let result = d.json(&hybrid, body);
    assert_eq!(result["revocation_epoch"], 1);
    assert_eq!(result["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(result["evidence"][0]["w"], 2);
    assert!(!first.exists());
    assert!(missing().is_empty());
    feed(&v(1), false);
    assert_eq!(locate("北海Project"), json!([]));
    assert_eq!(locate("保留Keep")[0]["w"], 2);
    d.run(&pipe, &a.to_string(), false);
    let new = d.json(
        &pipe,
        r#"{"namespace":"file","source":"new","text":"撤销待编码"}"#,
    );
    assert_eq!(missing().len(), 1);
    d.forget(&new["logical_tags"][0]);
    assert!(missing().is_empty());
    assert!(d.run(&["verify"], "", true).contains("live=3 erased=2"));
}

#[test]
fn packed_records_keep_independent_ownership_and_offsets() {
    let d = Db(std::env::temp_dir().join(format!("shilu-pack-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    let pipe = ["import", "--jsonl", "-"];
    let mut pack = json!({"source":"room","namespace":"file","records":[
        {"logical":"a","text":"第一条"},{"logical":"b","text":"第二条"}]});
    let receipt = d.json(&pipe, &pack.to_string());
    assert_eq!(receipt["inserted"], 1);
    assert_eq!(receipt["witness_ids"], json!([1, 2]));
    assert_eq!(receipt["logical_tags"].as_array().unwrap().len(), 2);
    d.forget(&receipt["logical_tags"][0]);
    let pending = d.json(&["index", "--pending-vectors"], "");
    assert_eq!(pending["witness_id"], 2);
    assert_eq!(pending["start_byte"], "第一条".len());
    assert_eq!(pending["offset"], 0);
    assert_eq!(d.json(&["open", "2"], "")["evidence"][0]["text"], "第二条");
    assert!(d.run(&["verify"], "", true).contains("live=1 erased=1"));
    pack["text"] = json!("ambiguous");
    d.run(&pipe, &pack.to_string(), false);
}

#[test]
fn pipe_auto_parent_links_latest_live_revision() {
    let d = Db(std::env::temp_dir().join(format!("shilu-parent-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    let first =
        json!({"namespace":"file","source":"same","version":"1","logical":"a","text":"first"});
    let second = json!({"namespace":"file","source":"same","version":"2","logical":"b","auto_parent":true,"text":"second"});
    d.run(
        &["import", "--jsonl", "-"],
        &format!("{first}\n{second}\n"),
        true,
    );
    let retry = d.json(&["import", "--jsonl", "-"], &format!("{first}\n{second}\n"));
    assert_eq!(retry["inserted"], 0);
    let db = Connection::open(d.0.join("store.db")).unwrap();
    let parent: Option<i64> = db
        .query_row("SELECT parent_r FROM revision WHERE r=2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(parent, Some(1));
}

#[test]
fn interrupted_rebuild_is_detected_and_erased_including_detached_sidecars() {
    let d = Db(std::env::temp_dir().join(format!("shilu-shadow-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    let actor = "shadowactorunique";
    let term = "shadowtermunique";
    let item = json!({"namespace":"file","source":"doc","records":[
        {"logical":"item","text":term,"private_meta":{"actor":actor,"family_kind":"append_container"}}]});
    let receipt = d.json(&["import", "--jsonl", "-"], &format!("{item}\n"));
    d.run(&["index", "--rebuild"], "", true);
    let dir = d.0.join("store.db.read");
    let live = dir.join("read.db");
    let snapshot = fs::read(&live).unwrap();
    let contains =
        |bytes: &[u8], marker: &str| bytes.windows(marker.len()).any(|w| w == marker.as_bytes());
    for marker in [actor, term] {
        assert!(contains(&snapshot, marker));
    }
    let protected = [
        ".read.db.rebuild-notes",
        ".read.db.rebuild-1-2.bak",
        ".read.db.rebuild-1-2-wal-copy",
        "read.db.rebuild-1-2",
    ];
    for name in protected {
        fs::write(dir.join(name), "keep").unwrap();
    }
    let residue = [
        "17-123",
        "17-123-wal",
        "17-123-shm",
        "21-456",
        "35-789-journal",
        "44-999-wal",
    ]
    .map(|suffix| dir.join(format!(".read.db.rebuild-{suffix}")));
    let verify_refuses = || {
        let result = Command::new(env!("CARGO_BIN_EXE_shilu"))
            .current_dir(&d.0)
            .args(["--db", "store.db", "--trust", "trust", "verify"])
            .output()
            .unwrap();
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("orphaned read rebuild artifact"));
    };
    let check_clean = || {
        for path in &residue {
            assert!(!path.try_exists().unwrap());
        }
        for name in protected {
            assert_eq!(fs::read(dir.join(name)).unwrap(), b"keep");
        }
        fn files(path: &std::path::Path, inspect: &impl Fn(&[u8])) {
            if path.is_file() {
                inspect(&fs::read(path).unwrap());
            } else {
                for item in fs::read_dir(path).unwrap() {
                    files(&item.unwrap().path(), inspect);
                }
            }
        }
        files(&d.0, &|bytes| {
            for marker in [actor, term] {
                assert!(!contains(bytes, marker), "remaining marker: {marker}");
            }
        });
        d.run(&["verify"], "", true);
    };
    for path in &residue {
        fs::write(path, &snapshot).unwrap();
    }
    verify_refuses();
    assert!(residue.iter().all(|p| p.exists()));
    d.forget(&receipt["logical_tags"][0]);
    check_clean();

    // Simulate a partial cleanup and a lost live projection.
    fs::remove_file(&live).unwrap();
    fs::write(&residue[1], &snapshot).unwrap();
    verify_refuses();
    for path in &residue {
        fs::write(path, &snapshot).unwrap();
    }
    d.run(&["index", "--rebuild"], "", true);
    check_clean();
}

#[cfg(unix)]
#[test]
fn aliases_share_rebuild_verification_and_forget_in_both_directions() {
    for alias_first in [true, false] {
        let d =
            Db(std::env::temp_dir()
                .join(format!("shilu-alias-{}-{alias_first}", std::process::id())));
        fs::create_dir(&d.0).unwrap();
        d.run(&["init"], "", true);
        std::os::unix::fs::symlink("store.db", d.0.join("alias.db")).unwrap();
        let call = |alias: bool, args: &[&str], ok| {
            let output = Command::new(env!("CARGO_BIN_EXE_shilu"))
                .current_dir(&d.0)
                .args([
                    "--db",
                    if alias { "alias.db" } else { "store.db" },
                    "--trust",
                    "trust",
                ])
                .args(args)
                .output()
                .unwrap();
            assert_eq!(output.status.success(), ok, "{args:?} {output:?}");
            String::from_utf8(output.stdout).unwrap()
        };
        let saved = call(alias_first, &["clip", "interrupted"], true);
        let tag = saved.split_once("logical=").unwrap().1.trim();
        call(alias_first, &["index", "--rebuild"], true);
        let dir = d.0.join("store.db.read");
        assert!(!d.0.join("alias.db.read").exists());
        let temp = dir.join(".read.db.rebuild-8-42");
        fs::copy(dir.join("read.db"), &temp).unwrap();
        for alias in [true, false] {
            call(alias, &["verify"], false);
        }
        let plan = call(!alias_first, &["forget", "--logical", tag], true);
        call(
            !alias_first,
            &[
                "forget",
                "--logical",
                tag,
                "--expected",
                plan.split_once("plan=").unwrap().1.trim(),
            ],
            true,
        );
        assert!(!temp.exists());
        for alias in [true, false] {
            call(alias, &["verify"], true);
        }
        fs::hard_link(d.0.join("store.db"), d.0.join("hard.db")).unwrap();
        call(false, &["verify"], false);
        call(true, &["index", "--rebuild"], false);
    }
}

#[test]
fn malformed_remember_arguments_never_commit() {
    let d = Db(std::env::temp_dir().join(format!("shilu-op-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    d.run(&["clip", "anchor"], "", true);
    let head = d.run(&["verify"], "", true);
    for (field, bad) in [
        ("op", json!(1)),
        ("op", Value::Null),
        ("valid_at", json!("now")),
        ("valid_to", json!(false)),
    ] {
        for mut args in [json!({"witness":1}), json!({"text":"test"})] {
            args.as_object_mut().unwrap().extend(
                json!({"scope":"test","subject":"self","key":"mode"})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            args[field] = bad.clone();
            let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":args}});
            let response = d.json(
                &["serve", "--stdio", "--allow-write"],
                &format!("{request}\n"),
            );
            assert_eq!(response["error"]["code"], -32602, "{response}");
            assert_eq!(d.run(&["verify"], "", true), head);
        }
    }
}

#[test]
fn hard_linked_database_rejects_both_names_before_index_creation() {
    let d = Db(std::env::temp_dir().join(format!("shilu-links-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    fs::hard_link(d.0.join("store.db"), d.0.join("alias.db")).unwrap();
    d.run(&["verify"], "", false);
    for name in ["store.db", "alias.db"] {
        let status = Command::new(env!("CARGO_BIN_EXE_shilu"))
            .current_dir(&d.0)
            .args(["--db", name, "--trust", "trust", "index", "--rebuild"])
            .output()
            .unwrap();
        assert!(!status.status.success());
        assert!(!d.0.join(format!("{name}.read")).exists());
    }
    fs::remove_file(d.0.join("alias.db")).unwrap();
    d.run(&["verify"], "", true);
}

#[test]
fn witness_rejects_text_only_fields_without_advancing_head() {
    let d = Db(std::env::temp_dir().join(format!("shilu-mixed-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    d.run(&["clip", "anchor"], "", true);
    let head = d.run(&["verify"], "", true);
    for (field, value) in [
        ("source", json!(false)),
        ("namespace", json!(7)),
        ("source", json!("a")),
        ("namespace", json!("clip")),
    ] {
        let mut args = json!({"scope":"test","subject":"self","key":"mixed","witness":1});
        args[field] = value;
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":args}});
        let response = d.json(
            &["serve", "--stdio", "--allow-write"],
            &format!("{request}\n"),
        );
        assert_eq!(response["error"]["code"], -32602, "{response}");
        assert_eq!(d.run(&["verify"], "", true), head);
    }
}

#[test]
fn mcp_sync_failure_after_commit_is_internal_error() {
    for args in [json!({"witness":1}), json!({"text":"decision"})] {
        let d = Db(std::env::temp_dir().join(format!("shilu-sync-{}", std::process::id())));
        fs::create_dir(&d.0).unwrap();
        d.run(&["init"], "", true);
        d.run(&["clip", "anchor"], "", true);
        let path = d.0.join("store.db.read/read.db");
        Connection::open(&path).unwrap().execute_batch(
            "CREATE TRIGGER fail_sync BEFORE INSERT ON actions BEGIN SELECT raise(ABORT,'sync failed'); END;"
        ).unwrap();
        let mut params = json!({"scope":"test","subject":"self","key":"decision"});
        params
            .as_object_mut()
            .unwrap()
            .extend(args.as_object().unwrap().clone());
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":params}});
        let response = d.json(
            &["serve", "--stdio", "--allow-write"],
            &format!("{request}\n"),
        );
        Connection::open(path)
            .unwrap()
            .execute_batch("DROP TRIGGER fail_sync")
            .unwrap();
        let seq = if args.get("text").is_some() { 3 } else { 2 };
        assert!(
            d.run(&["verify"], "", true)
                .contains(&format!("seq={seq} "))
        );
        assert_eq!(response["error"]["code"], -32603, "{response}");
    }
}

#[test]
fn directory_replay_and_failures_preserve_searchable_prefix() {
    let d = Db(std::env::temp_dir().join(format!("shilu-dir-{}", std::process::id())));
    fs::create_dir_all(d.0.join("notes/.git")).unwrap();
    d.run(&["init"], "", true);
    fs::write(d.0.join("notes/a.md"), "alpha").unwrap();
    fs::write(d.0.join("notes/b.md"), [0xff]).unwrap();
    fs::write(d.0.join("notes/c.md"), "gamma").unwrap();
    fs::write(d.0.join("notes/.git/hidden.md"), "never").unwrap();
    fs::write(d.0.join("notes/.env.txt"), "never").unwrap();
    let args = ["import", "--dir", "notes", "--exclude-hidden"];
    let first: Value = serde_json::from_str(&d.run(&args, "", false)).unwrap();
    assert_eq!(first["inserted"], 1);
    assert_eq!(first["failed"], 1);
    assert_eq!(first["searchable_s"], 1);
    let again: Value = serde_json::from_str(&d.run(
        &[
            "import",
            "--dir",
            "notes",
            "--exclude-hidden",
            "--continue-on-error",
        ],
        "",
        false,
    ))
    .unwrap();
    assert_eq!(
        again,
        json!({"inserted":1,"unchanged":1,"skipped":2,"skipped_external_memory":0,"failed":1,"searchable_s":2})
    );
    assert_eq!(d.json(&["locate", "gamma"], "")["total"], 1);
    assert_eq!(d.json(&["locate", "never"], "")["total"], 0);
    let pipe = ["import", "--jsonl", "-"];
    let source = d.0.join("notes/a.md").canonicalize().unwrap();
    let mut row = json!({"namespace":"file","source":source,"text":"alpha","auto_parent":true,"observed_us":12});
    let receipt = d.json(&pipe, &row.to_string());
    assert_eq!(receipt["inserted"], 0);
    assert_eq!(receipt["skipped_idempotent"], 1);
    assert_eq!(receipt["witness_ids"], json!([1]));
    row["version"] = json!(hex::encode(shilu_read::hash("alpha")));
    for (field, v) in [("text", "different"), ("access", "restricted")] {
        let mut mismatch = row.clone();
        mismatch[field] = json!(v);
        d.run(&pipe, &mismatch.to_string(), false);
    }
    d.forget(&receipt["logical_tags"][0]);
    d.run(&pipe, &row.to_string(), false);
    d.run(&["import", "notes/a.md"], "", false);
}

#[test]
fn remember_validates_before_commit_and_reports_times() {
    let d = Db(std::env::temp_dir().join(format!("shilu-typed-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    let args =
        json!({"scope":"owner","subject":"self","key":"plan","text":"saved today","valid_at":0});
    for (extra, hint) in [
        (json!({"validAt":10}), "valid_at"),
        (json!({"op":"SUPERSEDE","target":1}), "witness"),
        (json!({"op":"RETIRE","target":1,"valid_to":20}), "valid_to"),
        (json!({"op":"RETIRE"}), "target"),
        (json!({"op":"CHALLENGE"}), "target"),
        (json!({"op":"REINSTATE"}), "target"),
        (json!({"text":"界".repeat(1366)}), "4096"),
    ] {
        let mut a = args.clone();
        a.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let rpc = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":a}});
        let response = d.json(&["serve", "--stdio", "--allow-write"], &format!("{rpc}\n"));
        assert_eq!(response["error"]["data"]["kind"], "invalid_arguments");
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains(hint)
        );
    }
    assert!(d.run(&["verify"], "", true).contains("seq=0 "));
    let receipt = d.json(&["remember", "--json", &args.to_string()], "");
    for key in ["scope", "subject", "key"] {
        assert_eq!(receipt[key], args[key]);
    }
    assert_eq!(receipt["effective_from"], 0);
    let frame = d.json(
        &[
            "locate",
            "--json",
            r#"{"query":"saved","time_from":6,"strict_time":true}"#,
        ],
        "",
    );
    assert!(frame["evidence"][0]["observed_us"].as_i64().unwrap() > 6);
    assert_eq!(frame["has_visible_authority"], true);
    assert_eq!(
        d.json(&["--allow=file", "locate", "saved"], "")["has_visible_authority"],
        false
    );
    d.forget(&receipt["logical"]);
    assert_eq!(
        d.json(&["locate", "saved"], "")["has_visible_authority"],
        false
    );
}

#[test]
fn waterline_is_verified_read_only_scoped_and_counts_units() {
    let d = Db(std::env::temp_dir().join(format!("shilu-water-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    let water = ["waterline", "--format", "json"];
    assert_eq!(d.json(&water, "")["visible_units"], 0);
    assert!(!d.0.join("store.db.read").exists());
    let data = json!({"source":"large","namespace":"file","text":"alpha".repeat(1000),"observed_us":1_700_000_000_000_000_i64,"occurred_from":10});
    d.json(&["import", "--jsonl", "-"], &data.to_string());
    let secret =
        json!({"namespace":"hidden","scope":"owner","subject":"test","key":"key","text":"secret"});
    let receipt = d.json(
        &["--allow=hidden", "remember", "--json", &secret.to_string()],
        "",
    );
    let view = d.json(&water, "");
    assert_eq!(
        view,
        json!({"verified":false,"visible_units":1,"namespaces":["file"],"latest_observed_us":1_700_000_000_000_000_i64,"latest_occurred_us":10,"has_visible_authority":false,"searchable_s":3,"committed_s":3})
    );
    let line = d.run(&["waterline"], "", true);
    assert_eq!(line.lines().count(), 1);
    assert!(line.contains("2023-11-14") && !line.contains("secret") && !line.contains("hidden"));
    let visible = d.json(&["--allow=hidden", "waterline", "--format=json"], "");
    assert_eq!(visible["has_visible_authority"], true);
    assert_eq!(visible["namespaces"], json!(["hidden"]));
    assert_eq!(
        visible["latest_observed_us"],
        d.json(
            &["--allow=hidden", "open", &receipt["witness"].to_string()],
            ""
        )["evidence"][0]["observed_us"]
    );
    fs::write(d.0.join("trust/checkpoint"), "invalid").unwrap();
    assert!(d.run(&water, "", false).is_empty());
}

fn wave_db(name: &str) -> Db {
    let d = Db(std::env::temp_dir().join(format!("shilu-wave-{name}-{}", std::process::id())));
    fs::create_dir(&d.0).unwrap();
    d.run(&["init"], "", true);
    d
}
impl Db {
    fn sql(&self) -> Connection {
        Connection::open(self.0.join("store.db")).unwrap()
    }
    fn index(&self) -> Connection {
        Connection::open(self.0.join("store.db.read/read.db")).unwrap()
    }
    fn row(&self, src: &str, meta: Value) -> Value {
        self.json(
            &["import", "--jsonl", "-"],
            &json!({"namespace":"file","source":src,"text":src,"private_meta":meta}).to_string(),
        )
    }
}

#[test]
fn seven_indexes_are_exact_reversible_and_used() {
    let d = wave_db("schema");
    let shape = |db: &Connection| {
        db.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let base = Connection::open_in_memory().unwrap();
    base.execute_batch(include_str!("../../shilu-store/src/schema.sql"))
        .unwrap();
    let enhanced = shape(&d.sql());
    assert_eq!(enhanced.len(), shape(&base).len() + 7);
    for (index, query) in [
        ("units_r", "SELECT u FROM unit WHERE r=1 ORDER BY u"),
        (
            "witnesses_r",
            "SELECT w FROM witness WHERE r=1 AND kind=1 ORDER BY start_byte,w",
        ),
        (
            "destroyed",
            "SELECT u FROM unit_key WHERE status=1 AND destroyed_s>0",
        ),
        ("bindings_span", "SELECT b FROM binding WHERE span_w=1"),
        (
            "actions_slot",
            "SELECT a FROM authority_action WHERE scope='a' AND subject=x'00' AND key='x' ORDER BY s,a",
        ),
        (
            "revisions_source_r",
            "SELECT r FROM revision WHERE namespace='n' AND source=x'00' ORDER BY r DESC LIMIT 1",
        ),
        (
            "deps_src",
            "SELECT s FROM dependency WHERE src_id=1 AND relation=2 ORDER BY s",
        ),
    ] {
        let detail: String = d
            .sql()
            .query_row(&format!("EXPLAIN QUERY PLAN {query}"), [], |r| r.get(3))
            .unwrap();
        assert!(detail.contains(index), "{index}: {detail}");
    }
    let prior = d.run(&["verify"], "", true);
    d.run(&["index", "--drop-extra-indexes"], "", true);
    assert_eq!(prior, d.run(&["verify"], "", true));
    assert_eq!(shape(&d.sql()), shape(&base));
    d.run(&["index", "--drop-extra-indexes"], "", false);
    d.run(&["index", "--optimize-canonical"], "", true);
    assert_eq!(shape(&d.sql()), enhanced);
    assert_eq!(prior, d.run(&["verify"], "", true));
    assert!(!d.0.join("store.db.read").exists());
    for (i, sql) in [
        "DROP INDEX units_r",
        "CREATE INDEX extra ON unit(u)",
        "CREATE VIEW extra AS SELECT 1",
        "CREATE TRIGGER extra BEFORE DELETE ON piece BEGIN SELECT 1; END",
        "ANALYZE",
        "DROP INDEX units_r; CREATE INDEX units_r ON unit(u,r)",
    ]
    .iter()
    .enumerate()
    {
        let bad = wave_db(&format!("bad-{i}"));
        bad.sql().execute_batch(sql).unwrap();
        bad.run(&["verify"], "", false);
        bad.run(&["index", "--drop-extra-indexes"], "", false);
        bad.run(&["index", "--optimize-canonical"], "", false);
    }
}

#[test]
fn reverting_snapshots_and_duplicate_auto_parents() {
    let d = wave_db("snapshots");
    fs::create_dir(d.0.join("notes")).unwrap();
    for (text, n) in [("first", 1), ("second", 1), ("first", 1), ("first", 0)] {
        fs::write(d.0.join("notes/a.md"), text).unwrap();
        assert_eq!(d.json(&["import", "--dir", "notes"], "")["inserted"], n);
    }
    d.run(&["import", "notes/a.md"], "", true);
    let parents = || {
        d.sql()
            .prepare("SELECT coalesce(parent_r,0) FROM revision ORDER BY r")
            .unwrap()
            .query_map([], |r| r.get::<_, i64>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(parents(), [0, 1, 2]);
    let a = json!({"source":"doc","namespace":"file","text":"A","auto_parent":true});
    let mut b = a.clone();
    b["text"] = json!("B");
    for n in [2, 0] {
        let result = d.json(&["import", "--jsonl", "-"], &format!("{a}\n{a}\n{b}"));
        assert_eq!(result["inserted"], n);
        assert_eq!(result["witness_ids"], json!([4, 4, 5]));
    }
    assert_eq!(parents(), [0, 1, 2, 0, 4]);
    let old = d.row("legacy", json!({}));
    assert_eq!(old["inserted"], 1);
    d.run(&["verify"], "", true);
}

#[test]
fn directory_splits_rejected_records_and_reports_sync_error() {
    let d = wave_db("split");
    fs::create_dir_all(d.0.join("notes/memories")).unwrap();
    let write = |name: &str| fs::write(d.0.join("notes").join(name), name).unwrap();
    write("b.md");
    let tag = d.run(&["import", "notes/b.md"], "", true);
    d.forget(&json!(tag.split_once("logical=").unwrap().1.trim()));
    for name in [
        "a.md",
        "c.md",
        "MEMORY.md",
        "memories.json",
        "memories/USER.md",
    ] {
        write(name);
    }
    for (keep, unchanged) in [(false, 0), (true, 1)] {
        let mut args = vec!["import", "--dir", "notes"];
        if keep {
            args.push("--continue-on-error");
        }
        let v: Value = serde_json::from_str(&d.run(&args, "", false)).unwrap();
        assert_eq!(v["inserted"], 1);
        assert_eq!(v["unchanged"], unchanged);
        assert_eq!(v["failed"], 1);
        if keep {
            assert_eq!(v["skipped_external_memory"], 3);
        }
    }
    fs::remove_file(d.0.join("notes/b.md")).unwrap();
    let v = d.json(
        &["import", "--dir", "notes", "--include-external-memory"],
        "",
    );
    assert_eq!(v["inserted"], 3);
    assert_eq!(v["skipped_external_memory"], 0);
    d.run(
        &[
            "remember",
            "--json",
            r#"{"scope":"s","subject":"u","key":"k","witness":4}"#,
        ],
        "",
        false,
    );
    d.index()
        .execute_batch(
            "CREATE TRIGGER reject BEFORE INSERT ON doc BEGIN SELECT RAISE(ABORT,'stop'); END;",
        )
        .unwrap();
    write("d.md");
    let v: Value = serde_json::from_str(&d.run(&["import", "--dir", "notes"], "", false)).unwrap();
    assert_eq!(v["inserted"], 1);
    assert_eq!(v["searchable_s"], 7);
    d.run(&["waterline"], "", false);
}

#[test]
fn waterline_checks_only_pins_and_visible_coverage() {
    let d = wave_db("fast");
    d.row("alpha", json!({}));
    let args = ["waterline", "--format", "json"];
    d.sql()
        .execute_batch("UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=0")
        .unwrap();
    assert_eq!(d.json(&args, "")["verified"], false);
    d.run(&["verify"], "", false);
    d.run(&["doctor"], "", false);
    let pin = d.0.join("trust/waterline");
    let bytes = fs::read(&pin).unwrap();
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&pin, corrupt).unwrap();
    d.run(&args, "", false);
    fs::write(&pin, bytes).unwrap();
    fs::write(d.0.join("trust/intent"), "pending").unwrap();
    d.run(&args, "", false);
    fs::remove_file(d.0.join("trust/intent")).unwrap();
    d.index().execute_batch("DELETE FROM doc").unwrap();
    d.run(&args, "", false);
}

#[test]
fn authority_checks_private_metadata_and_agent_text_cannot_be_promoted() {
    let d = wave_db("authority");
    let address = json!({"scope":"team","subject":"self","key":"route"});
    let remember = |w: &Value, ok| {
        let mut args = address.clone();
        args["witness"] = w.clone();
        d.run(&["remember", "--json", &args.to_string()], "", ok)
    };
    for (i, meta) in [
        json!({"actor":"assistant"}),
        json!({"actor":"owner","speaker":"tool"}),
        json!({"actor":"tool"}),
        json!({"speaker":"assistant"}),
        json!({"origin_channel":"external_memory"}),
        json!({"origin_channel":"unknown"}),
        json!({"basis":"agent_asserted"}),
    ]
    .into_iter()
    .enumerate()
    {
        let v = d.row(&format!("bad{i}"), meta);
        remember(&v["witness_ids"][0], false);
    }
    let mut args = address.clone();
    args["text"] = json!("Rail");
    let rpc = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":args}});
    let result = d.json(&["serve", "--stdio", "--allow-write"], &format!("{rpc}\n"));
    let agent: Value =
        serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(agent["authority_level"], "agent_asserted");
    assert_eq!(
        agent["promote_hint"],
        "Saved as non-authoritative agent note (excluded from G5 authority). Confirm via CLI `shilu remember` or anchor to a verified user witness to promote."
    );
    assert_eq!(agent["actor"], "agent");
    assert_eq!(agent["authority"], 0);
    assert_eq!(agent["basis"], "agent_asserted");
    remember(&agent["witness"], false);
    let issue =
        json!({"protocol":1,"op":"issue","conclusion":"use rail","premises":[address]}).to_string();
    d.run(&["verify", "--dependencies"], &issue, false);
    assert_eq!(
        d.json(&["resolve", "--json", &address.to_string()], "")["evidence"],
        json!([])
    );
    let owner = d.json(&["remember", "--json", &args.to_string()], "");
    assert_eq!(owner["authority"], 1);
    assert_eq!(owner["authority_level"], "owner_authoritative");
    assert!(owner.get("promote_hint").is_none());
    assert_eq!(owner["actor"], "owner");
    assert_ne!(owner["witness"], agent["witness"]);
    d.run(&["verify", "--dependencies"], &issue, true);
    let w = d.row("legacy", json!({"actor":"user"}));
    let receipt: Value = serde_json::from_str(&remember(&w["witness_ids"][0], true)).unwrap();
    assert!(receipt["effective_from"].as_i64().unwrap() > 1_000_000_000_000_000);
    d.sql().execute_batch("UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=-1 AND u=(SELECT max(u) FROM unit)").unwrap();
    remember(&w["witness_ids"][0], false);
}

#[test]
fn correction_is_atomic_and_supersede_is_not_backdated() {
    let d = wave_db("correction");
    d.row("first", json!({"actor":"user"}));
    d.row("next", json!({}));
    let mut request = json!({"scope":"s","subject":"u","key":"k","witness":1,"valid_at":0});
    let remember = |v: &Value| d.json(&["remember", "--json", &v.to_string()], "");
    let resolve = |t: i64| {
        d.json(
            &[
                "resolve",
                "--json",
                &json!({"scope":"s","subject":"u","key":"k","valid_at":t}).to_string(),
            ],
            "",
        )["evidence"]
            .clone()
    };
    let prior = remember(&request);
    request.as_object_mut().unwrap().remove("valid_at");
    request["op"] = json!("correct_effective_interval");
    request["target"] = prior["action"].clone();
    request["retire_from"] = json!(0);
    request["new_valid_from"] = json!(20);
    let corrected = remember(&request);
    assert_eq!(
        corrected["committed_s"].as_i64(),
        Some(prior["committed_s"].as_i64().unwrap() + 1)
    );
    assert_eq!(resolve(10), json!([]));
    assert_eq!(resolve(20)[0]["w"], 1);
    let replacement = remember(
        &json!({"scope":"s","subject":"u","key":"k","witness":2,"op":"SUPERSEDE","target":corrected["action"]}),
    );
    assert_eq!(resolve(100)[0]["w"], 1);
    assert_eq!(
        resolve(replacement["effective_from"].as_i64().unwrap())[0]["w"],
        2
    );
    d.run(&["verify"], "", true);
}

#[test]
fn vector_preflight_and_erasure_receipt() {
    let d = wave_db("purge");
    let row = d.row("rail", json!({"actor":"user"}));
    let tag = row["logical_tags"][0].as_str().unwrap();
    d.run(
        &[
            "remember",
            "--json",
            r#"{"scope":"s","subject":"u","key":"k","witness":1}"#,
        ],
        "",
        true,
    );
    d.json(
        &["index", "--vectors", "-"],
        r#"{"witness_id":1,"vector":[1,2]}"#,
    );
    let manifest = d.0.join("store.db.read/vector/manifest");
    let bytes = fs::read(&manifest).unwrap();
    let mut m: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(m["version"], 4);
    m["version"] = json!(99);
    fs::write(&manifest, m.to_string()).unwrap();
    let preview = d.json(&["forget", "--logical", tag, "--format", "json"], "");
    let confirm = [
        "forget",
        "--logical",
        tag,
        "--format",
        "json",
        "--expected",
        preview["plan"].as_str().unwrap(),
    ];
    let blocked = || {
        d.run(&confirm, "", false);
        assert!(!d.0.join("trust/intent").exists());
        assert!(fs::read(d.0.join("trust/journal")).unwrap().is_empty());
        d.run(&["verify"], "", true);
    };
    blocked();
    fs::write(&manifest, bytes).unwrap();
    let original = manifest.metadata().unwrap().permissions();
    let mut denied = original.clone();
    denied.set_readonly(true);
    fs::set_permissions(&manifest, denied).unwrap();
    blocked();
    fs::set_permissions(&manifest, original).unwrap();
    let dir = d.0.join("store.db.read/media");
    fs::create_dir(&dir).unwrap();
    let media = dir.join("test.db");
    Connection::open(&media).unwrap().execute_batch("CREATE TABLE manifest(id,s,root,epoch,version); INSERT INTO manifest VALUES(zeroblob(32),1,zeroblob(32),0,99); CREATE TABLE media(u)").unwrap();
    blocked();
    fs::remove_file(media).unwrap();
    let result = d.json(&confirm, "");
    assert_eq!(result["erased_witness_ids"], json!([1]));
    assert_eq!(result["retired_action_ids"], json!([1]));
    assert_eq!(result["erased_units"], 1);
    assert_eq!(result["keys_destroyed"], 1);
    assert_eq!(result["projections_purged"], true);
    assert_eq!(result["key_location"], "same_file");
    assert_eq!(result["prior_copies"], "not_addressed");
    assert_eq!(result["plaintext_unerasable"][0], "host logs");
    d.run(&["index", "--recover"], "", true);
    assert_eq!(d.json(&["open", "1"], "")["evidence"], json!([]));
    d.run(&["verify"], "", true);
}

#[cfg(windows)]
#[test]
fn windows_init_and_handle_identity() {
    let d = wave_db("win");
    assert!(d.0.join("trust/cli.lock").is_file());
    let path = d.0.join("store.db");
    let id = shilu_store::windows_file_identity(&path).unwrap();
    assert_eq!(id, shilu_store::windows_file_identity(&path).unwrap());
    fs::copy(&path, d.0.join("copy")).unwrap();
    assert_ne!(
        id,
        shilu_store::windows_file_identity(&d.0.join("copy")).unwrap()
    );
}

#[test]
fn shadow_build_can_progress_with_shared_cli_readers() {
    use std::time::{Duration, Instant};
    let d = wave_db("shadow");
    d.row("Juniper", json!({}));
    #[cfg(unix)]
    let gate = fs::File::open(d.0.join("trust")).unwrap();
    #[cfg(not(unix))]
    let gate = fs::File::open(d.0.join("trust/cli.lock")).unwrap();
    gate.lock_shared().unwrap();
    let dir = d.0.join("store.db.read");
    let mut child = Command::new(env!("CARGO_BIN_EXE_shilu"))
        .current_dir(&d.0)
        .args(["--db", "store.db", "--trust", "trust", "index", "--rebuild"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let staged = || {
        fs::read_dir(&dir).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".read.db.rebuild-")
        })
    };
    while !staged() && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(2));
    }
    let built = staged();
    if built {
        assert_eq!(d.json(&["locate", "Juniper"], "")["total"], 1);
    }
    gate.unlock().unwrap();
    assert!(child.wait().unwrap().success());
    assert!(built && !staged());
    assert_eq!(d.json(&["locate", "Juniper"], "")["total"], 1);
    for db in [d.sql(), d.index()] {
        assert_eq!(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "delete"
        );
    }
}

#[test]
fn file_head_includes_erased_revisions_and_legacy_sha() {
    let d = wave_db("legacy");
    fs::write(d.0.join("file.txt"), "one").unwrap();
    let args = ["import", "file.txt", "--source", "shared"];
    let old = json!({"namespace":"file","source":"shared","text":"one"});
    d.json(&["import", "--jsonl", "-"], &old.to_string());
    assert!(d.run(&args, "", true).contains("committed_s=1"));
    let newer = json!({"namespace":"file","source":"shared","text":"two","logical":"separate","auto_parent":true});
    let v = d.json(&["import", "--jsonl", "-"], &newer.to_string());
    d.forget(&v["logical_tags"][0]);
    d.run(&args, "", true);
    assert_eq!(
        d.sql()
            .query_row("SELECT parent_r FROM revision WHERE r=3", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    d.run(&["verify"], "", true);
}
