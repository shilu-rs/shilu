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
