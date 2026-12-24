//! Subprocess tests against disposable, independently signed stores.
use rusqlite::Connection;
use serde_json::{Value, json};
use shilu_core::{Hash, hash};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

const DB: &str = "canonical.db";
const READ: &str = "canonical.db.read/read.db";
const LOCAL: &str = "canonical.db.read/ephemeral.db";
const SOURCE: &str = "private-source-canary";
const DERIVED: &str = "private-derived-canary";

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// Cover empty directories and transient creations (directory change time) too.
#[derive(Debug, PartialEq)]
struct Entry {
    #[cfg(unix)]
    inode: u64,
    #[cfg(unix)]
    changed: (i64, i64),
    modified: std::time::SystemTime,
    digest: Option<Hash>,
}

fn snapshot(path: &Path) -> BTreeMap<PathBuf, Entry> {
    let mut tree = BTreeMap::new();
    let stat = path.symlink_metadata().unwrap();
    if stat.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            tree.extend(snapshot(&entry.unwrap().path()));
        }
    }
    tree.insert(
        path.to_owned(),
        Entry {
            #[cfg(unix)]
            inode: stat.ino(),
            #[cfg(unix)]
            changed: (stat.ctime(), stat.ctime_nsec()),
            modified: stat.modified().unwrap(),
            digest: stat.is_file().then(|| hash(fs::read(path).unwrap())),
        },
    );
    tree
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "doctor-path-canary-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn command(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_shilu"))
            .current_dir(&self.0)
            .args(["--db", DB, "--trust", "trust"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn setup(&self, args: &[&str], input: &str) -> String {
        let out = self.command(args, input.as_bytes());
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn seeded() -> Self {
        let f = Self::new();
        f.setup(&["init"], "");
        let row = json!({"namespace":"file","source":"one","text":SOURCE,
                         "bindings":[{"subject":"private-subject-canary"}]});
        f.setup(&["import", "--jsonl", "-"], &row.to_string());
        f
    }

    fn seal(&self) {
        let input = json!({"theta":"ab".repeat(32),"result_kind":"fact",
                           "witnesses":[1],"text":DERIVED});
        self.setup(&["memo", "seal", "--json", "-"], &input.to_string());
    }

    fn check(&self, args: &[&str], failure: Option<&str>) -> Value {
        let before = snapshot(&self.0);
        let out = self.command(args, b"");
        assert_eq!(snapshot(&self.0), before, "doctor mutated the fixture");
        assert!(out.stderr.is_empty(), "unexpected stderr");
        let text = String::from_utf8(out.stdout).unwrap();
        for forbidden in [
            "canary",
            "ab".repeat(32).as_str(),
            &hex::encode(hash(SOURCE)),
        ] {
            assert!(!text.contains(forbidden), "sensitive report");
        }
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            out.status.code(),
            Some(i32::from(failure.is_some())),
            "{report}"
        );
        assert_eq!(report["ok"], failure.is_none());
        if let Some(name) = failure {
            assert_eq!(report["check"], name, "{report}");
            assert!(!report["action"].as_str().unwrap().is_empty());
        }
        report
    }

    fn ok(&self) -> Value {
        self.check(&["doctor"], None)
    }

    fn fail(&self, name: &str) {
        self.check(&["doctor"], Some(name));
    }

    fn mutate(&self, path: &str, sql: &str, failure: &str) {
        let file = self.0.join(path);
        let good = fs::read(&file).unwrap();
        Connection::open(&file).unwrap().execute_batch(sql).unwrap();
        self.fail(failure);
        fs::write(file, good).unwrap();
        self.ok();
    }
}

#[test]
fn missing_empty_and_pending_stores_are_never_initialized_or_recovered() {
    let f = Fixture::new();
    f.fail("binding");
    f.setup(&["init"], "");
    assert_eq!(f.ok()["projection"], "empty_store");
    fs::write(f.0.join("trust/intent"), b"canary").unwrap();
    f.fail("erasure");
}

#[test]
fn canonical_binding_waterline_and_domain_are_independently_checked() {
    let f = Fixture::seeded();
    let report = f.ok();
    assert_eq!(report["waterline"], 1);
    assert_eq!(report["bindings"], 1);
    assert_eq!(report["domain"]["blind_checked"], true);
    assert_eq!(report["memo"], "absent");
    let db = f.0.join(DB);
    let domain: Hash = Connection::open(&db)
        .unwrap()
        .query_row("SELECT domain_id FROM store", [], |r| r.get(0))
        .unwrap();
    let encoded = hex::encode(domain);
    let pinned = f.check(&["doctor", "--expected-domain", &encoded], None);
    assert_eq!(pinned["domain"]["pinned"], true);
    assert!(!pinned.to_string().contains(&encoded));
    f.check(
        &["doctor", "--expected-domain", &"00".repeat(32)],
        Some("domain"),
    );
    f.mutate(DB, "UPDATE binding SET grade=grade+1", "integrity");
    f.mutate(DB, "PRAGMA user_version=8", "binding");
    f.mutate(
        DB,
        "UPDATE piece SET ciphertext=zeroblob(length(ciphertext))",
        "integrity",
    );

    let pins = f.0.join("trust/waterline");
    let good = fs::read(&pins).unwrap();
    let mut corrupt = good.clone();
    corrupt[0] ^= 1; // The latest pin still matches.
    fs::write(&pins, corrupt).unwrap();
    f.fail("integrity");
    fs::write(&pins, good).unwrap();
    f.ok();

    let other = Fixture::seeded();
    fs::copy(&db, other.0.join(DB)).unwrap();
    other.fail("binding");
    let blind = f.0.join("trust/blind");
    fs::write(&blind, [0; 32]).unwrap();
    f.fail("domain");
    fs::remove_file(blind).unwrap();
    fs::remove_file(f.0.join("trust/seed")).unwrap();
    assert_eq!(f.ok()["domain"]["blind_checked"], false);
}

#[test]
fn read_drift_corruption_and_external_rebuild() {
    let f = Fixture::seeded();
    let read = f.0.join(READ);
    let old = fs::read(&read).unwrap();
    f.setup(&["clip", "second"], "");
    let current = fs::read(&read).unwrap();
    fs::write(&read, old).unwrap();
    f.fail("projection");
    fs::write(&read, current).unwrap();
    assert_eq!(f.ok()["projection"], "current");
    for sql in [
        "UPDATE manifest SET id=zeroblob(32)",
        "UPDATE manifest SET root=zeroblob(32)",
        "UPDATE manifest SET epoch=epoch+1",
        "UPDATE manifest SET version=version+1",
        "DELETE FROM doc WHERE w=2",
        "DROP TABLE doc",
    ] {
        f.mutate(READ, sql, "projection");
    }
    for bytes in [b"".as_slice(), b"canary invalid database"] {
        fs::write(&read, bytes).unwrap();
        f.fail("projection");
    }
    fs::remove_dir_all(read.parent().unwrap()).unwrap();
    f.fail("projection");
    f.setup(&["index", "--rebuild"], "");
    assert_eq!(f.ok()["waterline"], 2);
}

#[test]
fn vector_coverage_is_not_missing_evidence_but_foreign_metadata_is_rejected() {
    let f = Fixture::seeded();
    f.setup(
        &["index", "--vectors", "-"],
        r#"{"witness_id":1,"vector":[1,2]}"#,
    );
    assert_eq!(f.ok()["projection"], "manifest_and_vector_metadata");
    let path = f.0.join("canonical.db.read/vector/manifest");
    let original = fs::read(&path).unwrap();
    let mut manifest: Value = serde_json::from_slice(&original).unwrap();
    manifest["domain"] = json!(vec![0; 32]);
    fs::write(&path, manifest.to_string()).unwrap();
    f.fail("projection");
    fs::write(&path, original).unwrap();
    f.ok();
}

#[test]
fn refuses_wal_and_rollback_sidecars_without_touching_them() {
    let f = Fixture::seeded();
    f.seal();
    for (file, check) in [(DB, "binding"), (READ, "projection"), ("memo.db", "memo")] {
        let path = f.0.join(file);
        for suffix in ["-journal", "-wal", "-shm"] {
            let sidecar = f.0.join(format!("{file}{suffix}"));
            fs::write(&sidecar, "canary").unwrap();
            f.fail(check);
            fs::remove_file(sidecar).unwrap();
        }
        f.mutate(file, "PRAGMA journal_mode=WAL", check);
        assert!(path.is_file());
    }
}

#[test]
fn scoped_memo_authentication_and_separate_local_cache() {
    let f = Fixture::seeded();
    let required = ["doctor", "--memo-id", "1"];
    f.check(&required, Some("memo"));
    f.seal();
    let report = f.check(&required, None);
    f.check(&["doctor", "--memo-id", "invalid-canary"], Some("memo"));
    assert_eq!(report["memo"]["visible_verified"], 1);
    assert_eq!(report["memo"]["requested_verified"], true);
    assert_eq!(report["ephemeral"], "absent");
    let restricted = f.check(&["--allow", "clip", "doctor"], None);
    assert_eq!(restricted["memo"]["visible_verified"], 0);
    f.check(
        &["--allow", "clip", "doctor", "--memo-id", "1"],
        Some("memo"),
    );
    for sql in [
        "UPDATE memo_dependency SET quote_sha256=zeroblob(32)",
        "UPDATE sealed_memo SET ciphertext=zeroblob(length(ciphertext))",
        "UPDATE memo_manifest SET domain_id=zeroblob(32)",
    ] {
        f.mutate("memo.db", sql, "memo");
    }
    f.setup(&["memo", "reindex"], "");
    assert_eq!(f.ok()["ephemeral"], "verified");
    let local = f.0.join(LOCAL);
    let bytes = fs::read(&local).unwrap();
    let page = match u16::from_be_bytes([bytes[16], bytes[17]]) {
        1 => 65536,
        n => usize::from(n),
    };
    fs::write(&local, &bytes[..page]).unwrap();
    f.fail("ephemeral");
    fs::write(&local, b"corrupt").unwrap();
    f.fail("ephemeral");
    f.setup(&["memo", "reindex"], "");
    f.check(&required, None);
}

#[test]
fn restored_pre_erasure_files_cannot_pass_as_live_evidence() {
    let f = Fixture::seeded();
    f.seal();
    let memo = f.0.join("memo.db");
    let old_memo = fs::read(&memo).unwrap();
    let db = f.0.join(DB);
    let old_db = fs::read(&db).unwrap();
    let tag = hex::encode(
        shilu_store::Store::open(&db, &f.0.join("trust"), false)
            .unwrap()
            .logical_record(1)
            .unwrap(),
    );
    let preview = f.setup(&["forget", "--logical", &tag], "");
    let plan = preview.split_once("plan=").unwrap().1.trim();
    f.setup(&["forget", "--logical", &tag, "--expected", plan], "");
    let report = f.ok();
    assert_eq!(report["erasure"], json!({"epoch":1, "erased":1}));
    assert_eq!(report["live"], 0);
    let current = fs::read(&db).unwrap();
    fs::write(&db, old_db).unwrap();
    f.fail("binding");
    fs::write(&db, current).unwrap();
    f.mutate(
        DB,
        "UPDATE unit_key SET status=0,destroyed_s=NULL,key_bytes=zeroblob(32)",
        "integrity",
    );
    let clean = fs::read(&memo).unwrap();
    fs::write(&memo, old_memo).unwrap();
    f.fail("memo");
    f.check(&["doctor", "--memo-id", "1"], Some("memo"));
    fs::write(&memo, clean).unwrap();
    f.ok();
}
