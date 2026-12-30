use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use shilu_read::*;
use shilu_store::{
    Store,
    memo::{self, CapabilityToken},
};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Fixture(PathBuf);
impl Fixture {
    fn create() -> Result<(Self, Store)> {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "memo-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p)?;
        let s = Store::init(&p.join("canonical.db"), &p.join("trust"), [0; 32])?;
        Ok((Self(p), s))
    }
    fn canonical(&self) -> PathBuf {
        self.0.join("canonical.db")
    }
    fn memo(&self) -> PathBuf {
        memo::paths(&self.canonical()).0
    }
    fn local(&self) -> PathBuf {
        memo::paths(&self.canonical()).1
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn grant(s: &Store, ns: &[&str]) -> Result<CapabilityToken> {
    s.capability(&Request::default().plan(s, &ns.iter().map(|x| x.to_string()).collect())?)
}
fn add(s: &mut Store, name: &str, ns: &str, text: &str) -> Result<()> {
    s.commit_revision(
        &SourceRevision::text(ns, name.as_bytes(), "1", text),
        hash(name),
    )?;
    Ok(())
}
fn ciphertext(path: &Path, id: Id) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok(Connection::open(path)?.query_row(
        "SELECT nonce,ciphertext FROM sealed_memo WHERE memo_id=?",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}
fn tables(path: &Path) -> Result<BTreeSet<String>> {
    Ok(Connection::open(path)?
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
fn verify_tables(path: &Path, expected: &[&str]) -> Result<()> {
    let got = tables(path)?;
    ensure!(
        got == expected.iter().map(|n| n.to_string()).collect(),
        "unclassified cache tables: {got:?}"
    );
    Ok(())
}

#[test]
fn destructive_restore_denies_revoked_inputs_and_preserves_surviving_ciphertext() -> Result<()> {
    let (f, mut s) = Fixture::create()?;
    add(&mut s, "a", "work", "alpha source proof")?;
    add(&mut s, "b", "personal", "beta source proof")?;
    add(&mut s, "c", "work", "gamma source proof")?;
    let cap = grant(&s, &["work", "personal"])?;
    let lost = s.seal(
        &cap,
        hash("join"),
        "summary",
        &[2, 1],
        "confidential-derived-needle",
    )?;
    let kept = s.seal(&cap, hash("stable"), "note", &[3], "persisting answer")?;
    s.unseal(&cap, lost.memo_id, |v| {
        ensure!(v.proof.len() == 2 && v.proof[0].quote_sha256 == hash("alpha source proof"));
        ensure!(v.json()["derived"] == true && v.json()["instruction_authority"] == "none");
        Ok(())
    })?;
    let before = ciphertext(&f.memo(), kept.memo_id)?;
    assert_eq!(s.rebuild_ephemeral(&cap)?, 2);
    verify_tables(
        &f.memo(),
        &[
            "memo_manifest",
            "sealed_memo",
            "memo_dependency",
            "memo_read_mark",
            "memo_decision",
        ],
    )?;
    verify_tables(
        &f.local(),
        &[
            "local_view",
            "local_fts",
            "local_fts_config",
            "local_fts_idx",
            "local_fts_data",
            "local_fts_docsize",
        ],
    )?;
    let bytes = fs::read(f.memo())?;
    for text in [
        "alpha source proof",
        "beta source proof",
        "confidential-derived-needle",
        "persisting answer",
        "personal",
    ] {
        assert!(!bytes.windows(text.len()).any(|v| v == text.as_bytes()));
    }
    let backup = f.0.join("backup");
    fs::copy(f.memo(), &backup)?;
    let mut index = Index::open(&location(&f.canonical()))?;
    index.sync(&s)?;
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut index, None)?)?;
    assert!(!f.local().exists());
    assert!(s.unseal(&cap, kept.memo_id, |_| Ok(())).is_err());
    let fresh = grant(&s, &["work", "personal"])?;
    assert_eq!(before, ciphertext(&f.memo(), kept.memo_id)?);
    let db = Connection::open(f.memo())?;
    for table in tables(&f.memo())? {
        if table != "memo_manifest" {
            let count: Id = db.query_row(
                &format!("SELECT count(*) FROM {table} WHERE memo_id=?"),
                [lost.memo_id],
                |r| r.get(0),
            )?;
            assert_eq!(count, 0, "{table}");
        }
    }
    assert!(!db.prepare("PRAGMA foreign_key_check")?.exists([])?);
    drop(db);
    fs::copy(backup, f.memo())?;
    assert!(s.unseal(&fresh, lost.memo_id, |_| Ok(())).is_err());
    assert!(
        s.seal(&fresh, hash("other"), "note", &[1], "recreate")
            .is_err()
    );
    s.unseal(&fresh, kept.memo_id, |v| {
        ensure!(v.text.as_str() == "persisting answer");
        Ok(())
    })?;
    assert_eq!(before, ciphertext(&f.memo(), kept.memo_id)?);
    assert_eq!(s.rebuild_ephemeral(&fresh)?, 1);
    let mut out = Vec::new();
    s.view(&fresh, "", 100, &mut out)?;
    let envelope: serde_json::Value = serde_json::from_slice(&out)?;
    assert_eq!(envelope["items"].as_array().unwrap().len(), 1);
    assert!(!envelope.to_string().contains("confidential-derived-needle"));
    assert!(!f.0.join("MEMORY_VIEW").exists() && !f.0.join("memory_diff.json").exists());
    Ok(())
}

#[test]
fn nonce_bounds_domain_and_authentication_are_enforced() -> Result<()> {
    let (f, mut s) = Fixture::create()?;
    for i in 0..33 {
        add(&mut s, &format!("source{i}"), "work", &format!("text{i}"))?;
    }
    let cap = grant(&s, &["work"])?;
    let theta = hash("operation");
    for invalid in [vec![], vec![1, 1], vec![0], (1..=33).collect()] {
        assert!(s.seal(&cap, theta, "summary", &invalid, "test").is_err());
    }
    let mut ids = (1..=32).collect::<Vec<Id>>();
    let first = s.seal(&cap, theta, "summary", &ids, "test")?;
    ids.reverse();
    let mut nonces = BTreeSet::new();
    for _ in 0..8 {
        let next = s.seal(&cap, theta, "summary", &ids, "test")?;
        assert_eq!(first, next);
        let (nonce, _) = ciphertext(&f.memo(), next.memo_id)?;
        assert_eq!(nonce.len(), 12);
        assert!(nonces.insert(nonce));
    }
    let other = grant(&s, &["ungranted"])?;
    assert!(s.unseal(&other, first.memo_id, |_| Ok(())).is_err());
    let (g, mut partner) = Fixture::create()?;
    add(&mut partner, "partner", "work", "text0")?;
    let p = grant(&partner, &["work"])?;
    assert!(s.unseal(&p, first.memo_id, |_| Ok(())).is_err());
    fs::copy(f.memo(), g.memo())?;
    assert!(partner.unseal(&p, first.memo_id, |_| Ok(())).is_err());
    assert!(partner.seal(&cap, theta, "note", &[1], "no").is_err());
    let db = Connection::open(f.memo())?;
    db.execute("UPDATE sealed_memo SET result_kind=2", [])?;
    assert!(s.unseal(&cap, first.memo_id, |_| Ok(())).is_err());
    db.execute("UPDATE sealed_memo SET result_kind=1", [])?;
    db.execute(
        "UPDATE memo_dependency SET quote_sha256=zeroblob(32) WHERE w=1",
        [],
    )?;
    assert!(s.unseal(&cap, first.memo_id, |_| Ok(())).is_err());
    db.execute(
        "UPDATE memo_dependency SET quote_sha256=? WHERE w=1",
        params![hash("text0")],
    )?;
    db.execute("DELETE FROM memo_dependency WHERE w=2", [])?;
    assert!(s.unseal(&cap, first.memo_id, |_| Ok(())).is_err());
    Ok(())
}

#[test]
fn registered_ocr_and_visual_caches_erase_all_scoped_rows() -> Result<()> {
    let (f, mut s) = Fixture::create()?;
    let mut image = SourceRevision::text(
        "work",
        b"graphic",
        "1",
        r#"{"ocr":"synthetic-removed-text"}"#,
    );
    image.units[0].kind = 2;
    image.units[0].witnesses[0].kind = 2;
    s.commit_revision(&image, hash("image"))?;
    let dir = location(&f.canonical());
    let mut index = Index::open(&dir)?;
    index.sync(&s)?;
    for name in ["ocr", "visual"] {
        let mut cache = media::Media::register(&dir, name, media::Ocr)?;
        cache.sync(&s)?;
    }
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut index, None)?)?;
    for entry in dir.join("media").read_dir()? {
        let path = entry?.path();
        verify_tables(&path, &["manifest", "media"])?;
        let db = Connection::open(&path)?;
        for table in tables(&path)? {
            if table != "manifest" {
                assert_eq!(
                    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get::<_, Id>(0))?,
                    0
                );
            }
        }
        assert!(
            !fs::read(path)?
                .windows(22)
                .any(|v| v == b"synthetic-removed-text")
        );
    }
    Ok(())
}

#[test]
fn interrupted_erasure_recovers_each_cache_and_denies_replays() -> Result<()> {
    use shilu_store::{ErasureSink, Stage};
    struct Crash(Stage);
    impl ErasureSink for Crash {
        fn stage(&mut self, stage: Stage) -> Result<()> {
            ensure!(self.0 != stage, "simulated interruption");
            Ok(())
        }
        fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
            Ok(p.digest())
        }
    }
    for stop in [
        Stage::Denied,
        Stage::KeysDestroyed,
        Stage::ProjectionsPurged,
    ] {
        let (f, mut s) = Fixture::create()?;
        add(&mut s, "a", "demo", "one")?;
        let cap = grant(&s, &["demo"])?;
        let receipt = s.seal(&cap, hash("operator"), "note", &[1], "secret")?;
        s.rebuild_ephemeral(&cap)?;
        let plan = s.prepare(s.logical_record(1)?)?;
        let digest = plan.plan().digest();
        assert!(s.revoke_with(plan, digest, &mut Crash(stop)).is_err());
        assert!(s.unseal(&cap, receipt.memo_id, |_| Ok(())).is_err());
        drop(s);
        let mut index = Index::open(&location(&f.canonical()))?;
        assert!(Store::recover(
            &f.canonical(),
            &f.0.join("trust"),
            &mut Managed::new(&mut index, None)?
        )?);
        let s = Store::open(&f.canonical(), &f.0.join("trust"), false)?;
        let fresh = grant(&s, &["demo"])?;
        assert!(s.unseal(&fresh, receipt.memo_id, |_| Ok(())).is_err());
        assert!(!f.local().exists());
        let db = Connection::open(f.memo())?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM sealed_memo", [], |row| row
                .get::<_, Id>(0))?,
            0
        );
    }
    Ok(())
}

#[test]
fn unseal_holds_the_disclosure_lock_until_the_consumer_returns() -> Result<()> {
    use std::{
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    let (f, mut s) = Fixture::create()?;
    add(&mut s, "u", "demo", "pinned")?;
    let cap = grant(&s, &["demo"])?;
    let receipt = s.seal(&cap, hash("view"), "fact", &[1], "proof")?;
    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    let (start, wait) = mpsc::channel();
    let (done, check) = mpsc::channel();
    let reader = Store::open(&f.canonical(), &f.0.join("trust"), false)?;
    let worker = thread::spawn(move || -> Result<()> {
        wait.recv_timeout(Duration::from_secs(5))?;
        s.revoke(plan, digest)?;
        done.send(())?;
        Ok(())
    });
    reader.unseal(&cap, receipt.memo_id, |m| {
        start.send(())?;
        let until = Instant::now() + Duration::from_secs(5);
        while !f.0.join("trust/intent").is_file() {
            ensure!(Instant::now() < until, "writer failed to start");
            thread::yield_now();
        }
        assert!(check.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(m.text.as_str(), "proof");
        Ok(())
    })?;
    worker.join().unwrap()?;
    check.recv_timeout(Duration::from_secs(5))?;
    assert!(reader.unseal(&cap, receipt.memo_id, |_| Ok(())).is_err());
    Ok(())
}

#[test]
fn corrupt_late_proof_or_foreign_file_cannot_release_any_prefix() -> Result<()> {
    let (f, mut s) = Fixture::create()?;
    add(&mut s, "a", "demo", "source one")?;
    let cap = grant(&s, &["demo"])?;
    let bad = s.seal(&cap, hash("first"), "note", &[1], "malformed")?;
    s.seal(
        &cap,
        hash("second"),
        "note",
        &[1],
        "never emit before validation",
    )?;
    Connection::open(f.memo())?.execute(
        "UPDATE memo_dependency SET quote_sha256=zeroblob(32) WHERE memo_id=?",
        [bad.memo_id],
    )?;
    let mut frame = Vec::new();
    assert!(s.view(&cap, "", 20, &mut frame).is_err());
    assert!(frame.is_empty());
    let (_other, mut second) = Fixture::create()?;
    add(&mut second, "a", "demo", "different")?;
    let second_cap = grant(&second, &["demo"])?;
    second.seal(&second_cap, hash("first"), "note", &[1], "foreign")?;
    fs::copy(_other.memo(), f.memo())?;
    assert!(s.view(&cap, "", 20, &mut frame).is_err());
    assert!(frame.is_empty());
    Ok(())
}

#[test]
fn empty_durable_file_broken_local_and_orphans_cannot_block_forget() -> Result<()> {
    for action in ["empty", "corrupt", "orphans", "reindex"] {
        let (f, mut s) = Fixture::create()?;
        add(&mut s, "a", "demo", "native")?;
        let cap = grant(&s, &["demo"])?;
        let mut index = Index::open(&location(&f.canonical()))?;
        index.sync(&s)?;
        if action == "empty" {
            fs::write(f.memo(), [])?;
        } else {
            s.seal(&cap, hash("kind"), "note", &[1], "one")?;
        }
        if matches!(action, "corrupt" | "reindex") {
            fs::write(f.local(), b"not sqlite")?;
        }
        for ext in ["-wal", "-shm", "-journal"] {
            fs::write(
                f.local().with_file_name(format!("ephemeral.db{ext}")),
                b"stale",
            )?;
        }
        if action == "reindex" {
            assert_eq!(s.rebuild_ephemeral(&cap)?, 1);
            assert_eq!(
                Connection::open(f.local())?.query_row(
                    "SELECT count(*) FROM local_view",
                    [],
                    |r| r.get::<_, Id>(0)
                )?,
                1
            );
        }
        let plan = s.prepare(s.logical_record(1)?)?;
        let digest = plan.plan().digest();
        s.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
        s.verify()?;
        assert!(!f.0.join("trust/intent").exists());
        assert!(!f.local().exists());
        for ext in ["-wal", "-shm", "-journal"] {
            assert!(
                !f.local()
                    .with_file_name(format!("ephemeral.db{ext}"))
                    .exists()
            );
        }
    }
    Ok(())
}

#[path = "memo/verification.rs"]
mod memo_verification;
