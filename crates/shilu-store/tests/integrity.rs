use anyhow::Result;
use rusqlite::Connection;
use shilu_core::*;
use shilu_store::Store;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Fixture {
    root: PathBuf,
    db: PathBuf,
    trust: PathBuf,
}
impl Fixture {
    fn init() -> Result<(Self, Store)> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "shilu-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&root)?;
        let db = root.join("canonical.db");
        let trust = root.join("trust");
        let store = Store::init(&db, &trust, [0; 32])?;
        Ok((Self { root, db, trust }, store))
    }
    fn verify(&self) -> Result<()> {
        Store::open(&self.db, &self.trust, false)?.verify()?;
        Ok(())
    }
    fn edit(&self, sql: &str) -> Result<()> {
        Connection::open(&self.db)?.execute_batch(sql)?;
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn doc(n: &str) -> SourceRevision {
    SourceRevision::text("mail", n.as_bytes(), "v1", "private 确认")
}
#[test]
fn mutations_fail_closed() -> Result<()> {
    for sql in [
        "UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=0",
        "UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=-1",
        "DELETE FROM piece",
        "DELETE FROM unit_key",
        "UPDATE unit_key SET key_bytes=randomblob(32)",
        "UPDATE unit_key SET key_bytes=NULL,status=1,destroyed_s=1; DELETE FROM piece",
        "UPDATE witness SET observed_us=7",
        "UPDATE unit SET cipher_root=randomblob(32)",
        "UPDATE revision SET raw_len=1",
        "UPDATE batch SET recorded_us=100",
        "UPDATE store SET store_id=randomblob(32)",
        "UPDATE store SET domain_id=randomblob(32)",
        "CREATE TABLE extra(x TEXT) STRICT",
        "PRAGMA user_version=6",
    ] {
        let (f, mut store) = Fixture::init()?;
        store.commit_revision(&doc("a"), hash(b"a"))?;
        drop(store);
        f.verify()?;
        f.edit(sql)?;
        assert!(f.verify().is_err(), "{sql}");
    }
    Ok(())
}
#[test]
fn rollback_including_old_signed_checkpoint_is_refused() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("a"), hash("a"))?;
    let saved = fs::read(&f.db)?;
    let old = fs::read(f.trust.join("checkpoint"))?;
    let plan = store.prepare(store.logical_record(1)?)?;
    let d = plan.plan().digest();
    store.revoke(plan, d)?;
    drop(store);
    f.verify()?;
    fs::write(&f.db, saved)?;
    assert!(f.verify().is_err());
    fs::write(f.trust.join("checkpoint"), old)?;
    fs::write(f.trust.join("journal"), b"")?;
    assert!(f.verify().is_err());
    Ok(())
}
#[test]
fn forged_journal_receipt_and_resurrection_fail() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("a"), hash("a"))?;
    let plan = store.prepare(store.logical_record(1)?)?;
    let d = plan.plan().digest();
    store.revoke(plan, d)?;
    let mut next = doc("a");
    next.version = "2".into();
    assert!(store.commit_revision(&next, hash("new")).is_err());
    drop(store);
    f.verify()?;
    let path = f.trust.join("journal");
    let mut signed = fs::read(&path)?;
    signed[30] ^= 1;
    fs::write(&path, &signed)?;
    assert!(f.verify().is_err());
    signed[30] ^= 1;
    fs::write(&path, &signed)?;
    f.verify()?;
    f.edit("UPDATE unit_key SET status=0,key_bytes=randomblob(32),destroyed_s=NULL")?;
    assert!(f.verify().is_err());
    f.edit("UPDATE unit_key SET status=1,key_bytes=NULL,destroyed_s=2; INSERT INTO piece VALUES(1,0,1,1,zeroblob(16))")?;
    assert!(f.verify().is_err());
    f.edit("DELETE FROM piece;DELETE FROM erasure_effect WHERE stage=1")?;
    assert!(f.verify().is_err());
    Ok(())
}
#[test]
fn noncontiguous_ownership_and_cas() -> Result<()> {
    let (_f, mut s) = Fixture::init()?;
    let mut rev = SourceRevision::text("mail", b"a", "1", "ABCDEF");
    let a = &mut rev.units[0];
    a.ranges = vec![0..2, 4..6];
    a.witnesses[0].span = 4..6;
    a.private = vec![11; 130000];
    let mut b = doc("b").units.remove(0);
    b.ranges[0] = 2..4;
    b.witnesses[0].span = 2..4;
    rev.units.push(b);
    for x in [1..4, 3..4] {
        let mut bad = rev.clone();
        bad.units[1].ranges[0] = x;
        assert!(s.commit_revision(&bad, hash("a")).is_err())
    }
    let receipt = s.commit_revision(&rev, hash("a"))?;
    assert_eq!(s.commit_revision(&rev, hash("a"))?.root, receipt.root);
    assert!(s.commit_revision(&doc("bad"), hash("a")).is_err());
    assert_eq!(s.verify()?.private_bytes, 130000);
    let logical = s.logical_record(1)?;
    let plan = s.prepare(logical)?;
    let digest = plan.plan().digest();
    let mut next = doc("a");
    next.version = "2".into();
    next.parent = Some(1);
    s.commit_revision(&next, hash("b"))?;
    assert!(s.revoke(plan, digest).is_err());
    let plan = s.prepare(logical)?;
    assert_eq!(plan.plan().targets, [1, 3]);
    assert!(s.revoke(plan, [0; 32]).is_err());
    let plan = s.prepare(logical)?;
    let d = plan.plan().digest();
    s.revoke(plan, d)?;
    let report = s.verify()?;
    assert_eq!((report.erased, report.live, report.bytes), (2, 1, 2));
    Ok(())
}
#[test]
fn dependencies_are_directional_and_cycles_terminate() -> Result<()> {
    let (_f, mut store) = Fixture::init()?;
    store.commit_revisions(hash("bulk"), hash("request"), |w| {
        for id in ["a", "b", "c", "d"] {
            w.commit_revision(&doc(id))?;
        }
        for (src, dst) in [(2, 1), (3, 2), (2, 3), (3, 4)] {
            w.dependency(&Dependency {
                src,
                dst,
                relation: Relation::DependsOn,
            })?
        }
        Ok(())
    })?;
    let p = store.prepare(store.logical_record(1)?)?;
    assert_eq!(p.plan().targets, [1, 2, 3]);
    let d = p.plan().digest();
    store.revoke(p, d)?;
    assert_eq!(store.verify()?.live, 1);
    Ok(())
}
#[test]
fn proof_and_keys_are_domain_separated() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    let (_other, s2) = Fixture::init()?;
    let t = store.tag("actor", "", b"name")?;
    assert_ne!(t, s2.tag("actor", "", b"name")?);
    assert_ne!(t, store.tag("subject", "", b"name")?);
    let sig = store.attest(b"report")?;
    store.check_proof(b"report", &sig)?;
    assert!(store.check_proof(b"changed", &sig).is_err());
    store.commit_revision(&doc("a"), hash("a"))?;
    assert!(store.check_proof(b"report", &sig).is_err());
    fs::remove_file(f.trust.join("seed"))?;
    fs::remove_file(f.trust.join("blind"))?;
    f.verify()?;
    Ok(())
}
#[test]
fn atomic_stream_rejects_missing_dependency_and_empty_witness() -> Result<()> {
    let origin = hash("migration");
    let (f, _) = Fixture::init()?;
    let mut s = Store::init(&f.root.join("new.db"), &f.root.join("other"), origin)?;
    let bad = s.commit_revisions(origin, origin, |w| {
        w.commit_revision(&doc("a"))?;
        w.dependency(&Dependency {
            src: 1,
            dst: 3,
            relation: Relation::DependsOn,
        })
    });
    assert!(bad.is_err());
    assert_eq!(s.verify()?.seq, 0);
    let mut v = doc("a");
    v.units[0].witnesses.clear();
    assert!(s.commit_revision(&v, hash("empty")).is_err());
    Ok(())
}

#[test]
fn signer_failure_cannot_advance_the_database() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    fs::remove_file(f.trust.join("seed"))?;
    assert!(store.commit_revision(&doc("x"), hash("x")).is_err());
    assert_eq!(store.verify()?.seq, 0);
    Ok(())
}
#[test]
fn corrupted_rows_never_form_an_erasure_plan() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("x"), hash("x"))?;
    let tag = store.logical_record(1)?;
    f.edit("UPDATE witness SET kind=123")?;
    assert!(store.prepare(tag).is_err());
    Ok(())
}

#[test]
fn keyed_stream_rolls_back_and_replays_across_batches() -> Result<()> {
    let (f, mut s) = Fixture::init()?;
    let row = |key: &str, source: &str| (hash(key), doc(source));
    assert!(
        s.commit_keyed_revisions(&[row("a", "1"), row("b", "1")])
            .is_err()
    );
    assert_eq!(s.current()?.0, 0);
    f.verify()?;
    let batch = [row("a", "1"), row("b", "2"), row("a", "1")];
    let (seq, n, ids) = s.commit_keyed_revisions(&batch)?;
    assert_eq!((seq, n, ids), (2, 2, vec![vec![1], vec![2], vec![1]]));
    assert_eq!(s.commit_keyed_revisions(&batch)?.1, 0);
    assert_eq!(
        s.commit_keyed_revisions(&[row("b", "2"), row("c", "3")])?,
        (3, 1, vec![vec![2], vec![3]])
    );
    assert!(
        s.commit_keyed_revisions(&[row("d", "4"), row("a", "5")])
            .is_err()
    );
    assert_eq!(s.current()?.0, 3);
    let db = Connection::open(&f.db)?;
    assert_eq!(
        db.query_row(
            "SELECT count(DISTINCT key_bytes) FROM unit_key WHERE length(key_bytes)=32",
            [],
            |r| r.get::<_, Id>(0)
        )?,
        3
    );
    f.verify()
}
