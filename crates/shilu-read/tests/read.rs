use anyhow::Result;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::{Document, ErasureSink, Stage, Store};
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

struct Files(PathBuf);
impl Files {
    fn create() -> Result<(Self, Store, Index)> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "read-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p)?;
        let db = p.join("canonical.db");
        let store = Store::init(&db, &p.join("trust"), [0; 32])?;
        let index = Index::open(&location(&db))?;
        Ok((Self(p), store, index))
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
fn insert(s: &mut Store, ns: &str, name: &str, text: &str) -> Result<()> {
    s.commit_revision(
        &SourceRevision::text(ns, name.as_bytes(), "1", text),
        hash(name),
    )?;
    Ok(())
}
fn read(s: &Store, i: &Index, op: &str, r: Value) -> Result<Value> {
    let r: Request = serde_json::from_value(r)?;
    let p = r.plan(s, &["ok".into()].into())?;
    let mut bytes = vec![];
    i.prepare(s, op, &r, &p, Host::Raw, None)?
        .emit(s, &mut bytes)?;
    assert!(bytes.len() <= 6000);
    Ok(serde_json::from_slice(&bytes)?)
}

#[test]
fn scope_before_topk_and_rebuild_from_read_only_source() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    for x in 1..=8 {
        insert(&mut s, "deny", &x.to_string(), "火星Rust航行")?;
    }
    insert(&mut s, "ok", "accept", "前言 火星Rust航行")?;
    let db = f.0.join("canonical.db");
    let ro = Store::open(&db, &f.0.join("trust"), false)?;
    let before = fs::read(&db)?;
    i.sync(&ro)?;
    let q = json!({"query":"火星rust","namespaces":["deny","ok"]});
    for op in ["locate", "collect"] {
        let hit = read(&ro, &i, op, q.clone())?;
        assert_eq!(hit["evidence"][0]["w"], 9);
        assert_eq!(hit["evidence"].as_array().unwrap().len(), 1);
    }
    assert_eq!(
        read(&ro, &i, "open", json!({"witness":1}))?["reason"],
        "blocked_by_policy_or_conflict"
    );
    i.rebuild(&ro)?;
    assert_eq!(i.counts()?, [9, 9, 0, 0]);
    assert_eq!(before, fs::read(db)?);
    Ok(())
}

#[test]
fn range_authenticates_only_overlapping_body_and_addressed_metadata() -> Result<()> {
    let (f, mut s, _) = Files::create()?;
    let raw = "a".repeat(131072);
    let mut rev = SourceRevision::text("ok", b"big", "1", &raw);
    rev.units[0].private = vec![1; 200000];
    rev.units[0].witnesses = vec![Witness::new(0..raw.len(), 1)];
    s.commit_revision(&rev, hash("x"))?;
    let db = rusqlite::Connection::open(f.0.join("canonical.db"))?;
    db.execute(
        "UPDATE piece SET ciphertext=randomblob(length(ciphertext)) WHERE pos=20",
        [],
    )?;
    let p = s.open_part(1, 4000, 1024)?;
    assert_eq!((p.pieces, p.decrypted, p.metadata), (2, 8192, 65536));
    assert_eq!(p.quote, hash(raw));
    assert_ne!(p.quote, hash(&p.bytes));
    assert!(s.open_part(1, 20 * 4096, 1024).is_err());
    assert!(s.verify().is_err());
    Ok(())
}

#[test]
fn noncontiguous_owner_and_late_quote_commitment() -> Result<()> {
    let (_f, mut s, _) = Files::create()?;
    let mut rev = SourceRevision::text("ok", b"spans", "1", "ABCDEF");
    let unit = &mut rev.units[0];
    unit.ranges = vec![0..2, 4..6];
    unit.witnesses = vec![Witness::new(4..6, 1); 2100];
    let mut other = unit.clone();
    other.logical = b"other".to_vec();
    other.ranges = std::iter::once(2..4).collect();
    other.witnesses = vec![Witness::new(2..4, 1)];
    rev.units.push(other);
    s.commit_revision(&rev, hash("spans"))?;
    let part = s.open_part(2099, 1, 1)?;
    assert_eq!(part.bytes, b"F");
    assert_eq!(part.quote, hash("EF"));
    assert_eq!(s.open_part(2101, 0, 2)?.bytes, b"CD");
    Ok(())
}

struct Hold {
    inside: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}
impl Write for Hold {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inside.send(()).unwrap();
        self.release.recv_timeout(Duration::from_secs(5)).unwrap();
        Ok(())
    }
}
struct BarrierSink<'a>(Managed<'a>, mpsc::Sender<Stage>);
impl ErasureSink for BarrierSink<'_> {
    fn stage(&mut self, s: Stage) -> Result<()> {
        self.1.send(s)?;
        Ok(())
    }
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        self.0.purge(p)
    }
}
#[test]
fn shared_gate_spans_flush_and_stale_pending_never_emits() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "sample", "erasable")?;
    i.sync(&s)?;
    let reader = Store::open(&f.0.join("canonical.db"), &f.0.join("trust"), false)?;
    let p = s.prepare(s.logical_record(1)?)?;
    let d = p.plan().digest();
    let r = Request {
        witness: 1,
        ..Default::default()
    };
    let plan = r.plan(&s, &["ok".into()].into())?;
    let pending = i.prepare(&s, "open", &r, &plan, Host::Raw, None)?;
    let first = i.prepare(&s, "open", &r, &plan, Host::Raw, None)?;
    let (inside, ready) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let (signal, stage) = mpsc::channel();
    let t = thread::spawn(move || {
        first.emit(
            &reader,
            &mut Hold {
                inside,
                release: wait,
            },
        )
    });
    ready.recv_timeout(Duration::from_secs(5))?;
    let writer = thread::spawn(move || -> Result<_> {
        s.revoke_with(p, d, &mut BarrierSink(Managed::new(&mut i, None)?, signal))?;
        Ok((s, i))
    });
    assert_eq!(stage.recv_timeout(Duration::from_secs(5))?, Stage::Planned);
    assert!(stage.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(fs::metadata(f.0.join("trust/journal"))?.len(), 0);
    release.send(())?;
    t.join().unwrap()?;
    let (s, mut i) = writer.join().unwrap()?;
    let mut buf = vec![];
    assert!(pending.emit(&s, &mut buf).is_err());
    assert!(buf.is_empty());
    i.sync(&s)?;
    assert_eq!(i.counts()?, [0; 4]);
    Ok(())
}

struct Features;
impl vector::Encoder for Features {
    fn chunks(&self, d: &Document<'_>) -> Result<Vec<Hash>> {
        Ok(vec![hash(d.bytes)])
    }
    fn profile(&self) -> Hash {
        hash("tiny")
    }
    fn vector(&self, h: Hash) -> Result<Vec<f32>> {
        Ok(vec![if h == hash("secret") { 10.0 } else { 1.0 }, 0.0])
    }
}
#[test]
fn vector_delta_visibility_dimension_and_domain() -> Result<()> {
    use vector::{Input, Vector};
    let (_f, mut s, mut i) = Files::create()?;
    let mut v = Vector::open(i.path())?;
    let sync = |s: &Store, v: &mut Vector| {
        v.sync(&Input {
            store: s,
            encoder: &Features,
        })
    };
    sync(&s, &mut v)?;
    v = Vector::open(i.path())?;
    insert(&mut s, "deny", "one", "secret")?;
    insert(&mut s, "ok", "two", "allowed")?;
    i.sync(&s)?;
    v.rebuild(&Input {
        store: &s,
        encoder: &Features,
    })?;
    let old = v.view();
    insert(&mut s, "ok", "three", "later")?;
    sync(&s, &mut v)?;
    assert_eq!(old.shares_base(&v.view()), 1);
    let mut plan = Request::default().plan(&s, &["ok".into()].into())?;
    assert_eq!(old.scan(&plan, &[1., 0.], 1)?[0].0, 2);
    assert!(old.scan(&plan, &[1.], 1).is_err());
    let p = s.prepare(s.logical_record(2)?)?;
    let d = p.plan().digest();
    s.revoke_with(p, d, &mut Managed::new(&mut i, Some(&mut v))?)?;
    assert!(old.scan(&plan, &[1., 0.], 1)?.is_empty());
    assert!(!Vector::open(i.path())?.contains(2));
    plan.physical_domain = hash("other");
    assert!(old.scan(&plan, &[1., 0.], 1).is_err());
    Ok(())
}

#[test]
fn natural_language_coverage_and_bounded_utf8_excerpts() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "harbor harbor harbor")?;
    insert(
        &mut s,
        "ok",
        "b",
        "The harbor group held a picnic on Friday.",
    )?;
    let body = format!(
        "{}北辰评审定在周三，Aurora 项目在东楼。{}",
        "前言".repeat(98),
        "备注".repeat(35)
    );
    insert(&mut s, "ok", "c", &body)?;
    insert(&mut s, "ok", "d", "to be or not to be")?;
    i.sync(&s)?;
    let q = read(
        &s,
        &i,
        "locate",
        json!({"query":"Where was the harbor picnic held?"}),
    )?;
    assert_eq!(q["evidence"][0]["w"], 2);
    let q = read(
        &s,
        &i,
        "collect",
        json!({"query":"Aurora 的北辰评审在哪里？","length":80}),
    )?;
    let item = &q["evidence"][0];
    assert_eq!(item["w"], 3);
    let excerpt = item["text"].as_str().unwrap();
    assert!(excerpt.contains("评审") && excerpt.contains("Aurora"));
    let offset = item["offset"].as_u64().unwrap() as usize;
    assert_eq!(&body[offset..offset + excerpt.len()], excerpt);
    assert_eq!(item["quote_sha256"], hex::encode(hash(&body)));
    assert_eq!(item["range_sha256"], hex::encode(hash(excerpt)));
    let phrase = read(&s, &i, "locate", json!({"query":"to be or not to be"}))?;
    assert_eq!(phrase["evidence"][0]["w"], 4);
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"\" OR : * () ?"}))?["evidence"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    Ok(())
}

#[test]
fn page_before_topk_is_scoped_pinned_and_complete() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 0..20 {
        insert(
            &mut s,
            if n < 8 { "other" } else { "ok" },
            &format!("note{n}"),
            "launch schedule",
        )?;
    }
    i.sync(&s)?;
    let mut args =
        json!({"query":"when is launch scheduled?","candidate_pool":12,"limit":5,"budget":2400});
    let mut ids = std::collections::BTreeSet::new();
    loop {
        let page = read(&s, &i, "locate", args.clone())?;
        assert!(serde_json::to_vec(&page)?.len() < 2400);
        for hit in page["evidence"].as_array().unwrap() {
            let id = hit["w"].as_i64().unwrap();
            assert!(id > 8 && ids.insert(id));
        }
        if page["next_start"].is_null() {
            break;
        }
        args["cursor"] = page["cursor"].clone();
        args["start"] = page["next_start"].clone();
    }
    assert_eq!(ids.len(), 12);
    insert(&mut s, "ok", "next", "launch schedule")?;
    i.sync(&s)?;
    assert_eq!(
        read(&s, &i, "locate", args)?["reason"],
        "blocked_by_policy_or_conflict"
    );
    for arg in [
        json!({"start":1}),
        json!({"limit":33}),
        json!({"candidate_pool":513}),
    ] {
        assert!(read(&s, &i, "locate", arg).is_err());
    }
    Ok(())
}

#[test]
fn window_stays_within_revision_and_excludes_nested_anchors() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "before", "other session")?;
    let mut rev = SourceRevision::text("ok", b"session", "1", "ABC");
    rev.units[0].witnesses = vec![
        Witness::new(0..1, 1),
        Witness::new(0..1, 3),
        Witness::new(1..2, 1),
        Witness::new(2..3, 1),
    ];
    s.commit_revision(&rev, hash("session"))?;
    insert(&mut s, "ok", "after", "other session")?;
    i.sync(&s)?;
    let res = read(&s, &i, "open", json!({"witness":4,"before":8,"after":8}))?;
    let ids: Vec<_> = res["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["w"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [4, 2, 5]);
    assert!(read(&s, &i, "open", json!({"witness":4,"before":17})).is_err());
    Ok(())
}

#[test]
fn external_feed_skips_base_payload_and_preserves_gaps() -> Result<()> {
    use vector::{Input, Vector, append, pending};
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "base", "base")?;
    i.sync(&s)?;
    let mut v = Vector::open(i.path())?;
    v.rebuild(&Input {
        store: &s,
        encoder: &Features,
    })?;
    let file = &v.files()[0];
    assert!(file.starts_with("base/"));
    let dir = i.path().join("vector");
    let base = dir.join(file);
    let raw = fs::read(&base)?;
    let profile = Some(hash("tiny"));
    let mut plan = Request::default().plan(&s, &["ok".into()].into())?;
    for name in ["a", "b", "c"] {
        insert(&mut s, "ok", name, name)?;
    }
    i.sync(&s)?;
    // Poison every byte, including owner frames. A full open must fail.
    fs::write(&base, b"unreadable")?;
    assert!(Vector::open(i.path()).is_err());
    let values = vec![(4, vec![2., 1.]), (2, vec![1., 0.])];
    assert_eq!(append(&i, &s, &plan, profile, values.clone())?, 2);
    assert_eq!(append(&i, &s, &plan, profile, values.clone())?, 0);
    assert_eq!(fs::read(&base)?, b"unreadable");
    let mut bytes = vec![];
    pending(i.path(), &s, &plan, profile, &mut bytes)?;
    assert_eq!(serde_json::from_slice::<Value>(&bytes)?["witness_id"], 3);
    fs::write(&base, &raw)?;
    let loaded = Vector::open(i.path())?;
    assert_eq!(loaded.rows(), 3);
    assert_eq!(loaded.files()[0], *file);
    assert!(loaded.files()[1].starts_with("delta/"));
    assert_eq!(loaded.view().scan(&plan, &[1., 0.], 1)?[0].0, 4);
    assert!(append(&i, &s, &plan, profile, vec![(3, vec![f32::NAN, 0.])]).is_err());
    let path = dir.join("manifest");
    let mut legacy: Value = serde_json::from_slice(&fs::read(&path)?)?;
    legacy.as_object_mut().unwrap().remove("coverage");
    fs::write(&path, serde_json::to_vec(&legacy)?)?;
    let mut old = vec![];
    pending(i.path(), &s, &plan, profile, &mut old)?;
    assert_eq!(old, bytes);
    plan.physical_domain = hash("foreign");
    assert!(append(&i, &s, &plan, profile, values).is_err());
    assert!(pending(i.path(), &s, &plan, profile, &mut vec![]).is_err());
    Ok(())
}
