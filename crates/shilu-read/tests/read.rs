use anyhow::Result;
use rusqlite::Connection;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::{AuthorityExpectation, ErasureSink, Stage, Store};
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

fn read_host(s: &Store, i: &Index, op: &str, r: Value, host: Host) -> Result<Vec<u8>> {
    let r: Request = serde_json::from_value(r)?;
    let p = r.plan(s, &["ok".into()].into())?;
    let mut bytes = vec![];
    i.prepare(s, op, &r, &p, host, None)?.emit(s, &mut bytes)?;
    Ok(bytes)
}

#[test]
fn projected_supersede_and_erasure_keep_unknown_without_resurrection() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "old")?;
    insert(&mut s, "ok", "b", "new")?;
    let subject = s.subject("self")?;
    let actor = s.tag("actor", "", b"owner")?;
    let (seq, root) = s.current()?;
    let a = AuthorityAction {
        id: s.next_action()?,
        known: seq + 1,
        scope: "owner".into(),
        subject,
        key: "rule".into(),
        op: Op::Assert,
        actor,
        authority: 1,
        policy: 1,
        basis: 1,
        value: Some(1),
        target: None,
        from: 0,
        to: None,
    };
    s.append_authority_batch(
        std::slice::from_ref(&a),
        root,
        AuthorityExpectation {
            head_w: Some(0),
            sha256: None,
        },
    )?;
    let (seq, root) = s.current()?;
    let retire = AuthorityAction {
        id: s.next_action()?,
        known: seq + 1,
        scope: "owner".into(),
        subject,
        key: "rule".into(),
        op: Op::Retire,
        actor,
        authority: 1,
        policy: 2,
        basis: 2,
        value: None,
        target: Some(a.id),
        from: 0,
        to: None,
    };
    let replacement = AuthorityAction {
        id: retire.id + 1,
        op: Op::Assert,
        value: Some(2),
        target: None,
        ..retire.clone()
    };
    s.append_authority_batch(
        &[retire, replacement],
        root,
        AuthorityExpectation {
            head_w: Some(1),
            sha256: Some(hash("old")),
        },
    )?;
    i.sync(&s)?;
    let before = read(
        &s,
        &i,
        "resolve",
        json!({"scope":"owner","subject":"self","key":"rule","valid_at":0}),
    )?;
    assert_eq!(before["evidence"][0]["w"], 2);

    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    let after = read(
        &s,
        &i,
        "resolve",
        json!({"scope":"owner","subject":"self","key":"rule","valid_at":0}),
    )?;
    assert_eq!(after["unknown_after_erasure"], true);
    assert!(after["evidence"].as_array().unwrap().is_empty());
    Ok(())
}

fn metadata_revision(
    namespace: &str,
    source: &[u8],
    version: &str,
    text: &str,
    private: &[u8],
    observed: Id,
    occurred: Option<(Id, Id)>,
) -> SourceRevision {
    let mut rev = SourceRevision::text(namespace, source, version, text);
    rev.units[0].private = private.to_vec();
    rev.units[0].witnesses[0].observed = observed;
    rev.units[0].witnesses[0].occurred = occurred
        .map(|(from, to)| (Some(from), Some(to)))
        .unwrap_or((None, None));
    rev
}

#[test]
fn open_snaps_every_utf8_offset_and_hashes_returned_range() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let text = "猫海星".repeat(200);
    insert(&mut s, "ok", "utf8", &text)?;
    i.sync(&s)?;

    for requested_offset in 0..text.len() {
        let body = read(
            &s,
            &i,
            "open",
            json!({"witness": 1, "offset": requested_offset, "length": 8}),
        )?;
        let item = &body["evidence"][0];
        let returned_offset = item["offset"].as_u64().unwrap() as usize;
        let returned_length = item["length"].as_u64().unwrap() as usize;
        let returned = &text.as_bytes()[returned_offset..returned_offset + returned_length];
        assert!(returned_offset <= requested_offset);
        assert!(std::str::from_utf8(returned).is_ok());
        assert_eq!(item["text"], std::str::from_utf8(returned).unwrap());
        assert!(item.get("bytes_hex").is_none());
        assert_eq!(item["range_sha256"], hex::encode(hash(returned)));
        assert_eq!(item["quote_sha256"], hex::encode(hash(text.as_bytes())));
    }
    Ok(())
}

#[test]
fn version_3_coordinates_kind3_and_positive_perspective_contract() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let unknown = metadata_revision(
        "ok",
        b"aud-unknown",
        "1",
        "needle unknown",
        b"{}",
        200,
        None,
    );
    s.commit_revision(&unknown, hash("aud-unknown"))?;
    let bob = metadata_revision(
        "ok",
        b"aud-bob",
        "1",
        "needle bob",
        br#"{"family_kind":"structured_primary","audience":["bob"]}"#,
        150,
        Some((140, 145)),
    );
    s.commit_revision(&bob, hash("aud-bob"))?;
    let alice = metadata_revision(
        "ok",
        b"aud-alice",
        "1",
        "needle alice",
        br#"{"family_kind":"structured_primary","actor":"alice","audience":["alice"],"forward_origin":"direct"}"#,
        100,
        Some((90, 95)),
    );
    s.commit_revision(&alice, hash("aud-alice"))?;
    let mut anchor = SourceRevision::text("ok", b"anchor", "1", "nested anchor");
    anchor.units[0].kind = 3;
    anchor.units[0].witnesses[0].kind = 3;
    s.commit_revision(&anchor, hash("anchor"))?;
    i.sync(&s)?;
    assert_eq!(i.counts()?, [3, 3, 0, 0]);

    let global = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":1}),
    )?;
    assert_eq!(global["evidence"][0]["w"], 1);

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "perspective_in":["alice"], "candidate_pool":1, "fields":"index", "limit":64}),
    )?;
    assert!(body["unknown_count"].as_u64().unwrap() >= 1);
    assert_eq!(body["body_bytes_decrypted"], 0);
    assert_eq!(body["metadata_bytes_decrypted"], 0);
    assert_eq!(body["pieces"], 0);
    assert_eq!(body["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(body["evidence"][0]["w"], 3);
    assert!(
        !body["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| { item["w"] == 1 || item["w"] == 2 })
    );
    let empty_perspective = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "perspective_in":[]}),
    )?;
    assert!(empty_perspective["evidence"].as_array().unwrap().is_empty());
    assert!(empty_perspective["unknown_count"].as_u64().unwrap() >= 1);
    assert_eq!(body["evidence"][0]["family_kind"], "structured_primary");
    assert_eq!(body["evidence"][0]["time_basis"], "occurred");

    let excerpt = read(&s, &i, "open", json!({"witness":3, "length":64}))?;
    let item = &excerpt["evidence"][0];
    assert_eq!(item["actor"], "alice");
    assert_eq!(item["audience"], json!(["alice"]));
    assert_eq!(item["forward_origin"], "direct");
    assert_eq!(item["occurred_from"], 90);
    let untagged = read(&s, &i, "open", json!({"witness":1, "length":64}))?;
    let untagged_item = &untagged["evidence"][0];
    assert!(untagged_item.get("occurred_from").is_none());
    assert!(untagged_item.get("actor").is_none());
    assert!(untagged_item.get("audience").is_none());
    assert!(untagged_item.get("head_erased").is_none());
    assert!(untagged_item.get("forward_origin").is_none());

    let strict = read(
        &s,
        &i,
        "collect",
        json!({"query":"needle", "time_from":90, "time_to":100, "strict_time":true}),
    )?;
    assert_eq!(strict["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(strict["evidence"][0]["w"], 3);
    assert!(
        Request {
            time_from: Some(10),
            time_to: Some(9),
            ..Default::default()
        }
        .plan(&s, &["ok".into()].into())
        .is_err()
    );

    let err = read(&s, &i, "locate", json!({"query":"anchor", "kind":3}));
    assert!(err.is_err());
    let opened = read(&s, &i, "open", json!({"witness":4, "length":64}))?;
    assert_eq!(opened["evidence"][0]["text"], "nested anchor");
    Ok(())
}

#[test]
fn kind3_projection_nulls_metadata_and_purge_preserves_chain_heads() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut anchor = SourceRevision::text("ok", b"anchor", "1", "nested anchor");
    anchor.units[0].kind = 3;
    anchor.units[0].witnesses[0].kind = 3;
    s.commit_revision(&anchor, hash("anchor"))?;

    let mut old = SourceRevision::text("ok", b"chain", "1", "old chain");
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("chain-old"))?;
    let mut latest = SourceRevision::text("ok", b"chain", "2", "latest chain");
    latest.parent = Some(2);
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("chain-latest"))?;
    i.sync(&s)?;

    let db = Connection::open(i.path().join("read.db"))?;
    let nulls: (bool, bool, bool, bool, bool, bool) = db.query_row(
        "SELECT source IS NULL,family_hi IS NULL,actor IS NULL,forward_origin IS NULL,occurred_from IS NULL,occurred_to IS NULL FROM doc WHERE w=1",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )?;
    assert_eq!(nulls, (true, true, true, true, true, true));
    assert_eq!(i.counts()?, [2, 2, 0, 0]);
    assert_eq!(
        db.query_row("SELECT count(*) FROM chain_head", [], |row| {
            row.get::<_, usize>(0)
        })?,
        1
    );
    drop(db);

    let opened = read(&s, &i, "open", json!({"witness":1, "length":64}))?;
    assert_eq!(opened["evidence"][0]["text"], "nested anchor");

    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    assert_eq!(i.counts()?, [2, 2, 0, 0]);
    let db = Connection::open(i.path().join("read.db"))?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM doc WHERE w=1", [], |row| {
            row.get::<_, usize>(0)
        })?,
        0
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM chain_head", [], |row| {
            row.get::<_, usize>(0)
        })?,
        1
    );
    let purged = read(&s, &i, "open", json!({"witness":1}))?;
    assert_eq!(purged["reason"], "blocked_by_policy_or_conflict");
    assert!(purged["evidence"].as_array().unwrap().is_empty());
    Ok(())
}

#[test]
fn recent_collapse_sorts_only_the_relevance_window() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut strong = SourceRevision::text("ok", b"strong", "1", "signal rare anchor");
    strong.units[0].witnesses[0].observed = 1;
    s.commit_revision(&strong, hash("strong"))?;
    for n in 0..60 {
        let mut weak = SourceRevision::text("ok", format!("weak-{n}").as_bytes(), "1", "signal");
        weak.units[0].witnesses[0].observed = 1000 + n;
        s.commit_revision(&weak, hash(format!("weak-{n}")))?;
    }
    i.sync(&s)?;

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"signal rare anchor", "collapse":"source", "order":"recent", "limit":1}),
    )?;
    assert!(body["evidence"][0]["w"].as_i64().unwrap() <= 48);
    Ok(())
}

#[test]
fn batch_open_is_atomic_and_request_exclusions_are_rejected() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "alpha")?;
    insert(&mut s, "ok", "b", "beta")?;
    i.sync(&s)?;
    let opened = read(&s, &i, "open", json!({"witnesses":[1,2], "length":16}))?;
    assert_eq!(
        opened["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["w"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2]
    );
    let denied = read(&s, &i, "open", json!({"witnesses":[1,999]}))?;
    assert_eq!(denied["reason"], "blocked_by_policy_or_conflict");
    assert!(
        serde_json::from_value::<Request>(json!({"query":"alpha", "not_in_audience":["x"]}))
            .is_err()
    );
    Ok(())
}

#[test]
fn batch_open_keeps_fitting_prefix_when_budget_truncates() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 0..4 {
        insert(&mut s, "ok", &format!("wide-{n}"), &"x".repeat(1400))?;
    }
    i.sync(&s)?;
    let opened = read(
        &s,
        &i,
        "open",
        json!({"witnesses":[1,2,3,4], "length":1400}),
    )?;
    assert_eq!(opened["reason"], "budget_truncated");
    assert_eq!(opened["evidence"].as_array().unwrap().len(), 3);
    assert_eq!(
        opened["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["w"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    Ok(())
}

#[path = "read/revision.rs"]
mod read_revision;
fn chunked_revision(
    version: &str,
    source: &[u8],
    parent: Option<Id>,
    target: &str,
) -> SourceRevision {
    let chunks = ["header", target];
    let raw = chunks.concat();
    let mut revision = SourceRevision {
        namespace: "ok".into(),
        source: source.into(),
        version: version.into(),
        parent,
        format: 1,
        access: "local".into(),
        raw: raw.as_bytes().into(),
        units: vec![],
    };
    let mut offset = 0;
    for (index, chunk) in chunks.into_iter().enumerate() {
        let mut unit = Unit::text(format!("{version}-{index}").as_bytes(), offset, chunk);
        unit.private = br#"{"family_kind":"revision_chain"}"#.to_vec();
        revision.units.push(unit);
        offset += chunk.len();
    }
    revision
}

#[path = "read/conflicts.rs"]
mod read_conflicts;
#[path = "read/coverage.rs"]
mod read_coverage;
#[path = "read/ranking.rs"]
mod read_ranking;
#[path = "read/replay.rs"]
mod read_replay;
#[path = "read/windows.rs"]
mod read_windows;
#[path = "unit/wave12.rs"]
mod wave12;

#[path = "read/filters.rs"]
mod read_filters;
