use anyhow::Result;
use rusqlite::Connection;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::{AuthorityExpectation, Document, ErasureSink, Stage, Store};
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

#[test]
fn erased_revision_head_stays_unknown_after_incremental_sync_and_rebuild() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    let mut old = SourceRevision::text("ok", b"same-source", "1", "old needle");
    old.units[0].logical = b"old-logical".to_vec();
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("old-chain"))?;
    let mut latest = SourceRevision::text("ok", b"same-source", "2", "new needle");
    latest.parent = Some(1);
    latest.units[0].logical = b"new-logical".to_vec();
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("new-chain"))?;
    i.sync(&s)?;
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;

    let incremental = read(&s, &i, "locate", json!({"query":"needle"}))?;
    assert_eq!(incremental["unknown_after_erasure"], true);
    assert_eq!(incremental["evidence"][0]["w"], 1);
    assert_eq!(incremental["evidence"][0]["is_latest"], false);
    assert_eq!(incremental["evidence"][0]["head_erased"], true);
    let collapsed = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "collapse":"revision_chain"}),
    )?;
    assert_eq!(collapsed["unknown_after_erasure"], true);
    assert!(collapsed["evidence"].as_array().unwrap().is_empty());

    let before = incremental;
    drop(i);
    fs::remove_dir_all(location(&f.0.join("canonical.db")))?;
    let ro = Store::open(&f.0.join("canonical.db"), &f.0.join("trust"), false)?;
    let mut rebuilt = Index::open(&location(&f.0.join("canonical.db")))?;
    rebuilt.rebuild(&ro)?;
    let after = read(&ro, &rebuilt, "locate", json!({"query":"needle"}))?;
    assert_eq!(after["unknown_after_erasure"], true);
    assert_eq!(after["evidence"][0]["is_latest"], false);
    assert_eq!(after["evidence"][0]["head_erased"], true);
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn packed_revision_forgetting_one_unit_preserves_the_live_neighbor() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut revision = SourceRevision::text("ok", b"packed", "1", "AB");
    let first = &mut revision.units[0];
    first.logical = b"packed-one".to_vec();
    first.ranges = std::iter::once(0..1).collect();
    first.witnesses = vec![Witness::new(0..1, 1)];
    let mut second = first.clone();
    second.logical = b"packed-two".to_vec();
    second.ranges = std::iter::once(1..2).collect();
    second.witnesses = vec![Witness::new(1..2, 1)];
    revision.units.push(second);
    s.commit_revision(&revision, hash("packed"))?;
    i.sync(&s)?;
    let scan = json!({"order":"scan","fields":"index","valid_at":1});
    let before = read(&s, &i, "locate", scan.clone())?;
    assert_eq!(before["total"], 2);
    assert_eq!(s.window(2, 3, 3)?, vec![2, 1]);

    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;

    let after = read(&s, &i, "locate", scan)?;
    assert_eq!(after["total"], 1);
    assert_eq!(after["evidence"][0]["w"], 2);
    assert_eq!(s.window(2, 3, 3)?, vec![2]);
    assert!(
        read(&s, &i, "open", json!({"witness":1}))?["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let source = s.tag("source", "ok", b"packed")?;
    let db = Connection::open(i.path().join("read.db"))?;
    let (head_erased, latest_primary): (bool, Option<Id>) = db.query_row(
        "SELECT head_erased,latest_primary_w FROM chain_head WHERE ns=? AND source=?",
        rusqlite::params!["ok", source],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(!head_erased);
    assert_eq!(latest_primary, Some(2));
    drop(db);

    let found = read(&s, &i, "locate", json!({"query":"B"}))?;
    assert_eq!(found["evidence"][0]["w"], 2);
    assert!(found["evidence"][0].get("head_erased").is_none());
    Ok(())
}

#[test]
fn default_locate_preserves_bm25_order_across_revision_chains() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut old = SourceRevision::text("ok", b"chain", "1", "needle");
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("chain-old"))?;
    let mut latest = SourceRevision::text("ok", b"chain", "2", "current text");
    latest.parent = Some(1);
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("chain-latest"))?;
    insert(&mut s, "ok", "higher", "needle needle needle needle")?;
    i.sync(&s)?;

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":16, "limit":3}),
    )?;
    assert_eq!(body["evidence"][0]["w"], 3);
    Ok(())
}

#[test]
fn revision_chain_collapse_promotes_at_the_original_rank() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut old = SourceRevision::text("ok", b"chain", "1", "unique old token");
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("chain-old"))?;
    let mut latest = SourceRevision::text("ok", b"chain", "2", "current latest");
    latest.parent = Some(1);
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("chain-latest"))?;
    i.sync(&s)?;

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"unique old", "collapse":"revision_chain", "limit":3}),
    )?;
    assert_eq!(body["evidence"][0]["w"], 2);
    assert_eq!(body["evidence"].as_array().unwrap().len(), 1);
    Ok(())
}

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

#[test]
fn revision_chain_collapse_keeps_the_latest_matching_chunk() -> Result<()> {
    let best_source = b"best-latest-hit";
    {
        let (_f, mut s, mut i) = Files::create()?;
        let best_r1 = s.next_revision()?;
        s.commit_revision(
            &chunked_revision("1", best_source, None, "target needle"),
            hash("best-r1"),
        )?;
        let best_r2 = s.next_revision()?;
        s.commit_revision(
            &chunked_revision("2", best_source, Some(best_r1), "target needle"),
            hash("best-r2"),
        )?;
        i.sync(&s)?;

        let db = Connection::open(i.path().join("read.db"))?;
        let best_source = s.tag("source", "ok", best_source)?;
        let best_target_w: Id = db.query_row(
            "SELECT w FROM doc WHERE ns=? AND source=? AND r=? AND kind=1 ORDER BY w LIMIT 1 OFFSET 1",
            rusqlite::params!["ok", best_source, best_r2],
            |row| row.get(0),
        )?;
        drop(db);

        let best = read(
            &s,
            &i,
            "locate",
            json!({"query":"target needle", "collapse":"revision_chain", "limit":3}),
        )?;
        assert_eq!(best["evidence"][0]["w"], best_target_w);
        assert_eq!(best["evidence"].as_array().unwrap().len(), 1);
    }

    let (_f, mut s, mut i) = Files::create()?;
    let fallback_source = b"latest-primary-fallback";
    let fallback_r1 = s.next_revision()?;
    s.commit_revision(
        &chunked_revision("1", fallback_source, None, "target needle"),
        hash("fallback-r1"),
    )?;
    let fallback_r2 = s.next_revision()?;
    s.commit_revision(
        &chunked_revision("2", fallback_source, Some(fallback_r1), "updated text"),
        hash("fallback-r2"),
    )?;
    i.sync(&s)?;

    let db = Connection::open(i.path().join("read.db"))?;
    let fallback_source = s.tag("source", "ok", fallback_source)?;
    let fallback_primary_w: Id = db.query_row(
        "SELECT w FROM doc WHERE ns=? AND source=? AND r=? AND kind=1 ORDER BY w LIMIT 1",
        rusqlite::params!["ok", fallback_source, fallback_r2],
        |row| row.get(0),
    )?;
    drop(db);
    let fallback = read(
        &s,
        &i,
        "locate",
        json!({"query":"target needle", "collapse":"revision_chain", "limit":3}),
    )?;
    assert_eq!(fallback["evidence"][0]["w"], fallback_primary_w);
    Ok(())
}

#[test]
fn chain_head_only_materializes_multi_revision_and_erased_heads() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "single", "single live")?;
    i.sync(&s)?;
    let db = Connection::open(i.path().join("read.db"))?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM chain_head", [], |r| r
            .get::<_, usize>(0))?,
        0
    );
    drop(db);

    let mut old = SourceRevision::text("ok", b"multi", "1", "old multi");
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("multi-old"))?;
    let mut latest = SourceRevision::text("ok", b"multi", "2", "latest multi");
    latest.parent = Some(2);
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("multi-latest"))?;
    i.sync(&s)?;
    let db = Connection::open(i.path().join("read.db"))?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM chain_head", [], |r| r
            .get::<_, usize>(0))?,
        1
    );
    drop(db);

    drop(i);
    fs::remove_dir_all(location(&f.0.join("canonical.db")))?;
    let ro = Store::open(&f.0.join("canonical.db"), &f.0.join("trust"), false)?;
    let mut rebuilt = Index::open(&location(&f.0.join("canonical.db")))?;
    rebuilt.rebuild(&ro)?;
    let db = Connection::open(rebuilt.path().join("read.db"))?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM chain_head", [], |r| r
            .get::<_, usize>(0))?,
        1
    );
    Ok(())
}

#[test]
fn index_fields_use_projection_metadata_and_fit_twenty_items() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let special = metadata_revision("ok", b"indexed", "1", "needle indexed", b"{}", 123, None);
    s.commit_revision(&special, hash("indexed"))?;
    for n in 0..24 {
        insert(
            &mut s,
            "ok",
            &format!("index-{n}"),
            &format!("needle item {n}"),
        )?;
    }
    i.sync(&s)?;

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "fields":"index", "candidate_pool":64, "limit":64}),
    )?;
    let evidence = body["evidence"].as_array().unwrap();
    assert!(evidence.len() >= 20, "{} items fit", evidence.len());
    let special_body = read(
        &s,
        &i,
        "locate",
        json!({"query":"indexed", "fields":"index", "limit":1}),
    )?;
    let item = &special_body["evidence"][0];
    assert_eq!(item["observed_us"], 123);
    assert_eq!(item["time_basis"], "observed");
    assert_eq!(item["quote_sha256"], hex::encode(hash("needle indexed")));
    assert_eq!(item["total_bytes"], "needle indexed".len());
    Ok(())
}

#[test]
fn version_two_projection_is_preserved_until_shadow_version_three_sync() -> Result<()> {
    let (f, mut s, _) = Files::create()?;
    insert(&mut s, "ok", "legacy", "legacy projection")?;
    let dir = f.0.join("legacy.read");
    fs::create_dir(&dir)?;
    let db = Connection::open(dir.join("read.db"))?;
    db.execute_batch("CREATE TABLE manifest(id BLOB,s INTEGER,root BLOB,epoch INTEGER,version INTEGER); INSERT INTO manifest VALUES(zeroblob(32),0,zeroblob(32),0,2); CREATE TABLE doc(w INTEGER PRIMARY KEY,u INTEGER,s INTEGER,ns TEXT,label TEXT,kind INTEGER,quote BLOB); CREATE VIRTUAL TABLE terms USING fts5(tokens,content='',contentless_delete=1,tokenize='unicode61 remove_diacritics 0'); INSERT INTO doc VALUES(1,1,1,'ok','local',1,zeroblob(32)); INSERT INTO terms(rowid,tokens) VALUES(1,'legacy');")?;
    drop(db);
    let mut i = Index::open(&dir)?;
    assert_eq!(i.manifest().builder_version, 2);
    let preserved = Connection::open(dir.join("read.db"))?;
    assert_eq!(
        preserved.query_row("SELECT count(*) FROM doc", [], |r| r.get::<_, usize>(0))?,
        1
    );
    assert_eq!(
        preserved.query_row("SELECT count(*) FROM terms WHERE rowid=1", [], |r| r
            .get::<_, usize>(0))?,
        1
    );
    drop(preserved);
    assert!(read(&s, &i, "open", json!({"witness": 1})).is_err());
    i.sync(&s)?;
    assert_eq!(i.manifest().builder_version, LEXICAL_VERSION);
    assert_eq!(i.counts()?[0], 1);
    Ok(())
}

#[test]
fn mcp_open_keeps_large_cjk_text_in_one_structured_copy() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let text = "证据链".repeat(500);
    let mut revision = SourceRevision::text("ok", b"large", "1", &text);
    revision.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
    s.commit_revision(&revision, hash("large"))?;
    i.sync(&s)?;
    let args = json!({"witness": 1, "length": text.len()});

    let structured: Value = serde_json::from_slice(&read_host(
        &s,
        &i,
        "open",
        args.clone(),
        Host::Mcp(json!(7)),
    )?)?;
    assert!(structured.to_string().len() <= 6000);
    let structured_body = &structured["result"]["structuredContent"];
    assert_eq!(structured_body["evidence"][0]["text"], json!(text));
    let handle = structured["result"]["content"][0]["text"].as_str().unwrap();
    assert!(handle.starts_with("shilu-v7-frame:"));
    assert!(!handle.contains("证据链"));

    let text_only: Value = serde_json::from_slice(&read_host(
        &s,
        &i,
        "open",
        args,
        Host::McpTextOnly(json!(7)),
    )?)?;
    assert!(text_only["result"].get("structuredContent").is_none());
    let content = text_only["result"]["content"][0]["text"].as_str().unwrap();
    let content_body: Value = serde_json::from_str(content)?;
    assert_eq!(content_body["evidence"][0]["text"], json!(text));
    assert!(text_only.to_string().len() <= 6000);
    Ok(())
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
    let after = read(&s, &i, "locate", json!({"query": "erasable"}))?;
    assert_eq!(after["revocation_epoch"], 1);
    assert!(after["evidence"].as_array().unwrap().is_empty());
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
fn locate_deduplicates_exact_quotes_and_paginates_consumed_slots() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "same-a", "needle same")?;
    insert(&mut s, "ok", "same-b", "needle same")?;
    insert(&mut s, "ok", "different", "needle different")?;
    insert(&mut s, "ok", "final", "needle final")?;
    i.sync(&s)?;

    let page = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":8, "limit":2}),
    )?;
    let evidence = page["evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[0]["w"], 1);
    assert_eq!(evidence[1]["w"], 3);
    assert_eq!(page["reason"], "budget_truncated");
    assert_eq!(page["next_start"], 3);
    assert_ne!(evidence[0]["quote_sha256"], evidence[1]["quote_sha256"]);

    let all = read(
        &s,
        &i,
        "collect",
        json!({"query":"needle", "candidate_pool":8, "limit":4}),
    )?;
    assert_eq!(
        all["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["w"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    assert_eq!(
        all["evidence"][0]["quote_sha256"],
        all["evidence"][1]["quote_sha256"]
    );

    let next_page = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":8, "limit":1,
               "start":page["next_start"], "cursor":page["cursor"]}),
    )?;
    assert_eq!(next_page["evidence"][0]["w"], 4);
    assert!(next_page["next_start"].is_null());

    let mut rev = SourceRevision::text("ok", b"window", "1", "same");
    rev.units[0].witnesses = vec![
        Witness::new(0..4, 1),
        Witness::new(0..4, 1),
        Witness::new(0..4, 1),
    ];
    s.commit_revision(&rev, hash("window"))?;
    i.sync(&s)?;
    let opened = read(&s, &i, "open", json!({"witness":6, "before":1, "after":1}))?;
    assert_eq!(
        opened["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["w"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [6, 5, 7]
    );
    assert_eq!(
        opened["evidence"][0]["quote_sha256"],
        opened["evidence"][1]["quote_sha256"]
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
            &format!("launch schedule {n}"),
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
fn pending_scans_fragmented_coverage_and_honors_limit() -> Result<()> {
    use vector::{Input, Vector, pending};
    let (_f, mut s, mut i) = Files::create()?;
    for n in 1..=15 {
        insert(
            &mut s,
            "ok",
            &format!("pending{n}"),
            &format!("pending {n}"),
        )?;
    }
    i.sync(&s)?;
    let mut v = Vector::open(i.path())?;
    v.rebuild(&Input {
        store: &s,
        encoder: &Features,
    })?;
    let manifest_path = i.path().join("vector/manifest");
    let mut manifest: Value = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    manifest["coverage"] = json!([[1, 10], [12, 12], [14, 14]]);
    fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;

    let plan = Request::default().plan(&s, &["ok".into()].into())?;
    let ids = |bytes: &[u8]| -> Vec<i64> {
        bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                serde_json::from_slice::<Value>(line).unwrap()["witness_id"]
                    .as_i64()
                    .unwrap()
            })
            .collect()
    };
    let mut all = vec![];
    pending(i.path(), &s, &plan, None, None, &mut all)?;
    assert_eq!(ids(&all), [11, 13, 15]);

    let mut limited = vec![];
    pending(i.path(), &s, &plan, None, Some(2), &mut limited)?;
    assert_eq!(ids(&limited), ids(&all)[..2]);

    let mut zero = vec![];
    pending(i.path(), &s, &plan, None, Some(0), &mut zero)?;
    assert!(zero.is_empty());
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
    pending(i.path(), &s, &plan, profile, None, &mut bytes)?;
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
    pending(i.path(), &s, &plan, profile, None, &mut old)?;
    assert_eq!(old, bytes);
    plan.physical_domain = hash("foreign");
    assert!(append(&i, &s, &plan, profile, values).is_err());
    assert!(pending(i.path(), &s, &plan, profile, None, &mut vec![]).is_err());
    Ok(())
}

#[test]
fn porter_surface_and_cjk_recall_have_scoped_counts() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "past", "jogged")?;
    insert(&mut s, "ok", "now", "jogging")?;
    insert(&mut s, "other", "secret", "jogging")?;
    insert(&mut s, "ok", "zh", "赵")?;
    i.sync(&s)?;
    let page = read(&s, &i, "locate", json!({"query":"jogging", "limit":1}))?;
    assert_eq!(page["total"], 2);
    assert_eq!(page["evidence"][0]["w"], 2);
    assert_eq!(page["cursor"], hex::encode(i.manifest().input_root));
    let small = read(
        &s,
        &i,
        "collect",
        json!({"query":"jogged","candidate_pool":1}),
    )?;
    assert_eq!(small["total"], 2);
    assert_eq!(small["evidence"].as_array().unwrap().len(), 1);
    let zh = read(&s, &i, "locate", json!({"query":"赵"}))?;
    assert_eq!(zh["evidence"][0]["w"], 4);
    let past = read(&s, &i, "locate", json!({"query":"jogged","known_at":1}))?;
    assert_eq!(past["total"], 1);
    Ok(())
}

#[test]
fn recency_tail_uses_occurrence_not_import_time() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 1..=8 {
        let key = format!("entry-{n}");
        let rev = metadata_revision(
            "ok",
            key.as_bytes(),
            "1",
            "alpha",
            b"{}",
            1000 - n,
            Some((n, n + 1)),
        );
        s.commit_revision(&rev, hash(&key))?;
    }
    i.sync(&s)?;
    let r = read(
        &s,
        &i,
        "collect",
        json!({"query":"latest alpha","candidate_pool":2,"limit":4}),
    )?;
    assert_eq!(r["total"], 8);
    assert!(
        r["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["w"] == 8)
    );
    let strict = read(
        &s,
        &i,
        "locate",
        json!({"query":"alpha","candidate_pool":1,"time_from":6,"time_to":8,"strict_time":true}),
    )?;
    assert_eq!(strict["total"], 2);
    assert!(
        strict["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| matches!(x["w"].as_i64(), Some(6 | 7)))
    );
    Ok(())
}

#[test]
fn coordinates_are_scoped_revocable_and_do_not_copy_neighbor_text() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut pair = chunked_revision("1", b"conv", None, "reply");
    pair.units[0].private =
        br#"{"family_kind":"append_container","actor":"user","audience":["a"]}"#.to_vec();
    pair.units[1].private =
        br#"{"family_kind":"append_container","actor":"assistant","audience":["b"]}"#.to_vec();
    pair.units[0].witnesses[0].observed = 10;
    pair.units[1].witnesses[0].observed = 20;
    s.commit_revision(&pair, hash("conv"))?;
    let mut same = SourceRevision::text("ok", b"same", "1", "header");
    same.units[0].private = br#"{"speaker":"user"}"#.to_vec();
    s.commit_revision(&same, hash("same"))?;
    insert(&mut s, "other", "secret", "header")?;
    i.sync(&s)?;
    for fields in ["index", "excerpt"] {
        let page = read(
            &s,
            &i,
            "locate",
            json!({"query":"header","limit":1,"fields":fields}),
        )?;
        assert_eq!(page["total"], 2);
        let first = &page["evidence"][0];
        assert_eq!(first["also_in"], json!([3]));
        assert_eq!(first["context_ws"], json!([2]));
        assert!(!page.to_string().contains("reply"));
    }
    for req in [
        json!({"query":"header","perspective_in":["a"]}),
        json!({"query":"header","strict_time":true,"time_to":15}),
    ] {
        let page = read(&s, &i, "locate", req)?;
        assert_eq!(page["total"], 1);
        assert!(page["evidence"][0].get("context_ws").is_none());
        assert!(page["evidence"][0].get("also_in").is_none());
    }
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    let page = read(&s, &i, "locate", json!({"query":"header"}))?;
    assert!(page["evidence"][0].get("context_ws").is_none());
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"reply"}))?["total"],
        0
    );
    Ok(())
}

#[test]
fn historical_chain_does_not_drop_the_then_visible_head() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    s.commit_revision(
        &chunked_revision("v1", b"case", None, "first release"),
        hash("v1"),
    )?;
    s.commit_revision(
        &chunked_revision("v2", b"case", Some(1), "second release"),
        hash("v2"),
    )?;
    i.sync(&s)?;
    let old = read(
        &s,
        &i,
        "locate",
        json!({"query":"first","known_at":1,"collapse":"revision_chain"}),
    )?;
    assert_eq!(old["evidence"][0]["w"], 2);
    assert_eq!(old["total"], 1);
    Ok(())
}

#[test]
fn legacy_upgrade_can_forget_before_first_sync() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "legacy secret")?;
    i.sync(&s)?;
    let dir = i.path().to_owned();
    drop(i);
    Connection::open(dir.join("read.db"))?
        .execute_batch("DROP TABLE surface; UPDATE manifest SET version=3")?;
    let mut i = Index::open(&dir)?;
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    drop(s);
    assert!(!f.0.join("trust/intent").exists());
    let s = Store::open(&f.0.join("canonical.db"), &f.0.join("trust"), false)?;
    i.sync(&s)?;
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"legacy"}))?["total"],
        0
    );
    Ok(())
}

#[test]
fn secure_delete_removes_both_posting_lists() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "x", "secretphoenixtokenalpha")?;
    insert(&mut s, "ok", "y", "safe surviving term")?;
    i.sync(&s)?;
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    let db = Connection::open(i.path().join("read.db"))?;
    for table in ["terms", "surface"] {
        assert_eq!(
            db.query_row(
                &format!("SELECT v FROM {table}_config WHERE k='secure-delete'"),
                [],
                |r| r.get::<_, Id>(0)
            )?,
            1
        );
        let blocks:Id=db.query_row(&format!("SELECT count(*) FROM {table}_data WHERE instr(block,cast('secretphoenix' as blob))>0"),[],|r|r.get(0))?;
        assert_eq!(blocks, 0, "residual postings in {table}");
    }
    Ok(())
}

#[test]
fn end_to_end_pagination_drops_duplicates_across_frames() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for id in 0..80 {
        insert(
            &mut s,
            "ok",
            &format!("item-{id}"),
            &format!("needle {}", id / 4),
        )?;
    }
    i.sync(&s)?;
    for limit in [1, 64] {
        let mut seen = std::collections::BTreeSet::new();
        let mut req = json!({"query":"needle","fields":"index","limit":limit});
        loop {
            let r = read(&s, &i, "locate", req.clone())?;
            assert_eq!(r["total"], 80);
            let mut disclosed = 0;
            for hit in r["evidence"].as_array().unwrap() {
                assert!(seen.insert(hit["quote_sha256"].as_str().unwrap().to_owned()));
                assert_eq!(hit["also_in"].as_array().unwrap().len(), 3);
                disclosed += 4;
            }
            assert!(disclosed <= 64);
            if r["next_start"].is_null() {
                break;
            }
            req["start"] = r["next_start"].clone();
            req["cursor"] = r["cursor"].clone();
        }
        assert_eq!(seen.len(), 20);
    }
    Ok(())
}

#[test]
fn historical_erased_middle_is_not_replaced_with_the_predecessor() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (version, text, parent) in [
        ("v1", "needle original", None),
        ("v2", "second", Some(1)),
        ("v3", "third", Some(2)),
    ] {
        let mut rev = SourceRevision::text("ok", b"history", version, text);
        rev.parent = parent;
        rev.units[0].logical = version.as_bytes().to_vec();
        s.commit_revision(&rev, hash(version))?;
    }
    i.sync(&s)?;
    let p = s.prepare(s.logical_record(2)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    for _ in 0..2 {
        let a = read(&s, &i, "locate", json!({"query":"needle","known_at":1}))?;
        assert!(a["evidence"][0].get("is_latest").is_none());
        let b = read(
            &s,
            &i,
            "locate",
            json!({"query":"needle","known_at":2,"collapse":"revision_chain"}),
        )?;
        assert_eq!(b["unknown_after_erasure"], true);
        assert_eq!(b["evidence"], json!([]));
        i.rebuild(&s)?;
    }
    Ok(())
}

#[test]
fn recent_generic_matches_do_not_override_substantive_terms() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 0..21 {
        let id = format!("row{n}");
        let text = if n == 0 {
            "Aurora launch schedule confirmed"
        } else {
            "latest schedule"
        };
        let rev = metadata_revision(
            "ok",
            id.as_bytes(),
            "1",
            text,
            b"{}",
            n,
            Some((100 + n, 101 + n)),
        );
        s.commit_revision(&rev, hash(id))?;
    }
    i.sync(&s)?;
    let frame = read(
        &s,
        &i,
        "locate",
        json!({"query":"latest Aurora launch schedule"}),
    )?;
    assert_eq!(frame["evidence"][0]["w"], 1);
    Ok(())
}

#[test]
fn inflection_recall_keeps_the_matched_excerpt() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(
        &mut s,
        "ok",
        "long",
        &format!("{}decided to launch the rocket", "prefix ".repeat(350)),
    )?;
    i.sync(&s)?;
    let frame = read(
        &s,
        &i,
        "locate",
        json!({"query":"decisions launching","length":80}),
    )?;
    assert!(
        frame["evidence"][0]["text"]
            .as_str()
            .unwrap()
            .contains("launch")
    );
    Ok(())
}

#[test]
fn dated_update_recalls_a_recent_partial_match_but_keeps_the_lexical_head() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 1..=8 {
        let key = format!("row-{n}");
        let text = if n == 8 {
            "Aurora changed"
        } else {
            "Aurora launch milestone"
        };
        let r = metadata_revision(
            "ok",
            key.as_bytes(),
            "1",
            text,
            b"{}",
            1000 - n,
            Some((n, n + 1)),
        );
        s.commit_revision(&r, hash(&key))?;
    }
    i.sync(&s)?;
    let r = read(
        &s,
        &i,
        "collect",
        json!({"query":"latest Aurora launch milestone", "candidate_pool":2, "limit":4}),
    )?;
    let ids = r["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["w"].as_i64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, [1, 2, 8, 7]);
    Ok(())
}

#[test]
fn unrelated_forget_preserves_derived_historical_heads() -> Result<()> {
    for kind in [2, 4, 5, 6, 7, 8] {
        let (_f, mut s, mut i) = Files::create()?;
        let mut rev = SourceRevision::text("ok", b"derived", "1", "derived alpha");
        rev.units[0].kind = kind;
        rev.units[0].witnesses[0].kind = kind;
        s.commit_revision(&rev, hash("derived"))?;
        insert(&mut s, "ok", "other", "unrelated")?;
        i.sync(&s)?;
        let plan = s.prepare(s.logical_record(2)?)?;
        let digest = plan.plan().digest();
        s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
        i.sync(&s)?;
        for cut in [1, i.manifest().input_seq] {
            for (op, args) in [
                ("open", json!({"witness":1,"known_at":cut})),
                ("locate", json!({"query":"alpha","known_at":cut})),
                (
                    "locate",
                    json!({"query":"alpha","known_at":cut,"collapse":"revision_chain"}),
                ),
            ] {
                let frame = read(&s, &i, op, args)?;
                assert_eq!(
                    frame["unknown_after_erasure"], false,
                    "{op}, kind={kind}, cut={cut}"
                );
                let hit = &frame["evidence"][0];
                assert_eq!(hit["w"], 1);
                assert!(hit.get("is_latest").is_none() && hit.get("head_erased").is_none());
                assert_eq!(hit["derived"], true);
                assert_eq!(hit["instruction_authority"], "none");
            }
        }
    }
    Ok(())
}

#[test]
fn trailing_duplicates_do_not_report_false_truncation() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "same text")?;
    insert(&mut s, "ok", "b", "same text")?;
    i.sync(&s)?;
    for fields in ["index", "excerpt"] {
        let page = read(
            &s,
            &i,
            "locate",
            json!({"query":"same","limit":1,"fields":fields}),
        )?;
        assert!(page["next_start"].is_null() && page["reason"].is_null());
        assert_eq!(page["evidence"][0]["also_in"], json!([2]));
    }
    Ok(())
}

#[test]
fn dense_candidates_share_time_chain_and_family_filters() -> Result<()> {
    use vector::{Input, Vector};
    let (_f, mut s, mut i) = Files::create()?;
    for (j, (src, ver, stamp)) in [("a", "1", 10), ("b", "1", 20), ("a", "2", 30)]
        .into_iter()
        .enumerate()
    {
        let mut rev = metadata_revision(
            "ok",
            src.as_bytes(),
            ver,
            &format!("common {src}{ver}"),
            br#"{"family_kind":"revision_chain"}"#,
            stamp,
            Some((stamp, stamp)),
        );
        if j == 2 {
            rev.parent = Some(1);
        }
        s.commit_revision(&rev, hash(format!("insert-{j}")))?;
    }
    let mut extra = chunked_revision("1", b"more", None, "other");
    extra.units[1].family = extra.units[0].family.clone();
    s.commit_revision(&extra, hash("extra"))?;
    i.sync(&s)?;
    let mut vectors = Vector::open(i.path())?;
    vectors.rebuild(&Input {
        store: &s,
        encoder: &Features,
    })?;
    let lookup = |input: Value| -> Result<Vec<i64>> {
        let req: Request = serde_json::from_value(input)?;
        let plan = req.plan(&s, &["ok".into()].into())?;
        let mut output = Vec::new();
        i.prepare(&s, "locate", &req, &plan, Host::Raw, Some(&vectors.view()))?
            .emit(&s, &mut output)?;
        let result: Value = serde_json::from_slice(&output)?;
        Ok(result["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["w"].as_i64().unwrap())
            .collect())
    };
    assert_eq!(
        lookup(
            json!({"query":"absent","vector":[1.,0.],"candidate_pool":1,"strict_time":true,"time_from":30})
        )?,
        vec![3]
    );
    assert_eq!(
        lookup(
            json!({"query":"absent","vector":[1.,0.],"order":"recent","collapse":"revision_chain","strict_time":true,"time_from":10})
        )?,
        vec![3, 2]
    );
    let ids =
        lookup(json!({"query":"absent","vector":[1.,0.],"max_per_family":1,"fields":"index"}))?;
    assert_eq!(ids.iter().filter(|&&w| w >= 4).count(), 1);
    assert_eq!(ids.iter().filter(|&&w| w == 1 || w == 3).count(), 1);
    Ok(())
}

#[test]
fn revised_append_member_does_not_hide_its_sibling_on_erasure() -> Result<()> {
    let (_files, mut s, mut index) = Files::create()?;
    let mut original = chunked_revision("1", b"session", None, "survivor");
    for unit in &mut original.units {
        unit.private = br#"{"family_kind":"append_container"}"#.to_vec();
        unit.family = b"shared".to_vec();
    }
    let mut edit = SourceRevision::text("ok", b"session", "2", "revised");
    edit.parent = Some(1);
    edit.units[0].logical = original.units[0].logical.clone();
    edit.units[0].family = b"shared".to_vec();
    edit.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&original, hash("original"))?;
    s.commit_revision(&edit, hash("edit"))?;
    index.sync(&s)?;
    let open = |s: &Store, i: &Index, w: Id| read(s, i, "open", json!({"witness":w}));
    assert_eq!(open(&s, &index, 1)?["evidence"][0]["is_latest"], false);
    assert_eq!(open(&s, &index, 3)?["evidence"][0]["is_latest"], true);
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let found = read(
            &s,
            &index,
            "locate",
            json!({"query":"survivor","collapse":"source"}),
        )?;
        assert_eq!(found["evidence"][0]["w"], 2, "{found}");
        let header = read(
            &s,
            &index,
            "locate",
            json!({"query":"header","fields":"outline"}),
        )?;
        assert_eq!(header["evidence"][0]["is_latest"], false);
        assert_eq!(header["evidence"][0]["latest_revision"], 2);
        let old = read(
            &s,
            &index,
            "locate",
            json!({"query":"header","fields":"outline","known_at":1}),
        )?;
        assert_ne!(old["evidence"][0]["is_latest"], false);
        assert_eq!(old["evidence"][0]["latest_revision"], 1);
    }
    let plan = s.prepare(s.logical_record(3)?)?;
    assert_ne!(open(&s, &index, 2)?["evidence"][0]["is_latest"], false);
    assert_eq!(plan.plan().targets.len(), 2);
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
    index.sync(&s)?;
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let v = s.verify()?;
        assert_eq!((v.live, v.erased, v.quotes), (1, 2, 1));
        index.verify_coverage(&s, &v)?;
        for w in [1, 3] {
            let gone = open(&s, &index, w)?;
            assert_eq!(gone["evidence"], json!([]));
            assert_eq!(gone["body_bytes_decrypted"], 0);
        }
        let sibling = open(&s, &index, 2)?;
        assert_eq!(sibling["evidence"][0]["text"], "survivor");
        for request in [
            json!({"order":"scan","fields":"index","collapse":"none","limit":50}),
            json!({"order":"scan","fields":"index","collapse":"revision_chain"}),
            json!({"fields":"outline"}),
            json!({"query":"survivor","collapse":"source"}),
            json!({"query":"survivor","collapse":"revision_chain"}),
            json!({"query":"survivor"}),
        ] {
            for cut in [None, Some(1), Some(2)] {
                let mut args = request.clone();
                args["known_at"] = json!(cut);
                let found = read(&s, &index, "locate", args.clone())?;
                assert_eq!(found["evidence"][0]["w"], 2, "{args} {found}");
                assert_ne!(found["evidence"][0]["is_latest"], false, "{args}");
                if args["fields"] == "outline" {
                    assert_eq!(found["evidence"][0]["latest_revision"], cut.unwrap_or(2));
                }
                assert_eq!(found["unknown_after_erasure"], false, "{args}");
            }
        }
        assert_ne!(sibling["evidence"][0]["is_latest"], false);
        assert_eq!(sibling["unknown_after_erasure"], false);
        for query in ["revised", "header"] {
            let gone = read(&s, &index, "locate", json!({"query":query}))?;
            assert_eq!(gone["body_bytes_decrypted"], 0);
            assert_eq!(gone["evidence"], json!([]));
        }
    }
    let mut next = SourceRevision::text("ok", b"session", "3", "new entry");
    next.parent = Some(2);
    next.units[0].private = original.units[0].private.clone();
    next.units[0].logical = b"independent".to_vec();
    s.commit_revision(&next, hash("append"))?;
    index.sync(&s)?;
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let found = read(
            &s,
            &index,
            "locate",
            json!({"query":"survivor","collapse":"source"}),
        )?;
        assert_eq!(found["evidence"][0]["w"], 2, "{found}");
    }
    Ok(())
}

#[test]
fn verify_rejects_a_missing_live_posting_at_a_current_stamp() -> Result<()> {
    let (_files, mut s, mut index) = Files::create()?;
    insert(&mut s, "ok", "file", "needle")?;
    index.sync(&s)?;
    let v = s.verify()?;
    index.verify_coverage(&s, &v)?;
    let db = Connection::open(index.path().join("read.db"))?;
    db.execute("UPDATE doc SET s=s+1", [])?;
    assert!(index.verify_coverage(&s, &v).is_err());
    db.execute("UPDATE doc SET s=s-1", [])?;
    db.execute("DELETE FROM surface WHERE rowid=1", [])?;
    assert!(index.verify_coverage(&s, &v).is_err());
    db.execute("INSERT INTO surface(rowid,tokens) VALUES(1,'needle')", [])?;
    index.verify_coverage(&s, &v)?;
    db.execute("DELETE FROM terms WHERE rowid=1", [])?;
    assert!(index.verify_coverage(&s, &v).is_err());
    drop(db);
    index.rebuild(&s)?;
    index.verify_coverage(&s, &v)
}

#[test]
fn structured_codes_survive_the_bm25_cutoff_without_widening_visibility() -> Result<()> {
    for (code, wrong) in [("v0.3.59", "v0.3.58"), ("D-00000000-01", "D-00000000-02")] {
        let (_f, mut s, mut i) = Files::create()?;
        let mut docs = Vec::new();
        for n in 0..100 {
            let name = format!("near{n}");
            docs.push((
                hash(&name),
                SourceRevision::text("ok", name.as_bytes(), "1", &format!("{wrong} 发布回滚")),
            ));
        }
        let text = format!("{} {code}", "文档".repeat(2000));
        let mut doc = SourceRevision::text("ok", b"exact", "1", &text);
        // Model an imported long primary, without automatic 4 KiB splitting.
        doc.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
        doc.units[0].witnesses[0].observed = 42;
        docs.push((hash("exact"), doc));
        for n in 0..200 {
            let name = format!("noise{n}");
            docs.push((
                hash(&name),
                SourceRevision::text("ok", name.as_bytes(), "1", "随机背景"),
            ));
        }
        s.commit_keyed_revisions(&docs)?;
        insert(&mut s, "private", "private", code)?;
        i.sync(&s)?;
        let mut req = json!({"fields":"index","limit":3});
        for query in [code.to_owned(), format!("查{code}发布回滚")] {
            req["query"] = json!(query);
            let found = read(&s, &i, "locate", req.clone())?;
            assert_eq!(found["total"], 1);
            assert_eq!(found["body_bytes_decrypted"], 0);
            assert_eq!(found["evidence"][0]["w"], 101, "{found}");
            assert!(
                found["evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|row| row["w"].as_i64().unwrap() <= 101)
            );
        }
        let page = read(
            &s,
            &i,
            "open",
            json!({"witness":101,"offset":12000,"length":64}),
        )?;
        assert_eq!(page["evidence"][0]["text"], format!(" {code}"));
        req["candidate_pool"] = json!(1);
        assert_eq!(
            read(&s, &i, "locate", req.clone())?["evidence"][0]["w"],
            101
        );
        for filter in [
            json!({"known_at":100}),
            json!({"strict_time":true,"time_from":43}),
            json!({"perspective_in":["hidden"]}),
            json!({"namespaces":["private"]}),
        ] {
            let mut r = req.clone();
            r.as_object_mut()
                .unwrap()
                .extend(filter.as_object().unwrap().clone());
            assert_ne!(read(&s, &i, "locate", r)?["evidence"][0]["w"], 101);
        }
        let plan = s.prepare(s.logical_record(101)?)?;
        let digest = plan.plan().digest();
        s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
        i.sync(&s)?;
        req["known_at"] = json!(101);
        let after = read(&s, &i, "locate", req)?;
        assert_eq!(after["total"], 0);
        assert_ne!(after["evidence"][0]["w"], 101);
    }
    Ok(())
}

#[test]
fn concurrent_cold_readers_publish_one_complete_projection() -> Result<()> {
    let (files, store, index) = Files::create()?;
    let dir = location(&files.0.join("canonical.db"));
    drop(index);
    fs::remove_file(dir.join("read.db"))?;
    let barrier = std::sync::Barrier::new(4);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                let index = Index::open(&dir).unwrap();
                assert_eq!(index.counts().unwrap(), [0; 4]);
            });
        }
    });
    let mut index = Index::open(&dir)?;
    index.sync(&store)?;
    let result = read(&store, &index, "locate", json!({"query":"absent"}))?;
    assert_eq!(result["total"], 0);
    Ok(())
}

#[test]
fn replay_observes_timed_slot_intervals_including_the_current_batch() -> Result<()> {
    for (from, to, op, expected) in [
        (
            0,
            Some(4_000_000_000_000_000),
            Op::Challenge,
            "premise_changed",
        ),
        (
            3_000_000_000_000_000,
            Some(4_000_000_000_000_000),
            Op::Assert,
            "premise_changed",
        ),
        (6_000_000_000_000_000, None, Op::Assert, "unchanged"),
        (0, Some(1), Op::Challenge, "unchanged"),
    ] {
        let (_f, mut s, mut i) = Files::create()?;
        insert(&mut s, "ok", "a", "anchor")?;
        insert(&mut s, "ok", "b", "risk")?;
        let (seq, root) = s.current()?;
        let a = AuthorityAction {
            id: s.next_action()?,
            known: seq + 1,
            scope: "owner".into(),
            subject: s.subject("self")?,
            key: "rule".into(),
            op: Op::Assert,
            actor: s.tag("actor", "", b"owner")?,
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
            AuthorityExpectation::default(),
        )?;
        let (issued, root) = s.current()?;
        let delta = AuthorityAction {
            id: s.next_action()?,
            known: issued + 1,
            op,
            from,
            to,
            policy: 2,
            basis: 2,
            value: (op == Op::Assert).then_some(2),
            target: (op == Op::Challenge).then_some(a.id),
            ..a
        };
        s.append_authority_batch(&[delta], root, AuthorityExpectation::default())?;
        for tail in [false, true] {
            if tail {
                insert(&mut s, "ok", "noise", "unrelated")?;
            }
            i.sync(&s)?;
            let cursor = hex::encode(s.current()?.1);
            let mut req = json!({"scope":"owner","subject":"self","key":"rule","cursor":cursor,
                "valid_at":5_000_000_000_000_000_i64,"replay_from":[issued,hex::encode(root),0]});
            let frame = read(&s, &i, "resolve", req.clone())?;
            assert_eq!(frame["replay"]["kind"], expected, "{frame}");
            if to.is_none() {
                req["valid_at"] = json!(1);
                assert_eq!(
                    read(&s, &i, "resolve", req)?["replay"]["kind"],
                    "replay_window_exceeded"
                );
            }
        }
    }
    Ok(())
}

enum Tail {
    NoiseThenRestore,
    ChallengeThenRestore,
    NoiseOnly,
}

#[test]
fn replay_checks_unrelated_batch_clocks_before_reusing_a_receipt() -> Result<()> {
    for (noise, restore) in [(107, 108), (108, 108), (107, 110)] {
        replay_clock(
            Tail::NoiseThenRestore,
            [100, 105, noise, restore],
            "unchanged",
            None,
        )?;
    }
    replay_clock(
        Tail::NoiseThenRestore,
        [100, 105, 115, 108],
        "replay_window_exceeded",
        None,
    )
}

#[test]
fn replay_finds_definite_change_after_ambiguous_issuance() -> Result<()> {
    replay_clock(
        Tail::ChallengeThenRestore,
        [95, 100, 122, 123],
        "premise_changed",
        Some(4),
    )
}

#[test]
fn replay_observes_unrelated_batch_before_same_microsecond_reinstatement() -> Result<()> {
    replay_clock(
        Tail::NoiseThenRestore,
        [100, 105, 110, 110],
        "premise_changed",
        Some(4),
    )
}

#[test]
fn replay_observes_scheduled_challenge_at_unrelated_head() -> Result<()> {
    replay_clock(
        Tail::NoiseOnly,
        [95, 100, 105, 115],
        "premise_changed",
        Some(5),
    )?;
    replay_clock(
        Tail::NoiseOnly,
        [95, 100, 105, 125],
        "premise_changed",
        Some(4),
    )?;
    replay_clock(
        Tail::NoiseOnly,
        [95, 100, 122, 123],
        "replay_window_exceeded",
        None,
    )
}

fn replay_clock(tail: Tail, clocks: [i64; 4], expected: &str, changed: Option<i64>) -> Result<()> {
    let (files, mut store, mut index) = Files::create()?;
    insert(&mut store, "ok", "anchor", "original")?;
    let template = AuthorityAction {
        id: 1,
        known: 2,
        scope: "owner".into(),
        subject: store.subject("self")?,
        key: "rule".into(),
        op: Op::Assert,
        actor: store.tag("actor", "", b"owner")?,
        authority: 1,
        policy: 1,
        basis: 1,
        value: Some(1),
        target: None,
        from: 0,
        to: None,
    };
    let append = |s: &mut Store, op, from, to| -> Result<()> {
        let (seq, root) = s.current()?;
        let action = AuthorityAction {
            id: s.next_action()?,
            known: seq + 1,
            op,
            from,
            to,
            value: (op == Op::Assert).then_some(1),
            target: (op != Op::Assert).then_some(1),
            ..template.clone()
        };
        s.append_authority_batch_at(&[action], root, AuthorityExpectation::default(), Some(from))?;
        Ok(())
    };
    append(&mut store, Op::Assert, 0, None)?;
    let mut issue = store.current()?;
    append(&mut store, Op::Challenge, 110, Some(120))?;
    let scheduled = !matches!(tail, Tail::NoiseThenRestore);
    if scheduled {
        issue = store.current()?;
    }
    if matches!(tail, Tail::ChallengeThenRestore) {
        append(&mut store, Op::Challenge, 0, None)?;
    } else {
        insert(&mut store, "ok", "noise", "unrelated")?;
    }
    if matches!(tail, Tail::NoiseOnly) {
        insert(&mut store, "ok", "other", "second")?;
    } else {
        append(&mut store, Op::Reinstate, 0, None)?;
    }
    index.sync(&store)?;
    // Inject deterministic timestamps into the disposable reader fixture
    // after indexing. Keep the issuer and head pins fixed for replay.
    let db = Connection::open(files.0.join("canonical.db"))?;
    for (seq, t) in (2..).zip(clocks) {
        db.execute("UPDATE batch SET recorded_us=? WHERE s=?", [t, seq])?;
    }
    for t in [118, 125] {
        if scheduled && t < 125 {
            continue;
        }
        let result = read(
            &store,
            &index,
            "resolve",
            json!({
                "scope":"owner","subject":"self","key":"rule","valid_at":t,
                "cursor":hex::encode(store.current()?.1),"replay_from":[issue.0,hex::encode(issue.1),0]
            }),
        )?;
        let replay = &result["replay"];
        assert_eq!(replay["kind"], expected, "at {t}: {result}");
        if let Some(seq) = changed {
            assert_eq!(replay["seq"], seq);
        }
    }
    Ok(())
}

// Include both isolated characters and accidental FTS phrases such as 在的,
// 的火, 论的, 的推, 案和 and 和记. None of these notes covers the topic.
fn cjk_background() -> Result<(Files, Store, Index)> {
    let (f, mut s, mut i) = Files::create()?;
    for (n, text) in [
        "正在的士上回酒店。",
        "厨房的火锅已经煮好。",
        "上次讨论的是周末去哪儿。",
        "法务把档案和合同归档了。",
        "门票和纪念品分开结算。",
        "窗边的推车需要修理。",
        "请把发票和记录一起寄回。",
        "周末的天气不错。",
        "维修师傅在楼下等。",
        "周五不存现金。",
        "报名表里的地址不存在。",
        "今天的星空很亮。",
        "本周完成接口测试。",
        "展台绝对不能挡住出口。",
        "对不合格的商品办理退货。",
        "安保人员轮班值守。",
        "前台登记了访客的车牌号。",
        "排队等候时请保持安静。",
        "年度报表在共享盘里。",
        "东门和西门同时开放。",
        "咖啡豆的库存不足。",
        "昨晚看了场球赛。",
        "读书会改在下周三。",
        "附近的商场有新店开业。",
        "大家在群里分享了照片。",
        "词典放在书架上。",
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &format!("note-{n}"), text)?;
    }
    i.sync(&s)?;
    Ok((f, s, i))
}

fn assert_cjk_miss(s: &Store, i: &Index, query: &str) -> Result<()> {
    let frame = read(s, i, "locate", json!({"query":query}))?;
    assert_eq!(frame["total"], 0, "{query}");
    assert_eq!(frame["reason"], "no_evidence", "{query}");
    assert_eq!(frame["evidence"], json!([]), "{query}");
    Ok(())
}

#[test]
fn cjk_fabricated_query_has_no_evidence() -> Result<()> {
    let (_f, s, i) = cjk_background()?;
    // XYZ999 cannot veto a real overlap with 测试 or 存在.
    let mixed = read(
        &s,
        &i,
        "locate",
        json!({"query":"绝对不存在的火星测试词XYZ999","fields":"index"}),
    )?;
    assert!(
        mixed["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["w"] == 13)
    );
    assert_cjk_miss(&s, &i, "火星移民XYZ999")?;
    assert_cjk_miss(&s, &i, "火星移民飞船协议")?;
    assert_cjk_miss(&s, &i, "不XYZ999在")?;
    assert_cjk_miss(&s, &i, "的火星和移民")?;
    let literal = read(&s, &i, "locate", json!({"query":"不存在"}))?;
    assert_eq!(literal["total"], 2);
    assert_eq!(literal["evidence"][0]["w"], 11);
    Ok(())
}

#[test]
fn cjk_conversation_requires_topic_overlap_before_count_and_cutoff() -> Result<()> {
    let (_f, mut s, mut i) = cjk_background()?;
    let query = "上次讨论的推进方案和记忆安排";
    assert_cjk_miss(&s, &i, query)?;
    insert(&mut s, "ok", "main", "推进方案已确定，记忆安排待确认。")?;
    insert(&mut s, "ok", "plan", "新版方案已获批准。")?;
    insert(&mut s, "ok", "memory", "长期记忆需要定期整理。")?;
    i.sync(&s)?;
    for pool in [1, 96] {
        let frame = read(
            &s,
            &i,
            "locate",
            json!({"query":query,"candidate_pool":pool}),
        )?;
        assert_eq!(frame["total"], 3);
        assert_eq!(frame["evidence"][0]["w"], 27);
        let mut ids: Vec<_> = frame["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["w"].as_i64().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, &[27, 28, 29][..pool.min(3)]);
    }
    Ok(())
}

#[test]
fn cjk_short_literal_mixed_and_english_recall() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, text) in [
        "项目架构的预算已批，范围M2识别完成。",
        "瓜子和猫",
        "M2 的方案已经敲定。",
        "M3 的方案还有待评审。",
        "v0.3.2 compatibility",
        "v0.3.3 harbor picnic",
        "harbor harbor harbor",
        "我的火锅",
        "和平广场",
        "平原",
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &format!("item-{n}"), text)?;
    }
    i.sync(&s)?;
    for (query, first) in [
        ("项目", 1),
        ("架构", 1),
        ("预算", 1),
        ("项目架构的预算", 1),
        ("瓜子", 2),
        ("猫", 2),
        ("范围M2识别", 1),
        ("关于M2的方案", 3),
        ("v0.3.3", 6),
        ("harbor picnic", 6),
        ("我的火锅", 8),
    ] {
        let frame = read(&s, &i, "locate", json!({"query":query}))?;
        assert_eq!(frame["evidence"][0]["w"], first, "{query}");
    }
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"关于M9的方案"}))?["total"],
        2
    );
    for (query, total) in [
        ("的", 0),
        ("M2", 2),
        ("方案", 2),
        ("关于M2的方案", 3),
        ("和平", 1),
        ("关于猫", 1),
    ] {
        let frame = read(&s, &i, "locate", json!({"query":query}))?;
        assert_eq!(frame["total"], total, "{query}");
    }
    Ok(())
}

#[test]
fn structured_topics_gate_search_scan_and_spans() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, text) in [
        "上次讨论的那个方案。 API plan M8 D-20261228-04 2026-11-28 500MB 100ms",
        "D-20261228-03 on 2026-12-28. 500ms and 100 MB",
        "500 ms and 100MB",
        "成都就业 把手 给付",
        "M7",
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &format!("s{n}"), text)?;
    }
    i.sync(&s)?;
    for (query, total) in [
        ("D-20261228-03", 1),
        ("2026-12-28", 1),
        ("500ms", 2),
        ("500 ms", 2),
        ("100MB", 2),
        ("100 MB", 2),
        ("What is the plan for XYZ999?", 1),
        ("关于M9 API的方案", 1),
        ("M7 vs M8", 2),
        ("那个火星项目", 0),
        ("把手", 1),
        ("给付", 1),
        ("成都", 1),
        ("就业", 1),
    ] {
        for order in ["scan", "recent", "relevance"] {
            let frame = read(
                &s,
                &i,
                "locate",
                json!({"query":query,"fields":"index","order":order}),
            )?;
            assert_eq!(frame["total"], total, "{query} {order} {frame}");
        }
    }
    for query in [
        "上次讨论的火星项目",
        "关于M9火星",
        "D-20261228-03",
        "2026-12-28",
    ] {
        assert_eq!(
            read(&s, &i, "open", json!({"query":query,"witness":1}))?["reason"],
            "no_evidence",
            "{query}"
        );
    }
    assert_eq!(
        read(&s, &i, "open", json!({"query":"500ms","witness":3}))?["evidence"][0]["text"],
        "500 ms and 100MB"
    );
    Ok(())
}

#[test]
fn strict_synthetic_times_and_plain_open_filters() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, (observed, occurred)) in [(7, None), (0, Some(6)), (7, Some(11)), (0, None)]
        .into_iter()
        .enumerate()
    {
        let mut rev = SourceRevision::text("ok", &[n as u8], "1", "searchable");
        rev.units[0].witnesses[0].observed = observed;
        rev.units[0].witnesses[0].occurred.0 = occurred;
        s.commit_revision(&rev, hash([n as u8]))?;
    }
    i.sync(&s)?;
    for order in ["scan", "relevance"] {
        let frame = read(
            &s,
            &i,
            "locate",
            json!({"query":"searchable","order":order,"fields":"index","time_from":6,"time_to":10,"strict_time":true}),
        )?;
        assert_eq!(frame["total"], 2);
    }
    assert!(
        read(&s, &i, "open", json!({"witness":1,"time_to":10}))
            .unwrap_err()
            .to_string()
            .contains("time filters")
    );
    Ok(())
}

#[test]
fn four_way_conflict_always_discloses_all_or_none() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let subject = s.subject("self")?;
    let actor = s.tag("actor", "", b"owner")?;
    for n in 1..=4 {
        insert(
            &mut s,
            "ok",
            &format!("claim{n}"),
            &format!("claim {n} {}", "x".repeat(1600)),
        )?;
        let (seq, root) = s.current()?;
        s.append_authority(
            &AuthorityAction {
                id: n,
                known: seq + 1,
                scope: "owner".into(),
                subject,
                key: "test".into(),
                op: Op::Assert,
                actor,
                authority: 1,
                policy: n,
                basis: n,
                value: Some(n),
                target: None,
                from: 0,
                to: None,
            },
            root,
        )?;
    }
    i.sync(&s)?;
    let mut req =
        json!({"subject":"self","scope":"owner","key":"test","limit":32,"valid_at":10,"length":16});
    for (len, budget, expected) in [(16, 6000, 4), (1600, 6000, 4), (1600, 800, 0)] {
        req["length"] = json!(len);
        req["budget"] = json!(budget);
        let frame = read(&s, &i, "resolve", req.clone())?;
        assert_eq!(frame["conflict"], true);
        assert_eq!(frame["has_visible_authority"], true);
        let rows = frame["evidence"].as_array().unwrap();
        assert_eq!(rows.len(), expected);
        if expected == 0 {
            assert_eq!(frame["reason"], "budget_truncated");
        }
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["action"], i + 1);
            assert_eq!(row["w"], i + 1);
            assert_eq!(
                row["quote_sha256"],
                hex::encode(hash(format!("claim {} {}", i + 1, "x".repeat(1600))))
            );
            assert_eq!(row["text"].as_str().unwrap().is_empty(), len == 1600);
        }
    }
    assert_eq!(
        read(&s, &i, "locate", json!({"known_at":1,"query":"claim"}))?["has_visible_authority"],
        false
    );
    Ok(())
}

#[test]
fn compact_conflicts_recheck_all_dependencies_before_disclosure() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let docs = (1..=66)
        .map(|n| {
            let name = format!("doc{n}");
            (
                hash(&name),
                SourceRevision::text("ok", name.as_bytes(), "1", &name),
            )
        })
        .collect::<Vec<_>>();
    s.commit_keyed_revisions(&docs)?;
    let subject = s.subject("self")?;
    let actor = s.tag("actor", "", b"owner")?;
    let (seq, root) = s.current()?;
    let claims = (1..=22)
        .map(|n| AuthorityAction {
            id: n,
            known: seq + 1,
            scope: "owner".into(),
            subject,
            key: "choice".into(),
            op: Op::Assert,
            actor,
            authority: 1,
            policy: 3 * n - 2,
            basis: 3 * n - 1,
            value: Some(3 * n),
            target: None,
            from: 0,
            to: None,
        })
        .collect::<Vec<_>>();
    s.append_authority_batch(&claims, root, AuthorityExpectation::default())?;
    i.sync(&s)?;
    let request = json!({"subject":"self","scope":"owner","key":"choice"});
    let frame = read(&s, &i, "resolve", request.clone())?;
    assert_eq!(frame["evidence"].as_array().unwrap().len(), 22);
    let r: Request = serde_json::from_value(request)?;
    let p = r.plan(&s, &["ok".into()].into())?;
    let pending = i.prepare(&s, "resolve", &r, &p, Host::Raw, None)?;
    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    let mut out = vec![];
    assert!(pending.emit(&s, &mut out).is_err());
    assert!(out.is_empty());
    Ok(())
}

#[test]
fn registered_vector_v4_recovers_after_interrupted_denial() -> Result<()> {
    struct Interrupt<'a>(Managed<'a>);
    impl ErasureSink for Interrupt<'_> {
        fn preflight(&mut self, p: &ErasurePlan, store: Hash) -> Result<()> {
            self.0.preflight(p, store)
        }
        fn deny(&mut self, p: &ErasurePlan) -> Result<()> {
            self.0.deny(p)?;
            anyhow::bail!("interrupt")
        }
        fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
            self.0.purge(p)
        }
    }
    let (f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "one", "private")?;
    i.sync(&s)?;
    let plan = Request::default().plan(&s, &["ok".into()].into())?;
    vector::append(&i, &s, &plan, None, vec![(1, vec![1., 2.])])?;
    let v = vector::Vector::open(i.path())?;
    assert_eq!(v.manifest().builder_version, 4);
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    assert!(
        s.revoke_with(p, digest, &mut Interrupt(Managed::new(&mut i, None)?))
            .is_err()
    );
    drop(s);
    let db = f.0.join("canonical.db");
    let trust = f.0.join("trust");
    assert!(trust.join("intent").exists());
    assert!(Store::recover(
        &db,
        &trust,
        &mut Managed::new(&mut i, None)?
    )?);
    assert!(!trust.join("intent").exists());
    let s = Store::open(&db, &trust, false)?;
    i.sync(&s)?;
    assert_eq!(s.verify()?.erased, 1);
    assert_eq!(vector::Vector::open(i.path())?.rows(), 0);
    Ok(())
}

#[path = "unit/wave12.rs"]
mod wave12;
