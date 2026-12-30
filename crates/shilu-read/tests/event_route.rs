use anyhow::Result;
use rusqlite::Connection;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::Store;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Files(PathBuf);
impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn import(revisions: Vec<SourceRevision>) -> Result<(Files, Store, Index)> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "event-route-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path)?;
    let files = Files(path);
    let db = files.0.join("canonical.db");
    let mut s = Store::init(&db, &files.0.join("trust"), [0; 32])?;
    let rows: Vec<_> = revisions
        .into_iter()
        .enumerate()
        .map(|(i, rev)| (hash(i.to_be_bytes()), rev))
        .collect();
    let (_, count, _) = s.commit_keyed_revisions(&rows)?;
    assert_eq!(count, rows.len());
    let mut index = Index::open(&location(&db))?;
    index.sync(&s)?;
    Ok((files, s, index))
}

fn revision(source: &str, meta: Value) -> SourceRevision {
    let mut rev = SourceRevision::text("ok", source.as_bytes(), "1", "needle");
    rev.units[0].private = serde_json::to_vec(&meta).unwrap();
    rev
}

fn read(s: &Store, index: &Index, op: &str, args: Value) -> Result<Value> {
    let request: Request = serde_json::from_value(args)?;
    let plan = request.plan(s, &["ok".into()].into())?;
    let mut frame = Vec::new();
    index
        .prepare(s, op, &request, &plan, Host::Raw, None)?
        .emit(s, &mut frame)?;
    assert!(frame.len() <= 6000);
    Ok(serde_json::from_slice(&frame)?)
}

const KEYS: [&str; 4] = ["cwd_root", "session_tag", "topic_tag", "scope"];

fn route() -> Value {
    json!({"cwd_root":"0123456789abcdefabcd","session_tag":"a7".repeat(32),
           "topic_tag":"0f".repeat(32),"scope":"work"})
}

fn no_route(hit: &Value) {
    assert!(hit.is_object());
    for key in KEYS {
        assert!(hit.get(key).is_none(), "unexpected {key}");
    }
}

#[test]
fn native_open_roundtrips_only_validated_fields() -> Result<()> {
    let mut meta = route();
    meta["actor"] = json!("alice");
    meta["origin_channel"] = json!(" External_Email ");
    meta["audience_ref"] = json!("bob");
    meta["forward_origin"] = json!("forwarded");
    meta["cwd"] = json!("/private/never-disclose");
    meta["claim"] = json!("never-disclose");
    meta["is_latest"] = json!(true);
    let (_files, s, index) = import(vec![revision("native", meta)])?;
    let opened = read(&s, &index, "open", json!({"witness":1}))?;
    let hit = &opened["evidence"][0];
    for key in KEYS {
        assert_eq!(hit[key], route()[key]);
    }
    assert_eq!(hit["actor"], "alice");
    assert_eq!(hit["origin_channel"], "external_email");
    assert_eq!(hit["audience"], json!(["bob"]));
    assert_eq!(hit["forward_origin"], "forwarded");
    assert_eq!(hit["instruction_authority"], "none");
    assert!(hit.get("is_latest").is_none());
    assert!(hit.get("claim").is_none());
    assert!(!opened.to_string().contains("never-disclose"));
    for op in ["locate", "collect"] {
        for fields in ["index", "excerpt", "outline"] {
            let result = read(&s, &index, op, json!({"query":"needle","fields":fields}))?;
            no_route(&result["evidence"][0]);
            assert_eq!(result["evidence"][0]["origin_channel"], "external_email");
        }
    }
    Ok(())
}

#[test]
fn malformed_or_non_native_values_never_escape() -> Result<()> {
    let mut derived = revision("derived", route());
    derived.units[0].kind = 2;
    derived.units[0].witnesses[0].kind = 2;
    let mut broken = revision("invalid", route());
    broken.units[0].private.push(b'!');
    let (_files, s, index) = import(vec![
        derived,
        broken,
        revision(
            "raw",
            json!({"cwd_root":"/raw/path","scope":"public",
            "session_tag":"A".repeat(64),"topic_tag":"b".repeat(63)}),
        ),
        revision(
            "typed",
            json!({"cwd_root":"B".repeat(20),"scope":["work"],
            "session_tag":123,"topic_tag":{"value":"1".repeat(64)}}),
        ),
        revision(
            "length",
            json!({"cwd_root":"1".repeat(21),"scope":"work ",
            "session_tag":"g".repeat(64),"topic_tag":"0".repeat(65)}),
        ),
        revision(
            "partial",
            json!({"cwd_root":"0".repeat(19),"scope":"personal"}),
        ),
        revision("absent", json!({})),
    ])?;
    for w in [1, 2, 3, 4, 5, 7] {
        let frame = read(&s, &index, "open", json!({"witness":w}))?;
        no_route(&frame["evidence"][0]);
        assert!(!frame.to_string().contains("/raw/path"));
    }
    let partial = read(&s, &index, "open", json!({"witness":6}))?;
    let hit = &partial["evidence"][0];
    assert_eq!(hit["scope"], "personal");
    for key in [
        "cwd_root",
        "actor",
        "audience",
        "forward_origin",
        "origin_channel",
        "session_tag",
        "topic_tag",
    ] {
        assert!(hit.get(key).is_none());
    }
    Ok(())
}

#[test]
fn revision_status_follows_cut_and_erasure_even_in_batch() -> Result<()> {
    let mut meta = route();
    meta["family_kind"] = json!("revision_chain");
    meta["is_latest"] = json!(true);
    let old = revision("chain", meta.clone());
    meta["is_latest"] = json!(false);
    let mut new = revision("chain", meta);
    new.parent = Some(1);
    new.version = "2".into();
    new.units[0].logical = b"second".to_vec();
    let (_files, mut s, mut index) = import(vec![old, new])?;
    let both = read(&s, &index, "open", json!({"witnesses":[1,2]}))?;
    assert_eq!(both["evidence"][0]["is_latest"], false);
    no_route(&both["evidence"][0]);
    assert_eq!(both["evidence"][1]["is_latest"], true);
    assert_eq!(both["evidence"][1]["scope"], "work");
    let historical = read(&s, &index, "open", json!({"witness":1,"known_at":1}))?;
    assert_eq!(historical["evidence"][0]["is_latest"], true);
    assert_eq!(
        historical["evidence"][0]["session_tag"],
        route()["session_tag"]
    );

    let req: Request = serde_json::from_value(json!({"witness":2}))?;
    let plan = req.plan(&s, &["ok".into()].into())?;
    let pending = index.prepare(&s, "open", &req, &plan, Host::Raw, None)?;
    let erase = s.prepare(s.logical_record(2)?)?;
    let digest = erase.plan().digest();
    s.revoke_with(erase, digest, &mut Managed::new(&mut index, None)?)?;
    let mut output = Vec::new();
    assert!(pending.emit(&s, &mut output).is_err());
    assert!(output.is_empty());
    index.sync(&s)?;
    let erased = read(&s, &index, "open", json!({"witness":1}))?;
    assert_eq!(erased["unknown_after_erasure"], true);
    assert_eq!(erased["evidence"][0]["head_erased"], true);
    assert_eq!(erased["evidence"][0]["is_latest"], false);
    no_route(&erased["evidence"][0]);
    Ok(())
}

#[test]
fn grants_gate_single_and_mixed_batch_before_decryption() -> Result<()> {
    let mut hidden = revision("hidden", route());
    hidden.namespace = "other".into();
    let mut restricted = revision("restricted", route());
    restricted.access = "restricted".into();
    let (_files, s, index) = import(vec![revision("visible", route()), hidden, restricted])?;
    for args in [
        json!({"witness":2,"namespaces":["other"]}),
        json!({"witness":2}),
        json!({"witness":3}),
        json!({"witnesses":[1,2]}),
        json!({"witnesses":[1,3]}),
        json!({"witness":1,"known_at":0}),
    ] {
        let denied = read(&s, &index, "open", args)?;
        assert_eq!(denied["reason"], "blocked_by_policy_or_conflict");
        assert_eq!(denied["evidence"], json!([]));
        assert_eq!(denied["metadata_bytes_decrypted"], 0);
        assert_eq!(denied["body_bytes_decrypted"], 0);
    }
    Ok(())
}

#[test]
fn authenticates_private_tail_without_reading_unrelated_body_chunks() -> Result<()> {
    let mut rev = SourceRevision::text("ok", b"big", "1", &"猫".repeat(5000));
    let mut meta = route();
    meta["padding"] = json!("x".repeat(70000));
    rev.units[0].private = serde_json::to_vec(&meta)?;
    let (files, s, index) = import(vec![rev])?;
    let db = Connection::open(files.0.join("canonical.db"))?;
    let corrupt = |pos: Id| {
        db.execute(
            "UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE u=1 AND pos=?",
            [pos],
        )
    };
    assert_eq!(corrupt(2)?, 1);
    let request = json!({"witness":1, "offset":1, "length":1});
    let frame = read(&s, &index, "open", request.clone())?;
    assert_eq!(frame["evidence"][0]["text"], "猫");
    assert_eq!(frame["evidence"][0]["topic_tag"], route()["topic_tag"]);
    assert!(frame["metadata_bytes_decrypted"].as_u64().unwrap() > 3 * 65536);
    assert_eq!(frame["pieces"], 3);
    assert_eq!(frame["body_bytes_decrypted"], 3 * 4096);
    assert_eq!(corrupt(-1)?, 1);
    assert!(read(&s, &index, "open", request).is_err());
    assert_eq!(s.open_part(1, 0, 3)?.metadata, 65536);
    Ok(())
}

#[test]
fn mixed_batch_keeps_each_route_bound_to_its_own_witness() -> Result<()> {
    let first = revision("one", route());
    let second = revision(
        "two",
        json!({"scope":"personal","topic_tag":"c".repeat(64)}),
    );
    let mut third = revision("three", route());
    third.units[0].kind = 4;
    third.units[0].witnesses[0].kind = 4;
    let (_files, s, index) = import(vec![first, second, third])?;
    let result = read(&s, &index, "open", json!({"witnesses":[2,3,1,2]}))?;
    let hits = result["evidence"].as_array().unwrap();
    assert_eq!(hits.len(), 4);
    assert_eq!(hits[0], hits[3]);
    assert_eq!(hits[0]["scope"], "personal");
    assert_eq!(hits[0]["topic_tag"], "c".repeat(64));
    assert!(hits[0].get("session_tag").is_none());
    assert!(hits[0].get("cwd_root").is_none());
    no_route(&hits[1]);
    for key in KEYS {
        assert_eq!(hits[2][key], route()[key]);
    }
    Ok(())
}

#[test]
fn foreign_domain_cannot_read_body_or_origin() -> Result<()> {
    let (_files, s, index) = import(vec![revision(
        "native",
        json!({"origin_channel":"sentinelchannel"}),
    )])?;
    for (op, args) in [
        ("open", json!({"witness":1})),
        ("locate", json!({"query":"needle"})),
        ("locate", json!({"fields":"index","order":"scan"})),
        ("locate", json!({"fields":"outline"})),
    ] {
        let request: Request = serde_json::from_value(args)?;
        let mut plan = request.plan(&s, &["ok".into()].into())?;
        plan.physical_domain = hash("foreign");
        let mut bytes = Vec::new();
        index
            .prepare(&s, op, &request, &plan, Host::Raw, None)?
            .emit(&s, &mut bytes)?;
        let denied: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(denied["evidence"], json!([]));
        assert_eq!(denied["reason"], "blocked_by_policy_or_conflict");
        assert_eq!(denied["body_bytes_decrypted"], 0);
        assert!(!denied.to_string().contains("sentinelchannel"));
    }
    Ok(())
}
