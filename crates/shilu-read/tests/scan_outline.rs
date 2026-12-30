use anyhow::Result;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::Store;
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Files(PathBuf);
impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_store() -> Result<(Files, Store, Index)> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "scan-outline-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path)?;
    let files = Files(path);
    let db = files.0.join("canonical.db");
    let s = Store::init(&db, &files.0.join("trust"), [0; 32])?;
    let index = Index::open(&location(&db))?;
    Ok((files, s, index))
}

fn read_with(s: &Store, index: &Index, op: &str, grants: &[&str], args: Value) -> Result<Value> {
    let request: Request = serde_json::from_value(args)?;
    let grant_set: BTreeSet<String> = grants.iter().map(|g| (*g).into()).collect();
    let plan = request.plan(s, &grant_set)?;
    let mut frame = Vec::new();
    index
        .prepare(s, op, &request, &plan, Host::Raw, None)?
        .emit(s, &mut frame)?;
    assert!(frame.len() <= 6000);
    Ok(serde_json::from_slice(&frame)?)
}

fn make_rev(
    ns: &str,
    src: &str,
    rev_id: &str,
    text: &str,
    family_kind: &str,
    occurred_us: Id,
) -> SourceRevision {
    let mut rev = SourceRevision::text(ns, src.as_bytes(), rev_id, text);
    rev.units[0].private = serde_json::to_vec(&json!({"family_kind": family_kind})).unwrap();
    rev.units[0].witnesses[0].observed = occurred_us;
    rev.units[0].witnesses[0].occurred = (Some(occurred_us), Some(occurred_us));
    rev
}

#[test]
fn scan_and_outline_break_512_cap_with_exact_exhausted_proof() -> Result<()> {
    let (_files, mut s, mut index) = temp_store()?;
    let mut keyed = Vec::new();
    let mut seq = 0usize;
    // 30 distinct sources * 20 witnesses each = 600 matching witnesses (> 512 cap!)
    for src_idx in 0..30 {
        let src = format!("session-{src_idx:02}");
        for turn in 0..20 {
            let t = 1_700_000_000_000_000i64 + (src_idx as i64) * 1_000_000 + (turn as i64) * 1000;
            let body = format!("alpha_instrument session {src_idx} turn {turn} piano");
            keyed.push((
                hash(seq.to_be_bytes()),
                make_rev(
                    "ok",
                    &src,
                    &format!("r{turn}"),
                    &body,
                    "append_container",
                    t,
                ),
            ));
            seq += 1;
        }
    }
    s.commit_keyed_revisions(&keyed)?;
    index.sync(&s)?;

    // 1. Scan all 600 witnesses past the 512 cap.
    let mut seen = Vec::new();
    let mut start = 0usize;
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let mut req = json!({
            "query": "alpha_instrument",
            "fields": "index",
            "order": "scan",
            "kind": 1,
            "limit": 64,
            "start": start
        });
        if let Some(ref c) = cursor {
            req["cursor"] = json!(c);
        }
        let frame = read_with(&s, &index, "locate", &["ok"], req)?;
        assert_eq!(frame["body_bytes_decrypted"], 0);
        assert_eq!(frame["total"], 600);
        cursor = Some(frame["cursor"].as_str().unwrap().into());
        for row in frame["evidence"].as_array().unwrap() {
            seen.push(row["w"].as_i64().unwrap());
        }
        pages += 1;
        if let Some(next) = frame["next_start"].as_u64() {
            assert_eq!(frame["exhausted"], false);
            assert!(next as usize > start);
            start = next as usize;
        } else {
            assert_eq!(frame["exhausted"], true);
            break;
        }
        assert!(pages < 80);
    }
    assert_eq!(seen.len(), 600);
    assert_eq!(seen.iter().copied().collect::<BTreeSet<_>>().len(), 600);
    assert!(seen.windows(2).all(|w| w[0] < w[1]));

    // 2. Outline all 30 sources across the 600 witnesses (chronological and recent).
    let mut outlined = Vec::new();
    start = 0;
    loop {
        let mut req = json!({
            "query": "alpha_instrument",
            "fields": "outline",
            "kind": 1,
            "limit": 32,
            "start": start
        });
        if start > 0 {
            req["cursor"] = json!(cursor.as_ref().unwrap());
        }
        let frame = read_with(&s, &index, "locate", &["ok"], req)?;
        assert_eq!(frame["body_bytes_decrypted"], 0);
        assert_eq!(frame["total"], 30);
        for row in frame["evidence"].as_array().unwrap() {
            assert_eq!(row["witness_count"], 20);
            assert!(row["source_bytes"].as_i64().unwrap() > row["total_bytes"].as_i64().unwrap());
            assert!(row["total_bytes"].as_i64().unwrap() <= 65536);
            assert!(row["w"].as_i64().unwrap() < row["last_w"].as_i64().unwrap());
            outlined.push((
                row["source"].as_str().unwrap().to_owned(),
                row["first_occurred_us"].as_i64().unwrap(),
            ));
        }
        if let Some(next) = frame["next_start"].as_u64() {
            assert_eq!(frame["exhausted"], false);
            start = next as usize;
        } else {
            assert_eq!(frame["exhausted"], true);
            break;
        }
    }
    assert_eq!(outlined.len(), 30);
    assert!(outlined.windows(2).all(|pair| pair[0].1 < pair[1].1));

    let recent = read_with(
        &s,
        &index,
        "locate",
        &["ok"],
        json!({"query": "alpha_instrument", "fields": "outline", "order": "recent", "kind": 1, "limit": 5}),
    )?;
    let r_times: Vec<i64> = recent["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["last_occurred_us"].as_i64().unwrap())
        .collect();
    assert_eq!(r_times.len(), 5);
    assert!(r_times.windows(2).all(|pair| pair[0] > pair[1]));
    Ok(())
}

#[test]
fn scan_and_outline_enforce_isolation_erasure_and_fail_closed_bounds() -> Result<()> {
    let (_files, mut s, mut index) = temp_store()?;
    let rev_keep = make_rev(
        "ok",
        "keep-doc",
        "1",
        "phoenix beacon keep",
        "structured_primary",
        1_700_000_000_000_000,
    );
    let rev_erase = make_rev(
        "ok",
        "erase-doc",
        "1",
        "phoenix beacon secret_gone",
        "structured_primary",
        1_700_000_001_000_000,
    );
    let rev_foreign = make_rev(
        "other",
        "foreign-doc",
        "1",
        "phoenix beacon foreign",
        "structured_primary",
        1_700_000_002_000_000,
    );
    let mut rev_chain_v1 = make_rev(
        "ok",
        "chain-doc",
        "1",
        "phoenix beacon old_v1",
        "revision_chain",
        1_700_000_003_000_000,
    );
    rev_chain_v1.units[0].logical = b"chain-v1".to_vec();
    let mut rev_chain_v2 = make_rev(
        "ok",
        "chain-doc",
        "2",
        "phoenix beacon head_v2",
        "revision_chain",
        1_700_000_004_000_000,
    );
    rev_chain_v2.units[0].logical = b"chain-v2".to_vec();

    s.commit_keyed_revisions(&[
        (hash(1u64.to_be_bytes()), rev_keep),
        (hash(2u64.to_be_bytes()), rev_erase),
        (hash(3u64.to_be_bytes()), rev_foreign),
        (hash(4u64.to_be_bytes()), rev_chain_v1),
    ])?;
    let cut_before_v2 = s.current()?.0;
    s.commit_keyed_revisions(&[(hash(5u64.to_be_bytes()), rev_chain_v2)])?;
    let keep_src = hex::encode(s.info(1)?.unwrap().source);
    let erase_src = hex::encode(s.info(2)?.unwrap().source);
    let chain_src = hex::encode(s.info(5)?.unwrap().source);
    index.sync(&s)?;

    // Foreign namespace never leaks.
    let pre_outline = read_with(
        &s,
        &index,
        "locate",
        &["ok"],
        json!({"query": "phoenix", "fields": "outline", "kind": 1}),
    )?;
    assert_eq!(pre_outline["total"], 3);
    for row in pre_outline["evidence"].as_array().unwrap() {
        assert_eq!(row["namespace"], "ok");
    }

    // Historical known_at sees only v1 of chain-doc, not v2.
    let hist_scan = read_with(
        &s,
        &index,
        "locate",
        &["ok"],
        json!({"query": "phoenix", "fields": "index", "order": "scan", "collapse": "revision_chain", "known_at": cut_before_v2, "kind": 1}),
    )?;
    assert_eq!(hist_scan["total"], 3);

    // Prepare a Pending frame BEFORE erasure, then hard-erase erase-doc and chain-doc v2.
    let req_pre: Request = serde_json::from_value(json!({
        "query": "phoenix",
        "fields": "outline",
        "kind": 1
    }))?;
    let plan_pre = req_pre.plan(&s, &["ok".into()].into())?;
    let stale_pending = index.prepare(&s, "locate", &req_pre, &plan_pre, Host::Raw, None)?;

    let erase_w: Id = pre_outline["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["source"] == erase_src)
        .unwrap()["w"]
        .as_i64()
        .unwrap();
    let chain_v2_w: Id = pre_outline["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["source"] == chain_src)
        .unwrap()["w"]
        .as_i64()
        .unwrap();

    for target_w in [erase_w, chain_v2_w] {
        let plan = s.prepare(s.logical_record(target_w)?)?;
        let digest = plan.plan().digest();
        s.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
    }
    index.sync(&s)?;

    // Stale prepared frame MUST fail closed on emit!
    let mut dropped = Vec::new();
    assert!(stale_pending.emit(&s, &mut dropped).is_err());
    assert!(dropped.is_empty());

    // After erasure (and after full shadow rebuild), erase-doc vanishes and chain-doc does NOT resurrect v1.
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let post_outline = read_with(
            &s,
            &index,
            "locate",
            &["ok"],
            json!({"query": "phoenix", "fields": "outline", "kind": 1}),
        )?;
        assert_eq!(post_outline["total"], 1);
        assert_eq!(post_outline["unknown_after_erasure"], true);
        let rows = post_outline["evidence"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["source"], keep_src);

        let post_scan = read_with(
            &s,
            &index,
            "locate",
            &["ok"],
            json!({"query": "phoenix", "fields": "index", "order": "scan", "collapse": "revision_chain", "kind": 1}),
        )?;
        assert_eq!(post_scan["total"], 1);
        assert_eq!(post_scan["unknown_after_erasure"], true);
        assert_eq!(post_scan["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(post_scan["evidence"][0]["source"], keep_src);
    }

    // Fail-closed invalid option combinations.
    let capped = json!({"query":"", "order":"scan","fields":"index","max_per_family":1});
    assert!(
        read_with(&s, &index, "locate", &["ok"], capped)
            .unwrap_err()
            .to_string()
            .contains("max_per_family")
    );
    assert!(
        read_with(
            &s,
            &index,
            "locate",
            &["ok"],
            json!({"query": "phoenix", "order": "scan", "fields": "excerpt"})
        )
        .is_err()
    );
    assert!(
        read_with(
            &s,
            &index,
            "locate",
            &["ok"],
            json!({"query": "phoenix", "order": "scan", "fields": "index", "collapse": "source"})
        )
        .is_err()
    );
    assert!(
        read_with(
            &s,
            &index,
            "locate",
            &["ok"],
            json!({"query": "phoenix", "fields": "outline", "start": 1})
        )
        .is_err()
    );
    assert!(
        read_with(
            &s,
            &index,
            "open",
            &["ok"],
            json!({"witness": 1, "fields": "outline"})
        )
        .is_err()
    );
    Ok(())
}

#[path = "scan_outline/history.rs"]
mod scan_outline_history;

#[test]
fn outline_ignores_missing_clocks_until_after_grouping() -> Result<()> {
    let (_f, mut s, mut i) = temp_store()?;
    let mut absent = make_rev("ok", "a", "1", "orchid", "append_container", 0);
    absent.units[0].witnesses[0].occurred = (None, None);
    let known = make_rev("ok", "a", "2", "orchid", "append_container", 20);
    let other = make_rev("ok", "b", "1", "orchid", "append_container", 10);
    s.commit_keyed_revisions(&[(hash("a"), absent), (hash("b"), known), (hash("c"), other)])?;
    i.sync(&s)?;
    let seq = s.current()?.0;
    let query = |i: &Index, s: &Store, cut| {
        read_with(
            s,
            i,
            "locate",
            &["ok"],
            json!({"query":"orchid","fields":"outline","time_basis":cut,"known_at":seq}),
        )
    };
    let bases = ["occurred", "observed"];
    let mut pages = vec![];
    for basis in bases {
        let page = query(&i, &s, basis)?;
        assert_eq!(page["evidence"][0]["w"], 3, "{page}");
        pages.push(page["evidence"].clone());
    }
    s.commit_revision(
        &SourceRevision::text("ok", b"later", "1", "later"),
        hash("later"),
    )?;
    i.sync(&s)?;
    for (basis, expected) in bases.into_iter().zip(pages) {
        assert_eq!(query(&i, &s, basis)?["evidence"], expected);
    }
    Ok(())
}
