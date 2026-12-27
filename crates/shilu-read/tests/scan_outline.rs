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

#[test]
fn r1_regressions_historical_heads_revision_chain_perspective_and_frame_sizing() -> Result<()> {
    let (_files, mut s, mut index) = temp_store()?;
    let mut a_v1 = make_rev(
        "ok",
        "src-a",
        "1",
        "nebula signal v1",
        "revision_chain",
        1_700_000_000_000_000,
    );
    a_v1.units[0].logical = b"a-v1".to_vec();
    let mut a_v2 = make_rev(
        "ok",
        "src-a",
        "2",
        "nebula signal v2",
        "revision_chain",
        1_700_000_001_000_000,
    );
    a_v2.units[0].logical = b"a-v2".to_vec();
    let mut b_doc = make_rev(
        "ok",
        "src-b",
        "1",
        "nebula signal live",
        "revision_chain",
        1_700_000_002_000_000,
    );
    b_doc.units[0].logical = b"b-v1".to_vec();
    s.commit_keyed_revisions(&[
        (hash(10u64.to_be_bytes()), a_v1),
        (hash(11u64.to_be_bytes()), a_v2),
        (hash(12u64.to_be_bytes()), b_doc),
    ])?;
    let cut_all = s.current()?.0;
    index.sync(&s)?;

    // Blocker #2: live revision_chain heads emit explicit is_latest=true across scan, outline, and index.
    for req in [
        json!({"query": "nebula", "fields": "outline", "kind": 1}),
        json!({"query": "nebula", "fields": "index", "order": "scan", "collapse": "revision_chain", "kind": 1}),
        json!({"query": "nebula", "fields": "index", "collapse": "revision_chain", "kind": 1}),
    ] {
        let frame = read_with(&s, &index, "locate", &["ok"], req)?;
        let rows = frame["evidence"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row["family_kind"], "revision_chain");
            assert_eq!(row["is_latest"], true);
        }
    }

    // Blocker #1: erase A v2, then query historical cut_all with limit=1 -> only B is eligible (total=1, no empty page!).
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
    index.sync(&s)?;
    let heads = s.revisions_at_batch(&["ok"].into(), cut_all)?;
    assert_eq!(heads.len(), 2);
    for ((ns, source), head) in heads {
        assert_eq!(Some(head), s.revision_at(&ns, &source, cut_all)?);
    }
    for req in [
        json!({"query": "nebula", "fields": "outline", "known_at": cut_all, "limit": 1, "kind": 1}),
        json!({"query": "nebula", "fields": "index", "order": "scan", "collapse": "revision_chain", "known_at": cut_all, "limit": 1, "kind": 1}),
    ] {
        let frame = read_with(&s, &index, "locate", &["ok"], req)?;
        assert_eq!(frame["total"], 1);
        assert_eq!(frame["unknown_after_erasure"], true);
        assert_eq!(frame["exhausted"], true);
        assert!(frame["next_start"].is_null());
        assert_eq!(frame["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(frame["evidence"][0]["w"], 3);
        assert_eq!(frame["evidence"][0]["is_latest"], true);
    }

    // Blocker #7: perspective_in reports exact unknown_count matching lexical::rank.
    let (_f2, mut s2, mut idx2) = temp_store()?;
    let mut u_rev = make_rev(
        "ok",
        "p-u",
        "1",
        "quartz match u",
        "structured_primary",
        1_700_000_010_000_000,
    );
    u_rev.units[0].private = br#"{"family_kind":"structured_primary","audience":["u"]}"#.to_vec();
    let mut v_rev = make_rev(
        "ok",
        "p-v",
        "1",
        "quartz match v",
        "structured_primary",
        1_700_000_010_000_000,
    );
    v_rev.units[0].private = br#"{"family_kind":"structured_primary","audience":["v"]}"#.to_vec();
    let m_rev = make_rev(
        "ok",
        "p-m",
        "1",
        "quartz match missing",
        "structured_primary",
        1_700_000_010_000_000,
    );
    s2.commit_keyed_revisions(&[
        (hash(20u64.to_be_bytes()), u_rev),
        (hash(21u64.to_be_bytes()), v_rev),
        (hash(22u64.to_be_bytes()), m_rev),
    ])?;
    idx2.sync(&s2)?;
    for req in [
        json!({"query": "quartz", "fields": "outline", "perspective_in": ["u"], "kind": 1}),
        json!({"query": "quartz", "fields": "index", "order": "scan", "perspective_in": ["u"], "kind": 1}),
    ] {
        let frame = read_with(&s2, &idx2, "locate", &["ok"], req)?;
        assert_eq!(frame["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(frame["unknown_count"], 1);
    }

    // Blocker #5 + P2 #1: 32 append sources with 126-char MCP ID & long external_coverage must fit rows (never blank page!), and budget=1 fails closed.
    let (_f3, mut s3, mut idx3) = temp_store()?;
    let rows3: Vec<_> = (0..32usize)
        .map(|k| {
            (
                hash((100 + k).to_be_bytes()),
                make_rev(
                    "ok",
                    &format!("cov-{k:02}"),
                    "1",
                    &format!("cobalt item {k}"),
                    "append_container",
                    1_700_000_000_000_000 + (k as i64) * 1000,
                ),
            )
        })
        .collect();
    s3.commit_keyed_revisions(&rows3)?;
    idx3.sync(&s3)?;
    let grants: BTreeSet<String> = ["ok".into()].into();
    for (req_val, cov_len) in [
        (
            json!({"query": "cobalt", "fields": "index", "order": "scan", "kind": 1, "limit": 32, "external_coverage": "c".repeat(67)}),
            67,
        ),
        (
            json!({"query": "cobalt", "fields": "outline", "kind": 1, "limit": 32, "external_coverage": "c".repeat(113)}),
            113,
        ),
    ] {
        let req: Request = serde_json::from_value(req_val)?;
        let plan = req.plan(&s3, &grants)?;
        let mut buf = Vec::new();
        idx3.prepare(
            &s3,
            "locate",
            &req,
            &plan,
            Host::Mcp(json!("x".repeat(126))),
            None,
        )?
        .emit(&s3, &mut buf)?;
        assert!(buf.len() <= 6000, "cov_len={cov_len} exceeded 6000");
        let parsed: Value = serde_json::from_slice(&buf)?;
        let sc = &parsed["result"]["structuredContent"];
        assert!(
            !sc["evidence"].as_array().unwrap().is_empty(),
            "blank page for cov_len={cov_len}"
        );
        assert!(sc["next_start"].as_u64().is_some());
        assert_eq!(sc["exhausted"], false);
    }
    // P2 #1: budget=1 rejects early-return responses too.
    for req_val in [
        json!({"query": "absentterm", "fields": "outline", "budget": 1, "kind": 1}),
        json!({"query": "the and", "fields": "index", "order": "scan", "budget": 1, "kind": 1}),
    ] {
        let req: Request = serde_json::from_value(req_val)?;
        let plan = req.plan(&s3, &grants)?;
        assert!(
            idx3.prepare(&s3, "locate", &req, &plan, Host::Raw, None)
                .is_err()
        );
    }

    // R2 #3: pre-collapse unknown_count matches lexical::rank on superseded revisions (current & historical).
    let (_f4, mut s4, mut idx4) = temp_store()?;
    let mut c_v1 = make_rev(
        "ok",
        "rc-aud",
        "1",
        "amber token v1",
        "revision_chain",
        1_700_000_010_000_000,
    );
    c_v1.units[0].logical = b"rc-v1".to_vec();
    let mut c_v2 = make_rev(
        "ok",
        "rc-aud",
        "2",
        "amber token v2",
        "revision_chain",
        1_700_000_011_000_000,
    );
    c_v2.units[0].logical = b"rc-v2".to_vec();
    c_v2.units[0].private = br#"{"family_kind":"revision_chain","audience":["u"]}"#.to_vec();
    let other_rev = make_rev(
        "ok",
        "other-src",
        "1",
        "unrelated",
        "structured_primary",
        1_700_000_012_000_000,
    );
    s4.commit_keyed_revisions(&[
        (hash(40u64.to_be_bytes()), c_v1),
        (hash(41u64.to_be_bytes()), c_v2),
        (hash(42u64.to_be_bytes()), other_rev),
    ])?;
    idx4.sync(&s4)?;
    for cut in [None, Some(2i64)] {
        let mut lex_req = json!({"query": "amber", "perspective_in": ["u"], "collapse": "revision_chain", "kind": 1});
        let mut scan_req = json!({"query": "amber", "fields": "index", "order": "scan", "perspective_in": ["u"], "collapse": "revision_chain", "kind": 1});
        let mut out_req =
            json!({"query": "amber", "fields": "outline", "perspective_in": ["u"], "kind": 1});
        if let Some(k) = cut {
            lex_req["known_at"] = json!(k);
            scan_req["known_at"] = json!(k);
            out_req["known_at"] = json!(k);
        }
        let lex_f = read_with(&s4, &idx4, "locate", &["ok"], lex_req)?;
        let scan_f = read_with(&s4, &idx4, "locate", &["ok"], scan_req)?;
        let out_f = read_with(&s4, &idx4, "locate", &["ok"], out_req)?;
        assert_eq!(lex_f["unknown_count"], 1);
        assert_eq!(scan_f["unknown_count"], 1);
        assert_eq!(out_f["unknown_count"], 1);
    }
    Ok(())
}

#[test]
fn cached_pages_match_fresh_readers_and_reject_revoked_continuations() -> Result<()> {
    let (_files, mut s, mut index) = temp_store()?;
    for n in 0..13 {
        let key = format!("item-{n}");
        let rev = make_rev(
            "ok",
            &key,
            "v",
            &format!("garden {n}"),
            "append_container",
            1700000000000000 + n,
        );
        s.commit_revision(&rev, hash(key))?;
    }
    index.sync(&s)?;
    let mut continuations = vec![];
    for (fields, order) in [
        ("index", "relevance"),
        ("index", "scan"),
        ("outline", "recent"),
    ] {
        let mut req =
            json!({"query":"garden","fields":fields,"order":order,"limit":3,"valid_at":123});
        for i in 0..4 {
            let page = read_with(&s, &index, "locate", &["ok"], req.clone())?;
            let fresh = Index::open_reader(index.path())?;
            assert_eq!(page, read_with(&s, &fresh, "locate", &["ok"], req.clone())?);
            assert_eq!(page["total"], 13);
            req["start"] = page["next_start"].clone();
            req["cursor"] = page["cursor"].clone();
            if i == 0 {
                continuations.push(req.clone());
            }
        }
    }
    let plan = s.prepare(s.logical_record(6)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
    index.sync(&s)?;
    for mut req in continuations {
        let stale = read_with(&s, &index, "locate", &["ok"], req.clone())?;
        assert_eq!(stale["reason"], "blocked_by_policy_or_conflict");
        assert_eq!(stale["evidence"], json!([]));
        req["cursor"] = stale["cursor"].clone();
        let page = read_with(&s, &index, "locate", &["ok"], req)?;
        assert_eq!(page["total"], 12);
        assert!(
            page["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["w"] != 6)
        );
    }
    Ok(())
}
