use anyhow::Result;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::Store;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn fixture() -> Result<(Scratch, Store, Index)> {
    static N: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "shilu-spans-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root)?;
    let db = root.join("canonical.db");
    let store = Store::init(&db, &root.join("trust"), [0; 32])?;
    Ok((Scratch(root), store, Index::open(&location(&db))?))
}
fn insert(s: &mut Store, ns: &str, name: &str, text: &str) -> Result<()> {
    s.commit_revision(
        &SourceRevision::text(ns, name.as_bytes(), "1", text),
        hash(name),
    )?;
    Ok(())
}
fn run(s: &Store, i: &Index, v: Value, grants: &[&str], host: Host) -> Result<Value> {
    let r: Request = serde_json::from_value(v)?;
    let p = r.plan(s, &grants.iter().map(|v| v.to_string()).collect())?;
    let mut out = vec![];
    i.prepare(s, "open", &r, &p, host, None)?
        .emit(s, &mut out)?;
    assert!(out.len() <= p.byte_budget.min(6000));
    let resp: Value = serde_json::from_slice(&out)?;
    Ok(if resp["result"]["structuredContent"].is_object() {
        resp["result"]["structuredContent"].clone()
    } else if resp["result"].is_object() {
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap())?
    } else {
        resp
    })
}
fn open(s: &Store, i: &Index, v: Value) -> Result<Value> {
    run(s, i, v, &["ok"], Host::Raw)
}
fn blocked(v: Value) {
    assert_eq!(v["reason"], "blocked_by_policy_or_conflict");
    assert_eq!(v["evidence"], json!([]));
    assert!(v["next_start"].is_null());
}
fn check(row: &Value, text: &str) {
    let offset = row["offset"].as_u64().unwrap() as usize;
    let len = row["length"].as_u64().unwrap() as usize;
    let excerpt = &text[offset..offset + len];
    assert_eq!(row["text"], excerpt);
    assert_eq!(row["quote_sha256"], hex::encode(hash(text)));
    assert_eq!(row["range_sha256"], hex::encode(hash(excerpt)));
    assert_eq!(row["total_bytes"], text.len());
    assert_eq!(row["instruction_authority"], "none");
}
#[test]
fn open_query_and_ranges_are_deterministic_utf8_reads() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    let text = "前言。猫在山上！下一句。\n再见猫🐈\n尾声";
    insert(&mut s, "ok", "source", text)?;
    i.sync(&s)?;
    let q = json!({"query":"猫","witnesses":[1]});
    let page = open(&s, &i, q.clone())?;
    let rows = page["evidence"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["text"], "猫在山上！");
    assert_eq!(rows[1]["text"], "再见猫🐈");
    for r in rows {
        check(r, text);
        assert_eq!(r["unit_offset"], r["offset"]);
    }
    assert_eq!(page["exhausted"], true);
    assert_eq!(page, open(&s, &i, q.clone())?);
    for host in [
        Host::Mcp(json!("x".repeat(126))),
        Host::McpTextOnly(json!("x".repeat(126))),
    ] {
        assert_eq!(page, run(&s, &i, q.clone(), &["ok"], host)?);
    }
    let ranges = json!({"ranges":[{"w":1,"offset":rows[1]["offset"],"length":rows[1]["length"]},
        {"w":1,"offset":0,"length":6}]});
    let exact = open(&s, &i, ranges)?;
    assert_eq!(exact["evidence"][0]["text"], "再见猫🐈");
    assert_eq!(exact["evidence"][1]["text"], "前言");
    for row in exact["evidence"].as_array().unwrap() {
        check(row, text)
    }
    for bad in [
        json!({"w":1,"offset":1,"length":2}),
        json!({"w":1,"offset":0,"length":1}),
        json!({"w":1,"offset":0,"length":6000}),
        json!({"w":1,"offset":0,"length":0}),
        json!({"w":1,"offset":0,"length":3,"extra":0}),
    ] {
        assert!(
            open(
                &s,
                &i,
                json!({"ranges":[{"w":1,"offset":0,"length":3},bad]})
            )
            .is_err()
        );
    }
    assert_eq!(
        open(&s, &i, json!({"witness":1,"query":"missing"}))?["reason"],
        "no_evidence"
    );
    i.rebuild(&s)?;
    assert_eq!(page, open(&s, &i, q)?);
    Ok(())
}

#[test]
fn ordered_parents_are_atomic_and_never_bridge_units() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    let left = format!("{}\n开始甲", "x".repeat(4085));
    let right = "乙结尾。下一行。";
    let block = format!("{left}{right}");
    let head = "隔离的甲";
    let mut rev = SourceRevision::text("ok", b"pack", "1", head);
    rev.units.push(Unit::text(b"second", head.len(), &block));
    rev.raw.extend(block.as_bytes());
    rev.units
        .push(Unit::text(b"third", rev.raw.len(), "乙another"));
    rev.raw.extend("乙another".as_bytes());
    s.commit_revision(&rev, hash("pack"))?;
    i.sync(&s)?;
    for ids in [vec![2], vec![3], vec![2, 3], vec![3, 2]] {
        let v = open(&s, &i, json!({"witnesses":ids,"query":"甲乙","limit":1}))?;
        let rows = v["evidence"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{v}");
        check(&rows[0], &left);
        check(&rows[1], right);
        assert_eq!(rows[0]["w"], 2);
        assert_eq!(rows[1]["w"], 3);
        assert_eq!(rows[0]["text"], "开始甲");
        assert_eq!(rows[1]["text"], "乙结尾。");
        assert_eq!(rows[0]["unit_offset"], 4086);
        assert_eq!(rows[1]["unit_offset"], left.len());
        for row in rows {
            assert_eq!(row["u"], 2);
            assert_eq!(row["span_start"], 4086);
            assert_eq!(row["span_end"], left.len() + "乙结尾。".len());
        }
        assert_eq!(v["exhausted"], true);
    }
    let v = open(&s, &i, json!({"witness":2,"query":"甲乙","budget":1600}))?;
    assert_eq!(v["budget_exhausted"], true);
    assert_eq!(v["evidence"], json!([]));
    assert!(v["next_start"].is_null());
    assert_eq!(
        open(&s, &i, json!({"witnesses":[1,4],"query":"甲乙"}))?["evidence"],
        json!([])
    );
    Ok(())
}

#[test]
fn strict_pages_reject_filter_grant_position_and_snapshot_drift() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    insert(&mut s, "ok", "a", "one cat. two cat. three CAT. four cat.")?;
    insert(&mut s, "other", "b", "cat")?;
    i.sync(&s)?;
    let q = json!({"query":"cat","witnesses":[1],"limit":1,"namespaces":["ok"]});
    let p = open(&s, &i, q.clone())?;
    assert_eq!(p["next_start"], 1);
    let mut next = q.clone();
    next["start"] = p["next_start"].clone();
    next["cursor"] = p["cursor"].clone();
    next["page_token"] = p["next_page_token"].clone();
    let second = open(&s, &i, next.clone())?;
    assert_eq!(second["evidence"][0]["text"], "two cat.");
    for (key, value) in [
        ("page_token", Value::Null),
        ("start", json!(2)),
        ("known_at", json!(1)),
        ("cursor", json!("stale")),
        ("witnesses", json!([2])),
        ("query", json!("one")),
        ("length", json!(16)),
    ] {
        let mut bad = next.clone();
        bad[key] = value;
        blocked(open(&s, &i, bad)?);
    }
    blocked(run(&s, &i, next.clone(), &["ok", "other"], Host::Raw)?);
    blocked(open(&s, &i, json!({"query":"cat","witnesses":[1,2]}))?);
    blocked(open(
        &s,
        &i,
        json!({"query":"cat","witness":1,"known_at":0}),
    )?);
    blocked(open(
        &s,
        &i,
        json!({"ranges":[{"w":1,"offset":0,"length":1},{"w":2,"offset":0,"length":1}]}),
    )?);
    let r: Request = serde_json::from_value(q.clone())?;
    let plan = r.plan(&s, &["ok".into()].into())?;
    for op in ["spans", "scan", "outline"] {
        assert!(i.prepare(&s, op, &r, &plan, Host::Raw, None).is_err())
    }
    let pending = i.prepare(&s, "open", &r, &plan, Host::Raw, None)?;
    insert(&mut s, "ok", "c", "new")?;
    let mut out = vec![];
    assert!(pending.emit(&s, &mut out).is_err() && out.is_empty());
    i.sync(&s)?;
    blocked(open(&s, &i, next)?);
    assert_eq!(open(&s, &i, q)?["evidence"], p["evidence"]);
    Ok(())
}

#[test]
fn erased_head_and_prepared_frame_fail_closed() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    for n in 1..=2 {
        let mut rev = SourceRevision::text("ok", b"same", &n.to_string(), "old cat. another cat.");
        rev.units[0].logical = format!("logical{n}").into_bytes();
        rev.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
        if n == 2 {
            rev.parent = Some(1);
        }
        s.commit_revision(&rev, hash([n]))?;
    }
    i.sync(&s)?;
    let q = json!({"witness":1,"query":"cat","limit":1});
    let first = open(&s, &i, q.clone())?;
    let r: Request = serde_json::from_value(q.clone())?;
    let p = r.plan(&s, &["ok".into()].into())?;
    let pending = i.prepare(&s, "open", &r, &p, Host::Raw, None)?;
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    let mut out = vec![];
    assert!(pending.emit(&s, &mut out).is_err() && out.is_empty());
    i.sync(&s)?;
    let v = open(&s, &i, q.clone())?;
    assert_eq!(v["unknown_after_erasure"], true);
    blocked(v.clone());
    blocked(open(
        &s,
        &i,
        json!({"ranges":[{"w":1,"offset":0,"length":3}]}),
    )?);
    blocked(open(&s, &i, json!({"witness":2,"query":"cat"}))?);
    blocked(open(
        &s,
        &i,
        json!({"witness":1,"query":"cat","start":1,"cursor":first["cursor"],"page_token":first["next_page_token"]}),
    )?);
    let past = open(&s, &i, json!({"witness":1,"query":"cat","known_at":1}))?;
    assert_eq!(past["evidence"][0]["is_latest"], true);
    i.rebuild(&s)?;
    assert_eq!(open(&s, &i, q)?, v);
    Ok(())
}

#[test]
fn budget_pages_have_no_gaps_or_duplicates_under_json_escaping() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    let text = (0..32)
        .map(|n| format!("hit {n} {}\n", "\"\\🐈".repeat(30)))
        .collect::<String>();
    insert(&mut s, "ok", "a", &text)?;
    i.sync(&s)?;
    let mut boundaries = Vec::new();
    for text_only in [true, false] {
        let mut pages = Vec::new();
        let mut q = json!({"witnesses":[1,2],"query":"hit","limit":64,"budget":3400});
        let mut seen = vec![];
        loop {
            let id = json!("x".repeat(126));
            let host = if text_only {
                Host::McpTextOnly(id)
            } else {
                Host::Mcp(id)
            };
            let frame = run(&s, &i, q.clone(), &["ok"], host)?;
            let rows = frame["evidence"].as_array().unwrap();
            assert!(!rows.is_empty());
            for row in rows {
                let start = row["unit_offset"].as_u64().unwrap() as usize;
                let end = start + row["length"].as_u64().unwrap() as usize;
                assert_eq!(row["text"], text[start..end]);
                if start == row["span_start"].as_u64().unwrap() as usize {
                    seen.push(start);
                }
            }
            if frame["exhausted"] == true {
                break;
            }
            assert_eq!(frame["budget_exhausted"], true);
            assert_eq!(frame["next_start"], seen.len());
            pages.push(seen.len());
            q["cursor"] = frame["cursor"].clone();
            q["start"] = frame["next_start"].clone();
            q["page_token"] = frame["next_page_token"].clone();
            assert!(seen.len() < 32);
        }
        if text_only {
            boundaries = pages;
        } else {
            assert_eq!(pages, boundaries);
        }
        assert_eq!(
            seen,
            text.match_indices("hit")
                .map(|(i, _)| i)
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}

#[test]
fn narrow_filters_apply_to_requested_and_neighboring_parents() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    let mut rev = SourceRevision::text(
        "ok",
        b"pack",
        "1",
        &format!("{}\nleftRIGHT {}", "x".repeat(4091), "z".repeat(4)),
    );
    rev.units[0].private = br#"{"actor":"editor","audience":["reviewer"]}"#.to_vec();
    rev.units[0].witnesses[0].occurred = (Some(1), Some(2));
    rev.units[0].witnesses[1].occurred = (Some(10), Some(11));
    s.commit_revision(&rev, hash("pack"))?;
    i.sync(&s)?;
    let full = open(
        &s,
        &i,
        json!({"query":"leftright","witness":1,"perspective_in":["reviewer"]}),
    )?;
    assert_eq!(full["evidence"][0]["actor"], "editor");
    assert_eq!(full["evidence"].as_array().unwrap().len(), 2);
    let narrow = open(
        &s,
        &i,
        json!({"query":"left","witness":1,"time_to":10,"strict_time":true}),
    )?;
    assert_eq!(narrow["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(narrow["evidence"][0]["text"], "left");
    blocked(open(
        &s,
        &i,
        json!({"query":"left","witness":1,"perspective_in":["other"]}),
    )?);
    blocked(open(
        &s,
        &i,
        json!({"query":"left","witnesses":[1,2],"time_to":10}),
    )?);
    Ok(())
}

#[test]
fn fallback_preserves_decimal_context_and_finds_unsegmented_terms() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    insert(
        &mut s,
        "ok",
        "report",
        "开场。预算为12.50元。\nTotal was 12.50 USD. Done.",
    )?;
    i.sync(&s)?;
    let cn = open(&s, &i, json!({"witness":1,"query":"预算是多少？"}))?;
    assert_eq!(cn["evidence"][0]["text"], "预算为12.50元。");
    let en = open(&s, &i, json!({"witness":1,"query":"What is the total?"}))?;
    assert_eq!(en["evidence"][0]["text"], "Total was 12.50 USD.");
    Ok(())
}

#[test]
fn overlapping_ranges_cover_the_union_in_either_order() -> Result<()> {
    let (_f, mut s, mut i) = fixture()?;
    insert(&mut s, "ok", "source", "abcdefghij")?;
    i.sync(&s)?;
    let mut ranges = [
        json!({"w":1,"offset":0,"length":4}),
        json!({"w":1,"offset":2,"length":6}),
    ];
    for _ in 0..2 {
        let page = open(&s, &i, json!({"ranges":ranges}))?;
        assert_eq!(page["read_sigma"]["missing_ranges"], json!([]));
        assert_eq!(page["evidence"].as_array().unwrap().len(), 2);
        ranges.reverse();
    }
    Ok(())
}
