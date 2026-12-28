//! Run with --nocapture. Public read frames only, including pagination and byte limits.
use anyhow::Result;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::Store;
use std::{collections::BTreeSet, fs, path::PathBuf};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn setup(name: &str) -> Result<(Fixture, Store, Index)> {
    let dir = std::env::temp_dir().join(format!("mixed-{}-{name}", std::process::id()));
    fs::create_dir(&dir)?;
    let db = dir.join("canonical.db");
    let s = Store::init(&db, &dir.join("trust"), [0; 32])?;
    let i = Index::open(&location(&db))?;
    Ok((Fixture(dir), s, i))
}

fn read(s: &Store, i: &Index, op: &str, args: Value) -> Result<Value> {
    let r: Request = serde_json::from_value(args)?;
    let p = r.plan(
        s,
        &["session".into(), "file".into(), "obsidian".into()].into(),
    )?;
    let mut bytes = vec![];
    i.prepare(s, op, &r, &p, Host::Raw, None)?
        .emit(s, &mut bytes)?;
    assert!(bytes.len() <= 6000);
    let page: Value = serde_json::from_slice(&bytes)?;
    if r.fields.as_deref() == Some("index") {
        for key in ["body_bytes_decrypted", "metadata_bytes_decrypted", "pieces"] {
            assert_eq!(page[key], 0);
        }
    }
    Ok(page)
}

fn session(s: &mut Store, turns: usize, text: impl Fn(usize) -> String) -> Result<()> {
    let mut rev = SourceRevision::text("session", b"review", "1", "");
    rev.units.clear();
    for n in 1..=turns {
        let line = text(n);
        let mut unit = Unit::text(n.to_string().as_bytes(), rev.raw.len(), &line);
        unit.family = rev.source.clone();
        unit.private = br#"{"family_kind":"append_container","actor":"user"}"#.to_vec();
        rev.raw.extend(line.as_bytes());
        rev.units.push(unit);
    }
    s.commit_revision(&rev, hash("review"))?;
    Ok(())
}

fn ids(page: &Value) -> Vec<Id> {
    page["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["w"].as_i64().unwrap())
        .collect()
}

#[test]
fn mixed_recall() -> Result<()> {
    let (_f, mut s, mut i) = setup("mixed")?;
    session(&mut s, 500, |n| format!("Rollback check {n} pending."))?;
    for n in 0..30 {
        let ns = if n % 2 == 0 { "file" } else { "obsidian" };
        let key = format!("runbook-{n}");
        let text = format!("Rollback procedure for service {n}. {}",
            "Drain connections, restore the previous build, verify replica lag and review error rates. ".repeat(14));
        s.commit_revision(
            &SourceRevision::text(ns, key.as_bytes(), "1", &text),
            hash(&key),
        )?;
    }
    i.sync(&s)?;
    // One witness per note, unique quotes, no collapse or family limit. Paging
    // fields=index to exhaustion exposes exactly the default 96 candidates.
    let mut args = json!({"query":"rollback","fields":"index"});
    let mut pool = Vec::new();
    loop {
        let page = read(&s, &i, "locate", args.clone())?;
        assert_eq!(page["total"], 530);
        pool.extend(ids(&page));
        if page["next_start"].is_null() {
            break;
        }
        args["start"] = page["next_start"].clone();
        args["cursor"] = page["cursor"].clone();
    }
    assert_eq!(pool.len(), 96);
    assert_eq!(pool.iter().collect::<BTreeSet<_>>().len(), 96);
    let first = read(&s, &i, "locate", json!({"query":"rollback"}))?;
    assert_eq!(ids(&first), pool[..3]);
    let notes = |k| pool[..k].iter().filter(|&&w| w > 500).count();
    // Baseline at 350694a: 0/30 at all three cuts. Require >=5pp gain
    // in the candidate pool and top ten, plus a note on the default page.
    assert!(notes(96) >= 2 && notes(10) >= 2 && notes(3) >= 1);
    assert_eq!(pool[0], 1);
    let top = read(
        &s,
        &i,
        "locate",
        json!({"query":"rollback","fields":"index","limit":10}),
    )?;
    assert_eq!(ids(&top), pool[..10]);
    // At k=12 the fourth guaranteed hit is the second session turn.
    for (k, expected_notes) in [(1, 0), (3, 0), (4, 1), (8, 2), (12, 2)] {
        let scoped = read(
            &s,
            &i,
            "locate",
            json!({"query":"rollback","fields":"index","candidate_pool":k,"namespaces":["session"]}),
        )?;
        assert_eq!(scoped["total"], 500);
        assert_eq!(ids(&scoped), (1..=k).collect::<Vec<_>>());
        let mixed = read(
            &s,
            &i,
            "locate",
            json!({"query":"rollback","fields":"index","candidate_pool":k}),
        )?;
        let hits = ids(&mixed);
        assert_eq!(hits.len(), k as usize);
        assert_eq!(hits[0], 1);
        assert_eq!(hits.iter().filter(|&&w| w > 500).count(), expected_notes);
    }
    // A short matching note may already lead globally while every other
    // note in that same namespace is crowded out.
    s.commit_revision(
        &SourceRevision::text("file", b"heading", "1", "rollback"),
        hash("heading"),
    )?;
    i.sync(&s)?;
    let led = read(
        &s,
        &i,
        "locate",
        json!({"query":"rollback","namespaces":["session","file"],"fields":"index","limit":10}),
    )?;
    let leading = ids(&led);
    assert_eq!(leading[0], 531);
    assert!(leading[1..].iter().any(|&w| w > 500), "{leading:?}");
    eprintln!(
        "mixed candidates@96={}/30 returned@index10={}/30 returned@3={}/30",
        notes(96),
        notes(10),
        notes(3)
    );
    Ok(())
}

#[test]
fn continuity() -> Result<()> {
    let (_f, mut s, mut i) = setup("continuity")?;
    session(&mut s, 500, |n| match n {
        23 => "Propose offline billing migration.".into(),
        118 => "Reject offline billing migration.".into(),
        351 => "Approve offline billing migration only if audited.".into(),
        498 => "Revoke offline billing migration approval.".into(),
        _ => format!("Billing review ticket {n} pending."),
    })?;
    i.sync(&s)?;
    let page = read(
        &s,
        &i,
        "locate",
        json!({"query":"offline billing migration","fields":"index","limit":4}),
    )?;
    assert_eq!(page["total"], 500);
    let mut turns = ids(&page);
    turns.sort();
    assert_eq!(turns, [23, 118, 351, 498]);
    eprintln!("continuity@4=4/4 {turns:?}");
    Ok(())
}

#[test]
fn chinese_negatives() -> Result<()> {
    let (_f, mut s, mut i) = setup("chinese")?;
    session(&mut s, 180, |n| {
        format!(
            "上次讨论的是周末去哪儿，工作计划表第{n}页。车站在火车北门，星空下移交居民卡，飞行员乘船签协议。"
        )
    })?;
    i.sync(&s)?;
    for query in [
        "上次讨论的推进方案和记忆安排",
        "火星移民飞船",
        "绝对不存在的火星测试词XYZ999",
    ] {
        for op in ["locate", "collect"] {
            let page = read(&s, &i, op, json!({"query":query}))?;
            assert_eq!(page["total"], 0, "{query}");
            assert_eq!(page["reason"], "no_evidence");
            assert!(ids(&page).is_empty());
        }
    }
    eprintln!("Chinese negatives: 6/6 no_evidence, 0 budget_truncated");
    Ok(())
}

#[test]
fn negation_and_erasure() -> Result<()> {
    let (_f, mut s, mut i) = setup("erasure")?;
    for (n, text) in [(1, "Approve rollout"), (2, "Do not approve rollout")] {
        let mut rev = SourceRevision::text("file", b"policy", &n.to_string(), text);
        rev.parent = (n == 2).then_some(1);
        rev.units[0].logical = vec![n];
        rev.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
        s.commit_revision(&rev, hash(text))?;
    }
    i.sync(&s)?;
    let args = json!({"query":"approve rollout","collapse":"revision_chain"});
    for op in ["locate", "collect"] {
        let page = read(&s, &i, op, args.clone())?;
        assert_eq!(page["evidence"][0]["text"], "Do not approve rollout");
        assert_eq!(ids(&page), [2]);
    }
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    for rebuild in [false, true] {
        if rebuild {
            i.rebuild(&s)?;
        }
        for op in ["locate", "collect"] {
            let page = read(&s, &i, op, args.clone())?;
            assert_eq!(page["unknown_after_erasure"], true);
            assert_eq!(page["visible_empty"], false);
            assert!(ids(&page).is_empty());
        }
        assert!(ids(&read(&s, &i, "open", json!({"witness":2}))?).is_empty());
    }
    eprintln!("negation 2/2, unknown 4/4, erased opens 0/2");
    Ok(())
}

#[test]
fn scope_is_independent_of_query_filters() -> Result<()> {
    let (_f, mut s, mut i) = setup("scope")?;
    session(&mut s, 1, |_| "briefing".into())?;
    i.sync(&s)?;
    for op in ["locate", "collect"] {
        for mut args in [
            json!({}),
            json!({"fields":"index"}),
            json!({"fields":"index","order":"scan"}),
            json!({"fields":"outline"}),
        ] {
            args["query"] = json!("briefing");
            for (extra, empty) in [
                (json!({"known_at":0}), true),
                (json!({"namespaces":["file"]}), true),
                (json!({"query":"absent"}), false),
                (json!({"time_from":1,"strict_time":true}), false),
                (json!({"cursor":"stale","namespaces":["file"]}), false),
                (json!({}), false),
            ] {
                let mut request = args.clone();
                request
                    .as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                let page = read(&s, &i, op, request.clone())?;
                assert_eq!(page["visible_empty"], empty, "{op} {request}");
            }
        }
    }
    Ok(())
}
