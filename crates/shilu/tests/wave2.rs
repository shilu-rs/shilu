//! Disposable stores only. Set SHILU_BASELINE_BINARY to compare an older release.
use anyhow::Result;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::Store;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("wave2-{name}-{}", std::process::id()));
        fs::create_dir(&dir)?;
        Ok(Self(dir))
    }
    fn db(&self) -> PathBuf {
        self.0.join("db")
    }
    fn trust(&self) -> PathBuf {
        self.0.join("trust")
    }
    fn run(&self, exe: &Path, args: &[&str], timed: bool) -> Result<(Vec<u8>, Value)> {
        let o = Command::new(exe)
            .args(["--db", "db", "--trust", "trust", "--allow", "file"])
            .args(args)
            .current_dir(&self.0)
            .env("SHILU_TIMING_STDERR", if timed { "1" } else { "0" })
            .output()?;
        assert!(
            o.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        if !timed {
            assert!(o.stderr.is_empty());
            return Ok((o.stdout, Value::Null));
        }
        let t: Value = serde_json::from_slice(&o.stderr)?;
        assert!(t["total_ms"].as_f64().unwrap() > 0.);
        Ok((o.stdout, t))
    }
}
const EXE: &str = env!("CARGO_BIN_EXE_shilu");
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn revision(id: usize) -> SourceRevision {
    SourceRevision::text("file", format!("doc-{id}").as_bytes(), "1", "orchid forest")
}
#[test]
fn batch_revision_index_and_legacy_fallback_agree() -> Result<()> {
    for n in [1000, 2000] {
        let f = Scratch::new(&format!("batch-{n}"))?;
        let mut store = Store::init(&f.db(), &f.trust(), [0; 32])?;
        store.commit_revision(&revision(0), hash("seed"))?;
        let dir = location(&f.db());
        Index::open(&dir)?.sync(&store)?;
        store.append_bulk(hash("bulk"), hash("request"), |writer| {
            for i in 1..=n {
                writer.commit_revision(&revision(i))?;
            }
            Ok(())
        })?;
        let live = dir.join("read.db");
        let seed = fs::read(&live)?;
        let mut expected = None;
        for exe in std::env::var_os("SHILU_BASELINE_BINARY")
            .map(PathBuf::from)
            .into_iter()
            .chain([PathBuf::from(EXE)])
        {
            let mut samples = vec![];
            for _ in 0..if std::env::var_os("SHILU_BASELINE_BINARY").is_some() {
                3
            } else {
                1
            } {
                fs::write(&live, &seed)?;
                let start = Instant::now();
                let (output, _) = f.run(&exe, &["index"], false)?;
                samples.push(start.elapsed().as_micros());
                let index = Index::open_reader(&dir)?;
                index.verify_coverage(&store, &store.verify()?)?;
                let result = (output, index.counts()?, *index.manifest());
                assert_eq!(result.1[0], n + 1);
                assert_eq!(&result, expected.get_or_insert(result.clone()));
            }
            samples.sort();
            eprintln!("index n={n} exe={exe:?} us={samples:?}");
        }
        let mut index = Index::open(&dir)?;
        let plan = store.prepare(store.logical_record(2)?)?;
        let digest = plan.plan().digest();
        store.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
        index.sync(&store)?;
        let heads = store.revisions_at_batch(&["file"].into(), 2)?;
        let keys = heads.keys().cloned().collect();
        assert_eq!(heads.values().filter(|(_, live)| !*live).count(), 1);
        for enhanced in [true, false] {
            if !enhanced {
                store.set_performance_indexes(false)?;
            }
            let erased = store.erased_revisions_for(&keys)?;
            assert_eq!(erased.len(), 1);
            assert_eq!(erased[0].r, 2);
            assert!(!erased[0].has_live_primary);
            for ((ns, src), head) in &heads {
                if enhanced || head.0 <= 5 || head.0 == n as i64 + 1 {
                    assert_eq!(store.revision_at(ns, src, 2)?, Some(*head));
                }
            }
            assert_eq!(store.revisions_at_batch(&["file"].into(), 2)?, heads);
            index.verify_store(&store)?;
        }
    }
    Ok(())
}

#[test]
fn timing_is_opt_in_and_hot_units_are_request_local() -> Result<()> {
    let f = Scratch::new("timing")?;
    let exe = Path::new(EXE);
    let mut store = Store::init(&f.db(), &f.trust(), [0; 32])?;
    let text = "a".repeat(4096 * 80);
    let mut r = SourceRevision::text("file", b"multi", "1", &text);
    r.units[0].private = serde_json::to_vec(&json!({"references":["<a>","<b>"]}))?;
    store.commit_revision(&r, hash("r"))?;
    drop(store);
    let run = |args: &[&str], keys: &str| -> Result<Value> {
        let (plain, _) = f.run(exe, args, false)?;
        let (timed, stats) = f.run(exe, args, true)?;
        assert_eq!(plain, timed);
        for key in keys.split_whitespace() {
            assert!(stats[key].is_number(), "{stats}");
        }
        Ok(stats)
    };
    run(
        &["index", "--rebuild"],
        "read_decrypt_ms doc_fts_ms secondary_idx_ms chains_ms integrity_check_ms",
    )?;
    run(&["verify"], "integrity_ms delta_ms decrypt_coverage_ms")?;
    let mut q = json!({"changes_since":{"after_seq":0,"revocation_epoch":0}});
    for _ in 0..2 {
        let args = ["locate", "--json", &q.to_string()];
        let (frame, t) = f.run(exe, &args, true)?;
        assert_eq!(t["decrypt_units"], 1);
        assert!(t["scan_ms"].as_f64().unwrap() > 0.);
        assert_eq!(frame, f.run(exe, &args, false)?.0);
        if let Some(base) = std::env::var_os("SHILU_BASELINE_BINARY") {
            assert_eq!(frame, f.run(Path::new(&base), &args, false)?.0);
        }
        let body: Value = serde_json::from_slice(&frame)?;
        let items = body["evidence"].as_array().unwrap();
        assert!(items.len() > 1 && frame.len() <= 6000);
        assert_eq!(t["emitted"], items.len());
        assert_eq!(items[0]["w"], q["start"].as_u64().unwrap_or(0) + 1);
        assert_eq!(items[0]["anchor_links"].as_array().unwrap().len(), 3);
        q["cursor"] = body["cursor"].clone();
        q["start"] = body["next_start"].clone();
    }
    let args = ["forget", "--witness", "1", "--format", "json"];
    let (preview, _) = f.run(exe, &args, false)?;
    let plan = serde_json::from_slice::<Value>(&preview)?["plan"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut args = args.to_vec();
    args.extend(["--expected", &plan]);
    let (_, t) = f.run(exe, &args, true)?;
    for key in "verify_integrity_ms verify_delta_ms verify_decrypt_ms targets_ms preflight_ms purge_sql_ms fts_optimize_ms final_sync_ms".split_whitespace(){
        assert!(t[key].as_f64().unwrap()>0.,"{t}");
    }
    run(&["verify"], "delta_ms")?;
    Ok(())
}

#[test]
fn scoped_authority_and_paged_erasure_impact_match_full_history() -> Result<()> {
    let f = Scratch::new("export")?;
    let mut store = Store::init(&f.db(), &f.trust(), [0; 32])?;
    for n in 0..4 {
        let mut rev = revision(n);
        if n == 3 {
            rev.namespace = "other".into();
        }
        store.commit_revision(&rev, hash([n as u8]))?;
    }
    let subject = store.subject("topic")?;
    for (i, (scope, subject, key, policy, basis, value)) in [
        ("owner", subject, "ship", 1, 1, 2),
        ("owner", subject, "ship", 2, 2, 4),
        ("owner", subject, "hold", 1, 3, 3),
        ("owner", store.subject("another")?, "ship", 3, 3, 3),
        ("guest", subject, "ship", 3, 3, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let (s, root) = store.current()?;
        store.append_authority(
            &AuthorityAction {
                id: i as Id + 1,
                known: s + 1,
                scope: scope.into(),
                subject,
                key: key.into(),
                op: Op::Assert,
                actor: hash("owner"),
                authority: 1,
                policy,
                basis,
                value: Some(value),
                target: None,
                from: 1,
                to: None,
            },
            root,
        )?;
    }
    let grants = ["file".to_owned()].into();
    for filter in ["topic".to_owned(), hex::encode(subject)] {
        let query = serde_json::from_value(
            json!({"op":"authority","scope":"owner","subject":filter,"key":"ship"}),
        )?;
        let filtered = store.export(&query, &grants)?;
        assert_eq!(filtered["heads"][0]["incomplete"], true);
        assert_eq!(filtered["heads"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["rows"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["rows"][0]["a"], 1);
    }
    for w in [1, 2, 3] {
        let plan = store.prepare_witness(w, &grants)?;
        let digest = plan.plan().digest();
        store.revoke(plan, digest)?;
    }
    let page = |after, limit| {
        store.export(
            &serde_json::from_value(json!({"op":"erasures","after_epoch":after,"limit":limit}))?,
            &grants,
        )
    };
    let events = page(0, 3)?;
    assert_eq!(events["rows"][0]["retired_action_ids"], json!([1, 3]));
    assert_eq!(events["rows"][1]["retired_action_ids"], json!([1, 2]));
    assert_eq!(events["rows"][2]["retired_action_ids"], json!([3, 4, 5]));
    for i in 0..3 {
        let row = page(i, 1)?;
        assert_eq!(row["next_epoch"], i + 1);
        assert_eq!(row["rows"][0], events["rows"][i]);
    }
    assert_eq!(store.verify()?.erased, 3);
    Index::open(&location(&f.db()))?.sync(&store)?;
    if let Some(base) = std::env::var_os("SHILU_BASELINE_BINARY") {
        for args in [vec!["verify"], vec!["waterline", "--format", "json"]] {
            assert_eq!(
                f.run(Path::new(&base), &args, false)?.0,
                f.run(Path::new(EXE), &args, false)?.0
            );
        }
    }
    Ok(())
}
