use anyhow::Result;
use shilu_read::*;
use shilu_store::{ErasureSink, Stage, Store};
use std::path::PathBuf;
fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("M2_RUN").expect("isolated run required"))
}
#[test]
#[ignore]
fn seed() -> Result<()> {
    let r = root();
    let src = Store::open(&r.join("canonical.db"), &r.join("trust"), false)?;
    let mut i = Index::open(&location(&r.join("canonical.db")))?;
    i.sync(&src)?;
    println!("{:?}", i.counts()?);
    Ok(())
}
use anyhow::ensure;
use serde_json::{Value, json};
use std::fs;
#[path = "shadow/companion.rs"]
mod companion;
fn save(r: &std::path::Path, name: &str, result: Value) -> Result<()> {
    fs::write(
        r.join(format!("{name}.json")),
        serde_json::to_vec_pretty(&result)?,
    )?;
    println!("{result}");
    Ok(())
}
struct Synthetic;
impl media::Extractor for Synthetic {
    fn accepts(&self, kind: Id) -> bool {
        kind == 1
    }
    fn extract(&self, d: &shilu_store::Document<'_>) -> Result<Option<String>> {
        Ok(Some(hex::encode(hash(d.bytes))))
    }
}
fn modalities(dir: &std::path::Path, s: &Store) -> Result<()> {
    media::Media::register(dir, "ocr", media::Ocr)?.sync(s)?;
    media::Media::register(dir, "synthetic", Synthetic)?.sync(s)?;
    Ok(())
}
#[test]
#[ignore]
fn register() -> Result<()> {
    let r = root();
    let s = Store::open(&r.join("canonical.db"), &r.join("trust"), false)?;
    modalities(&location(&r.join("canonical.db")), &s)
}
struct Crash<'a> {
    at: String,
    managed: Managed<'a>,
}
impl ErasureSink for Crash<'_> {
    fn deny(&mut self, p: &ErasurePlan) -> Result<()> {
        self.managed.deny(p)
    }
    fn stage(&mut self, s: Stage) -> Result<()> {
        if format!("{s:?}") == self.at {
            std::process::exit(71)
        }
        Ok(())
    }
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        self.managed.purge(p)
    }
}
#[test]
#[ignore]
fn fault() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let t = r.join("trust");
    let mut i = Index::open(&location(&db))?;
    let mut crash = Crash {
        at: std::env::var("STAGE")?,
        managed: Managed::new(&mut i, None)?,
    };
    if !Store::recover(&db, &t, &mut crash)? {
        let mut s = Store::open(&db, &t, true)?;
        let sel: Hash = hex::decode(std::env::var("SELECTOR")?)?.try_into().unwrap();
        let p = s.prepare(sel)?;
        let digest = p.plan().digest();
        s.revoke_with(p, digest, &mut crash)?;
    }
    Ok(())
}
fn ro(path: &std::path::Path) -> Result<rusqlite::Connection> {
    Ok(rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}
fn cardinality(db: &rusqlite::Connection, sql: &str) -> Result<usize> {
    Ok(db.query_row(sql, [], |r| r.get(0))?)
}
#[test]
#[ignore]
fn gate02() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let t = r.join("trust");
    let dir = location(&db);
    let name = std::env::var("CASE")?;
    let proof: Value = serde_json::from_slice(&fs::read(
        PathBuf::from(std::env::var("M")?).join("ERASURE_PROOF.json"),
    )?)?;
    let e = proof["experiments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == name)
        .unwrap();
    let selector = e["selector"].as_str().unwrap();
    let canonical = ro(&db)?;
    let before = cardinality(&canonical, "SELECT count(*) FROM unit_key WHERE status=0")?;
    let prior_erased = cardinality(&canonical, "SELECT count(*) FROM unit_key WHERE status=1")?;
    let units = canonical
        .prepare("SELECT u FROM unit WHERE logical_record=?")?
        .query_map([hex::decode(selector)?], |r| r.get::<_, Id>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(units.len() == e["direct_copies"].as_u64().unwrap() as usize);
    let mut ws = vec![];
    for u in &units {
        ws.extend(
            canonical
                .prepare("SELECT w FROM witness WHERE u=?")?
                .query_map([u], |r| r.get::<_, Id>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
    }
    drop(canonical);
    let count = |path: &str, table: &str| -> Result<usize> {
        cardinality(
            &ro(&dir.join(path))?,
            &format!("SELECT count(*) FROM {table}"),
        )
    };
    let originals = count("read.db", "terms")?;
    let synthetic = count("media/synthetic.db", "media")?;
    let media_count = count("media/ocr.db", "media")?;
    let stages = [
        "Planned",
        "Denied",
        "KeysDestroyed",
        "ProjectionsPurged",
        "BackupsSanitized",
        "Verified",
        "Checkpoint",
    ];
    for stage in stages {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["fault", "--exact", "--ignored", "--nocapture"])
            .env("STAGE", stage)
            .env("SELECTOR", selector)
            .status()?;
        ensure!(status.code() == Some(71), "fault did not fire: {stage}");
        ensure!(
            Store::open(&db, &t, false).is_err(),
            "interrupted store allowed reads"
        );
        println!("crash {stage}: closed");
    }
    let mut i = Index::open(&dir)?;
    ensure!(Store::recover(&db, &t, &mut Managed::new(&mut i, None)?)?);
    let s = Store::open(&db, &t, false)?;
    let verified = s.verify()?;
    ensure!(verified.live + units.len() == before && verified.erased == prior_erased + units.len());
    i.sync(&s)?;
    modalities(&dir, &s)?;
    let final_counts = i.counts()?;
    ensure!(final_counts[0] + ws.len() == originals && final_counts[0] == final_counts[1]);
    ensure!(
        count("media/synthetic.db", "media")? + units.len() == synthetic
            && count("media/ocr.db", "media")? == media_count
    );
    let sql = ro(&dir.join("read.db"))?;
    let extension = ro(&dir.join("media/synthetic.db"))?;
    for &u in &units {
        ensure!(
            extension.query_row("SELECT count(*) FROM media WHERE u=?", [u], |r| r
                .get::<_, usize>(0))?
                == 0
        );
    }
    for &w in &ws {
        ensure!(s.info(w)?.is_none() && s.open_part(w, 0, 1).is_err());
        for q in [
            "SELECT count(*) FROM doc WHERE w=?",
            "SELECT count(*) FROM anchor_link WHERE w=?",
            "SELECT count(*) FROM subject_witness WHERE w=?",
            "SELECT count(*) FROM alias_lookup WHERE span=?",
        ] {
            ensure!(sql.query_row(q, [w], |r| r.get::<_, usize>(0))? == 0);
        }
    }
    let neighbors = if units.len() == 1 {
        ro(&db)?.query_row("SELECT count(*) FROM unit JOIN unit_key USING(u) WHERE r=(SELECT r FROM unit WHERE u=?) AND kind=1 AND status=0",[units[0]],|r|r.get::<_,usize>(0))?
    } else {
        0
    };
    ensure!(
        units.len() != 1
            || neighbors > 0 && Some((neighbors + 1) as u64) == e["pack_size"].as_u64()
    );
    save(
        &r,
        "gate-02-erasure-extension",
        json!({"case":name,"crash_exit_71":stages,"units":units.len(),"witnesses":ws.len(),"pack_neighbors":neighbors,"synthetic_before":synthetic,"ocr":media_count,"live_after":verified.live,"collateral_loss":before-verified.live-units.len(),"revivals":0,"projection_counts":final_counts,"chain_root":hex::encode(verified.root)}),
    )
}

use std::collections::BTreeSet;
fn api(s: &Store, i: &Index, op: &str, request: Value, grants: &BTreeSet<String>) -> Result<Value> {
    let q: Request = serde_json::from_value(request)?;
    let p = q.plan(s, grants)?;
    let mut out = vec![];
    i.prepare(s, op, &q, &p, Host::Raw, None)?
        .emit(s, &mut out)?;
    ensure!(out.len() <= 6000);
    Ok(serde_json::from_slice(&out)?)
}
fn permits() -> BTreeSet<String> {
    ["file", "clip", "fixture"].map(String::from).into()
}
fn action(s: &mut Store, key: &str, w: Id, from: Id, target: Option<Id>) -> Result<Id> {
    let (seq, root) = s.current()?;
    let a = AuthorityAction {
        id: s.next_action()?,
        known: seq + 1,
        scope: "owner".into(),
        subject: s.subject("test")?,
        key: key.into(),
        op: if target.is_some() {
            Op::Retire
        } else {
            Op::Assert
        },
        actor: s.tag("actor", "", b"owner")?,
        authority: 2,
        policy: w,
        basis: w,
        value: target.is_none().then_some(w),
        target,
        from,
        to: None,
    };
    s.append_authority(&a, root)?;
    Ok(a.id)
}
#[test]
#[ignore]
fn authorize() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let mut s = Store::open(&db, &r.join("trust"), true)?;
    let mut ws = vec![];
    s.commit_revisions(hash("fixtures"), hash("fixtures"), |wr| {
        for (k, t) in [
            "archived old",
            "erase M2 replacement",
            "current independent",
            "ambiguous",
            "ambiguous",
            "m2note body",
        ]
        .into_iter()
        .enumerate()
        {
            let mut rev =
                SourceRevision::text("fixture", format!("fixture-{k}").as_bytes(), "1", t);
            if k == 3 || k == 4 {
                rev.units[0].witnesses[0].bindings.push(Binding {
                    subject: vec![k as u8],
                    role: 1,
                    grade: 2,
                    span: Some(0),
                    from: None,
                    to: None,
                });
            }
            ws.push(wr.commit_revision(&rev)?.first_witness);
        }
        let text = "abcdefgh".repeat(256 * 1024);
        let mut rev = SourceRevision::text("fixture", b"huge", "1", &text);
        rev.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
        ws.push(wr.commit_revision(&rev)?.first_witness);
        Ok(())
    })?;
    let historical = s.current()?.0 + 1;
    let a = action(&mut s, "replace", ws[0], 0, None)?;
    action(&mut s, "replace", ws[1], 100, Some(a))?;
    action(&mut s, "replace", ws[1], 100, None)?;
    action(&mut s, "active", ws[2], 0, None)?;
    action(&mut s, "conflict", ws[2], 0, None)?;
    action(&mut s, "conflict", ws[5], 0, None)?;
    let real: Id = ro(&db)?.query_row(
        "SELECT w FROM witness WHERE kind=1 AND end_byte-start_byte BETWEEN 64 AND 512 LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    action(&mut s, "real", real, 0, None)?;
    let mut i = Index::open(&location(&db))?;
    i.sync(&s)?;
    let q = json!({"subject":"test","scope":"owner","key":"replace","valid_at":100});
    let before = api(&s, &i, "resolve", q, &permits())?;
    ensure!(before["evidence"][0]["w"] == ws[1]);
    save(
        &r,
        "fixture",
        json!({"w":ws,"real":real,"historical":historical,"actions":s.next_action()?-1}),
    )
}
#[test]
#[ignore]
fn expand() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let mut s = Store::open(&db, &r.join("trust"), true)?;
    let mut i = Index::open(&location(&db))?;
    let now = std::time::Instant::now();
    let baseline = s.verify()?;
    let batches = std::env::var("M2_BATCHES")
        .unwrap_or_else(|_| "3000".into())
        .parse::<usize>()?;
    ensure!(batches > 0);
    let n = batches * 1200;
    s.append_bulk(hash("expansion"), hash("expansion"), |wr| {
        for batch in 0..n / 1200 {
            let source = format!("noise-{batch}");
            let mut rev =
                SourceRevision::text("unrelated", source.as_bytes(), "1", &"noise ".repeat(1200));
            rev.units[0].witnesses = (0..1200)
                .map(|j| {
                    let mut w = Witness::new(j * 6..j * 6 + 5, 1);
                    for k in 0..(if batch * 1200 + j < n * 3 / 4 { 2 } else { 1 }) {
                        w.bindings.push(Binding {
                            subject: format!("noise-{batch}-{k}").into_bytes(),
                            role: 1,
                            grade: 1,
                            from: None,
                            to: None,
                            span: None,
                        });
                    }
                    w
                })
                .collect();
            wr.commit_revision(&rev)?;
            if batch % 500 == 0 {
                println!("batch {batch} {:?}", now.elapsed());
            }
        }
        Ok(())
    })?;
    println!("committed {:?}", now.elapsed());
    i.sync(&s)?;
    let verified = s.verify()?;
    ensure!(
        verified.quotes == n + baseline.quotes
            && verified.bindings == n + n * 3 / 4 + baseline.bindings
    );
    save(
        &r,
        "expansion",
        json!({"extra_witnesses":n,"extra_bindings":n + n * 3 / 4,"counts":i.counts()?,"verified_quotes":verified.quotes,"seconds":now.elapsed().as_secs()}),
    )
}
fn fixture(r: &std::path::Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(r.join("fixture.json"))?)?)
}
fn summary(s: &Store, i: &Index) -> Result<Value> {
    let mut frames = vec![];
    for (key, at) in [
        ("active", 100),
        ("conflict", 100),
        ("replace", 99),
        ("replace", 100),
    ] {
        let q = json!({"subject":"test","scope":"owner","key":key,"valid_at":at});
        let b = api(s, i, "resolve", q, &permits())?;
        frames.push(b);
    }
    ensure!(
        frames[0]["evidence"].as_array().unwrap().len() == 1
            && frames[1]["conflict"] == true
            && frames[1]["evidence"].as_array().unwrap().len() == 2
    );
    ensure!(
        frames[2]["evidence"][0]["text"] == "archived old"
            && frames[3]["unknown_after_erasure"] == true
            && frames[3]["evidence"] == json!([])
    );
    let mut a = Wire::default();
    s.actions(0, Id::MAX, |x| {
        a.bytes(format!("{x:?}").as_bytes());
        Ok(())
    })?;
    let media = |name: &str| -> Result<usize> {
        cardinality(
            &ro(&i.path().join(format!("media/{name}.db")))?,
            "SELECT count(*) FROM media WHERE derived=1 AND instruction_authority='none'",
        )
    };
    Ok(
        json!({"frames_digest":hex::encode(hash(serde_json::to_vec(&frames)?)),"authority_digest":hex::encode(a.digest()),"counts":i.counts()?,"ocr":media("ocr")?,"synthetic":media("synthetic")?,"root":hex::encode(s.current()?.1)}),
    )
}
include!("shadow/bench.rs");
include!("shadow/cli.rs");
