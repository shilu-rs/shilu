use anyhow::Result;
use shilu_read::*;
use shilu_store::Store;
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
use anyhow::{Context, ensure};
use serde_json::{Value, json};
use shilu_read::vector::*;
use std::{
    collections::{HashMap, HashSet},
    fs,
};
#[path = "shadow/companion.rs"]
mod companion;
struct Offline {
    inventory: Option<companion::Inventory>,
    memory: Vec<Hash>,
    vectors: HashMap<Hash, Vec<u8>>,
    profile: Hash,
    waterline: Id,
}
impl Offline {
    fn read() -> Result<Self> {
        let path = PathBuf::from(std::env::var("V")?);
        let before = fs::metadata(&path)?.modified()?;
        let stable = || {
            !path.with_extension("db-wal").exists() && !path.with_extension("db-journal").exists()
        };
        ensure!(stable());
        let v = rusqlite::Connection::open_with_flags(
            format!("file:{}?mode=ro&immutable=1", path.display()),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        let (profile,waterline):(String,Id)=v.query_row("SELECT profile_hash,built_through_seq FROM projection_vector_meta WHERE dimension=2048 AND chunk_bytes=900 AND chunk_overlap_bytes=150",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let mut vectors = HashMap::new();
        for row in v
            .prepare("SELECT text_sha256,vec_blob FROM chunk_embeddings WHERE profile_hash=?")?
            .query_map([&profile], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
        {
            let (k, b) = row?;
            ensure!(b.len() == 8192);
            vectors.insert(hex::decode(k)?.try_into().unwrap(), b);
        }
        let mut memory = vec![];
        for x in v
            .prepare("SELECT DISTINCT text_sha256 FROM memory_chunks ORDER BY text_sha256")?
            .query_map([], |r| r.get::<_, String>(0))?
        {
            let h: Hash = hex::decode(x?)?.try_into().unwrap();
            ensure!(vectors.contains_key(&h));
            memory.push(h);
        }
        ensure!(
            stable() && fs::metadata(&path)?.modified()? == before,
            "moving input, discard read"
        );
        Ok(Self {
            inventory: companion::Inventory::read(&v)?,
            memory,
            vectors,
            waterline,
            profile: hash(profile),
        })
    }
}
impl Encoder for Offline {
    fn profile(&self) -> Hash {
        self.profile
    }
    fn vector(&self, h: Hash) -> Result<Vec<f32>> {
        if let Some(b) = self.vectors.get(&h) {
            Ok(b.as_chunks::<4>()
                .0
                .iter()
                .map(|x| f32::from_le_bytes(*x))
                .collect())
        } else {
            // Fresh delta fixtures have no external embeddings.
            Ok((0..2048).map(|i| f32::from(h[i % 32]) / 8192.).collect())
        }
    }
    fn chunks(&self, d: &shilu_store::Document<'_>) -> Result<Vec<Hash>> {
        if d.ns == "benchmark.digest" {
            return Ok(d
                .bytes
                .as_chunks::<64>()
                .0
                .iter()
                .map(|x| hex::decode(x).unwrap().try_into().unwrap())
                .collect());
        }
        if d.ns == "delta" || (self.inventory.is_some() && d.ns == "benchmark.pack") {
            return Ok(vec![hash(d.bytes)]);
        }
        if d.kind != 1 || d.seq != 1 {
            return Ok(vec![]);
        }
        if let Some(inv) = &self.inventory {
            return inv.matched(d, &self.vectors);
        }
        let mut s = std::str::from_utf8(d.bytes)?;
        let mut out = vec![];
        while !s.is_empty() {
            let b = s.floor_char_boundary(s.len().min(900));
            let mut ends = vec![];
            if s.len() > 900 {
                for choices in ["\n", "。！？", "。！？.!?", " ", "。！？；.!?;"] {
                    if let Some((j, c)) = s[..b].rmatch_indices(|c| choices.contains(c)).next()
                        && j + c.len() >= 445
                    {
                        ends.push(j + c.len())
                    }
                }
            }
            ends.push(b);
            let Some((end, digest)) = ends
                .into_iter()
                .chain(
                    s[..b]
                        .char_indices()
                        .rev()
                        .map(|(i, _)| i)
                        .take_while(|&i| i >= 440),
                )
                .map(|end| (end, hash(&s.as_bytes()[..end])))
                .find(|(_, h)| self.vectors.contains_key(h))
            else {
                break;
            };
            out.push(digest);
            if end == s.len() {
                break;
            }
            s = &s[s.ceil_char_boundary(end - 150)..];
        }
        Ok(out)
    }
}
#[test]
#[ignore]
fn vectors() -> Result<()> {
    let r = root();
    let src = Store::open(&r.join("canonical.db"), &r.join("trust"), false)?;
    let mut v = Vector::open(&location(&r.join("canonical.db")))?;
    let encoder = Offline::read()?;
    let input = Input {
        store: &src,
        encoder: &encoder,
    };
    v.rebuild(&input)?;
    let report = json!({"source_vectors":encoder.vectors.len(),"v6_waterline":encoder.waterline,"rows":v.rows(),"segments":v.files().len()});
    fs::write(r.join("base.json"), report.to_string())?;
    println!("{report}");
    Ok(())
}

fn save(r: &std::path::Path, name: &str, result: Value) -> Result<()> {
    fs::write(
        r.join(format!("{name}.json")),
        serde_json::to_vec_pretty(&result)?,
    )?;
    println!("{result}");
    Ok(())
}
#[test]
#[ignore]
fn gate04() -> Result<()> {
    use std::sync::mpsc;
    use std::thread;
    let r = root();
    let db = r.join("canonical.db");
    let trust = r.join("trust");
    let dir = location(&db);
    let mut s = Store::open(&db, &trust, true)?;
    let encoder = Offline::read()?;
    // Memory vectors are keyed by rendered v6 text, not by the v7 quote.
    // Only vector digests are authorized. Isolate these load-only fixtures
    // from every user namespace and never infer a v7 memory identity.
    let synthetic = if encoder.inventory.is_some() {
        219_000
    } else {
        0
    };
    let text: String = if synthetic > 0 {
        (0..synthetic)
            .map(|i| hex::encode(hash(format!("load-only-{i}"))))
            .collect()
    } else {
        encoder.memory.iter().map(hex::encode).collect()
    };
    let mut fixture = SourceRevision::text("benchmark.digest", b"offline-vector-keys", "1", &text);
    fixture.access = "load-only".into();
    fixture.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
    s.commit_revision(&fixture, hash("load-only"))?;
    let mut index = Index::open(&dir)?;
    index.sync(&s)?;
    let mut v = Vector::open(&dir)?;
    v.rebuild(&Input {
        store: &s,
        encoder: &encoder,
    })?;
    let n = v.rows();
    let minimum = std::env::var("M2_MIN_VECTORS")
        .unwrap_or_else(|_| "200000".into())
        .parse::<usize>()?;
    ensure!(minimum > 0 && n >= minimum);
    let hashes = |v: &Vector| -> Result<Vec<_>> {
        v.files()
            .into_iter()
            .filter(|x| x.starts_with("base/"))
            .map(|x| {
                let digest = hex::encode(hash(fs::read(dir.join("vector").join(&x))?));
                ensure!(x == format!("base/{digest}.vec"));
                Ok(digest)
            })
            .collect()
    };
    let before = hashes(&v)?;
    let initial = v.view();
    let loaded = v.bytes_loaded;
    s.commit_revisions(hash("delta"), hash("delta"), |writer| {
        for x in 0..100 {
            let data = format!("delta-{x}");
            writer.commit_revision(&SourceRevision::text("delta", data.as_bytes(), "1", &data))?;
        }
        Ok(())
    })?;
    index.sync(&s)?;
    v.sync(&Input {
        store: &s,
        encoder: &encoder,
    })?;
    let shared = initial.shares_base(&v.view());
    ensure!(
        hashes(&v)? == before
            && shared == before.len()
            && v.rows() == n + 100
            && v.bytes_loaded == loaded
    );
    let delta = v
        .files()
        .into_iter()
        .filter(|x| x.starts_with("delta/"))
        .map(|x| fs::metadata(dir.join("vector").join(x)).unwrap().len())
        .sum::<u64>();
    let (u, w, q) = v.sample().context("singleton vector")?;
    let ns = s.info(w)?.unwrap().ns;
    ensure!(ns != "benchmark.digest");
    let mut plan = ReadPlan {
        physical_domain: s.domain()?,
        allowed_ownership_set: [hash(&ns)].into(),
        capability: "local".into(),
        valid_at: 0,
        known_at: Id::MAX,
        byte_budget: 6000,
        external_coverage: "gap".into(),
        namespaces: [ns].into(),
    };
    let old = v.view();
    ensure!(old.scan(&plan, &q, n * 5)?.iter().any(|x| x.0 == w));
    let p = s.prepare(s.logical_record(u)?)?;
    let targets = p.plan().targets.clone();
    let digest = p.plan().digest();
    let (ready, go) = mpsc::sync_channel(0);
    let (published, wait) = mpsc::sync_channel(0);
    struct Interleave<'a> {
        sink: Managed<'a>,
        signal: mpsc::SyncSender<()>,
    }
    impl ErasureSink for Interleave<'_> {
        fn deny(&mut self, p: &ErasurePlan) -> Result<()> {
            self.sink.deny(p)?;
            self.signal.send(())?;
            Ok(())
        }
        fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
            self.sink.purge(p)
        }
    }
    let t = thread::spawn(move || -> Result<usize> {
        let reader = Store::open(&db, &trust, false)?;
        let i = Index::open(&location(&db))?;
        let request = Request {
            witness: w,
            ..Default::default()
        };
        let pending = i.prepare(&reader, "open", &request, &plan, Host::Raw, None)?;
        let mut out = vec![];
        ready.send(())?;
        wait.recv()?;
        // Start as soon as the signed denial and visibility file are durable,
        // while the writer still has to purge, commit and publish its checkpoint.
        ensure!(pending.emit(&reader, &mut out).is_err());
        plan.known_at = old.stamp().input_seq;
        ensure!(!old.scan(&plan, &q, n * 5)?.iter().any(|x| x.0 == w));
        for _ in 0..100 {
            ensure!(
                reader
                    .final_disclosure(&old.stamp(), &[w], b"stale", &mut out)
                    .is_err()
            );
        }
        Ok(out.len())
    });
    go.recv()?;
    s.revoke_with(
        p,
        digest,
        &mut Interleave {
            sink: Managed::new(&mut index, Some(&mut v))?,
            signal: published,
        },
    )?;
    let bad = t.join().unwrap()?;
    let reread = Vector::open(&dir)?;
    let residual = targets.iter().filter(|&&id| reread.contains(id)).count();
    let names: HashSet<_> = reread.files().into_iter().collect();
    for sub in ["base", "delta"] {
        for f in dir.join("vector").join(sub).read_dir()? {
            ensure!(names.contains(&format!("{sub}/{}", f?.file_name().to_string_lossy())));
        }
    }
    ensure!(residual == 0 && bad == 0 && reread.rows() < n + 100);
    save(
        &r,
        "gate-04-vector-delta",
        json!({"source_seq":encoder.waterline,"source_vectors":encoder.vectors.len(),"real_f32_rows":n-synthetic,"synthetic_f32_rows":synthetic,"total_rows":n,"dimension":2048,"f32_bytes":n*8192,"load_only_memory_digest_refs":if synthetic>0{0}else{encoder.memory.len()},"base_segments":before.len(),"unchanged_base_hashes":before,"cache_arc_reused":shared,"delta_rows":100,"delta_file_bytes":delta,"bytes_reloaded_on_append":v.bytes_loaded-loaded,"full_matrix_reloads":(v.bytes_loaded-loaded)/(n as u64*8192),"stale_attempts_after_publish":101,"invalid_bytes":bad,"residual_target_owners":residual,"purged_rows":n+100-reread.rows()}),
    )
}

use shilu_store::{ErasureSink, Stage};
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
    let v = Vector::open(&dir)?;
    let initial = units.iter().filter(|&&u| v.contains(u)).count();
    let rows = v.rows();
    drop(v);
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
    let v = Vector::open(&dir)?;
    let sql = ro(&dir.join("read.db"))?;
    let extension = ro(&dir.join("media/synthetic.db"))?;
    for &u in &units {
        ensure!(!v.contains(u));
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
        json!({"case":name,"crash_exit_71":stages,"units":units.len(),"witnesses":ws.len(),"pack_neighbors":neighbors,"initial_vector_owners":initial,"removed_vector_rows":rows-v.rows(),"synthetic_before":synthetic,"ocr":media_count,"live_after":verified.live,"collateral_loss":before-verified.live-units.len(),"revivals":0,"projection_counts":final_counts,"chain_root":hex::encode(verified.root)}),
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
fn summary(s: &Store, i: &Index, v: &Vector) -> Result<Value> {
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
        json!({"frames_digest":hex::encode(hash(serde_json::to_vec(&frames)?)),"authority_digest":hex::encode(a.digest()),"counts":i.counts()?,"vector_rows":v.rows(),"vector_files_digest":hex::encode(hash(v.files().join(""))),"ocr":media("ocr")?,"synthetic":media("synthetic")?,"root":hex::encode(s.current()?.1)}),
    )
}
#[test]
#[ignore]
fn gate01() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let trust = r.join("trust");
    let dir = location(&db);
    let mut s = Store::open(&db, &trust, true)?;
    let fx = fixture(&r)?;
    let prior_erased = s.verify()?.erased;
    let w = fx["w"][1].as_i64().unwrap();
    let u = s.info(w)?.unwrap().u;
    let mut i = Index::open(&dir)?;
    let encoder = Offline::read()?;
    let mut v = Vector::open(&dir)?;
    v.rebuild(&Input {
        store: &s,
        encoder: &encoder,
    })?;
    modalities(&dir, &s)?;
    let p = s.prepare(s.logical_record(u)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, Some(&mut v))?)?;
    i.sync(&s)?;
    modalities(&dir, &s)?;
    v.sync(&Input {
        store: &s,
        encoder: &encoder,
    })?;
    let before = summary(&s, &i, &v)?;
    drop((v, i, s));
    fs::remove_dir_all(&dir)?;
    ensure!(!dir.exists());
    let s = Store::open(&db, &trust, false)?;
    let mut i = Index::open(&dir)?;
    i.rebuild(&s)?;
    modalities(&dir, &s)?;
    let mut v = Vector::open(&dir)?;
    v.rebuild(&Input {
        store: &s,
        encoder: &encoder,
    })?;
    let after = summary(&s, &i, &v)?;
    ensure!(before == after && s.info(w)?.is_none() && !v.contains(u));
    ensure!(s.verify()?.erased == prior_erased + 1);
    let part = api(
        &s,
        &i,
        "open",
        json!({"witness":fx["w"][6],"offset":4000,"length":1024}),
        &permits(),
    )?;
    ensure!(
        part["pieces"] == 2
            && part["body_bytes_decrypted"] == 8192
            && part["evidence"][0]["range_sha256"] != part["evidence"][0]["quote_sha256"]
    );
    save(
        &r,
        "gate-01-rebuild",
        json!({"before":before,"after":after,"authority_actions":fx["actions"],"loss":0,"revivals":0,"unknown_after_erasure":true,"range":{"parent_bytes":2097152,"requested":1024,"pieces":part["pieces"],"body":part["body_bytes_decrypted"],"metadata":part["metadata_bytes_decrypted"]}}),
    )
}

fn percentile(xs: &[u128], percent: usize) -> u128 {
    let mut xs = xs.to_vec();
    xs.sort_unstable();
    xs[(xs.len() * percent).div_ceil(100) - 1]
}
fn clocked(s: &Store, i: &Index, q: &Value, g: &BTreeSet<String>) -> Result<(u128, Value)> {
    let t = std::time::Instant::now();
    let b = api(s, i, "resolve", q.clone(), g)?;
    Ok((t.elapsed().as_micros(), b))
}
#[test]
#[ignore]
fn gate03() -> Result<()> {
    use std::time::Instant;
    let r = root();
    let db = r.join("canonical.db");
    let trust = r.join("trust");
    let dir = location(&db);
    let sql = ro(&dir.join("read.db"))?;
    let (hot,frequency):(Hash,usize)=sql.query_row("SELECT subject,count(*) FROM subject_witness WHERE s=1 GROUP BY subject ORDER BY count(*) DESC,subject LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let mut grants = permits();
    for ns in ro(&db)?
        .prepare("SELECT DISTINCT namespace FROM revision WHERE s=1")?
        .query_map([], |r| r.get::<_, String>(0))?
    {
        grants.insert(ns?);
    }
    let qs = [
        (
            "real_ciphertext",
            json!({"subject":"test","scope":"owner","key":"real"}),
        ),
        (
            "exact",
            json!({"subject":"test","scope":"owner","key":"active"}),
        ),
        ("ambiguous", json!({"alias":"ambiguous"})),
        (
            "historical",
            json!({"subject":"test","scope":"owner","key":"replace","known_at":fixture(&r)?["historical"],"valid_at":101}),
        ),
        (
            "valid_time",
            json!({"subject":"test","scope":"owner","key":"replace","valid_at":99}),
        ),
        (
            "conflict",
            json!({"subject":"test","scope":"owner","key":"conflict"}),
        ),
        ("frequent", json!({"subject_tag":hex::encode(hot)})),
    ];
    let mut plans = vec![];
    for sqltext in [
        SLICE,
        MEMBERS,
        SUPPORT,
        "SELECT * FROM actions WHERE scope=? AND subject=? AND key=? AND s<=?",
        "SELECT plain_len,ciphertext FROM piece WHERE u=? AND pos=? AND codec=1",
        "SELECT * FROM witness WHERE w=?",
        "SELECT * FROM unit_key WHERE u=?",
    ] {
        let conn = if sqltext.contains("piece")
            || sqltext.contains("FROM witness")
            || sqltext.contains("unit_key")
        {
            ro(&db)?
        } else {
            ro(&dir.join("read.db"))?
        };
        let mut st = conn.prepare(&format!("EXPLAIN QUERY PLAN {sqltext}"))?;
        let n = st.parameter_count();
        for x in st.query_map(rusqlite::params_from_iter(vec![0; n]), |r| {
            r.get::<_, String>(3)
        })? {
            let x = x?;
            ensure!(!x.contains("SCAN "));
            plans.push(x)
        }
    }
    let mut cold = vec![];
    for (_, q) in &qs {
        let t = Instant::now();
        let s = Store::open(&db, &trust, false)?;
        let i = Index::open(&dir)?;
        api(&s, &i, "resolve", q.clone(), &grants)?;
        cold.push(t.elapsed().as_micros());
    }
    let s = Store::open(&db, &trust, false)?;
    let i = Index::open(&dir)?;
    let mut cases = json!({});
    for (name, q) in &qs {
        let mut times = vec![];
        for _ in 0..50 {
            times.push(clocked(&s, &i, q, &grants)?.0)
        }
        let (_, b) = clocked(&s, &i, q, &grants)?;
        let n = b["evidence"].as_array().unwrap().len();
        match *name {
            "ambiguous" => ensure!(n == 0 && b["reason"] == "blocked_by_policy_or_conflict"),
            "conflict" => ensure!(n == 2 && b["conflict"] == true),
            "historical" | "valid_time" => {
                ensure!(n == 1 && b["evidence"][0]["text"] == "archived old")
            }
            "real_ciphertext" => ensure!(n == 1 && b["evidence"][0]["w"] == fixture(&r)?["real"]),
            _ => ensure!(n > 0, "case {name}"),
        }
        let p95 = percentile(&times, 95);
        ensure!(p95 < 100000);
        cases[*name] = json!({"samples":times.len(),"p95_us":p95,"body":b["body_bytes_decrypted"],"metadata":b["metadata_bytes_decrypted"],"evidence":n});
    }
    let mut readers = json!({});
    for n in [1, 2, 4] {
        let barrier = std::sync::Barrier::new(n);
        let times = std::thread::scope(|scope| -> Result<Vec<u128>> {
            let mut threads = vec![];
            for _ in 0..n {
                threads.push(scope.spawn(|| -> Result<Vec<u128>> {
                    let s = Store::open(&db, &trust, false)?;
                    let i = Index::open(&dir)?;
                    barrier.wait();
                    let mut times = vec![];
                    for _ in 0..20 {
                        for (_, q) in &qs {
                            times.push(clocked(&s, &i, q, &grants)?.0)
                        }
                    }
                    Ok(times)
                }));
            }
            let mut pooled = vec![];
            for t in threads {
                pooled.extend(t.join().unwrap()?);
            }
            Ok(pooled)
        })?;
        ensure!(percentile(&times, 95) < 100000);
        readers[n.to_string()] = json!({"samples":times.len(),"p50_us":percentile(&times,50),"p95_us":percentile(&times,95),"max_us":times.iter().max()});
    }
    save(
        &r,
        "gate-03-resolve",
        json!({"cases":cases,"connection_cold_us":cold,"connection_cold_p95_us":percentile(&cold,95),"readers":readers,"counts":i.counts()?,"plans":plans,"real_subject_frequency":frequency}),
    )
}
fn cli(root: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_shilu"));
    cmd.current_dir(root).args([
        "--db",
        "canonical.db",
        "--trust",
        "trust",
        "--allow",
        "file,clip,fixture",
    ]);
    cmd
}
fn call(root: &std::path::Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = cli(root).args(args).output()?;
    ensure!(
        out.status.success(),
        "CLI error {}",
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(out.stdout.len() <= 6000);
    Ok(out.stdout)
}
fn mcp(r: &std::path::Path, lines: &[Value], write: bool) -> Result<Vec<(Value, usize)>> {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = cli(r);
    cmd.args(["serve", "--stdio", "--mcp-structured"]);
    if write {
        cmd.arg("--allow-write");
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut pipe = child.stdin.take().unwrap();
    for line in lines {
        writeln!(pipe, "{line}")?
    }
    drop(pipe);
    let out = child.wait_with_output()?;
    ensure!(out.status.success());
    let mut values = vec![];
    for b in out.stdout.split_inclusive(|&x| x == b'\n') {
        ensure!(b.len() <= 6000);
        values.push((serde_json::from_slice(b)?, b.len()));
    }
    ensure!(values.len() == lines.len());
    Ok(values)
}
fn tool(name: &str, args: &Value) -> Value {
    json!({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":name,"arguments":args}})
}
#[test]
#[ignore]
fn gate05() -> Result<()> {
    let r = root();
    let fx = fixture(&r)?;
    let root = r.join("notes");
    fs::create_dir_all(root.join("sub"))?;
    let mut tests = vec![];
    let notes = [
        "M2A093XZ",
        "鲲鹏七号",
        "混合Moon82轨道",
        "Alpha中文M2",
        "CaféM2Probe",
        "甲辰星海",
        "M2denseCODE",
        "Wave777边界",
        "Tag4818",
        "首发M2v7",
        "明灯测算",
        "M2clipcase",
    ];
    for (j, note) in notes.iter().enumerate() {
        let path = if j % 2 == 0 {
            root.join(format!("{j}.md"))
        } else {
            root.join(format!("sub/{j}.txt"))
        };
        fs::write(
            path,
            format!("# {note}\n影子验证 unionM2{}", "猫".repeat(15)),
        )?;
        for op in ["locate", "collect"] {
            tests.push((op, json!({"query":note}), "hit"));
        }
    }
    call(&r, &["import", "--dir", "notes"])?;
    fs::write(r.join("one.md"), "单文件oneM2 unique")?;
    call(&r, &["import", "one.md"])?;
    call(&r, &["clip", "剪贴clipM2 unionM2"])?;
    // Seed hidden records separately. The reader under test has no grant
    // to create these fixtures via clip.
    {
        let mut store = Store::open(&r.join("canonical.db"), &r.join("trust"), true)?;
        for n in 0..6 {
            let text = format!("剪贴clipM2 {n}");
            store.commit_revision(
                &SourceRevision::text("forbidden", text.as_bytes(), "1", &text),
                hash(&text),
            )?;
        }
    }
    let listing = json!({"jsonrpc":"2.0","method":"tools/list","id":2});
    let write = json!({"subject":"test","key":"mcp","scope":"owner","witness":fx["w"][2]});
    let requests = [listing, tool("remember", &write)];
    let off = mcp(&r, &requests, false)?;
    let on = mcp(&r, &requests, true)?;
    ensure!(
        off[0].0["result"]["tools"].as_array().unwrap().len() == 4 && off[1].0["error"].is_object()
    );
    ensure!(
        on[0].0["result"]["tools"].as_array().unwrap().len() == 5
            && on[1].0["result"]["structuredContent"]["action"].is_number()
    );
    for word in ["oneM2", "clipM2"] {
        for op in ["locate", "collect"] {
            tests.push((op, json!({"query":word}), "hit"))
        }
    }
    tests.extend([
        ("locate",json!({"query":"unionM2","namespaces":["file","clip"],"external_coverage":"gap: 采集缺页"}),"budget"),
        ("collect",json!({"query":"unionM2","namespaces":["clip","forbidden"]}),"hit"),
        ("collect",json!({"query":"unionM2","namespaces":["forbidden"]}),"blocked"),
        ("open",json!({"witness":fx["w"][1]}),"blocked"),
        ("open",json!({"witness":fx["w"][6],"offset":4000,"length":1024}),"hit"),
        ("open",json!({"witness":fx["w"][6],"length":6000}),"budget"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"conflict"}),"conflict"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"conflict","budget":1100}),"compact"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"conflict","budget":640}),"budget"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"mcp"}),"hit"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"replace"}),"unknown"),
        ("locate",json!({"query":"unionM2","cursor":"stale"}),"blocked"),
        ("locate",json!({"query":"nonexistentM2zzz"}),"none"),
        ("collect",json!({"query":"..."}),"weak")
    ]);
    let db = r.join("canonical.db");
    let s = Store::open(&db, &r.join("trust"), false)?;
    let i = Index::open(&location(&db))?;
    let mut peak = 0;
    let mut matched = 0;
    let mut frames = Wire::default();
    for (op, args, expected) in &tests {
        let rust = api(&s, &i, op, args.clone(), &permits())?;
        let cli: Value = serde_json::from_slice(&call(&r, &[op, "--json", &args.to_string()])?)?;
        let m = mcp(&r, &[tool(op, args)], false)?;
        peak = peak.max(m[0].1);
        ensure!(
            rust == cli && rust == m[0].0["result"]["structuredContent"],
            "host mismatch {matched}"
        );
        let ev = rust["evidence"].as_array().unwrap();
        ensure!(
            ev.len() <= 3
                && ev
                    .iter()
                    .all(|e| e["namespace"] != "forbidden" && e["w"] != fx["w"][1])
        );
        if let Some(water) = args.get("external_coverage") {
            ensure!(rust["external_coverage"] == *water)
        }
        match *expected {
            "hit" => ensure!(!ev.is_empty(), "missing {matched}"),
            "budget" => {
                ensure!(rust["reason"] == "budget_truncated" && (*op != "resolve" || ev.is_empty()))
            }
            "blocked" => {
                ensure!(rust["reason"] == "blocked_by_policy_or_conflict" && ev.is_empty())
            }
            "unknown" => ensure!(rust["unknown_after_erasure"] == true && ev.is_empty()),
            "compact" => ensure!(
                ev.len() == 2
                    && rust["conflict"] == true
                    && ev
                        .iter()
                        .all(|e| e["action"].is_number() && e["text"] == "")
            ),
            "conflict" => ensure!(ev.len() == 2 && rust["conflict"] == true),
            "weak" => ensure!(rust["reason"] == "weak_relevance"),
            "none" => ensure!(rust["reason"] == "no_evidence"),
            _ => unreachable!(),
        }
        frames.bytes(&serde_json::to_vec(&rust)?);
        matched += 1;
    }
    save(
        &r,
        "gate-05-host-parity",
        json!({"identical_triples":matched,"cases":tests.len(),"hosts":["Rust","CLI","MCP"],"frame_digest":hex::encode(frames.digest()),"peak_mcp_frame":peak,"dir_notes":notes.len(),"dir_hits_each":notes.len(),"single_import_clip_hits":4,"illegal_disclosures":0,"read_tools":4,"opt_in_tools":5}),
    )
}
