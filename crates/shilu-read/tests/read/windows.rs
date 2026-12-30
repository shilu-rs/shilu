use super::*;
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
