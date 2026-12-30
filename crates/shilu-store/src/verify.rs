use super::*;
use read::documents::{self, Visitor};
use std::collections::BTreeMap;
pub(crate) fn matches_schema(db: &Connection, sql: &str) -> Result<bool> {
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(sql)?;
    let shape = |db: &Connection| {
        db.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    };
    Ok(shape(db)? == shape(&reference)?)
}

fn canonical_shape(db: &Connection) -> Result<Vec<String>> {
    Ok(db
        .prepare("SELECT json_array(type,name,tbl_name,sql) FROM sqlite_schema ORDER BY type,name")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
pub(crate) fn schema(db: &Connection) -> Result<bool> {
    static EXPECTED: std::sync::OnceLock<[Vec<String>; 2]> = std::sync::OnceLock::new();
    if EXPECTED.get().is_none() {
        let reference = Connection::open_in_memory()?;
        reference.execute_batch(SCHEMA)?;
        let basic = canonical_shape(&reference)?;
        reference.execute_batch(PERF_INDEXES_V1)?;
        let _ = EXPECTED.set([basic, canonical_shape(&reference)?]);
    }
    let actual = canonical_shape(db)?;
    let expected = EXPECTED.get().unwrap();
    let enhanced = actual != expected[0];
    ensure!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 7
            && db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == 1397247031
            && actual == expected[usize::from(enhanced)],
        "v7 schema mismatch"
    );
    Ok(enhanced)
}
#[derive(Clone, Debug, Default)]
pub struct Verified {
    pub seq: Id,
    pub root: Hash,
    pub revisions: usize,
    pub live: usize,
    pub erased: usize,
    pub quotes: usize,
    pub bytes: usize,
    pub private_bytes: usize,
    pub content_root: Hash,
    pub bindings: usize,
}
/// The read builder reserves only these names inside the registered projection
/// directory. Include sidecars even when the database itself is already gone.
pub fn rebuild_artifacts(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        meta => ensure!(meta?.is_dir(), "invalid projection directory"),
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(rest) = name
            .to_str()
            .and_then(|s| s.strip_prefix(".read.db.rebuild-"))
        else {
            continue;
        };
        let mut parts = rest.split('-');
        if let (Some(pid), Some(time), None | Some("wal" | "shm" | "journal"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && pid
                .parse::<u32>()
                .is_ok_and(|n| n > 0 && n.to_string() == pid)
            && time.parse::<u128>().is_ok_and(|n| n.to_string() == time)
        {
            ensure!(
                entry.file_type()?.is_file(),
                "unsafe read rebuild artifact: {name:?}"
            );
            files.push(entry.path());
        }
    }
    Ok(files)
}

impl Store {
    /// Check a receipt against the independent waterline. Only visit the
    /// boundary revocation and subsequent denials, never ordinary batches.
    /// Without an authenticated floor the denial history starts at genesis.
    pub fn verify_dependency_prefix(
        &self,
        prior: Option<&ProjectionManifest>,
        top: &ProjectionManifest,
    ) -> Result<()> {
        use std::{
            fs::File,
            io::{Read, Seek, SeekFrom},
        };
        let mut h = identity(&self.db, &self.trust)?;
        if let Some(p) = prior {
            ensure!(
                p.input_seq >= 0 && p.revocation_epoch >= 0,
                "waterline_rollback"
            );
            self.check_prefix(p, top).context("waterline_rollback")?;
            h.s = p.input_seq;
            h.root = p.input_root;
            h.epoch = p.revocation_epoch;
        }
        let mut pins = File::open(self.trust.dir.join("waterline"))?;
        let mut check_pin = |head: &Head| -> Result<()> {
            let offset = u64::try_from(head.s)?
                .checked_mul(32)
                .context("waterline size")?;
            pins.seek(SeekFrom::Start(offset))?;
            let mut pin = [0; 32];
            pins.read_exact(&mut pin)?;
            ensure!(pin == hash(head.encode()), "waterline_rollback");
            Ok(())
        };
        // Include the floor's denial even on a zero-delta poll. Its hash
        // participates in the historical head, but the plan is in SQLite.
        let last = if h.epoch == 0 {
            0
        } else {
            let (s, j) = self.db.query_row(
                "SELECT s,journal_hash FROM revocation WHERE v=?",
                [h.epoch],
                |r| Ok((r.get::<_, Id>(0)?, r.get(1)?)),
            )?;
            ensure!(s > 0 && s <= h.s, "waterline_rollback");
            h.journal = j;
            s - 1
        };
        check_pin(&h)?;
        let plans = self.erasures(last, top.input_seq)?;
        let floor_seq = h.s;
        let floor_epoch = h.epoch;
        h.epoch = (floor_epoch - 1).max(0);
        ensure!(
            plans.len() as Id == top.revocation_epoch - h.epoch,
            "waterline_rollback"
        );
        if plans.is_empty() {
            return Ok(());
        }
        let mut journal = File::open(self.trust.dir.join("journal"))?;
        let mut entry = [0; ENTRY];
        h.journal = [0; 32];
        if h.epoch > 0 {
            journal.seek(SeekFrom::Start((h.epoch as u64 - 1) * ENTRY as u64))?;
            journal.read_exact(&mut entry)?;
            h.journal = hash(entry);
        }
        let mut proof = self.db.prepare(
            "SELECT recorded_us,chain_root FROM revocation JOIN batch USING(s)
             WHERE v=? AND s=? AND journal_hash=? AND op=3 AND idem=plan_hash
             AND request_hash=plan_hash AND row_count=? AND delta_root=?",
        )?;
        let mut destroyed = self.db.prepare(
            "SELECT status=1 AND destroyed_s=? AND key_bytes IS NULL
             AND NOT EXISTS(SELECT 1 FROM piece WHERE u=unit_key.u) FROM unit_key WHERE u=?",
        )?;
        for plan in plans {
            let s = plan.base.checked_add(1).context("revocation sequence")?;
            ensure!(plan.epoch == h.epoch, "waterline_rollback");
            if plan.epoch >= floor_epoch {
                ensure!(s > floor_seq, "waterline_rollback");
            }
            journal.read_exact(&mut entry)?;
            let digest = plan.digest();
            ensure!(
                self.trust.check(&entry)? == journal_message(&h, digest),
                "revocation proof"
            );

            // The signature commits the plan. The independently pinned batch
            // also binds the signer and all six effect rows for each target.
            let tree = delta(&self.db, s)?;
            h.s = s;
            h.epoch += 1;
            h.journal = hash(entry);
            let (stamp, root): (Id, Hash) = proof.query_row(
                params![h.epoch, s, h.journal, tree.count, tree.root()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            h.root = chain(plan.root, s, stamp, 3, digest, digest, &tree);
            ensure!(h.root == root, "revocation chain");
            check_pin(&h)?;
            for u in plan.targets {
                ensure!(
                    destroyed.query_row([s, u], |r| r.get::<_, bool>(0))?,
                    "revived unit"
                );
            }
        }
        Ok(())
    }

    /// Read-only full inspection under one consistent snapshot.
    pub fn verify(&self) -> Result<Verified> {
        self.verify_with(None)
    }
    pub fn verify_with(&self, visit: Option<&mut Visitor<'_>>) -> Result<Verified> {
        let gate = std::fs::File::open(self.trust.dir.join("journal"))?;
        gate.lock_shared()?;
        self.verify_snapshot(true, visit)
    }

    /// Erasure must still be able to purge damaged or restored caches.
    pub(crate) fn verify_canonical(&self) -> Result<Verified> {
        self.verify_snapshot(false, None)
    }

    fn verify_snapshot(
        &self,
        caches: bool,
        mut visit: Option<&mut Visitor<'_>>,
    ) -> Result<Verified> {
        let tx = self.db.unchecked_transaction()?;
        let phase = |a, b| timing::span(if caches { a } else { b });
        let stage = phase("integrity_ms", "verify_integrity_ms");
        schema(&tx)?;
        ensure!(
            tx.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
            "integrity_check"
        );
        foreign_keys(&tx)?;
        drop(stage);
        let stage = phase("delta_ms", "verify_delta_ms");
        let mut h = identity(&tx, &self.trust)?;
        use std::io::{BufReader, Read};
        let reader =
            |name: &str| std::fs::File::open(self.trust.dir.join(name)).map(BufReader::new);
        let mut journal = reader("journal")?;
        let mut pins = reader("waterline")?;
        let mut pin = [0; 32];
        pins.read_exact(&mut pin)?;
        ensure!(pin == hash(h.encode()), "genesis waterline");
        let mut erased = BTreeMap::new();
        let mut statements = delta::statements(&tx, false)?;
        let mut batch_delta = delta::stream(&mut statements, &[])?;
        let mut st = tx.prepare("SELECT * FROM batch ORDER BY s")?;
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            let s = row.get::<_, Id>(0)?;
            ensure!(s == h.s + 1);
            let t = batch_delta(s)?;
            let op = row.get(2)?;
            ensure!(
                t.count > 0
                    && t.count == row.get::<_, Id>(5)?
                    && t.root() == row.get::<_, Hash>(6)?,
                "delta_root {s}"
            );
            if op == 3 {
                let (v,selector,base,root,digest,j,signer)=tx.query_row("SELECT v,selector,base_s,base_root,plan_hash,journal_hash,signer FROM revocation WHERE s=? AND selector_kind=1",[s],|r|Ok((r.get::<_,Id>(0)?,r.get::<_,Hash>(1)?,r.get::<_,Id>(2)?,r.get::<_,Hash>(3)?,r.get::<_,Hash>(4)?,r.get::<_,Hash>(5)?,r.get::<_,Hash>(6)?)))?;
                ensure!(
                    v == h.epoch + 1
                        && base == h.s
                        && root == h.root
                        && signer == hash(self.trust.public)
                );
                let mut bytes = [0; ENTRY];
                journal.read_exact(&mut bytes)?;
                let entry = &bytes;
                ensure!(
                    self.trust.check(entry)? == journal_message(&h, digest) && hash(entry) == j,
                    "revocation proof"
                );
                let plan = ErasurePlan {
                    base,
                    root,
                    epoch: h.epoch,
                    selector,
                    targets: erase::targets(&tx, selector, base)?,
                };
                ensure!(!plan.targets.is_empty() && plan.digest() == digest);
                ensure!(
                    tx.query_row("SELECT count(*) FROM erasure_effect WHERE v=?", [v], |r| {
                        r.get::<_, usize>(0)
                    })? == 6 * plan.targets.len()
                );
                for (i, &u) in plan.targets.iter().enumerate() {
                    ensure!(erased.insert(u, s).is_none());
                    ensure!(tx.query_row("SELECT count(*) FROM erasure_effect WHERE v=? AND ordinal=? AND s=? AND target=?",params![v,i,s,u.to_be_bytes()],|r|r.get::<_,usize>(0))?==6);
                }
                h.journal = j;
                h.epoch = v;
            }
            h.root = chain(h.root, s, row.get(1)?, op, row.get(3)?, row.get(4)?, &t);
            ensure!(h.root == row.get::<_, Hash>(7)?, "chain_root {s}");
            h.s = s;
            pins.read_exact(&mut pin)?;
            ensure!(pin == hash(h.encode()), "waterline {s}");
        }
        self.trust.check_head(&h)?;
        drop(stage);
        let _decrypt = phase("decrypt_coverage_ms", "verify_decrypt_ms");
        let mut report = Verified {
            seq: h.s,
            root: h.root,
            bindings: tx.query_row("SELECT count(*) FROM binding", [], |r| r.get(0))?,
            ..Verified::default()
        };
        let mut docs = tx.prepare(&documents::select("INDEXED BY witnesses_s", "w.s>?"))?;
        let mut live = docs.query([0, h.s])?;
        let mut content = Merkle::default();
        let mut decoder = zstd::bulk::Decompressor::new()?;
        let mut units=tx.prepare("SELECT u,r,algorithm,status,destroyed_s,key_bytes IS NULL FROM unit LEFT JOIN unit_key USING(u) ORDER BY u")?;
        let mut pieces = tx.prepare("SELECT 1 FROM piece WHERE u=?")?;
        let mut current = units.query([])?;
        let mut next = current.next()?;
        let mut revisions =
            tx.prepare("SELECT r,raw_len,layout_root,manifest_u FROM revision ORDER BY r")?;
        let mut revs = revisions.query([])?;
        while let Some(rev) = revs.next()? {
            let r = rev.get::<_, Id>(0)?;
            let len: usize = rev.get(1)?;
            let mut layout = Merkle::default();
            let mut spans = vec![];
            let mut partial = false;
            ensure!(next.context("empty revision")?.get::<_, Id>(0)? == rev.get::<_, Id>(3)?);
            while let Some(row) = next {
                if row.get::<_, Id>(1)? != r {
                    break;
                }
                let u = row.get::<_, Id>(0)?;
                ensure!(row.get::<_, Id>(2)? == 1);
                if let Some(s) = erased.remove(&u) {
                    ensure!(
                        row.get::<_, Id>(3)? == 1
                            && row.get::<_, Id>(4)? == s
                            && row.get::<_, bool>(5)?,
                        "revived key"
                    );
                    ensure!(!pieces.exists([u])?, "revived piece");
                    report.erased += 1;
                    partial = true;
                } else {
                    ensure!(
                        row.get::<_, Id>(3)? == 0 && row.get::<_, Option<Id>>(4)?.is_none(),
                        "missing signed erasure"
                    );
                    let opened = payload::decrypt(&tx, &h.id, u, &mut decoder)
                        .with_context(|| format!("unit {u}"))?;
                    payload::layout(&mut layout, u, &opened.ranges);
                    let mut leaf = Wire::default();
                    leaf.i(u)
                        .bytes(&hash(&opened.bytes))
                        .bytes(&hash(&opened.private));
                    content.push(&leaf.0);
                    if let Some(f) = visit.as_deref_mut() {
                        documents::verify_unit(&mut live, u, &opened, f)?;
                    }
                    spans.extend(opened.ranges);
                    report.bytes += opened.bytes.len();
                    report.private_bytes += opened.private.len();
                    report.quotes += opened.quotes.len();
                    report.live += 1;
                }
                next = current.next()?;
            }
            spans.sort_by_key(|x| x.start);
            let mut pos = 0;
            for x in spans {
                ensure!(
                    x.start >= pos && (partial || x.start == pos) && x.end <= len,
                    "layout"
                );
                pos = x.end
            }
            ensure!(
                partial || (pos == len && layout.root() == rev.get::<_, Hash>(2)?),
                "layout_root"
            );
            report.revisions += 1;
        }
        ensure!(next.is_none() && erased.is_empty() && (visit.is_none() || live.next()?.is_none()));
        report.content_root = content.root();
        if caches {
            let path = database_path(Path::new(self.db.path().context("database path")?))?;
            if let Some(file) = rebuild_artifacts(&path.with_added_extension("read"))?.first() {
                bail!(
                    "orphaned read rebuild artifact: {}. Run index --rebuild",
                    file.display()
                );
            }
            memo::verify_caches(self, &h)?;
        }
        Ok(report)
    }
}
