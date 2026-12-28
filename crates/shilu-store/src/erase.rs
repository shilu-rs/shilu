use super::*;
use std::collections::BTreeSet;

/// An opaque plan cannot be extended by the caller after preparation.
pub struct Prepared(pub(crate) ErasurePlan);
impl Prepared {
    pub fn plan(&self) -> &ErasurePlan {
        &self.0
    }
}
pub(crate) fn targets(db: &Connection, selector: Hash, base: Id) -> Result<Vec<Id>> {
    let mut todo = vec![];
    let mut seen = BTreeSet::new();
    // Many packed units can share one selector. Expand each copy set once.
    let mut expanded = BTreeSet::from([selector]);
    let mut copies = db.prepare("SELECT u FROM unit WHERE logical_record=? AND s<=?")?;
    let mut edges=db.prepare("SELECT src_id FROM dependency WHERE dst_id=? AND relation IN (2,4) AND s<=? UNION SELECT dst_id FROM dependency WHERE src_id=? AND relation IN (1,3,4) AND s<=?")?;
    let mut record = db.prepare("SELECT logical_record FROM unit WHERE u=?")?;
    for i in copies.query_map(params![selector, base], |r| r.get::<_, Id>(0))? {
        todo.push(i?);
    }
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        let logical: Hash = record.query_row([id], |r| r.get(0))?;
        if expanded.insert(logical) {
            for i in copies.query_map(params![logical, base], |r| r.get::<_, Id>(0))? {
                todo.push(i?);
            }
        }
        for i in edges.query_map([id, base, id, base], |r| r.get::<_, Id>(0))? {
            todo.push(i?);
        }
    }
    let mut live =
        db.prepare("SELECT destroyed_s IS NULL OR destroyed_s>? FROM unit_key WHERE u=?")?;
    let mut out = vec![];
    for u in seen {
        if live.query_row([base, u], |r| r.get::<_, bool>(0))? {
            out.push(u)
        }
    }
    Ok(out)
}
impl Store {
    pub fn prepare_scoped(&self, selector: Hash, grants: &BTreeSet<String>) -> Result<Prepared> {
        let prepared = self.prepare(selector)?;
        let mut stmt = self
            .db
            .prepare("SELECT namespace FROM unit JOIN revision USING(r) WHERE u=?")?;
        for u in &prepared.0.targets {
            let ns: String = stmt.query_row([u], |row| row.get(0))?;
            ensure!(grants.contains(&ns), "namespace denied");
        }
        Ok(prepared)
    }
    pub fn prepare(&self, selector: Hash) -> Result<Prepared> {
        // Never derive a destructive closure from unverified indexes or altered rows.
        let verified = self.verify_canonical()?;
        let tx = self.db.unchecked_transaction()?;
        let h = head(&tx, &self.trust)?;
        ensure!(verified.root == h.root, "head changed since verification");
        let targets = targets(&tx, selector, h.s)?;
        ensure!(!targets.is_empty(), "no live target");
        Ok(Prepared(ErasurePlan {
            base: h.s,
            root: h.root,
            epoch: h.epoch,
            selector,
            targets,
        }))
    }
    pub fn affected_ids(&self, p: &Prepared) -> Result<(Vec<Id>, Vec<Id>)> {
        let targets = serde_json::to_string(&p.0.targets)?;
        let witnesses = self
            .db
            .prepare(
                "SELECT w FROM witness WHERE u IN (SELECT value FROM json_each(?1)) ORDER BY w",
            )?
            .query_map([&targets], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<Id>>>()?;
        let actions=self.db.prepare("WITH erased AS (SELECT value FROM json_each(?1)) SELECT a FROM authority_action WHERE policy_w IN erased OR basis_w IN erased OR value_w IN erased ORDER BY a")?.query_map([serde_json::to_string(&witnesses)?],|r|r.get(0))?.collect::<rusqlite::Result<Vec<Id>>>()?;
        Ok((witnesses, actions))
    }
    pub fn revoke(&mut self, p: Prepared, expected: Hash) -> Result<Revocation> {
        let db = Path::new(self.db.path().context("database path")?);
        ensure!(
            !db.with_added_extension("read").try_exists()?,
            "registered projections require an erasure sink"
        );
        self.revoke_with(p, expected, &mut Empty)
    }
    pub fn revoke_with(
        &mut self,
        p: Prepared,
        expected: Hash,
        sink: &mut impl ErasureSink,
    ) -> Result<Revocation> {
        let _guard = self.trust.writer_lock()?;
        ensure!(p.0.digest() == expected, "plan hash mismatch");
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let h = head(&tx, &self.trust)?;
        let plan = p.0;
        ensure!(
            (h.s, h.root, h.epoch) == (plan.base, plan.root, plan.epoch),
            "stale plan"
        );
        crate::memo::preflight(&tx)?;
        sink.preflight(&plan, h.id)?;
        let mut intent = Wire::default();
        intent
            .bytes(&h.encode())
            .bytes(&plan.selector)
            .bytes(&expected);
        for &u in &plan.targets {
            intent.i(u);
        }
        self.trust.durable("intent", &self.trust.sign(&intent.0)?)?;
        sink.stage(Stage::Planned)?;
        apply(tx, &self.trust, h, plan, sink)
    }
    /// Only a signed, previously CAS-checked plan can resume. SQLite rolls
    /// uncommitted deletion back. The signed external denial never rolls back.
    pub fn recover(path: &Path, root: &Path, sink: &mut impl ErasureSink) -> Result<bool> {
        if !root.join("intent").try_exists()? && !root.join("append").try_exists()? {
            return Ok(false);
        }
        let trust = Trust::open(root, true)?;
        let _guard = trust.writer_lock()?;
        let mut db =
            Connection::open_with_flags(database_path(path)?, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify::schema(&tx)?;
        let h = stored_head(&tx, &trust)?;
        if root.join("append").try_exists()? {
            ensure!(
                !root.join("intent").try_exists()?,
                "conflicting recovery records"
            );
            trust.recover_append(&h)?;
            return Ok(true);
        }
        let intent = std::fs::read(root.join("intent"))?;
        let mut d = Decoder(trust.check(&intent)?);
        let prior = d.bytes().context("head")?;
        let selector = d.bytes().context("selector")?.try_into()?;
        let expected: Hash = d.bytes().context("digest")?.try_into()?;
        let mut ids = vec![];
        while !d.0.is_empty() {
            ids.push(d.i().context("unit")?)
        }
        if h.encode() == prior {
            let plan = ErasurePlan {
                base: h.s,
                root: h.root,
                epoch: h.epoch,
                selector,
                targets: ids,
            };
            ensure!(plan.digest() == expected);
            let checkpoint = std::fs::read(root.join("checkpoint"))?;
            ensure!(trust.check(&checkpoint)? == prior);
            ensure!(
                trust.check_pin_tail(
                    u64::try_from(h.s)?.checked_mul(32).context("pin offset")?,
                    &hash(prior)
                )? == 32
            );
            apply(tx, &trust, h, plan, sink)?;
        } else {
            let (plan, base): (Hash, Hash) = tx.query_row(
                "SELECT plan_hash,base_root FROM revocation WHERE s=? AND journal_hash=?",
                params![h.s, h.journal],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            ensure!(plan == expected && prior.get(48..80) == Some(base.as_slice()));
            trust.resume_checkpoint(&h)?;
            trust.finish_erasure()?;
        }
        Ok(true)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Planned,
    Denied,
    KeysDestroyed,
    ProjectionsPurged,
    BackupsSanitized,
    Verified,
    Checkpoint,
}
pub trait ErasureSink {
    fn preflight(&mut self, _plan: &ErasurePlan, _store: Hash) -> Result<()> {
        Ok(())
    }
    fn deny(&mut self, _plan: &ErasurePlan) -> Result<()> {
        Ok(())
    }
    fn stage(&mut self, _stage: Stage) -> Result<()> {
        Ok(())
    }
    fn purge(&mut self, plan: &ErasurePlan) -> Result<Hash>;
}
struct Empty;
impl ErasureSink for Empty {
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        Ok(p.digest())
    }
}
fn apply(
    tx: rusqlite::Transaction<'_>,
    trust: &Trust,
    mut h: Head,
    plan: ErasurePlan,
    sink: &mut impl ErasureSink,
) -> Result<Revocation> {
    let expected = plan.digest();
    let entry = trust.sign(&journal_message(&h, expected))?;
    let v = h.epoch + 1;
    let s = h.s + 1;
    let j = hash(&entry);
    use std::io::{Read, Seek, SeekFrom};
    let mut journal = std::fs::File::open(trust.dir.join("journal"))?;
    let n = h.epoch as u64 * ENTRY as u64;
    let written = usize::try_from(
        journal
            .metadata()?
            .len()
            .checked_sub(n)
            .context("short journal")?,
    )?;
    ensure!(written <= ENTRY);
    let mut buf = [0; ENTRY];
    if n > 0 {
        journal.seek(SeekFrom::Start(n - ENTRY as u64))?;
        journal.read_exact(&mut buf)?;
        ensure!(hash(buf) == h.journal);
    }
    journal.read_exact(&mut buf[..written])?;
    ensure!(
        entry.starts_with(&buf[..written]),
        "unexpected journal tail"
    );
    if written < ENTRY {
        use std::io::Write;
        let mut gate = std::fs::OpenOptions::new()
            .read(cfg!(windows))
            .append(true)
            .open(trust.dir.join("journal"))?;
        gate.lock()?;
        gate.write_all(&entry[written..])?;
        gate.sync_all()?;
    }
    sink.deny(&plan)?;
    sink.stage(Stage::Denied)?;
    tx.execute(
        "INSERT INTO revocation VALUES(?,?,1,?,?,?,?,?,?)",
        params![
            v,
            s,
            plan.selector,
            h.s,
            h.root,
            expected,
            j,
            hash(trust.public)
        ],
    )?;
    for &u in &plan.targets {
        ensure!(
            tx.execute(
                "UPDATE unit_key SET status=1,key_bytes=NULL,destroyed_s=? WHERE u=? AND status=0",
                [s, u]
            )? == 1
        );
        ensure!(tx.execute("DELETE FROM piece WHERE u=?", [u])? > 0);
    }
    sink.stage(Stage::KeysDestroyed)?;
    crate::memo::purge(&tx, &plan.targets)?;
    let proof = sink.purge(&plan)?;
    sink.stage(Stage::ProjectionsPurged)?;
    sink.stage(Stage::BackupsSanitized)?;
    for (i, &u) in plan.targets.iter().enumerate() {
        ensure!(tx.query_row("SELECT key_bytes IS NULL AND NOT EXISTS(SELECT 1 FROM piece WHERE u=?) FROM unit_key WHERE u=?",[u,u],|r|r.get::<_,bool>(0))?);
        for (stage, dest) in [
            "canonical",
            "trust",
            "canonical",
            "registered-projections",
            "no-managed-backups",
            "canonical",
        ]
        .into_iter()
        .enumerate()
        {
            let receipt = Wire::default()
                .bytes(&j)
                .i(u)
                .i(stage as i64 + 1)
                .bytes(dest.as_bytes())
                .bytes(&proof)
                .digest();
            tx.execute(
                "INSERT INTO erasure_effect VALUES(?,?,?,?,1,?,1,?,?)",
                params![v, i, stage + 1, s, u.to_be_bytes(), dest, receipt],
            )?;
        }
    }
    sink.stage(Stage::Verified)?;
    h.epoch = v;
    h.journal = j;
    finish(tx, trust, h, 3, expected, expected)?;
    sink.stage(Stage::Checkpoint)?;
    trust.finish_erasure()?;
    Ok(Revocation {
        epoch: v,
        seq: s,
        journal_hash: j,
        plan_hash: expected,
    })
}

#[cfg(test)]
mod append_recovery {
    use super::*;
    use std::fs;

    #[test]
    fn signed_multi_batch_recovers_partial_waterline_without_accepting_divergence() -> Result<()> {
        let root = std::env::temp_dir().join(format!("shilu-append-{}", std::process::id()));
        fs::create_dir(&root)?;
        let (db, trust) = (root.join("canonical.db"), root.join("trust"));
        let mut store = Store::init(&db, &trust, [0; 32])?;
        let cp = trust.join("checkpoint");
        let waterline = trust.join("waterline");
        let before = fs::read(&cp)?;
        let rows = ["a", "b", "c"].map(|k| {
            (
                hash(k),
                SourceRevision::text("file", k.as_bytes(), "1", "content"),
            )
        });
        store.commit_keyed_revisions(&rows)?;
        let expected = store.verify()?;
        let signed = fs::read(&cp)?;
        let all = fs::read(&waterline)?;
        let pins = all[32..96].as_chunks::<32>().0;
        let h = stored_head(&store.db, &store.trust)?;
        fs::write(&cp, before)?;
        store.trust.stage_append(&h, &signed, pins)?;
        drop(store);
        fs::write(trust.join("next"), &signed[..5])?;
        let mut partial = all[..73].to_vec();
        partial[72] ^= 1;
        fs::write(&waterline, &partial)?;
        assert!(Store::recover(&db, &trust, &mut Empty).is_err());
        fs::write(&waterline, &all[..73])?;
        assert!(Store::open(&db, &trust, false).is_err());
        assert!(Store::recover(&db, &trust, &mut Empty)?);
        assert!(!Store::recover(&db, &trust, &mut Empty)?);
        let verified = Store::open(&db, &trust, false)?.verify()?;
        assert_eq!(
            (verified.root, verified.content_root),
            (expected.root, expected.content_root)
        );
        assert_eq!(fs::read(&waterline)?, all);
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
