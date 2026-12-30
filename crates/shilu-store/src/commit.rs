use super::*;
impl Store {
    pub fn commit_revision(&mut self, rev: &SourceRevision, idem: Hash) -> Result<CommitReceipt> {
        let _guard = self.trust.writer_lock()?;
        let idem = self.revision_key(rev, idem)?;
        self.write_stream(idem, request(rev), Some(rev), |w| {
            w.commit_revision(rev)?;
            Ok(())
        })
    }
    // Older file and JSONL adapters used distinct keys. Reuse the original
    // batch key only when the incoming key is unused. The caller still checks
    // the full canonical request digest and erasure status before replay.
    pub(super) fn revision_key(&self, rev: &SourceRevision, key: Hash) -> Result<Hash> {
        let source = self.trust.tag("source", &rev.namespace, &rev.source)?;
        let prior = self
            .db
            .prepare_cached(
                "SELECT b.idem FROM revision r JOIN batch b USING(s)
            WHERE r.namespace=? AND r.source=? AND r.version=? AND b.op=1",
            )?
            .query_row(params![rev.namespace, source, rev.version], |row| {
                row.get::<_, Hash>(0)
            })
            .optional()?;
        if let Some(old) = prior
            && old != key
        {
            ensure!(!self.has_idempotency_key(key)?, "idempotency collision");
            return Ok(old);
        }
        Ok(key)
    }
    /// Snapshot identity includes the actual source head, including erased heads.
    pub fn commit_files(&mut self, files: &[SourceRevision]) -> Result<(Id, usize)> {
        self.commit_snapshots(files, None).map(|(s, n, _)| (s, n))
    }
    /// Obsidian frontmatter is part of the content identity, but not quoted evidence.
    pub fn commit_vault_note(&mut self, note: &SourceRevision) -> Result<(Id, usize)> {
        ensure!(note.namespace == "obsidian");
        self.commit_snapshots(std::slice::from_ref(note), Some(parse_hash(&note.version)?))
            .map(|(s, n, _)| (s, n))
    }
    pub fn commit_document(&mut self, rev: &SourceRevision) -> Result<(Id, usize, Vec<Vec<Id>>)> {
        self.commit_snapshots(std::slice::from_ref(rev), Some(request(rev)))
    }
    fn commit_snapshots(
        &mut self,
        files: &[SourceRevision],
        fingerprint: Option<Hash>,
    ) -> Result<(Id, usize, Vec<Vec<Id>>)> {
        let _guard = self.trust.writer_lock()?;
        let mut rows = Vec::with_capacity(files.len());
        for file in files {
            let mut rev = file.clone();
            let ns = &rev.namespace;
            let source = self.trust.tag("source", ns, &rev.source)?;
            let content = fingerprint.unwrap_or_else(|| hash(&rev.raw));
            let head = self.file_head(ns, source)?;
            let version = if let Some((r, parent, old)) = head {
                let v = file_version(ns, source, parent, content);
                if old == hex_hash(content) || old == hex_hash(v) {
                    // Replay through the ordinary digest and live-key checks.
                    rev.parent = parent;
                    rev.version = old;
                    v
                } else {
                    rev.parent = Some(r);
                    let v = file_version(ns, source, rev.parent, content);
                    rev.version = hex_hash(v);
                    v
                }
            } else {
                rev.parent = None;
                let v = file_version(ns, source, None, content);
                rev.version = hex_hash(v);
                v
            };
            let key = Wire::default()
                .bytes(b"file-import/v2")
                .bytes(ns.as_bytes())
                .bytes(&source)
                .bytes(&version)
                .digest();
            rows.push((key, rev));
        }
        self.commit_locked(&rows)
    }
    fn file_head(&self, ns: &str, source: Hash) -> Result<Option<(Id, Option<Id>, String)>> {
        Ok(self.db.prepare_cached("SELECT r,parent_r,version FROM revision WHERE namespace=? AND source=? ORDER BY r DESC LIMIT 1")?.query_row(params![ns,source],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?)
    }
    /// Compare a pre-native watcher mark with the actual head, never a historical match.
    pub fn matches_file_head(&self, ns: &str, raw_source: &[u8], version: &str) -> Result<bool> {
        let tag = self.trust.tag("source", ns, raw_source)?;
        let Some((_, parent, current)) = self.file_head(ns, tag)? else {
            return Ok(false);
        };
        Ok(current == version
            || parse_hash(version)
                .is_ok_and(|content| current == hex_hash(file_version(ns, tag, parent, content))))
    }

    /// A SHA-version JSONL replay of a file must still match its entire original request.
    pub fn normalize_file_replay(&self, rev: &mut SourceRevision) -> Result<()> {
        if rev.version.len() == 64
            && let Ok(raw) = parse_hash(&rev.version)
        {
            let ns = &rev.namespace;
            let source = self.trust.tag("source", ns, &rev.source)?;
            if let Some((_, parent, version)) = self.file_head(ns, source)?
                && version == hex_hash(file_version(ns, source, parent, raw))
                && self
                    .revision_parent(ns, &rev.source, &rev.version)?
                    .is_none()
            {
                rev.version = version;
            }
        }
        Ok(())
    }
    /// One transaction and checkpoint, with a canonical batch per distinct key.
    /// Replays may be reordered or mixed with new records.
    pub fn commit_keyed_revisions(
        &mut self,
        rows: &[(Hash, SourceRevision)],
    ) -> Result<(Id, usize, Vec<Vec<Id>>)> {
        let _guard = self.trust.writer_lock()?;
        self.commit_locked(rows)
    }
    fn commit_locked(
        &mut self,
        rows: &[(Hash, SourceRevision)],
    ) -> Result<(Id, usize, Vec<Vec<Id>>)> {
        ensure!(!rows.is_empty(), "empty input");
        let mut seen = std::collections::BTreeMap::new();
        let mut fresh = vec![];
        let mut ids = vec![vec![]; rows.len()];
        let mut committed = 0;
        for (i, (key, rev)) in rows.iter().enumerate() {
            let digest = request(rev);
            if let Some((old, _)) = seen.get(key) {
                ensure!(*old == digest, "idempotency collision");
                continue;
            }
            seen.insert(*key, (digest, i));
            let replay_key = self.revision_key(rev, *key)?;
            let prior = self
                .db
                .prepare_cached("SELECT s,request_hash FROM batch WHERE idem=? AND op=1")?
                .query_row([replay_key], |r| {
                    Ok((r.get::<_, Id>(0)?, r.get::<_, Hash>(1)?))
                })
                .optional()?;
            if let Some((seq, old)) = prior {
                ids[i] = replay_witnesses(&self.db, seq, old, rev, digest)?;
                committed = committed.max(seq);
            } else {
                fresh.push((i, *key, digest));
            }
        }
        if let Some(&(last, key, digest)) = fresh.last() {
            let c = self.write_stream(key, digest, None, |w| {
                for &(i, k, d) in &fresh {
                    let start = w.commit_revision(&rows[i].1)?.first_witness;
                    ids[i].extend(start..w.next_w);
                    if i != last {
                        // Keep intermediate pins in memory until SQLite commits.
                        seal_batch(w.db, &mut w.head, 1, k, d)?;
                        w.pins.push(hash(w.head.encode()));
                        w.seq += 1;
                    }
                }
                Ok(())
            })?;
            ensure!(!ids[last].is_empty(), "concurrent import, retry");
            committed = c.committed_s;
        }
        for (i, (k, _)) in rows.iter().enumerate() {
            let first = seen[k].1;
            if first != i {
                ids[i] = ids[first].clone();
            }
        }
        Ok((committed, fresh.len(), ids))
    }
    /// One atomic stream for a verified offline input. The signed origin binds the request.
    pub fn commit_revisions(
        &mut self,
        idem: Hash,
        request: Hash,
        write: impl FnOnce(&mut Writer<'_>) -> Result<()>,
    ) -> Result<CommitReceipt> {
        let _guard = self.trust.writer_lock()?;
        // In an empty offline import deferred FK backreferences would scan the growing
        // child tables for each insert. Check all FK constraints once before COMMIT.
        let bulk = self.db.query_row(
            "SELECT migration_origin=? AND NOT EXISTS(SELECT 1 FROM batch) FROM store",
            [request],
            |r| r.get::<_, bool>(0),
        )? && request != [0; 32];
        if bulk {
            self.db.execute_batch("PRAGMA foreign_keys=OFF")?;
        }
        let result = self.write_stream(idem, request, None, write);
        if bulk {
            self.db.execute_batch("PRAGMA foreign_keys=ON")?;
        }
        result
    }
    /// Large offline appends use the same transaction-wide foreign key
    /// validation as migration. Never disable checks on the online path.
    pub fn append_bulk(
        &mut self,
        idem: Hash,
        request: Hash,
        write: impl FnOnce(&mut Writer<'_>) -> Result<()>,
    ) -> Result<CommitReceipt> {
        let _guard = self.trust.writer_lock()?;
        self.db.execute_batch("PRAGMA foreign_keys=OFF")?;
        let result = self.write_stream(idem, request, None, write);
        self.db.execute_batch("PRAGMA foreign_keys=ON")?;
        result
    }
    pub(super) fn write_stream(
        &mut self,
        idem: Hash,
        request: Hash,
        rev: Option<&SourceRevision>,
        write: impl FnOnce(&mut Writer<'_>) -> Result<()>,
    ) -> Result<CommitReceipt> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let h = head(&tx, &self.trust)?;
        if let Some((s, old, root)) = tx
            .query_row(
                "SELECT s,request_hash,chain_root FROM batch WHERE idem=? AND op=1",
                [idem],
                |row| Ok((row.get(0)?, row.get::<_, Hash>(1)?, row.get(2)?)),
            )
            .optional()?
        {
            if let Some(r) = rev {
                replay_witnesses(&tx, s, old, r, request)?;
            } else {
                if h.epoch > 0 {
                    ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM unit JOIN unit_key USING(u) WHERE s=? AND status=1)",[s],|row|row.get::<_,bool>(0))?,"prior receipt contains erased data");
                }
                ensure!(old == request, "idempotency collision");
            }
            return Ok(receipt(s, root));
        }
        let mut w = Writer::new(&tx, &self.trust, h)?;
        let start = w.next_r;
        write(&mut w)?;
        ensure!(w.next_r > start, "empty commit");
        seal_batch(&tx, &mut w.head, 1, idem, request)?;
        let Writer { head, pins, .. } = w;
        checkpoint(tx, &self.trust, head, 1, &pins)
    }
}
pub(super) fn hex_hash(h: Hash) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in h {
        write!(out, "{b:02x}").unwrap();
    }
    out
}
pub(super) fn parse_hash(s: &str) -> Result<Hash> {
    let mut out = [0; 32];
    ensure!(s.len() == 64 && s.is_ascii());
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}
pub(super) fn file_version(ns: &str, source: Hash, parent: Option<Id>, content: Hash) -> Hash {
    Wire::default()
        .bytes(b"file-revision/v2")
        .bytes(ns.as_bytes())
        .bytes(&source)
        .i(parent.unwrap_or(0))
        .bytes(&content)
        .digest()
}
pub(super) fn replay_witnesses(
    db: &Connection,
    seq: Id,
    old: Hash,
    rev: &SourceRevision,
    digest: Hash,
) -> Result<Vec<Id>> {
    let mut st = db.prepare_cached(
        "SELECT w,status,observed_us FROM witness JOIN unit_key USING(u) WHERE s=? ORDER BY w",
    )?;
    let mut ws = st.query([seq])?;
    let mut out = vec![];
    let mut stored_obs = vec![];
    let mut has_erased = false;
    while let Some(row) = ws.next()? {
        has_erased |= row.get::<_, Id>(1)? != 0;
        out.push(row.get(0)?);
        stored_obs.push(row.get::<_, Id>(2)?);
    }
    ensure!(!has_erased, "prior receipt contains erased data");
    ensure!(
        old == digest || request_digest(rev, Some(&stored_obs)) == Some(old),
        "idempotency collision"
    );
    ensure!(!out.is_empty(), "missing receipt");
    Ok(out)
}
pub(super) fn request(r: &SourceRevision) -> Hash {
    request_digest(r, None).expect("request digest without observed vector")
}
pub(super) fn request_digest(r: &SourceRevision, observed: Option<&[Id]>) -> Option<Hash> {
    let mut w = Wire::default();
    let mut obs_index = 0usize;
    w.bytes(r.namespace.as_bytes())
        .bytes(&r.source)
        .bytes(r.version.as_bytes())
        .i(r.parent.unwrap_or(0))
        .i(r.format)
        .bytes(r.access.as_bytes())
        .bytes(&r.raw);
    for u in &r.units {
        w.bytes(&u.logical)
            .bytes(&u.family)
            .i(u.kind)
            .bytes(&u.private)
            .i(u.ranges.len() as i64);
        for x in &u.ranges {
            w.i(x.start as i64).i(x.end as i64);
        }
        w.i(u.witnesses.len() as i64);
        for v in &u.witnesses {
            // observed_us is capture metadata. New batches exclude it from the
            // idempotency digest; pre-1323a77 batches are accepted on replay
            // only when every field plus the stored witness timestamps match.
            w.i(v.kind).i(v.span.start as i64).i(v.span.end as i64);
            if let Some(list) = observed {
                w.i(*list.get(obs_index)?);
                obs_index += 1;
            }
            for o in [v.occurred.0, v.occurred.1, v.legacy] {
                w.i(o.is_some() as i64).i(o.unwrap_or_default());
            }
            w.i(v.bindings.len() as i64);
            for b in &v.bindings {
                w.bytes(&b.subject).i(b.role).i(b.grade);
                for o in [b.span.map(|i| i as i64), b.from, b.to] {
                    w.i(o.is_some() as i64).i(o.unwrap_or_default());
                }
            }
        }
    }
    if observed.is_some_and(|list| obs_index != list.len()) {
        return None;
    }
    Some(w.digest())
}
pub(super) fn receipt(s: Id, root: Hash) -> CommitReceipt {
    CommitReceipt {
        committed_s: s,
        root,
        searchable_s: 0,
    }
}
pub(super) fn next(db: &Connection, t: &str, key: &str) -> Result<Id> {
    Ok(db.query_row(
        &format!("SELECT coalesce(max({key}),0)+1 FROM {t}"),
        [],
        |r| r.get(0),
    )?)
}
// Never infer provenance from a disposable projection or caller-supplied action fields.
