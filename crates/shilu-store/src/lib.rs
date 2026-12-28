//! Only canonical v7 databases are opened. Trust paths must be independent of DB restores.
mod erase;
pub mod memo;
mod payload;
mod trust;
mod verify;
use anyhow::{Context, Result, anyhow, bail, ensure};
pub use erase::{ErasureSink, Prepared, Stage};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use shilu_core::*;
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use trust::*;
pub use verify::{Verified, rebuild_artifacts};
const SCHEMA: &str = include_str!("schema.sql");
const PERF_INDEXES_V1: &str = "
CREATE INDEX units_r ON unit(r, u);
CREATE INDEX witnesses_r ON witness(r, kind, start_byte, w);
CREATE INDEX destroyed ON unit_key(status, destroyed_s, u) WHERE destroyed_s IS NOT NULL;
CREATE INDEX bindings_span ON binding(span_w);
CREATE INDEX actions_slot ON authority_action(scope, subject, key, s, a);
CREATE INDEX revisions_source_r ON revision(namespace, source, r DESC);
CREATE INDEX deps_src ON dependency(src_id, relation, s);
";
#[test]
fn frozen_schema() {
    assert_eq!(
        hex_hash(hash(SCHEMA)),
        "38d6a2c63f6f68a5303a5628db38e155c00ecd53ccf7ba0843c978e02aac29f2"
    );
}
const RULES: &[u8] = b"shilu-v7/rfc9162/cc20p1305/zstd/resolve-1";
#[derive(Default)]
struct UnitExtents {
    generation: Option<(i64, u64)>,
    by_revision: Vec<(Id, Id)>,
}
pub struct Store {
    db: Connection,
    trust: Trust,
    layout_check: std::cell::RefCell<UnitExtents>,
    decoder: std::cell::RefCell<zstd::bulk::Decompressor<'static>>,
}
#[derive(Debug, Clone)]
pub struct CommitReceipt {
    pub committed_s: Id,
    pub searchable_s: Id,
    pub root: Hash,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthorityExpectation {
    pub head_w: Option<Id>,
    pub sha256: Option<Hash>,
}
#[derive(Debug)]
pub struct Inserted {
    pub revision: Id,
    pub first_unit: Id,
    pub first_witness: Id,
}
pub struct Writer<'a> {
    db: &'a Connection,
    trust: &'a Trust,
    head: Head,
    seq: Id,
    pins: Vec<Hash>,
    next_r: Id,
    next_u: Id,
    next_w: Id,
    next_b: Id,
    compressor: zstd::bulk::Compressor<'static>,
}
fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}
fn genesis(id: Hash, domain: Hash, trust: Hash, origin: Hash) -> Hash {
    Wire::default()
        .bytes(b"genesis/v7")
        .bytes(&id)
        .bytes(&domain)
        .bytes(&hash(SCHEMA))
        .bytes(&hash(RULES))
        .bytes(&trust)
        .bytes(&origin)
        .digest()
}
fn configure(db: &Connection) -> Result<()> {
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-262144; PRAGMA secure_delete=ON; PRAGMA synchronous=FULL;")?;
    db.set_prepared_statement_cache_capacity(64);
    Ok(())
}
fn identity(db: &Connection, trust: &Trust) -> Result<Head> {
    let (id,domain,schema,rules,pub_id,root,origin)=db.query_row("SELECT store_id,domain_id,schema_hash,ruleset_hash,trust_id,genesis,migration_origin FROM store WHERE singleton=1 AND schema_version=7",[],|r|Ok((r.get::<_,Hash>(0)?,r.get::<_,Hash>(1)?,r.get::<_,Hash>(2)?,r.get::<_,Hash>(3)?,r.get::<_,Hash>(4)?,r.get::<_,Hash>(5)?,r.get::<_,Hash>(6)?)))?;
    ensure!(
        schema == hash(SCHEMA)
            && rules == hash(RULES)
            && pub_id == hash(trust.public)
            && root == genesis(id, domain, pub_id, origin),
        "invalid store identity"
    );
    if trust.blind.is_some() {
        ensure!(
            trust.tag("domain", "", &id)? == domain,
            "blind key mismatch"
        )
    }
    Ok(Head {
        id,
        s: 0,
        root,
        epoch: 0,
        journal: [0; 32],
    })
}
fn head(db: &Connection, trust: &Trust) -> Result<Head> {
    let h = stored_head(db, trust)?;
    ensure!(
        !trust.dir.join("append").try_exists()?,
        "unfinished append, run index --recover"
    );
    trust.check_head(&h)?;
    ensure!(
        !trust.dir.join("intent").try_exists()?,
        "unfinished erasure"
    );
    Ok(h)
}
fn stored_head(db: &Connection, trust: &Trust) -> Result<Head> {
    let mut h = identity(db, trust)?;
    if let Some((s, root)) = db
        .query_row(
            "SELECT s,chain_root FROM batch ORDER BY s DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    {
        h.s = s;
        h.root = root
    }
    if let Some((v, j)) = db
        .query_row(
            "SELECT v,journal_hash FROM revocation ORDER BY v DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    {
        h.epoch = v;
        h.journal = j
    }
    Ok(h)
}
#[cfg(windows)]
pub fn windows_file_identity(path: &Path) -> Result<(u32, u64, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = std::fs::File::open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file owns the handle throughout the call and info is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((
        info.dwVolumeSerialNumber,
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        info.nNumberOfLinks,
    ))
}

#[cfg(windows)]
fn single_link(path: &Path) -> Result<bool> {
    Ok(windows_file_identity(path)?.2 == 1)
}

/// Derive every file-backed cache and its lock from this unique store name.
pub fn database_path(path: &Path) -> Result<PathBuf> {
    let real = path.canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            real.metadata()?.nlink() == 1,
            "multiple database hard links"
        );
    }
    #[cfg(windows)]
    ensure!(single_link(&real)?, "multiple database hard links");
    #[cfg(not(any(unix, windows)))]
    bail!("database link count unavailable");
    if path.is_symlink() {
        ensure!(
            !path.with_added_extension("read").try_exists()?,
            "legacy alias projection requires offline reconciliation"
        );
    }
    Ok(real)
}

impl Store {
    pub fn set_performance_indexes(&mut self, enable: bool) -> Result<()> {
        let _guard = self.trust.writer_lock()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        head(&tx, &self.trust)?;
        let enhanced = verify::schema(&tx)?;
        if enable && !enhanced {
            tx.execute_batch(PERF_INDEXES_V1)?;
        }
        if !enable {
            ensure!(enhanced, "expected enhanced schema");
            for sql in PERF_INDEXES_V1.trim().lines() {
                let name = sql
                    .split_whitespace()
                    .nth(2)
                    .context("invalid performance index")?;
                tx.execute(&format!("DROP INDEX {name}"), [])?;
            }
        }
        ensure!(verify::schema(&tx)? == enable);
        tx.commit()?;
        Ok(())
    }
    pub fn init(path: &Path, root: &Path, origin: Hash) -> Result<Self> {
        ensure!(
            !path.exists() && !root.exists(),
            "refusing to replace database or trust root"
        );
        let path = std::path::absolute(path)?;
        let path = path
            .parent()
            .context("database parent")?
            .canonicalize()?
            .join(path.file_name().context("database name")?);
        let trust = Trust::create(root)?;
        put(&path, &[])?;
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&db)?;
        db.execute_batch("PRAGMA page_size=16384; PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE;")?;
        db.execute_batch(SCHEMA)?;
        db.execute_batch(PERF_INDEXES_V1)?;
        let id = random()?;
        let domain = trust.tag("domain", "", &id)?;
        let signer = hash(trust.public);
        let g = genesis(id, domain, signer, origin);
        db.execute(
            "INSERT INTO store VALUES(1,?,?,7,?,?,?,?,?)",
            params![id, domain, hash(SCHEMA), hash(RULES), signer, g, origin],
        )?;
        db.execute_batch("COMMIT")?;
        let h = identity(&db, &trust)?;
        trust.checkpoint(&h, &trust.pre_sign(&h)?, &[])?;
        Ok(Self {
            db,
            trust,
            layout_check: Default::default(),
            decoder: std::cell::RefCell::new(zstd::bulk::Decompressor::new()?),
        })
    }
    pub fn open(path: &Path, root: &Path, writer: bool) -> Result<Self> {
        let db = Connection::open_with_flags(
            database_path(path)?,
            if writer {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY
            },
        )?;
        configure(&db)?;
        let trust = Trust::open(root, writer)?;
        verify::schema(&db)?;
        head(&db, &trust)?;
        Ok(Self {
            db,
            trust,
            layout_check: Default::default(),
            decoder: std::cell::RefCell::new(zstd::bulk::Decompressor::new()?),
        })
    }
    pub fn tag(&self, domain: &str, ns: &str, bytes: &[u8]) -> Result<Hash> {
        if self.trust.blind.is_some() {
            self.trust.tag(domain, ns, bytes)
        } else {
            Trust::open_blind(&self.trust.dir)?.tag(domain, ns, bytes)
        }
    }
    pub fn current(&self) -> Result<(Id, Hash)> {
        let h = head(&self.db, &self.trust)?;
        Ok((h.s, h.root))
    }
    pub fn logical_record(&self, u: Id) -> Result<Hash> {
        head(&self.db, &self.trust)?;
        Ok(self
            .db
            .query_row("SELECT logical_record FROM unit WHERE u=?", [u], |row| {
                row.get(0)
            })?)
    }
    pub fn public(&self) -> Hash {
        self.trust.public
    }
    pub fn attest(&self, proof: &[u8]) -> Result<Vec<u8>> {
        let (_, root) = self.current()?;
        let msg = [b"proof/v7".as_slice(), &root, &hash(proof)].concat();
        let signed = self.trust.sign(&msg)?;
        self.trust.check(&signed)?;
        Ok(signed)
    }
    pub fn check_proof(&self, proof: &[u8], signed: &[u8]) -> Result<()> {
        let (_, root) = self.current()?;
        ensure!(
            self.trust.check(signed)? == [b"proof/v7".as_slice(), &root, &hash(proof)].concat()
        );
        Ok(())
    }
    pub fn commit_revision(&mut self, rev: &SourceRevision, idem: Hash) -> Result<CommitReceipt> {
        let _guard = self.trust.writer_lock()?;
        let idem = self.revision_key(rev, idem)?;
        self.write_stream(idem, request(rev), |w| {
            w.commit_revision(rev)?;
            Ok(())
        })
    }
    // Older file and JSONL adapters used distinct keys. Reuse the original
    // batch key only when the incoming key is unused. The caller still checks
    // the full canonical request digest and erasure status before replay.
    fn revision_key(&self, rev: &SourceRevision, key: Hash) -> Result<Hash> {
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
        self.commit_snapshots(files, None)
    }
    /// Obsidian frontmatter is part of the content identity, but not quoted evidence.
    pub fn commit_vault_note(&mut self, note: &SourceRevision) -> Result<(Id, usize)> {
        ensure!(note.namespace == "obsidian");
        self.commit_snapshots(std::slice::from_ref(note), Some(parse_hash(&note.version)?))
    }
    fn commit_snapshots(
        &mut self,
        files: &[SourceRevision],
        fingerprint: Option<Hash>,
    ) -> Result<(Id, usize)> {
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
        let (seq, n, _) = self.commit_locked(&rows)?;
        Ok((seq, n))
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
                ensure!(old == digest, "idempotency collision");
                let mut st = self.db.prepare_cached(
                    "SELECT w,status FROM witness JOIN unit_key USING(u) WHERE s=? ORDER BY w",
                )?;
                let mut ws = st.query([seq])?;
                while let Some(row) = ws.next()? {
                    ensure!(
                        row.get::<_, Id>(1)? == 0,
                        "prior receipt contains erased data"
                    );
                    ids[i].push(row.get(0)?);
                }
                ensure!(!ids[i].is_empty(), "missing receipt");
                committed = committed.max(seq);
            } else {
                fresh.push((i, *key, digest));
            }
        }
        if let Some(&(last, key, digest)) = fresh.last() {
            let c = self.write_stream(key, digest, |w| {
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
        let result = self.write_stream(idem, request, write);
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
        let result = self.write_stream(idem, request, write);
        self.db.execute_batch("PRAGMA foreign_keys=ON")?;
        result
    }
    fn write_stream(
        &mut self,
        idem: Hash,
        request: Hash,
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
            ensure!(old == request, "idempotency collision");
            if h.epoch > 0 {
                ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM unit JOIN unit_key USING(u) WHERE s=? AND status=1)",[s],|row|row.get::<_,bool>(0))?,"prior receipt contains erased data");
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
    pub fn append_text_authority(
        &mut self,
        rev: &SourceRevision,
        idem: Hash,
        expected: Hash,
        build: impl FnOnce(Id, Id) -> AuthorityAction,
    ) -> Result<(CommitReceipt, Id)> {
        let _guard = self.trust.writer_lock()?;
        let idem = self.revision_key(rev, idem)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let mut h = head(&tx, &self.trust)?;
        ensure!(expected == h.root, "stale authority head");
        let digest = request(rev);
        let prior = tx
            .query_row(
                "SELECT s,request_hash FROM batch WHERE idem=? AND op=1",
                [idem],
                |r| Ok((r.get::<_, Id>(0)?, r.get::<_, Hash>(1)?)),
            )
            .optional()?;
        let mut pins = vec![];
        let witness = if let Some((seq, old)) = prior {
            ensure!(old == digest, "idempotency collision");
            tx.query_row(
                "SELECT w FROM witness WHERE s=? ORDER BY w LIMIT 1",
                [seq],
                |r| r.get(0),
            )?
        } else {
            let mut writer = Writer::new(&tx, &self.trust, h)?;
            let w = writer.commit_revision(rev)?.first_witness;
            h = writer.head;
            seal_batch(&tx, &mut h, 1, idem, digest)?;
            pins.push(hash(h.encode()));
            w
        };
        let action = build(witness, h.s + 1);
        insert_action(&tx, h.s + 1, &action)?;
        let digest = delta(&tx, h.s + 1)?.root();
        seal_batch(&tx, &mut h, 2, digest, digest)?;
        Ok((checkpoint(tx, &self.trust, h, 2, &pins)?, witness))
    }
    pub fn append_authority(
        &mut self,
        a: &AuthorityAction,
        expected: Hash,
    ) -> Result<CommitReceipt> {
        self.append_authority_batch(
            std::slice::from_ref(a),
            expected,
            AuthorityExpectation::default(),
        )
    }
    pub fn append_authority_batch(
        &mut self,
        actions: &[AuthorityAction],
        expected: Hash,
        expectation: AuthorityExpectation,
    ) -> Result<CommitReceipt> {
        self.append_authority_batch_at(actions, expected, expectation, None)
    }
    pub fn append_authority_batch_at(
        &mut self,
        actions: &[AuthorityAction],
        expected: Hash,
        expectation: AuthorityExpectation,
        valid_at: Option<Id>,
    ) -> Result<CommitReceipt> {
        let _guard = self.trust.writer_lock()?;
        ensure!(!actions.is_empty(), "empty authority batch");
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let h = head(&tx, &self.trust)?;
        ensure!(
            expected == h.root && actions.iter().all(|a| a.known == h.s + 1),
            "stale authority head"
        );
        ensure!(
            actions.iter().all(|a| a.scope == actions[0].scope
                && a.subject == actions[0].subject
                && a.key == actions[0].key),
            "mixed authority keys"
        );
        check_authority_expectation(
            &tx,
            &actions[0].scope,
            actions[0].subject,
            &actions[0].key,
            valid_at,
            expectation,
        )?;
        let mut actions = actions.to_vec();
        if actions.len() == 2
            && actions[0].op == Op::Retire
            && actions[0].target.is_none()
            && actions[1].op == Op::Assert
        {
            let target = active_action(
                &tx,
                &actions[0].scope,
                actions[0].subject,
                &actions[0].key,
                valid_at,
                actions[1].from,
            )?
            .context("optimistic_conflict: missing supersede target")?;
            actions[0].target = Some(target);
        } else if actions.len() == 2
            && actions[0].op == Op::Retire
            && actions[1].op == Op::Assert
            && (expectation.head_w.is_some() || expectation.sha256.is_some())
        {
            let current = active_action(
                &tx,
                &actions[0].scope,
                actions[0].subject,
                &actions[0].key,
                valid_at,
                actions[1].from,
            )?;
            ensure!(
                current == actions[0].target,
                "optimistic_conflict: supersede target is not active"
            );
        }
        for action in &actions {
            insert_action(&tx, h.s + 1, action)?;
        }
        let digest = delta(&tx, h.s + 1)?.root();
        finish(tx, &self.trust, h, 2, digest, digest)
    }
}

fn authority_actions(
    db: &Connection,
    scope: &str,
    subject: Hash,
    key: &str,
) -> Result<(Vec<AuthorityAction>, std::collections::BTreeSet<Id>)> {
    let mut denied = std::collections::BTreeSet::new();
    let mut st = db.prepare(
        "SELECT * FROM authority_action WHERE scope=? AND subject=? AND key=? ORDER BY s,a",
    )?;
    let mut rows = st.query(params![scope, subject, key])?;
    let mut actions = vec![];
    while let Some(r) = rows.next()? {
        let op = match r.get::<_, Id>(5)? {
            1 => Op::Assert,
            2 => Op::Retire,
            3 => Op::Challenge,
            4 => Op::Reinstate,
            _ => bail!("invalid authority action"),
        };
        let action = AuthorityAction {
            id: r.get(0)?,
            known: r.get(1)?,
            scope: r.get(2)?,
            subject: r.get(3)?,
            key: r.get(4)?,
            op,
            actor: r.get(6)?,
            authority: r.get(7)?,
            policy: r.get(8)?,
            basis: r.get(9)?,
            value: r.get(10)?,
            target: r.get(11)?,
            from: r.get(12)?,
            to: r.get(13)?,
        };
        for w in [Some(action.policy), Some(action.basis), action.value]
            .into_iter()
            .flatten()
        {
            if !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM witness JOIN unit_key USING(u) WHERE w=? AND status=0)",
                [w], |r| r.get::<_, bool>(0),
            )? {
                denied.insert(w);
            }
        }
        actions.push(action);
    }
    Ok((actions, denied))
}

fn active_action(
    db: &Connection,
    scope: &str,
    subject: Hash,
    key: &str,
    valid_at: Option<Id>,
    fallback: Id,
) -> Result<Option<Id>> {
    let (actions, denied) = authority_actions(db, scope, subject, key)?;
    let valid_at =
        valid_at.unwrap_or_else(|| actions.iter().map(|a| a.from).max().unwrap_or(fallback));
    let state = resolve_state(
        &actions,
        &StateQuery {
            scope,
            subject,
            key,
            valid_at,
            known_at: Id::MAX,
            min_authority: 1,
            denied_witnesses: &denied,
        },
    );
    ensure!(
        state.active.len() <= 1,
        "optimistic_conflict: multiple active assertions"
    );
    Ok(state.active.first().copied())
}

fn check_authority_expectation(
    db: &Connection,
    scope: &str,
    subject: Hash,
    key: &str,
    valid_at: Option<Id>,
    expectation: AuthorityExpectation,
) -> Result<()> {
    if expectation.head_w.is_none() && expectation.sha256.is_none() {
        return Ok(());
    }
    let (actions, denied) = authority_actions(db, scope, subject, key)?;
    let valid_at = valid_at.unwrap_or_else(|| actions.iter().map(|a| a.from).max().unwrap_or(0));
    let state = resolve_state(
        &actions,
        &StateQuery {
            scope,
            subject,
            key,
            valid_at,
            known_at: Id::MAX,
            min_authority: 1,
            denied_witnesses: &denied,
        },
    );
    ensure!(
        state.active.len() <= 1,
        "optimistic_conflict: multiple active assertions"
    );
    let active = state
        .active
        .first()
        .and_then(|id| actions.iter().find(|a| a.id == *id));
    if let Some(expected) = expectation.head_w {
        let actual = active.and_then(|a| a.value).unwrap_or(0);
        ensure!(
            actual == expected,
            "optimistic_conflict: expected_head_w={expected}, actual={actual}"
        );
    }
    if let Some(expected) = expectation.sha256 {
        let witness = active
            .and_then(|a| a.value)
            .context("optimistic_conflict: no active assertion")?;
        let actual = payload::quote(
            db,
            db.query_row("SELECT store_id FROM store WHERE singleton=1", [], |r| {
                r.get(0)
            })?,
            witness,
        )?;
        ensure!(
            actual == expected,
            "optimistic_conflict: expected_sha256 mismatch"
        );
    }
    Ok(())
}
fn hex_hash(h: Hash) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in h {
        write!(out, "{b:02x}").unwrap();
    }
    out
}
fn parse_hash(s: &str) -> Result<Hash> {
    let mut out = [0; 32];
    ensure!(s.len() == 64 && s.is_ascii());
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}
fn file_version(ns: &str, source: Hash, parent: Option<Id>, content: Hash) -> Hash {
    Wire::default()
        .bytes(b"file-revision/v2")
        .bytes(ns.as_bytes())
        .bytes(&source)
        .i(parent.unwrap_or(0))
        .bytes(&content)
        .digest()
}
fn request(r: &SourceRevision) -> Hash {
    let mut w = Wire::default();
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
            // observed_us is capture metadata. It is intentionally excluded
            // from the idempotency digest so replaying a source does not
            // collide solely because the replay happened later.
            w.i(v.kind).i(v.span.start as i64).i(v.span.end as i64);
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
    w.digest()
}
fn receipt(s: Id, root: Hash) -> CommitReceipt {
    CommitReceipt {
        committed_s: s,
        root,
        searchable_s: 0,
    }
}
fn next(db: &Connection, t: &str, key: &str) -> Result<Id> {
    Ok(db.query_row(
        &format!("SELECT coalesce(max({key}),0)+1 FROM {t}"),
        [],
        |r| r.get(0),
    )?)
}
// Never infer provenance from a disposable projection or caller-supplied action fields.
fn eligible(db: &Connection, w: Id) -> Result<bool> {
    let (u,id,packed)=db.query_row("SELECT u,store_id,namespace='legacy.owner_slots' AND legacy_known_s IS NOT NULL FROM witness JOIN unit_key USING(u) JOIN revision USING(r) CROSS JOIN store WHERE w=? AND status=0",[w],|row|Ok((row.get(0)?,row.get(1)?,row.get::<_,bool>(2)?))).context("erased basis")?;
    let opened = payload::decrypt(db, &id, u, &mut zstd::bulk::Decompressor::new()?)?;
    let meta: serde_json::Value = if opened.private.is_empty() {
        serde_json::Value::Null
    } else {
        match serde_json::from_slice(&opened.private) {
            Ok(v) => v,
            // Packed v6 slots carry the original JSON in the authenticated body.
            Err(_) if packed => serde_json::from_slice(&opened.bytes)?,
            Err(e) => return Err(e.into()),
        }
    };
    let field = |name: &str| {
        meta[name]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    for name in ["actor", "speaker"] {
        ensure!(
            !matches!(field(name).as_str(), "assistant" | "tool"),
            "ineligible speaker"
        );
    }
    ensure!(
        !matches!(
            field("origin_channel").as_str(),
            "external_memory" | "unknown"
        ),
        "ineligible origin"
    );
    Ok(field("basis") != "agent_asserted" && field("actor") != "agent" && meta["authority"] != 0)
}
impl Store {
    pub fn owner_eligible(&self, w: Id) -> Result<bool> {
        eligible(&self.db, w)
    }
}
fn insert_action(db: &Connection, s: Id, a: &AuthorityAction) -> Result<()> {
    ensure!(
        a.op != Op::Retire || a.to.is_none(),
        "bounded retire is forbidden"
    );
    ensure!(a.id == next(db, "authority_action", "a")? && a.known == s && a.authority >= 0);
    for w in [Some(a.policy), Some(a.basis), a.value]
        .into_iter()
        .flatten()
        .collect::<std::collections::BTreeSet<_>>()
    {
        ensure!(
            eligible(db, w)? == (a.authority > 0),
            "ineligible authority witness"
        );
    }
    if let Some(t) = a.target {
        ensure!(db.query_row("SELECT EXISTS(SELECT 1 FROM authority_action WHERE a=? AND scope=? AND subject=? AND key=? AND authority<=? AND op=1)",params![t,a.scope,a.subject,a.key,a.authority],|r|r.get::<_,bool>(0))?,"invalid authority target")
    }
    db.execute(
        "INSERT INTO authority_action VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            a.id,
            s,
            a.scope,
            a.subject,
            a.key,
            a.op as i64,
            a.actor,
            a.authority,
            a.policy,
            a.basis,
            a.value,
            a.target,
            a.from,
            a.to
        ],
    )?;
    Ok(())
}
impl<'a> Writer<'a> {
    fn new(db: &'a Connection, trust: &'a Trust, head: Head) -> Result<Self> {
        Ok(Self {
            db,
            trust,
            seq: head.s + 1,
            head,
            pins: vec![],
            next_r: next(db, "revision", "r")?,
            next_u: next(db, "unit", "u")?,
            next_w: next(db, "witness", "w")?,
            next_b: next(db, "binding", "b")?,
            compressor: zstd::bulk::Compressor::new(4)?,
        })
    }
    pub fn commit_revision(&mut self, rev: &SourceRevision) -> Result<Inserted> {
        ensure!(
            !rev.units.is_empty()
                && !rev.raw.is_empty()
                && !rev.namespace.is_empty()
                && !rev.source.is_empty()
                && !rev.version.is_empty(),
            "empty revision"
        );
        let mut spans: Vec<_> = rev.units.iter().flat_map(|x| x.ranges.iter()).collect();
        spans.sort_by_key(|x| x.start);
        let mut pos = 0;
        for x in spans {
            ensure!(pos == x.start && x.end > x.start, "overlap or gap");
            pos = x.end
        }
        ensure!(pos == rev.raw.len(), "unowned bytes");
        let r = self.next_r;
        let first = self.next_u;
        let first_w = self.next_w;
        let mut layout = Merkle::default();
        let source = self.trust.tag("source", &rev.namespace, &rev.source)?;
        if let Some(p) = rev.parent {
            ensure!(
                self.db
                    .prepare_cached("SELECT source FROM revision WHERE r=? AND namespace=?")?
                    .query_row(params![p, rev.namespace], |x| x.get::<_, Hash>(0))?
                    == source,
                "wrong parent"
            )
        }
        for unit in &rev.units {
            ensure!(
                !unit.logical.is_empty()
                    && !unit.witnesses.is_empty()
                    && !unit.ranges.is_empty()
                    && unit.ranges.windows(2).all(|x| x[0].end < x[1].start),
                "invalid unit"
            );
            let logical = self
                .trust
                .tag("logical_record", &rev.namespace, &unit.logical)?;
            if self.head.epoch > 0 {
                ensure!(!self.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM revocation WHERE selector=?) OR EXISTS(SELECT 1 FROM unit JOIN unit_key USING(u) WHERE logical_record=? AND status=1)")?.query_row(params![logical,logical],|x|x.get::<_,bool>(0))?,"revoked record")
            }
            payload::layout(&mut layout, self.next_u, &unit.ranges);
            self.seal(r, rev, unit, logical)?;
            let start = self.next_w;
            for v in &unit.witnesses {
                self.db
                    .prepare_cached("INSERT INTO witness VALUES(?,?,?,?,?,?,?,-1,?,?,?,?)")?
                    .execute(params![
                        self.next_w,
                        self.seq,
                        r,
                        self.next_u,
                        v.kind,
                        v.span.start,
                        v.span.end,
                        v.observed,
                        v.occurred.0,
                        v.occurred.1,
                        v.legacy
                    ])?;
                for b in &v.bindings {
                    ensure!(b.span.is_none_or(|i| i < unit.witnesses.len()));
                    let subject = self.trust.tag("subject", "", &b.subject)?;
                    self.db
                        .prepare_cached("INSERT INTO binding VALUES(?,?,?,?,?,?,?,?,?)")?
                        .execute(params![
                            self.next_b,
                            self.seq,
                            self.next_w,
                            subject,
                            b.role,
                            b.grade,
                            b.span.map(|i| start + i as i64),
                            b.from,
                            b.to
                        ])?;
                    self.next_b += 1;
                }
                self.next_w += 1;
            }
            self.next_u += 1;
        }
        self.db
            .prepare_cached("INSERT INTO revision VALUES(?,?,?,?,?,?,?,?,?,?,?)")?
            .execute(params![
                r,
                self.seq,
                rev.namespace,
                source,
                rev.version,
                rev.parent,
                rev.format,
                rev.access,
                rev.raw.len(),
                layout.root(),
                first
            ])?;
        self.next_r += 1;
        Ok(Inserted {
            revision: r,
            first_unit: first,
            first_witness: first_w,
        })
    }
    pub fn dependency(&self, d: &Dependency) -> Result<()> {
        ensure!(d.src != d.dst);
        if self.head.epoch > 0 {
            ensure!(
                self.db.query_row(
                    "SELECT count(*) FROM unit_key WHERE u IN (?,?) AND status=0",
                    [d.src, d.dst],
                    |r| r.get::<_, i64>(0)
                )? == 2
            )
        }
        self.db
            .prepare_cached("INSERT OR IGNORE INTO dependency VALUES(1,?,1,?,?,?)")?
            .execute(params![d.src, d.dst, d.relation as i64, self.seq])?;
        Ok(())
    }
}
fn delta(db: &Connection, s: Id) -> Result<Merkle> {
    use rusqlite::types::ValueRef;
    let mut t = Merkle::default();
    for (tag, (table, pk)) in [
        ("revision", "r"),
        ("unit", "u"),
        ("witness", "w"),
        ("binding", "b"),
        ("authority_action", "a"),
        ("dependency", "src_kind,src_id,dst_kind,dst_id,relation"),
        ("revocation", "v"),
        ("erasure_effect", "v,ordinal,stage"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut st =
            db.prepare_cached(&format!("SELECT * FROM {table} WHERE s=? ORDER BY {pk}"))?;
        let n = st.column_count();
        let mut rows = st.query([s])?;
        let mut w = Wire::default();
        while let Some(row) = rows.next()? {
            w.0.clear();
            w.i(tag as i64);
            for i in 0..n {
                match row.get_ref(i)? {
                    ValueRef::Null => w.0.push(0),
                    ValueRef::Integer(v) => {
                        w.0.push(1);
                        w.i(v);
                    }
                    ValueRef::Text(v) => {
                        w.0.push(2);
                        w.bytes(v);
                    }
                    ValueRef::Blob(v) => {
                        w.0.push(3);
                        w.bytes(v);
                    }
                    _ => bail!("invalid type"),
                }
            }
            t.push(&w.0);
        }
    }
    Ok(t)
}
fn finish(
    tx: rusqlite::Transaction<'_>,
    trust: &Trust,
    mut h: Head,
    op: i64,
    idem: Hash,
    request: Hash,
) -> Result<CommitReceipt> {
    seal_batch(&tx, &mut h, op, idem, request)?;
    checkpoint(tx, trust, h, op, &[])
}
fn seal_batch(tx: &Connection, h: &mut Head, op: Id, idem: Hash, request: Hash) -> Result<()> {
    let s = h.s + 1;
    let ts = now()?;
    let t = delta(tx, s)?;
    ensure!(t.count > 0);
    h.root = chain(h.root, s, ts, op, idem, request, &t);
    h.s = s;
    tx.execute(
        "INSERT INTO batch VALUES(?,?,?,?,?,?,?,?)",
        params![s, ts, op, idem, request, t.count, t.root(), h.root],
    )?;
    Ok(())
}
fn checkpoint(
    tx: rusqlite::Transaction<'_>,
    trust: &Trust,
    h: Head,
    op: Id,
    pins: &[Hash],
) -> Result<CommitReceipt> {
    if !tx.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, bool>(0))? {
        ensure!(
            tx.prepare("PRAGMA foreign_key_check")?
                .query([])?
                .next()?
                .is_none(),
            "import foreign key violation"
        );
    }
    let signed = trust.pre_sign(&h)?;
    if op == 3 {
        trust.durable("pending-head", &signed)?;
    } else {
        trust.stage_append(&h, &signed, pins)?;
    }
    tx.commit()?;
    trust.checkpoint(&h, &signed, pins)?;
    if op != 3 {
        trust.finish_append()?;
    }
    Ok(receipt(h.s, h.root))
}
mod read;
pub use read::{Bound, Document, EvidenceCoordinates, Info, Part, RevisionInfo, Waterline};
