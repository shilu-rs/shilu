//! Only canonical v7 databases are opened. Trust paths must be independent of DB restores.
mod changes;
pub use changes::DocumentReader;
mod erase;
mod export;
pub use export::Export;
mod lineage;
pub mod memo;
mod payload;
pub mod timing;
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
pub const KEY_LOCATION: &str = "same_file";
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
/// The signed head moved before any response bytes were written.
#[derive(Debug)]
pub struct SnapshotMoved;
impl std::fmt::Display for SnapshotMoved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stale response")
    }
}
impl std::error::Error for SnapshotMoved {}

pub struct Store {
    enhanced: bool,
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
    let latest = |sql: &str| db.query_row(sql, [], |r| r.try_into()).optional();
    (h.s, h.root) =
        latest("SELECT s,chain_root FROM batch ORDER BY s DESC LIMIT 1")?.unwrap_or((0, h.root));
    (h.epoch, h.journal) = latest("SELECT v,journal_hash FROM revocation ORDER BY v DESC LIMIT 1")?
        .unwrap_or_default();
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
        self.enhanced = enable;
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
        Self::connected(db, trust, true)
    }
    pub fn open(path: &Path, root: &Path, writer: bool) -> Result<Self> {
        use OpenFlags as F;
        let flags = if writer {
            F::SQLITE_OPEN_READ_WRITE
        } else {
            F::SQLITE_OPEN_READ_ONLY
        };
        let db = Connection::open_with_flags(database_path(path)?, flags)?;
        configure(&db)?;
        let trust = Trust::open(root, writer)?;
        let enhanced = verify::schema(&db)?;
        head(&db, &trust)?;
        Self::connected(db, trust, enhanced)
    }
    fn connected(db: Connection, trust: Trust, enhanced: bool) -> Result<Self> {
        Ok(Self {
            enhanced,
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
        let sql = "SELECT logical_record FROM unit WHERE u=?";
        Ok(self.db.query_row(sql, [u], |r| r.get(0))?)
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
}
mod authority;
mod commit;
use commit::*;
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
        self.insert_revision(rev, None)
    }
    fn insert_revision(
        &mut self,
        rev: &SourceRevision,
        inherited: Option<(Hash, Hash)>,
    ) -> Result<Inserted> {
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
        let source = match inherited {
            Some((source, _)) => source,
            None => self.trust.tag("source", &rev.namespace, &rev.source)?,
        };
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
            let logical = match inherited {
                Some((_, tag)) => tag,
                None => self
                    .trust
                    .tag("logical_record", &rev.namespace, &unit.logical)?,
            };
            if inherited.is_none() && self.head.epoch > 0 {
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
mod delta;
use delta::delta;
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
fn foreign_keys(tx: &Connection) -> Result<()> {
    ensure!(
        !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "foreign key"
    );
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
        foreign_keys(&tx)?;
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
