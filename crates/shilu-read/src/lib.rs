//! Disposable indexes. The canonical store supplies typed deltas only.
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
pub use shilu_core::*;
pub use shilu_store::CommitReceipt;
use shilu_store::Store;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    fs::OpenOptions,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
mod lexical;
pub mod media;
mod scan;
mod state;

pub const VECTOR_VERSION: u32 = 4;
pub const MEDIA_VERSION: u32 = 4;
pub const LEXICAL_VERSION: u32 = 5;
fn directory(p: &Path) -> Result<()> {
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    dir.mode(0o700);
    dir.recursive(true).create(p)?;
    Ok(())
}
// All projection writers must coordinate on the same filesystem object.
// Windows cannot lock a directory handle with File::lock.
fn lock_projections(dir: &Path) -> Result<fs::File> {
    #[cfg(unix)]
    let file = fs::File::open(dir)?;
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("projection.lock"))?;
    file.lock()?;
    Ok(file)
}
pub fn location(db: &Path) -> PathBuf {
    db.canonicalize()
        .as_deref()
        .unwrap_or(db)
        .with_added_extension("read")
}
// One bounded block per access path. Keys contain only digests and a stamp.
// Rehydrate metadata, text, dependencies and the frame on every call.
#[derive(PartialEq, Eq, Copy, Clone)]
struct PageKey(ProjectionManifest, Hash);
impl PageKey {
    fn new(stamp: ProjectionManifest, r: &Request, p: &ReadPlan) -> Result<Self> {
        let mut filters = r.clone();
        filters.start = 0;
        filters.cursor = None;
        Ok(Self(
            stamp,
            hash(serde_json::to_vec(&(
                filters,
                p.physical_domain,
                &p.allowed_ownership_set,
                &p.namespaces,
                &p.capability,
                p.known_at,
                p.valid_at,
                p.byte_budget,
                &p.external_coverage,
            ))?),
        ))
    }
}
type Slot<T> = std::cell::RefCell<Option<(PageKey, T)>>;
#[derive(Default)]
struct Candidates {
    ranked: Slot<query::Matches>,
    scan: Slot<scan::Block<Id>>,
    outline: Slot<scan::Block<scan::OutlineEntry>>,
}
pub struct Index {
    candidates: Candidates,
    db: Connection,
    stamp: ProjectionManifest,
    dir: PathBuf,
    needs_rebuild: bool,
    schema_current: bool,
}
fn configure(db: &Connection) -> Result<()> {
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.set_prepared_statement_cache_capacity(64);
    db.execute_batch(
        "PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-196608; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;",
    )?;
    Ok(())
}
fn schema_is_current(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT count(*)=11 FROM pragma_table_info('doc') WHERE name IN
        ('source','family_hi','family_kind','len','speaker','origin_channel','injected_only',
        'echo_of_injection','prev_user_w','spans','tz_offset_min')",
        [],
        |r| r.get(0),
    )?)
}
// A fresh reader must never observe a partial set of tables. Coalesce the
// schema writes into one durable commit before the first stdio handshake.
fn initialize(db: &mut Connection) -> Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS manifest(id BLOB,s INTEGER,root BLOB,epoch INTEGER,version INTEGER);",
    )?;
    tx.execute_batch(lexical::TABLES)?;
    tx.execute_batch(lexical::INDEXES)?;
    tx.execute_batch(state::SCHEMA)?;
    tx.commit()?;
    Ok(())
}
fn open_projection(path: &Path) -> Result<Connection> {
    let mut db = Connection::open(path)?;
    configure(&db)?;
    initialize(&mut db)?;
    Ok(db)
}
impl Index {
    pub fn open(dir: &Path) -> Result<Self> {
        directory(dir)?;
        let path = dir.join("read.db");
        let mut db = Connection::open(&path)?;
        configure(&db)?;
        let empty = db.query_row(
            "SELECT count(*)=0 FROM sqlite_master WHERE type IN ('table','index','view','trigger')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        if empty {
            initialize(&mut db)?;
            return Ok(Self {
                candidates: Default::default(),
                db,
                stamp: ProjectionManifest::default(),
                dir: dir.into(),
                needs_rebuild: false,
                schema_current: true,
            });
        }
        let stamp = manifest(&db).unwrap_or_default();
        let schema_current = schema_is_current(&db)?;
        let needs_rebuild = stamp.builder_version != LEXICAL_VERSION || !schema_current;
        Ok(Self {
            candidates: Default::default(),
            db,
            stamp,
            dir: dir.into(),
            needs_rebuild,
            schema_current,
        })
    }
    pub fn open_reader(dir: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(
            dir.join("read.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        configure(&db)?;
        let stamp = manifest(&db)?;
        let schema_current = schema_is_current(&db)?;
        Ok(Self {
            db,
            stamp,
            dir: dir.into(),
            schema_current,
            needs_rebuild: !schema_current || stamp.builder_version != LEXICAL_VERSION,
            candidates: Default::default(),
        })
    }
    pub fn current_reader(&self, s: &Store) -> Result<bool> {
        Ok(!self.needs_rebuild
            && self.stamp == manifest(&self.db)?
            && self.stamp == s.manifest(LEXICAL_VERSION)?)
    }
    /// Check a current read index against the verified store. A disposable,
    /// obsolete or lagging index must still allow verify before a rebuild.
    /// This checks FTS row coverage, not every inverted posting.
    pub fn verify_coverage(&self, store: &Store, verified: &shilu_store::Verified) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        if self.needs_rebuild || !self.current_reader(store)? {
            return Ok(());
        }
        ensure!(
            verified.root == self.stamp.input_root,
            "head moved during verification"
        );
        let mut docs = tx.prepare(&format!(
            "SELECT d.w,d.u,d.r,d.kind,d.ns,d.source,d.family_kind,d.quote,d.label,
                    (1 {} ),d.s FROM doc d LEFT JOIN chain_head ch
                    ON ch.ns=d.ns AND ch.source=d.source ORDER BY d.w",
            scan::VISIBLE
        ))?;
        let mut terms = tx.prepare("SELECT rowid FROM terms ORDER BY rowid")?;
        let mut surface = tx.prepare("SELECT rowid FROM surface ORDER BY rowid")?;
        let mut ascii = surface.query([])?;
        let mut rows = docs.query([])?;
        let mut ids = terms.query([])?;
        store.documents(0, verified.seq, |d| {
            let row = rows.next()?.context("missing indexed witness")?;
            ensure!(
                row.get::<_, Id>(0)? == d.w
                    && row.get::<_, Id>(10)? == d.seq
                    && row.get::<_, Id>(1)? == d.u
                    && row.get::<_, Id>(2)? == d.r
                    && row.get::<_, Id>(3)? == d.kind
                    && row.get_ref(4)?.as_str()? == d.ns
                    && row.get::<_, Hash>(7)? == hash(d.bytes)
                    && row.get_ref(8)?.as_str()? == d.access,
                "stale indexed witness"
            );
            if d.kind != 3 {
                if lexical::has_surface(&text::tokenize(&lexical::searchable(&d))) {
                    ensure!(
                        ascii.next()?.context("missing surface")?.get::<_, Id>(0)? == d.w,
                        "stale surface"
                    );
                }
                ensure!(
                    row.get::<_, Hash>(5)? == d.source
                        && row.get::<_, Id>(6)? == lexical::family_kind_tag(&d.family_kind)
                        && (d.family_kind != "append_container" || row.get::<_, bool>(9)?)
                        && ids.next()?.context("missing terms")?.get::<_, Id>(0)? == d.w,
                    "unsearchable witness"
                );
            }
            Ok(())
        })?;
        ensure!(
            rows.next()?.is_none()
                && ids.next()?.is_none()
                && ascii.next()?.is_none()
                && self.current_reader(store)?,
            "stale projection"
        );
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
    pub fn projection_lock(&self) -> Result<fs::File> {
        lock_projections(&self.dir)
    }
    pub fn check_visible_counts(&self, store: &Store, p: &ReadPlan) -> Result<()> {
        let mut stmt = self.db.prepare(
            "SELECT count(*),count(DISTINCT u) FROM doc WHERE ns=? AND label=? AND s<=?",
        )?;
        for ns in &p.namespaces {
            let counts: (Id, Id) = stmt.query_row(params![ns, p.capability, p.known_at], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            ensure!(
                counts == store.visible_counts(p, ns)?,
                "projection coverage"
            );
        }
        Ok(())
    }
    pub fn counts(&self) -> Result<[usize; 4]> {
        Ok(self.db.query_row("SELECT (SELECT count(*) FROM doc WHERE kind<>3),(SELECT count(*) FROM terms),(SELECT count(*) FROM subject_witness),(SELECT count(*) FROM state_slice)",[],|r|Ok([r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?]))?)
    }
    fn build(&mut self, source: &Store) -> Result<()> {
        let _guard = self.projection_lock()?;
        let top = source.manifest(LEXICAL_VERSION)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prior = manifest(&tx)?;
        ensure!(
            prior == ProjectionManifest::default() || prior.builder_version == LEXICAL_VERSION,
            "projection schema version"
        );
        source.check_prefix(&prior, &top)?;
        if prior != top {
            let mut dirty = BTreeSet::new();
            for plan in source.erasures(prior.input_seq, top.input_seq)? {
                dirty.extend(purge_sql(&tx, &plan)?);
            }
            let dirty = lexical::build(&tx, source, prior.input_seq, top.input_seq, &dirty)?;
            state::build(&tx, source, prior.input_seq, top.input_seq)?;
            lexical::refresh_chains(&tx, source, prior.input_seq, &dirty)?;
            ensure!(
                source.manifest(LEXICAL_VERSION)? == top,
                "head moved during build"
            );
            write_manifest(&tx, top)?;
            tx.commit()?;
        }
        self.stamp = top;
        Ok(())
    }
}
impl Index {
    // Hold the projection writer lock for the entire staging lifetime. Neither
    // a second builder nor erasure may mistake an active shadow for a crash.
    fn clean_shadows(&self) -> Result<()> {
        let files = shilu_store::rebuild_artifacts(&self.dir)?;
        if !files.is_empty() {
            for path in files {
                fs::remove_file(&path)
                    .with_context(|| format!("remove read rebuild artifact {}", path.display()))?;
            }
            #[cfg(unix)]
            fs::File::open(&self.dir)?.sync_all()?;
        }
        Ok(())
    }

    pub fn rebuild_shadow(
        &mut self,
        source: &Store,
        before_swap: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.candidates = Default::default();
        let _guard = self.projection_lock()?;
        self.clean_shadows()?;
        let top = source.manifest(LEXICAL_VERSION)?;
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let staging = self
            .dir
            .join(format!(".read.db.rebuild-{}-{suffix}", std::process::id()));
        fs::File::create_new(&staging)?;
        let result = (|| -> Result<()> {
            let mut db = Connection::open(&staging)?;
            db.set_prepared_statement_cache_capacity(64);
            db.execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=OFF; PRAGMA secure_delete=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-196608; PRAGMA trusted_schema=OFF;",
            )?;
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS manifest(id BLOB,s INTEGER,root BLOB,epoch INTEGER,version INTEGER);",
            )?;
            db.execute_batch(lexical::TABLES)?;
            db.execute_batch(state::SCHEMA)?;
            let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(lexical::RESET)?;
            tx.execute_batch(state::RESET)?;
            source.check_prefix(&ProjectionManifest::default(), &top)?;
            let dirty = lexical::build(&tx, source, 0, top.input_seq, &BTreeSet::new())?;
            state::build(&tx, source, 0, top.input_seq)?;
            tx.execute_batch(lexical::INDEXES)?;
            lexical::refresh_chains(&tx, source, 0, &dirty)?;
            ensure!(
                source.manifest(LEXICAL_VERSION)? == top,
                "head moved during rebuild"
            );
            write_manifest(&tx, top)?;
            tx.commit()?;
            db.execute_batch(
                "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;",
            )?;
            ensure!(
                db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
                "read projection integrity"
            );
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&staging)?
                .sync_all()?;
            #[cfg(unix)]
            fs::File::open(&self.dir)?.sync_all()?;
            drop(db);
            before_swap()?;
            ensure!(
                source.manifest(LEXICAL_VERSION)? == top,
                "head moved before publication"
            );
            let old = std::mem::replace(&mut self.db, Connection::open_in_memory()?);
            drop(old);
            let target = self.dir.join("read.db");
            #[cfg(not(windows))]
            fs::rename(&staging, &target)?;
            #[cfg(windows)]
            match fs::rename(&staging, &target) {
                Ok(()) => {}
                Err(err)
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32)) =>
                {
                    rebuild_in_place(&target, source, top)?;
                }
                Err(err) => return Err(err.into()),
            }
            #[cfg(unix)]
            fs::File::open(&self.dir)?.sync_all()?;
            self.db = open_projection(&target)?;
            self.stamp = manifest(&self.db)?;
            self.needs_rebuild = false;
            self.schema_current = true;
            ensure!(self.stamp == top, "replacement projection stamp");
            Ok(())
        })();
        self.clean_shadows()?;
        result
    }
}
#[cfg(windows)]
fn rebuild_in_place(target: &Path, source: &Store, top: ProjectionManifest) -> Result<()> {
    let mut db = Connection::open(target)?;
    configure(&db)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if schema_is_current(&tx)? {
        tx.execute_batch(lexical::RESET)?;
        tx.execute_batch(state::RESET)?;
    } else {
        tx.execute_batch(
            "DROP TABLE IF EXISTS doc_audience; DROP TABLE IF EXISTS chain_head; DROP TABLE IF EXISTS doc; DROP TABLE IF EXISTS terms; DROP TABLE IF EXISTS surface; DROP TABLE IF EXISTS subject_witness; DROP TABLE IF EXISTS alias_lookup; DROP TABLE IF EXISTS actions; DROP TABLE IF EXISTS state_slice; DROP TABLE IF EXISTS state_member; DROP TABLE IF EXISTS manifest; CREATE TABLE manifest(id BLOB,s INTEGER,root BLOB,epoch INTEGER,version INTEGER);",
        )?;
        tx.execute_batch(lexical::TABLES)?;
        tx.execute_batch(lexical::INDEXES)?;
        tx.execute_batch(state::SCHEMA)?;
    }
    source.check_prefix(&ProjectionManifest::default(), &top)?;
    let dirty = lexical::build(&tx, source, 0, top.input_seq, &BTreeSet::new())?;
    state::build(&tx, source, 0, top.input_seq)?;
    lexical::refresh_chains(&tx, source, 0, &dirty)?;
    ensure!(
        source.manifest(LEXICAL_VERSION)? == top,
        "head moved during rebuild"
    );
    write_manifest(&tx, top)?;
    tx.commit()?;
    Ok(())
}
fn write_manifest(tx: &Connection, top: ProjectionManifest) -> Result<()> {
    tx.execute("DELETE FROM manifest", [])?;
    tx.execute(
        "INSERT INTO manifest VALUES(?,?,?,?,?)",
        params![
            top.store_id,
            top.input_seq,
            top.input_root,
            top.revocation_epoch,
            top.builder_version
        ],
    )?;
    Ok(())
}

fn manifest(db: &Connection) -> Result<ProjectionManifest> {
    Ok(db
        .prepare_cached("SELECT * FROM manifest")?
        .query_row([], |r| {
            Ok(ProjectionManifest {
                store_id: r.get(0)?,
                input_seq: r.get(1)?,
                input_root: r.get(2)?,
                revocation_epoch: r.get(3)?,
                builder_version: r.get(4)?,
            })
        })
        .optional()?
        .unwrap_or_default())
}
fn purge_sql(db: &Connection, p: &ErasurePlan) -> Result<BTreeSet<(String, Hash)>> {
    let mut state_dirty = BTreeSet::new();
    let mut chains = BTreeSet::new();
    let mut chain_family = BTreeMap::new();
    let surface: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='surface')",
        [],
        |r| r.get(0),
    )?;
    let current = manifest(db)?.builder_version == LEXICAL_VERSION;
    for &u in &p.targets {
        let mut st = db.prepare_cached("SELECT w,ns,source,r,family_kind FROM doc WHERE u=?")?;
        let mut rows = st.query([u])?;
        let mut ws = Vec::new();
        while let Some(row) = rows.next()? {
            ws.push(row.get::<_, Id>(0)?);
            let ns = row.get::<_, String>(1)?;
            let source = row.get::<_, Option<Hash>>(2)?;
            let r = row.get::<_, Id>(3)?;
            if let Some(source) = source {
                chain_family
                    .entry((ns.clone(), source))
                    .or_insert(row.get::<_, Id>(4)?);
                chains.insert((ns, source, r));
            }
        }
        for w in ws {
            state::clear(db, w, &mut state_dirty)?;
            db.execute("DELETE FROM terms WHERE rowid=?", [w])?;
            if surface {
                db.execute("DELETE FROM surface WHERE rowid=?", [w])?;
            }
            db.execute("DELETE FROM doc_audience WHERE w=?", [w])?;

            if current {
                db.execute(
                    "UPDATE doc SET prev_user_w=NULL,echo_of_injection=0 WHERE prev_user_w=?",
                    [w],
                )?;
            }
            db.execute("DELETE FROM doc WHERE w=?", [w])?;
        }
    }
    if !chains.is_empty() {
        db.execute_batch("INSERT INTO terms(terms) VALUES('optimize')")?;
        if surface {
            db.execute_batch("INSERT INTO surface(surface) VALUES('optimize')")?;
        }
    }
    for (ns, source, r) in chains {
        let head = db
            .query_row(
                "SELECT latest_r,head_erased,family_kind FROM chain_head WHERE ns=? AND source=?",
                params![ns, source],
                |row| {
                    Ok((
                        row.get::<_, Id>(0)?,
                        row.get::<_, bool>(1)?,
                        row.get::<_, Id>(2)?,
                    ))
                },
            )
            .optional()?;
        let max_live_r = db.query_row(
            "SELECT max(r) FROM doc WHERE ns=? AND source=?",
            params![ns, source],
            |row| row.get::<_, Option<Id>>(0),
        )?;
        if head.as_ref().is_some_and(|(latest, _, _)| *latest > r)
            || max_live_r.is_some_and(|latest| latest > r)
        {
            continue;
        }
        let latest = head.as_ref().map_or(r, |(latest, _, _)| (*latest).max(r));
        let latest_primary = db
            .query_row(
                "SELECT w FROM doc WHERE ns=? AND source=? AND r=? AND kind=1 ORDER BY w LIMIT 1",
                params![ns, source, latest],
                |row| row.get::<_, Id>(0),
            )
            .optional()?;
        let head_erased = latest_primary.is_none();
        let family_kind = db
            .query_row(
                "SELECT family_kind FROM doc WHERE ns=? AND source=? AND r=? ORDER BY w LIMIT 1",
                params![ns, source, latest],
                |row| row.get::<_, Id>(0),
            )
            .optional()?
            .or_else(|| head.as_ref().map(|(_, _, family)| *family))
            .or_else(|| chain_family.get(&(ns.clone(), source)).copied())
            .unwrap_or_default();
        db.execute(
            "INSERT INTO chain_head(ns,source,family_kind,latest_r,latest_primary_w,head_erased)
             VALUES(?,?,?,?,?,?)
             ON CONFLICT(ns,source) DO UPDATE SET
               family_kind=excluded.family_kind,
               latest_r=excluded.latest_r,
               latest_primary_w=excluded.latest_primary_w,
               head_erased=excluded.head_erased",
            params![ns, source, family_kind, latest, latest_primary, head_erased],
        )?;
    }
    state::refresh(db, state_dirty)?;
    Ok(chain_family.into_keys().collect())
}
impl Projection for Index {
    type Error = anyhow::Error;
    type Source<'a> = Store;
    fn manifest(&self) -> &ProjectionManifest {
        &self.stamp
    }
    fn sync(&mut self, src: &Store) -> Result<()> {
        self.candidates = Default::default();
        if self.needs_rebuild
            || self.stamp.builder_version != LEXICAL_VERSION
            || !self.schema_current
        {
            self.rebuild_shadow(src, || Ok(()))
        } else {
            self.build(src)
        }
    }
    fn rebuild(&mut self, src: &Store) -> Result<()> {
        self.candidates = Default::default();
        self.rebuild_shadow(src, || Ok(()))
    }
    fn purge(&mut self, plan: &ErasurePlan) -> Result<Hash> {
        self.candidates = Default::default();
        let tx = self.db.transaction()?;
        purge_sql(&tx, plan)?;
        tx.commit()?;
        Ok(plan.digest())
    }
}
pub mod vector;
fn allowed(plan: &ReadPlan, ns: &str, label: &str) -> bool {
    plan.namespaces.contains(ns)
        && plan.allowed_ownership_set.contains(&hash(ns))
        && label == plan.capability
}

/// A registration is durable by directory membership. Erasure does not need
/// the original extractor or embedding service to be online.
pub struct Managed<'a> {
    index: &'a mut Index,
    vector: Option<&'a mut vector::Vector>,
    _writer: fs::File,
}
impl<'a> Managed<'a> {
    pub fn new(index: &'a mut Index, vector: Option<&'a mut vector::Vector>) -> Result<Self> {
        let lock = index.projection_lock()?;
        // Fail before the signed erasure intent if cleanup cannot complete.
        index.clean_shadows()?;
        Ok(Self {
            index,
            vector,
            _writer: lock,
        })
    }
}
impl shilu_store::ErasureSink for Managed<'_> {
    fn preflight(&mut self, p: &ErasurePlan, store: Hash) -> Result<()> {
        let dir = &self.index.dir;
        let m = manifest(&self.index.db)?;
        ensure!(
            (m == ProjectionManifest::default()
                || (matches!(m.builder_version, 3 | 4 | LEXICAL_VERSION)
                    && m.store_id == store
                    && m.input_seq <= p.base
                    && m.revocation_epoch <= p.epoch))
                && !self.index.db.is_readonly("main")?,
            "incompatible read projection"
        );
        let tx = self.index.db.transaction()?;
        purge_sql(&tx, p)?;
        tx.rollback()?;
        media::preflight(dir, p, store)?;
        vector::preflight(dir, p, store)?;
        Ok(())
    }
    fn deny(&mut self, p: &ErasurePlan) -> Result<()> {
        vector::Vector::deny_units(&self.index.dir, p)
    }
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        let dir = &self.index.dir;
        if let Some(v) = self.vector.as_mut() {
            v.purge(p)?;
        } else if dir.join("vector").exists() {
            vector::Vector::open(dir)?.purge(p)?;
        }
        media::purge_all(dir, p)?;
        self.index.purge(p)
    }
}
mod query;
pub use query::{Host, MEMBERS, Pending, Request, SLICE, SUPPORT};
