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
    path::{Path, PathBuf},
};
mod lexical;
pub mod media;
mod state;

const VERSION: u32 = 2;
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
    db.with_added_extension("read")
}
pub struct Index {
    db: Connection,
    stamp: ProjectionManifest,
    dir: PathBuf,
}
impl Index {
    pub fn open(dir: &Path) -> Result<Self> {
        directory(dir)?;
        let db = Connection::open(dir.join("read.db"))?;
        db.set_prepared_statement_cache_capacity(64);
        db.execute_batch("PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-196608; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS manifest(id BLOB,s INTEGER,root BLOB,epoch INTEGER,version INTEGER);")?;
        db.execute_batch(lexical::SCHEMA)?;
        db.execute_batch(state::SCHEMA)?;
        let stamp = manifest(&db)?;
        Ok(Self {
            db,
            stamp,
            dir: dir.into(),
        })
    }
    pub fn path(&self) -> &Path {
        &self.dir
    }
    pub fn projection_lock(&self) -> Result<fs::File> {
        lock_projections(&self.dir)
    }
    pub fn counts(&self) -> Result<[usize; 4]> {
        Ok(self.db.query_row("SELECT (SELECT count(*) FROM doc),(SELECT count(*) FROM terms),(SELECT count(*) FROM subject_witness),(SELECT count(*) FROM state_slice)",[],|r|Ok([r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?]))?)
    }
    fn build(&mut self, source: &Store, reset: bool) -> Result<()> {
        let _guard = self.projection_lock()?;
        let top = source.manifest(VERSION)?;
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prior = if reset {
            tx.execute_batch(lexical::RESET)?;
            tx.execute_batch(state::RESET)?;
            ProjectionManifest::default()
        } else {
            manifest(&tx)?
        };
        source.check_prefix(&prior, &top)?;
        if prior != top {
            for plan in source.erasures(prior.input_seq, top.input_seq)? {
                purge_sql(&tx, &plan)?;
            }
            lexical::build(&tx, source, prior.input_seq, top.input_seq)?;
            state::build(&tx, source, prior.input_seq, top.input_seq)?;
            ensure!(source.manifest(VERSION)? == top, "head moved during build");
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
            tx.commit()?;
        }
        self.stamp = top;
        Ok(())
    }
}
fn manifest(db: &Connection) -> Result<ProjectionManifest> {
    Ok(db
        .query_row("SELECT * FROM manifest", [], |r| {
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
fn purge_sql(db: &Connection, p: &ErasurePlan) -> Result<()> {
    let mut dirty = BTreeSet::new();
    for &u in &p.targets {
        let mut st = db.prepare_cached("SELECT w FROM doc WHERE u=?")?;
        let ws = st
            .query_map([u], |r| r.get::<_, Id>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for w in ws {
            state::clear(db, w, &mut dirty)?;
            db.execute("DELETE FROM terms WHERE rowid=?", [w])?;

            db.execute("DELETE FROM doc WHERE w=?", [w])?;
        }
    }
    state::refresh(db, dirty)?;
    Ok(())
}
impl Projection for Index {
    type Error = anyhow::Error;
    type Source<'a> = Store;
    fn manifest(&self) -> &ProjectionManifest {
        &self.stamp
    }
    fn sync(&mut self, src: &Store) -> Result<()> {
        self.build(src, false)
    }
    fn rebuild(&mut self, src: &Store) -> Result<()> {
        self.build(src, true)
    }
    fn purge(&mut self, plan: &ErasurePlan) -> Result<Hash> {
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
        Ok(Self {
            index,
            vector,
            _writer: lock,
        })
    }
}
impl shilu_store::ErasureSink for Managed<'_> {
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
