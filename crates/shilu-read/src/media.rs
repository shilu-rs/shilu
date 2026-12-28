//! An extractor receives live deltas, never an editable projection record.
use super::*;
use shilu_store::Document;
pub trait Extractor {
    fn accepts(&self, kind: Id) -> bool;
    fn extract(&self, doc: &Document<'_>) -> Result<Option<String>>;
}
pub struct Ocr;
impl Extractor for Ocr {
    fn accepts(&self, kind: Id) -> bool {
        kind == 2
    }
    fn extract(&self, doc: &Document<'_>) -> Result<Option<String>> {
        let v: serde_json::Value = serde_json::from_slice(doc.bytes).unwrap_or_default();
        Ok(Some(v["ocr"].as_str().unwrap_or_default().to_owned()))
    }
}
pub struct Media<X> {
    db: Connection,
    stamp: ProjectionManifest,
    extractor: X,
    dir: PathBuf,
}
fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch("PRAGMA secure_delete=ON;
      CREATE TABLE IF NOT EXISTS manifest(id BLOB,s INTEGER,root BLOB,epoch INTEGER,version INTEGER);
      CREATE TABLE IF NOT EXISTS media(w INTEGER PRIMARY KEY,u INTEGER,ocr TEXT,derived INTEGER NOT NULL CHECK(derived=1),instruction_authority TEXT NOT NULL CHECK(instruction_authority='none'));
      CREATE INDEX IF NOT EXISTS media_unit ON media(u);")?;
    Ok(db)
}
pub(super) fn preflight(dir: &Path, p: &ErasurePlan, store: Hash) -> Result<()> {
    let media = dir.join("media");
    if media.try_exists()? {
        ensure!(media.symlink_metadata()?.is_dir());
        for entry in media.read_dir()? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "db") {
                ensure!(path.symlink_metadata()?.is_file());
                let mut db =
                    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
                let tx = db.transaction()?;
                let stamp = manifest(&tx)?;
                ensure!(
                    stamp == ProjectionManifest::default()
                        || (stamp.builder_version == MEDIA_VERSION
                            && stamp.store_id == store
                            && stamp.input_seq <= p.base
                            && stamp.revocation_epoch <= p.epoch),
                    "media version"
                );
                purge(&tx, p)?;
                tx.rollback()?;
            }
        }
    }
    Ok(())
}
pub(super) fn purge_all(dir: &Path, p: &ErasurePlan) -> Result<()> {
    let media = dir.join("media");
    if !media.try_exists()? {
        return Ok(());
    }
    for entry in media.read_dir()? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "db") {
            let db =
                Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.execute_batch("PRAGMA secure_delete=ON")?;
            purge(&db, p)?;
        }
    }
    Ok(())
}
fn purge(db: &Connection, p: &ErasurePlan) -> Result<()> {
    for &u in &p.targets {
        db.execute("DELETE FROM media WHERE u=?", [u])?;
    }
    Ok(())
}
impl<X: Extractor> Media<X> {
    pub fn register(dir: &Path, name: &str, extractor: X) -> Result<Self> {
        ensure!(!name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
        directory(&dir.join("media"))?;
        let db = connect(&dir.join("media").join(format!("{name}.db")))?;
        let stamp = manifest(&db)?;
        ensure!(
            stamp == ProjectionManifest::default() || stamp.builder_version == MEDIA_VERSION,
            "media version"
        );
        Ok(Self {
            db,
            stamp,
            dir: dir.into(),
            extractor,
        })
    }
    fn update(&mut self, src: &Store, reset: bool) -> Result<()> {
        let _guard = lock_projections(&self.dir)?;
        let tx = self.db.transaction()?;
        let top = src.manifest(MEDIA_VERSION)?;
        let prior = if reset {
            tx.execute("DELETE FROM media", [])?;
            ProjectionManifest::default()
        } else {
            manifest(&tx)?
        };
        src.check_prefix(&prior, &top)?;
        if prior != top {
            for p in src.erasures(prior.input_seq, top.input_seq)? {
                purge(&tx, &p)?;
            }
            let mut insert = tx.prepare_cached("INSERT INTO media VALUES(?,?,?,1,'none')")?;
            src.filtered_documents(
                prior.input_seq,
                top.input_seq,
                |kind| self.extractor.accepts(kind),
                |d| {
                    if let Some(text) = self.extractor.extract(&d)? {
                        insert.execute(params![d.w, d.u, text])?;
                    }
                    Ok(())
                },
            )?;
            drop(insert);
            ensure!(src.manifest(MEDIA_VERSION)? == top);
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
impl<X: Extractor> Projection for Media<X> {
    type Source<'a> = Store;
    type Error = anyhow::Error;
    fn manifest(&self) -> &ProjectionManifest {
        &self.stamp
    }
    fn sync(&mut self, s: &Store) -> Result<()> {
        self.update(s, false)
    }
    fn rebuild(&mut self, s: &Store) -> Result<()> {
        self.update(s, true)
    }
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        purge(&self.db, p)?;
        Ok(p.digest())
    }
}
