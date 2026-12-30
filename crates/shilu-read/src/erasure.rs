use super::*;
pub(super) fn purge_sql(
    db: &Connection,
    p: &ErasurePlan,
    commit: bool,
) -> Result<BTreeSet<(String, Hash)>> {
    let _purge = commit.then(|| timing::span("purge_sql_ms"));
    let mut state_dirty = BTreeSet::new();
    let mut chains = BTreeSet::new();
    let mut chain_family = BTreeMap::new();
    let mut table = db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?")?;
    let surface = table.exists(["surface"])?;
    let links = table.exists(["anchor_link"])?;
    let current = manifest(db)?.builder_version >= 5;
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
            if links {
                db.execute("DELETE FROM anchor_link WHERE w=?", [w])?;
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
    if commit && !chains.is_empty() {
        let _fts = timing::span("fts_optimize_ms");
        db.execute_batch("INSERT INTO terms(terms) VALUES('optimize')")?;
        if surface {
            db.execute_batch("INSERT INTO surface(surface) VALUES('optimize')")?;
        }
    }
    for (ns, source, r) in chains {
        let fallback = chain_family.get(&(ns.clone(), source)).copied();
        lexical::overlay_erased(db, &ns, &source, r, true, fallback)?;
    }
    state::refresh(db, state_dirty)?;
    Ok(chain_family.into_keys().collect())
}
// Called under the projection writer lock. Preflight before publication or
// erasure intent. An interrupted unlink resumes from the detached directory.
pub(super) fn legacy_cache(dir: &Path, check: Option<(Id, Id, Hash)>) -> Result<()> {
    let active = dir.join("vector");
    let retired = dir.join(".vector.retired");
    let present = |path: &Path| -> Result<bool> {
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            m => {
                ensure!(m?.is_dir(), "unsafe legacy cache");
                Ok(true)
            }
        }
    };
    let root = match (present(&active)?, present(&retired)?) {
        (false, false) => return Ok(()),
        (true, false) => &active,
        (false, true) => &retired,
        (true, true) => bail!("conflicting legacy cache directories"),
    };
    let mut manifest = None;
    let mut files = vec![];
    let mut dirs = vec![];
    for entry in root.read_dir()? {
        let e = entry?;
        let path = e.path();
        match e.file_name().to_str() {
            Some("manifest" | "manifest.tmp") => {
                ensure!(e.file_type()?.is_file() && !e.metadata()?.permissions().readonly());
                if e.file_name() == "manifest" {
                    manifest = Some(path);
                } else {
                    files.push(path);
                }
            }
            Some("base" | "delta" | "visibility") => {
                ensure!(e.file_type()?.is_dir());
                for item in path.read_dir()? {
                    let item = item?;
                    let name = item.file_name();
                    let name = name.to_str().context("legacy cache file")?;
                    let name = name.strip_suffix(".tmp").unwrap_or(name);
                    let known = if e.file_name() == "visibility" {
                        name.parse::<u64>().is_ok()
                    } else {
                        name.strip_suffix(".vec").is_some_and(|h| {
                            h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    };
                    ensure!(
                        known
                            && item.file_type()?.is_file()
                            && !item.metadata()?.permissions().readonly(),
                        "unknown cache file"
                    );
                    files.push(item.path());
                }
                dirs.push(path);
            }
            _ => bail!("unknown legacy projection"),
        }
    }
    ensure!(
        manifest.is_some() || files.is_empty(),
        "unowned legacy cache"
    );
    if let Some((seq, epoch, store)) = check {
        if let Some(path) = manifest {
            let m: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
            let empty = files.is_empty()
                && m["store"] == serde_json::json!(Hash::default())
                && m["files"] == serde_json::json!([]);
            ensure!(
                m["version"] == 4
                    && (m["store"] == serde_json::json!(store) || empty)
                    && m["seq"].as_i64().is_some_and(|s| (0..=seq).contains(&s))
                    && m["epoch"]
                        .as_i64()
                        .is_some_and(|n| (0..=epoch).contains(&n)),
                "foreign legacy projection"
            );
        }
        for dir in dirs.iter().chain([root]) {
            let probe = dir.join(format!(".purge-check-{}", std::process::id()));
            drop(fs::File::create_new(&probe)?);
            fs::remove_file(probe)?;
        }
    } else {
        // Detach atomically. Keep the ownership proof until the last file,
        // and never recursively delete an unrecognized entry.
        if root == &active {
            fs::rename(&active, &retired)?;
        }
        for file in files.into_iter().chain(manifest) {
            fs::remove_file(retired.join(file.strip_prefix(root)?))?;
        }
        for sub in dirs {
            fs::remove_dir(retired.join(sub.strip_prefix(root)?))?;
        }
        fs::remove_dir(&retired)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}
type Withdrawal<'a> = dyn Fn(Hash, BTreeSet<Id>) -> Result<()> + 'a;
pub struct Managed<'a> {
    withdrawal: Option<Box<Withdrawal<'a>>>,
    index: &'a mut Index,
    _writer: fs::File,
}
impl<'a> Managed<'a> {
    pub fn with_withdrawal(mut self, f: impl Fn(Hash, BTreeSet<Id>) -> Result<()> + 'a) -> Self {
        self.withdrawal = Some(Box::new(f));
        self
    }
    pub fn new(index: &'a mut Index, _reserved: Option<()>) -> Result<Self> {
        let lock = index.projection_lock()?;
        Ok(Self {
            index,
            withdrawal: None,
            _writer: lock,
        })
    }
}
impl shilu_store::ErasureSink for Managed<'_> {
    fn withdraw(&mut self, store: Hash, revisions: BTreeSet<Id>) -> Result<()> {
        self.withdrawal
            .as_ref()
            .map_or(Ok(()), |f| f(store, revisions))
    }
    fn preflight(&mut self, p: &ErasurePlan, store: Hash) -> Result<()> {
        let dir = &self.index.dir;
        let m = manifest(&self.index.db)?;
        ensure!(
            (m == ProjectionManifest::default()
                || (matches!(m.builder_version, 3..=LEXICAL_VERSION)
                    && m.store_id == store
                    && m.input_seq <= p.base
                    && m.revocation_epoch <= p.epoch))
                && !self.index.db.is_readonly("main")?,
            "incompatible read projection"
        );
        let tx = self.index.db.transaction()?;
        purge_sql(&tx, p, false)?;
        tx.rollback()?;
        media::purge_all(dir, p, Some(store))?;
        legacy_cache(dir, Some((p.base, p.epoch, store)))?;
        self.index.clean_shadows()
    }
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        let dir = &self.index.dir;
        legacy_cache(dir, None)?;
        media::purge_all(dir, p, None)?;
        self.index.purge(p)
    }
}
