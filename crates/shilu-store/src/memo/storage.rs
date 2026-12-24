use super::*;

mod audit;
pub(crate) use audit::verify_caches;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

fn check_file(path: &Path, stat: &fs::Metadata) -> Result<()> {
    ensure!(stat.is_file(), "unsafe cache path");
    #[cfg(unix)]
    {
        let _ = path;
        ensure!(stat.nlink() == 1, "unsafe cache path");
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let f = File::open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file owns the handle and info is writable for the entire call.
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) };
        ensure!(ok != 0 && info.nNumberOfLinks == 1, "unsafe cache path");
    }
    Ok(())
}

const SCHEMA: &str = include_str!("schema.sql");
const LOCAL:&str="
CREATE TABLE IF NOT EXISTS local_view(memo_id INTEGER PRIMARY KEY, merkle_root BLOB NOT NULL) STRICT;
CREATE VIRTUAL TABLE IF NOT EXISTS local_fts USING fts5(text,content='',contentless_delete=1);
";

/// Durable sealed data has a separate backup boundary from machine-local indexes.
pub fn paths(db: &Path) -> (PathBuf, PathBuf) {
    let root = if db.file_name() == Some("canonical.db".as_ref()) {
        db.parent().unwrap().to_owned()
    } else {
        db.with_added_extension("derived")
    };
    (
        root.join("memo.db"),
        db.with_added_extension("read").join("ephemeral.db"),
    )
}

fn file(path: &Path, create: bool, write: bool) -> Result<Option<Connection>> {
    if directory(path, create)?.is_none() {
        return Ok(None);
    }
    if create {
        match crate::trust::private_options()
            .create_new(true)
            .write(true)
            .open(path)
        {
            Ok(f) => f.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    let stat = match path.symlink_metadata() {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_file(path, &stat)?;
    #[cfg(unix)]
    ensure!(stat.mode() & 0o077 == 0, "unsafe cache file");
    check_sidecars(path)?;
    let mode = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let conn = Connection::open_with_flags(path, mode | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    configure(&conn)?;
    if write {
        // A sync reader may briefly pin a DELETE-mode snapshot during COMMIT.
        conn.busy_timeout(std::time::Duration::from_secs(2))?;
        conn.execute_batch("PRAGMA journal_mode=DELETE;")?;
    }
    Ok(Some(conn))
}

fn files(db: &Connection) -> Result<(PathBuf, PathBuf)> {
    Ok(paths(Path::new(db.path().context("canonical path")?)))
}

fn verify(db: &Connection, store: Hash, domain: Hash) -> Result<()> {
    let valid:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM memo_manifest WHERE singleton=1 AND store_id=? AND domain_id=? AND version=1)",params![store,domain],|r|r.get(0))?;
    ensure!(valid, "foreign memo store");
    let tables=db.prepare("SELECT name FROM sqlite_schema WHERE type IN ('table','trigger','view') AND name NOT LIKE 'sqlite_%'")?
        .query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<BTreeSet<_>>>()?;
    ensure!(
        tables
            == [
                "memo_manifest",
                "sealed_memo",
                "memo_dependency",
                "memo_read_mark",
                "memo_decision"
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        "unregistered memo schema"
    );
    Ok(())
}

struct Directory {
    #[cfg(unix)]
    handle: File,
    #[cfg(not(unix))]
    path: PathBuf,
}
impl Directory {
    fn sync_all(&self) -> Result<()> {
        #[cfg(unix)]
        self.handle.sync_all()?;
        Ok(())
    }
}
fn directory(path: &Path, create: bool) -> Result<Option<Directory>> {
    let parent = path.parent().context("cache directory")?;
    if create && !parent.try_exists()? {
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        dir.mode(0o700);
        dir.recursive(true).create(parent)?;
    }
    if let Err(e) = parent.symlink_metadata() {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(e.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        for component in parent.ancestors().filter(|c| c.file_name().is_some()) {
            ensure!(
                component.symlink_metadata()?.file_attributes() & 0x400 == 0,
                "redirected cache root"
            );
        }
    }
    #[cfg(unix)]
    ensure!(
        parent.canonicalize()? == parent && parent.is_dir(),
        "redirected cache root"
    );
    Ok(Some(Directory {
        #[cfg(unix)]
        handle: File::open(parent)?,
        #[cfg(not(unix))]
        path: parent.to_owned(),
    }))
}

fn regular(path: &Path) -> Result<Option<u64>> {
    let stat = match path.symlink_metadata() {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    check_file(path, &stat)?;
    Ok(Some(stat.len()))
}

fn sidecar_paths(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    })
}

fn check_sidecars(path: &Path) -> Result<()> {
    for p in sidecar_paths(path) {
        regular(&p)?;
    }
    Ok(())
}

fn sidecars(path: &Path) -> Result<()> {
    for p in sidecar_paths(path) {
        if regular(&p)?.is_some() {
            fs::remove_file(p)?;
        }
    }
    Ok(())
}

fn discard(path: &Path) -> Result<()> {
    if regular(path)?.is_some() {
        fs::remove_file(path)?;
    }
    sidecars(path)
}

fn publish(db: Connection, stage: &Path, path: &Path, dir: &Directory) -> Result<()> {
    db.close().map_err(|e| e.1)?;
    fs::OpenOptions::new().write(true).open(stage)?.sync_all()?;
    regular(path)?;
    sidecars(path)?;
    fs::rename(stage, path)?;
    dir.sync_all()?;
    Ok(())
}

// Keep the same lock through seal and index publication. Otherwise a concurrent
// rebuild could republish old text just after a replacement invalidates it.
pub(super) fn writer_lock(source: &Connection) -> Result<File> {
    let guard = directory(&files(source)?.0, true)?.context("memo directory")?;
    #[cfg(unix)]
    let guard = guard.handle;
    #[cfg(not(unix))]
    let guard = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(guard.path.join("memo.lock"))?;
    guard.lock()?;
    Ok(guard)
}

pub(super) fn connect(
    source: &Connection,
    cap: &CapabilityToken,
    write: bool,
) -> Result<Option<Connection>> {
    let (memo, _) = files(source)?;
    let Some(dir) = directory(&memo, write)? else {
        return Ok(None);
    };
    if write {
        if regular(&memo)?.unwrap_or(0) == 0 {
            let stage = memo.with_added_extension("initializing");
            discard(&stage)?;
            let mut db = file(&stage, true, true)?.context("staging memo store")?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA)?;
            tx.execute(
                "INSERT INTO memo_manifest(singleton,store_id,domain_id,version) VALUES(1,?,?,1)",
                params![cap.store, cap.domain],
            )?;
            verify(&tx, cap.store, cap.domain)?;
            tx.commit()?;
            publish(db, &stage, &memo, &dir)?;
        }
    } else if regular(&memo)?.unwrap_or(0) == 0 {
        return Ok(None);
    }
    let db = file(&memo, false, write)?.context("memo store disappeared")?;
    if !write {
        db.execute_batch("BEGIN")?;
    }
    verify(&db, cap.store, cap.domain)?;
    Ok(Some(db))
}

pub(super) fn rebuild(
    source: &Connection,
    build: impl FnOnce(&mut Connection) -> Result<usize>,
) -> Result<usize> {
    let (_, path) = files(source)?;
    // Do not acquire the projection lock while holding the shared journal gate.
    let _guard = writer_lock(source)?;
    let dir = directory(&path, true)?.context("index directory")?;
    let stage = path.with_added_extension("rebuilding");
    discard(&stage)?;
    let result = (|| {
        let mut db = file(&stage, true, true)?.context("local cache staging")?;
        db.execute_batch(LOCAL)?;
        let n = build(&mut db)?;
        publish(db, &stage, &path, &dir)?;
        Ok(n)
    })();
    if result.is_err() {
        discard(&stage)?;
    }
    result
}

fn check_paths(memo: &Path, local: &Path) -> Result<()> {
    for path in [
        memo,
        local,
        &memo.with_added_extension("initializing"),
        &local.with_added_extension("rebuilding"),
    ] {
        if directory(path, false)?.is_some() {
            regular(path)?;
            check_sidecars(path)?;
        }
    }
    Ok(())
}

fn intact(db: &Connection) -> Result<bool> {
    Ok(
        db.query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))? == "ok"
            && !db.prepare("PRAGMA foreign_key_check")?.exists([])?,
    )
}

fn binding(source: &Connection) -> Result<(Hash, Hash)> {
    Ok(source.query_row(
        "SELECT store_id,domain_id FROM store WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

// Inspect only a private, regular path. Preserve recognizable foreign stores,
// even when their mode is loose. Never mistake contention or I/O errors for
// corruption and unlink a healthy store.
fn reusable(source: &Connection, path: &Path, recover: bool) -> Result<bool> {
    if regular(path)?.unwrap_or(0) == 0 {
        return Ok(false);
    }
    let expected = binding(source)?;
    #[cfg(unix)]
    let mode = path.symlink_metadata()?.mode();
    // Windows inherits the private ACL from the store directory.
    #[cfg(not(unix))]
    let mode = 0o600;
    if mode & 0o400 == 0 {
        return Ok(false);
    }
    let inspect = |db: Connection, identity_only: bool| -> Result<bool> {
        configure(&db)?;
        db.execute_batch("BEGIN")?;
        if !crate::verify::matches_schema(&db, SCHEMA)? {
            return Ok(false);
        }
        let actual = db
            .query_row(
                "SELECT store_id,domain_id FROM memo_manifest WHERE singleton=1 AND version=1",
                [],
                |r| Ok((r.get::<_, Hash>(0)?, r.get::<_, Hash>(1)?)),
            )
            .optional()?;
        let Some(actual) = actual else {
            return Ok(false);
        };
        ensure!(actual == expected, "foreign memo store");
        Ok(mode & 0o777 == 0o600 && (identity_only || intact(&db)?))
    };
    let read = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let check = || -> Result<bool> {
        let result = inspect(Connection::open_with_flags(path, read)?, false);
        let hot = result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<rusqlite::Error>())
            .and_then(rusqlite::Error::sqlite_error)
            .is_some_and(|e| e.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK);
        if !hot || regular(&sidecar_paths(path)[2])?.is_none() {
            return result;
        }
        // SQLite needs a writer for hot rollback. Before allowing that, inspect
        // the fixed store/domain binding without replaying a foreign journal.
        // Never serve data from this potentially inconsistent view.
        let name = path
            .to_str()
            .context("cache path")?
            .replace('%', "%25")
            .replace('?', "%3F")
            .replace('#', "%23");
        let uri = format!("file:{name}?immutable=1");
        let snapshot = Connection::open_with_flags(uri, read | OpenFlags::SQLITE_OPEN_URI)?;
        if !inspect(snapshot, true)? || !recover {
            return Ok(false);
        }
        // Only after durable denial. SQLite rolls back before we validate the
        // recovered schema and binding and preserve unrelated sealed records.
        let db = file(path, false, true)?.context("missing memo during rollback")?;
        inspect(db, false)
    };
    match check() {
        Err(e)
            if matches!(
                e.downcast_ref::<rusqlite::Error>()
                    .and_then(|sql| sql.sqlite_error_code()),
                Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
            ) =>
        {
            Ok(false)
        }
        result => result,
    }
}

/// Check path safety and ownership before signing, without deleting anything.
/// Damaged local data can be discarded once denial is durable.
pub(crate) fn preflight(source: &Connection) -> Result<()> {
    let (memo, local) = files(source)?;
    check_paths(&memo, &local)?;
    reusable(source, &memo, false)?;
    Ok(())
}

pub(super) fn invalidate_local(source: &Connection) -> Result<()> {
    let (_, local) = files(source)?;
    if let Some(dir) = directory(&local, false)? {
        discard(&local)?;
        discard(&local.with_added_extension("rebuilding"))?;
        dir.sync_all()?;
    }
    Ok(())
}

// A damaged proof may have lost a dependency or have a stale unit ID even
// after the ordinary by-unit sweep. Only retain complete, live originals.
fn purge_broken_proofs(source: &Connection, db: &Connection) -> Result<()> {
    let mut live = source.prepare(
        "SELECT 1 FROM witness JOIN unit_key USING(u) WHERE w=? AND u=? AND kind=1 AND status=0",
    )?;
    let mut memos = db.prepare("SELECT memo_id,merkle_root FROM sealed_memo")?;
    let mut rows = memos.query([])?;
    let mut invalid = Vec::new();
    while let Some(row) = rows.next()? {
        let id = row.get(0)?;
        let proof = stored_proof(db, id)?;
        let mut valid = (1..=MAX_INPUTS).contains(&proof.len())
            && proof_root(&proof) == row.get::<_, Hash>(1)?;
        for p in proof {
            valid = valid && live.exists([p.w, p.u])?;
        }
        if !valid {
            invalid.push(id);
        }
    }
    for id in invalid {
        db.execute("DELETE FROM sealed_memo WHERE memo_id=?", [id])?;
    }
    Ok(())
}

/// Replay also sweeps dependencies restored from before an earlier denial.
pub(crate) fn purge(source: &Connection, targets: &[Id]) -> Result<()> {
    let (memo, local) = files(source)?;
    check_paths(&memo, &local)?;
    invalidate_local(source)?;
    if let Some(dir) = directory(&memo, false)? {
        discard(&memo.with_added_extension("initializing"))?;
        if reusable(source, &memo, true)? {
            let mut db = file(&memo, false, true)?.context("memo disappeared")?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (store, domain) = binding(source)?;
            verify(&tx, store, domain)?;
            let mut revoked = source.prepare("SELECT u FROM unit_key WHERE status=1")?;
            let units = revoked.query_map([], |r| r.get::<_, Id>(0))?;
            {
                let mut delete = tx.prepare(
                    "DELETE FROM sealed_memo WHERE memo_id IN
                     (SELECT memo_id FROM memo_dependency WHERE u=?)",
                )?;
                let mut remaining = tx.prepare("SELECT 1 FROM memo_dependency WHERE u=?")?;
                for u in targets.iter().copied().map(Ok).chain(units) {
                    let u = u?;
                    delete.execute([u])?;
                    ensure!(!remaining.exists([u])?, "revoked memo dependency");
                }
            }
            purge_broken_proofs(source, &tx)?;
            ensure!(
                !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
                "memo references not purged"
            );
            tx.commit()?;
            db.close().map_err(|e| e.1)?;
            sidecars(&memo)?;
        } else {
            discard(&memo)?;
        }
        dir.sync_all()?;
    }
    Ok(())
}
