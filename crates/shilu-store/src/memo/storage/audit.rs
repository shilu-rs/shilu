use super::*;
use std::io::Read;

// Verification runs under the canonical snapshot and journal gate. Do not
// publish a capability, a memo view, or any of the indexed terms to the caller.
pub(crate) fn verify_caches(store: &Store, h: &Head) -> Result<()> {
    let (memo, local) = files(&store.db)?;
    let guard = directory(&memo, false).context("memo")?;
    #[cfg(unix)]
    let _lock = guard.map(|d| d.handle);
    #[cfg(not(unix))]
    let _lock = match guard {
        Some(dir) if dir.path.join("memo.lock").try_exists()? => {
            Some(File::open(dir.path.join("memo.lock"))?)
        }
        _ => None,
    };
    if let Some(file) = &_lock {
        file.lock_shared()?;
    }
    let sealed = inspect_memos(store, h, &memo).context("memo")?;
    inspect_local(&local, store, sealed.as_ref()).context("ephemeral")
}

fn snapshot(path: &Path, extension: &str, schema: &str) -> Result<Option<Connection>> {
    if directory(path, false)?.is_none() {
        return Ok(None);
    }
    let stage = path.with_added_extension(extension);
    ensure!(regular(&stage)?.is_none(), "unfinished cache build");
    for p in sidecar_paths(&stage).into_iter().chain(sidecar_paths(path)) {
        ensure!(regular(&p)?.is_none(), "unexpected cache sidecar");
    }
    if regular(path)?.is_none() {
        return Ok(None);
    }
    // Even a read-only SQLite open of a WAL database can create -shm and
    // -wal. Inspect both file-format versions before passing it to SQLite.
    let mut header = [0; 20];
    File::open(path)?.read_exact(&mut header)?;
    ensure!(
        &header[..16] == b"SQLite format 3\0" && header[18..20] == [1, 1],
        "expected rollback-mode cache"
    );
    let db = file(path, false, false)?.context("cache disappeared")?;
    db.execute_batch("BEGIN")?;
    ensure!(
        crate::verify::matches_schema(&db, schema)? && intact(&db)?,
        "invalid cache"
    );
    Ok(Some(db))
}

fn inspect_memos(
    store: &Store,
    h: &Head,
    path: &Path,
) -> Result<Option<(Connection, CapabilityToken)>> {
    let Some(db) = snapshot(path, "initializing", SCHEMA)? else {
        return Ok(None);
    };
    let domain = store.domain()?;
    verify(&db, h.id, domain)?;
    // Full integrity inspection, like canonical verification, spans the store.
    let cap = CapabilityToken {
        store: h.id,
        domain,
        epoch: h.epoch,
        known_at: h.s,
        namespaces: store
            .db
            .prepare("SELECT DISTINCT namespace FROM revision")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    let mut rows = db.prepare("SELECT memo_id FROM sealed_memo")?;
    for id in rows.query_map([], |r| r.get::<_, Id>(0))? {
        ensure!(
            store.decode_memo(&cap, &db, id?)?.is_some(),
            "unavailable memo dependency"
        );
    }
    drop(rows);
    Ok(Some((db, cap)))
}

fn inspect_local(
    path: &Path,
    store: &Store,
    sealed: Option<&(Connection, CapabilityToken)>,
) -> Result<()> {
    let Some(local) = snapshot(path, "rebuilding", LOCAL)? else {
        return Ok(());
    };
    // A scoped rebuild may contain a subset. Check both directions for row IDs
    // (including tokenless rows), then compare every posting against authenticated
    // text. TEMP stays in memory and the on-disk connection is read-only.
    local.execute_batch(
        "
        CREATE VIRTUAL TABLE temp.expected USING fts5(text,content='');
        CREATE VIRTUAL TABLE temp.want USING fts5vocab(temp,expected,instance);
        CREATE VIRTUAL TABLE temp.got USING fts5vocab(main,local_fts,instance);
    ",
    )?;
    let mut views = local.prepare("SELECT memo_id,merkle_root FROM local_view")?;
    let mut rows = views.query([])?;
    let mut insert = local.prepare("INSERT INTO temp.expected(rowid,text) VALUES(?,?)")?;
    while let Some(row) = rows.next()? {
        let (db, cap) = sealed.context("missing memo cache")?;
        let id = row.get::<_, Id>(0)?;
        let view = store
            .decode_memo(cap, db, id)?
            .context("stale index entry")?;
        ensure!(
            row.get::<_, Hash>(1)? == view.receipt.merkle_root,
            "stale index proof"
        );
        insert.execute(params![id, view.text.as_str()])?;
    }
    for (actual, expected) in [
        (
            "SELECT rowid FROM local_fts",
            "SELECT memo_id FROM local_view",
        ),
        ("SELECT * FROM temp.got", "SELECT * FROM temp.want"),
    ] {
        for (a, b) in [(actual, expected), (expected, actual)] {
            ensure!(
                !local.prepare(&format!("{a} EXCEPT {b}"))?.exists([])?,
                "stale local index"
            );
        }
    }
    Ok(())
}
