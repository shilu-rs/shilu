use super::*;
#[derive(Default)]
pub(super) struct Counts {
    pub(super) inserted: usize,
    pub(super) unchanged: usize,
    pub(super) skipped: usize,
    pub(super) failed: usize,
    pub(super) skipped_external_memory: usize,
    pub(super) include_external_memory: bool,
    pub(super) pending: Vec<SourceRevision>,
    pub(super) bytes: usize,
}

pub(super) const DIRECTORY_LIMIT: usize = 16 * 1024 * 1024;
pub(super) fn chunk_full(files: usize, bytes: usize, next: usize) -> bool {
    files >= 256 || bytes + next > DIRECTORY_LIMIT
}
impl Counts {
    pub(super) fn commit(
        &mut self,
        store: &mut Store,
        files: &[SourceRevision],
        keep: bool,
    ) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        match store.commit_files(files) {
            Ok((_, n)) => {
                self.inserted += n;
                self.unchanged += files.len() - n;
            }
            Err(_) if files.len() > 1 => {
                let (a, b) = files.split_at(files.len() / 2);
                self.commit(store, a, keep)?;
                self.commit(store, b, keep)?;
            }
            Err(_) if keep => self.failed += 1,
            Err(e) => return Err(e),
        }
        Ok(())
    }
    pub(super) fn flush(&mut self, store: &mut Store, keep: bool) -> Result<()> {
        self.bytes = 0;
        let pending = std::mem::take(&mut self.pending);
        self.commit(store, &pending, keep)
    }
}
use shilu_host::sync::memory as external_memory;
pub(super) fn directory(
    app: &mut App,
    root: &Path,
    ns: &str,
    keep_going: bool,
    exclude_hidden: bool,
    counts: &mut Counts,
) -> Result<()> {
    let mut entries = vec![];
    for entry in fs::read_dir(root)? {
        match entry {
            Ok(e) => entries.push(e),
            Err(_) if keep_going => counts.failed += 1,
            Err(e) => return Err(e.into()),
        }
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let result = (|| -> Result<()> {
            let path = entry.path();
            let ty = entry.file_type()?;
            if exclude_hidden && entry.file_name().to_string_lossy().starts_with('.') {
                counts.skipped += 1;
            } else if ty.is_dir() {
                directory(app, &path, ns, keep_going, exclude_hidden, counts)?;
            } else if ty.is_file() && external_memory(&path) && !counts.include_external_memory {
                counts.skipped += 1;
                counts.skipped_external_memory += 1;
            } else if ty.is_file()
                && (external_memory(&path)
                    || path.extension().is_some_and(|ext| {
                        matches!(
                            ext.to_string_lossy().to_ascii_lowercase().as_str(),
                            "md" | "markdown" | "txt" | "text"
                        )
                    }))
            {
                ensure!(
                    entry.metadata()?.len() <= DIRECTORY_LIMIT as u64,
                    "directory file exceeds 16 MiB"
                );
                let text = fs::read_to_string(&path)?;
                if text.is_empty() {
                    counts.skipped += 1;
                } else {
                    let source = path.canonicalize()?;
                    ensure!(
                        text.len() <= DIRECTORY_LIMIT,
                        "directory file exceeds 16 MiB"
                    );
                    if chunk_full(counts.pending.len(), counts.bytes, text.len()) {
                        counts.flush(&mut app.store, keep_going)?;
                    }
                    let mut rev = SourceRevision::text(
                        ns,
                        source.to_str().context("UTF-8 path")?.as_bytes(),
                        "",
                        &text,
                    );
                    let now = now_us()?;
                    for w in &mut rev.units[0].witnesses {
                        w.observed = now;
                    }
                    if external_memory(&path) {
                        rev.units[0].private =
                            serde_json::to_vec(&json!({"origin_channel":"external_memory"}))?;
                    }
                    counts.bytes += text.len();
                    counts.pending.push(rev);
                }
            } else {
                counts.skipped += 1;
            }
            Ok(())
        })();
        if let Err(error) = result {
            if !keep_going {
                return Err(error);
            }
            counts.failed += 1;
        }
    }
    Ok(())
}

pub(super) fn now_us() -> Result<Id> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}
pub(super) fn clip_revision(
    store: &Store,
    ns: &str,
    source: &str,
    text: &str,
) -> Result<(SourceRevision, Hash, Hash)> {
    let version = hex::encode(hash(text));
    let mut rev = SourceRevision::text(ns, source.as_bytes(), &version, text);
    rev.parent = store
        .revision_parent(ns, source.as_bytes(), &version)?
        .flatten();
    let now = now_us()?;
    for w in rev.units.iter_mut().flat_map(|u| &mut u.witnesses) {
        w.observed = now;
    }
    let tag = store.tag("logical_record", ns, source.as_bytes())?;
    let idem = Wire::default()
        .bytes(&tag)
        .bytes(version.as_bytes())
        .digest();
    Ok((rev, idem, tag))
}
pub(super) fn ingest(
    store: &mut Store,
    ns: &str,
    source: String,
    text: String,
) -> Result<(Id, Hash)> {
    let (rev, idem, tag) = clip_revision(store, ns, &source, &text)?;
    let receipt = store.commit_revision(&rev, idem)?;
    Ok((receipt.committed_s, tag))
}
