//! Immutable f32 segments. A segment contains per-row evidence owners, never
//! plaintext. Cache entries are immutable and shared by read views.
use super::*;
use serde::{Deserialize, Serialize};
use shilu_store::Document;
use std::{io::Write, sync::Arc};

pub trait Encoder {
    fn chunks(&self, doc: &Document<'_>) -> Result<Vec<Hash>>;
    fn vector(&self, digest: Hash) -> Result<Vec<f32>>;
    fn profile(&self) -> Hash;
}
pub struct Input<'a> {
    pub store: &'a Store,
    pub encoder: &'a dyn Encoder,
}

#[derive(Clone, Serialize, Deserialize)]
struct Owner {
    u: Id,
    w: Id,
    s: Id,
    ns: String,
    label: String,
}
struct Row {
    owners: Vec<Owner>,
    values: Vec<f32>,
}
struct Segment {
    name: String,
    rows: Vec<Row>,
}
#[derive(Default, Serialize, Deserialize)]
struct Disk {
    domain: Hash,
    store: Hash,
    seq: Id,
    root: Hash,
    epoch: Id,
    profile: Hash,
    dim: usize,
    files: Vec<String>,
    // Inclusive, disjoint Witness ID runs. Older manifests lack coverage.
    #[serde(default)]
    coverage: Option<Vec<(Id, Id)>>,
    version: u32,
}
#[derive(Default)]
pub struct Vector {
    domain: Hash,
    path: PathBuf,
    stamp: ProjectionManifest,
    profile: Hash,
    dim: usize,
    segments: Vec<Arc<Segment>>,
    pub bytes_loaded: u64,
}
#[derive(Clone)]
pub struct View {
    domain: Hash,
    path: PathBuf,
    segments: Vec<Arc<Segment>>,
    dim: usize,
    stamp: ProjectionManifest,
}
fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_added_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(tmp, path)?;
    #[cfg(unix)]
    fs::File::open(path.parent().context("parent")?)?.sync_all()?;
    Ok(())
}
fn write_segment(dir: &Path, kind: &str, rows: Vec<Row>) -> Result<Arc<Segment>> {
    let mut buf = Wire::default();
    for row in &rows {
        buf.bytes(&serde_json::to_vec(&row.owners)?);
        for f in &row.values {
            buf.0.extend(f.to_le_bytes())
        }
    }
    let name = format!("{kind}/{}.vec", hex::encode(buf.digest()));
    atomic(&dir.join(&name), &buf.0)?;
    Ok(Arc::new(Segment { name, rows }))
}
fn deny(path: &Path) -> Result<BTreeSet<Id>> {
    let latest = path
        .join("visibility")
        .read_dir()?
        .filter_map(|f| f.ok()?.file_name().to_str()?.parse::<Id>().ok())
        .max();
    Ok(if let Some(v) = latest {
        serde_json::from_slice(&fs::read(path.join("visibility").join(v.to_string()))?)?
    } else {
        BTreeSet::new()
    })
}
mod feed;
use feed::runs;
pub use feed::{append, pending};

pub(super) fn preflight(dir: &Path, p: &ErasurePlan, store: Hash) -> Result<()> {
    let root = dir.join("vector");
    if !root.try_exists()? {
        return Ok(());
    }
    ensure!(root.symlink_metadata()?.is_dir());
    for name in ["base", "delta", "visibility"] {
        let path = root.join(name);
        if path.try_exists()? {
            ensure!(path.symlink_metadata()?.is_dir());
        }
    }
    let v = Vector::open(dir)?;
    deny(&root)?;
    ensure!(
        (v.stamp.store_id == store || (v.stamp.store_id == [0; 32] && v.segments.is_empty()))
            && v.stamp.revocation_epoch <= p.epoch
            && v.stamp.input_seq <= p.base
    );
    for sub in ["", "base", "delta", "visibility"] {
        let path = root.join(sub);
        if !sub.is_empty() {
            for entry in path.read_dir()? {
                let entry = entry?;
                ensure!(
                    entry.file_type()?.is_file() && !entry.metadata()?.permissions().readonly()
                );
            }
        }
        let probe = path.join(format!(".purge-check-{}", std::process::id()));
        drop(fs::File::create_new(&probe)?);
        fs::remove_file(probe)?;
    }
    for name in ["manifest", "manifest.tmp"] {
        let path = root.join(name);
        if path.try_exists()? {
            ensure!(
                path.symlink_metadata()?.is_file() && !path.metadata()?.permissions().readonly()
            );
        }
    }
    Ok(())
}
impl Vector {
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("vector");
        for sub in ["base", "delta", "visibility"] {
            directory(&path.join(sub))?;
        }
        let mut v = Self {
            path,
            ..Default::default()
        };
        let manifest = v.path.join("manifest");
        if manifest.try_exists()? {
            let m = Disk::read(&v.path)?;
            v.stamp = m.stamp();
            v.profile = m.profile;
            v.dim = m.dim;
            v.domain = m.domain;
            for name in m.files {
                let file = name.split_once('/').context("bad segment")?.1;
                let bytes = fs::read(v.path.join(&name))?;
                v.bytes_loaded += bytes.len() as u64;
                ensure!(
                    hex::encode(hash(&bytes)) == file[..64],
                    "segment corruption"
                );
                let mut d = Decoder(&bytes);
                let mut rows = vec![];
                while !d.0.is_empty() {
                    let owners = serde_json::from_slice(d.bytes().context("owners")?)?;
                    let values = d
                        .take(v.dim * 4)
                        .context("vector")?
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|x| f32::from_le_bytes(*x))
                        .collect();
                    rows.push(Row { owners, values })
                }
                v.segments.push(Arc::new(Segment { name, rows }));
            }
        }
        Ok(v)
    }
    pub fn view(&self) -> View {
        View {
            domain: self.domain,
            segments: self.segments.clone(),
            path: self.path.clone(),
            dim: self.dim,
            stamp: self.stamp,
        }
    }
    pub fn files(&self) -> Vec<String> {
        self.segments.iter().map(|s| s.name.clone()).collect()
    }
    pub fn rows(&self) -> usize {
        self.segments.iter().map(|s| s.rows.len()).sum()
    }
    pub fn contains(&self, u: Id) -> bool {
        self.segments
            .iter()
            .any(|s| s.rows.iter().any(|r| r.owners.iter().any(|o| o.u == u)))
    }
    pub fn sample(&self) -> Option<(Id, Id, Vec<f32>)> {
        let r = self
            .segments
            .iter()
            .flat_map(|s| &s.rows)
            .find(|r| r.owners.len() == 1 && r.owners[0].label == "local")?;
        Some((r.owners[0].u, r.owners[0].w, r.values.clone()))
    }
    fn publish(&self) -> Result<()> {
        let m = Disk {
            domain: self.domain,
            store: self.stamp.store_id,
            seq: self.stamp.input_seq,
            root: self.stamp.input_root,
            epoch: self.stamp.revocation_epoch,
            version: VECTOR_VERSION,
            profile: self.profile,
            dim: self.dim,
            files: self.files(),
            coverage: Some(runs(
                self.segments
                    .iter()
                    .flat_map(|s| &s.rows)
                    .flat_map(|r| &r.owners)
                    .map(|o| (o.w, o.w))
                    .collect(),
            )),
        };
        atomic(&self.path.join("manifest"), &serde_json::to_vec(&m)?)?;
        for kind in ["base", "delta"] {
            let dir = self.path.join(kind);
            for f in dir.read_dir()? {
                let f = f?;
                let name = format!("{kind}/{}", f.file_name().to_string_lossy());
                if !m.files.contains(&name) {
                    fs::remove_file(f.path())?;
                }
            }
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
    pub(crate) fn deny_units(dir: &Path, p: &ErasurePlan) -> Result<()> {
        let path = dir.join("vector");
        if !path.exists() {
            return Ok(());
        }
        directory(&path.join("visibility"))?;
        let mut d = deny(&path)?;
        d.extend(&p.targets);
        atomic(
            &path.join("visibility").join((p.epoch + 1).to_string()),
            &serde_json::to_vec(&d)?,
        )
    }
    fn current_files(&self) -> Result<bool> {
        if !self.path.join("manifest").try_exists()? {
            return Ok(self.stamp == ProjectionManifest::default());
        }
        let m = Disk::read(&self.path)?;
        Ok(m.stamp() == self.stamp && m.files == self.files() && m.profile == self.profile)
    }
    fn update(&mut self, src: &Input<'_>, reset: bool) -> Result<()> {
        let _lock = lock_projections(self.path.parent().context("index")?)?;
        ensure!(reset || self.current_files()?, "reopen stale vector writer");
        let top = src.store.manifest(VECTOR_VERSION)?;
        let prior = if reset {
            ProjectionManifest::default()
        } else {
            self.stamp
        };
        src.store.check_prefix(&prior, &top)?;
        let initial = prior.builder_version == 0;
        ensure!(
            initial || self.profile == src.encoder.profile(),
            "encoder changed"
        );
        if top == prior {
            return Ok(());
        }
        let mut grouped: BTreeMap<Hash, Vec<Owner>> = BTreeMap::new();
        src.store.documents(prior.input_seq, top.input_seq, |doc| {
            for digest in src.encoder.chunks(&doc)? {
                grouped.entry(digest).or_default().push(Owner {
                    u: doc.u,
                    w: doc.w,
                    s: doc.seq,
                    ns: doc.ns.into(),
                    label: doc.access.into(),
                });
            }
            Ok(())
        })?;
        let mut next = Self {
            stamp: top,
            domain: src.store.domain()?,
            path: self.path.clone(),
            profile: src.encoder.profile(),
            bytes_loaded: self.bytes_loaded,
            ..Default::default()
        };
        if !initial {
            next.segments = self.segments.clone();
            next.dim = self.dim;
        }
        for p in src.store.erasures(prior.input_seq, top.input_seq)? {
            Self::deny_units(self.path.parent().context("directory")?, &p)?;
            next.rewrite(&p)?;
        }
        let mut rows = vec![];
        let kind = if initial { "base" } else { "delta" };
        for (digest, owners) in grouped {
            let values = src.encoder.vector(digest)?;
            if next.dim == 0 {
                next.dim = values.len()
            }
            ensure!(
                (1..=65536).contains(&next.dim)
                    && values.len() == next.dim
                    && values.iter().all(|x| x.is_finite())
            );
            rows.push(Row { owners, values });
            if rows.len() == 4096 {
                next.segments
                    .push(write_segment(&self.path, kind, std::mem::take(&mut rows))?);
            }
        }
        if !rows.is_empty() {
            next.segments.push(write_segment(&self.path, kind, rows)?);
        }
        ensure!(src.store.manifest(VECTOR_VERSION)? == top);
        next.publish()?;
        *self = next;
        Ok(())
    }
    fn rewrite(&mut self, p: &ErasurePlan) -> Result<()> {
        let dead: BTreeSet<_> = p.targets.iter().copied().collect();
        let mut keep = vec![];
        for seg in &self.segments {
            if !seg
                .rows
                .iter()
                .any(|r| r.owners.iter().any(|o| dead.contains(&o.u)))
            {
                keep.push(seg.clone());
                continue;
            }
            let mut rows = vec![];
            for r in &seg.rows {
                let owners: Vec<_> = r
                    .owners
                    .iter()
                    .filter(|o| !dead.contains(&o.u))
                    .cloned()
                    .collect();
                if !owners.is_empty() {
                    rows.push(Row {
                        owners,
                        values: r.values.clone(),
                    });
                }
            }
            if !rows.is_empty() {
                keep.push(write_segment(
                    &self.path,
                    seg.name.split_once('/').unwrap().0,
                    rows,
                )?);
            }
        }
        self.segments = keep;
        Ok(())
    }
}
impl Projection for Vector {
    type Source<'a> = Input<'a>;
    type Error = anyhow::Error;
    fn manifest(&self) -> &ProjectionManifest {
        &self.stamp
    }
    fn sync(&mut self, src: &Input<'_>) -> Result<()> {
        self.update(src, false)
    }
    fn rebuild(&mut self, src: &Input<'_>) -> Result<()> {
        self.update(src, true)
    }
    fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
        Self::deny_units(self.path.parent().context("directory")?, p)?;
        if !self.current_files()? {
            *self = Self::open(self.path.parent().context("directory")?)?;
        }
        self.rewrite(p)?;
        if self.stamp != ProjectionManifest::default() {
            self.publish()?;
        }
        Ok(p.digest())
    }
}
impl View {
    pub fn shares_base(&self, new: &Self) -> usize {
        self.segments
            .iter()
            .filter(|s| {
                s.name.starts_with("base/") && new.segments.iter().any(|n| Arc::ptr_eq(n, s))
            })
            .count()
    }
    pub fn stamp(&self) -> ProjectionManifest {
        self.stamp
    }
    pub fn scan(&self, plan: &ReadPlan, q: &[f32], k: usize) -> Result<Vec<(Id, f32)>> {
        ensure!(
            plan.physical_domain == self.domain
                && q.len() == self.dim
                && q.iter().all(|x| x.is_finite())
        );
        let denied = deny(&self.path)?;
        let mut hits = Vec::new();
        for row in self.segments.iter().flat_map(|seg| &seg.rows) {
            let mut score = None;
            for o in &row.owners {
                if denied.contains(&o.u) || o.s > plan.known_at || !allowed(plan, &o.ns, &o.label) {
                    continue;
                }
                let value = *score.get_or_insert_with(|| {
                    row.values.iter().zip(q).map(|(a, b)| a * b).sum::<f32>()
                });
                hits.push((o.w, value));
            }
        }
        hits.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut seen = BTreeSet::new();
        hits.retain(|(w, _)| seen.insert(*w));
        hits.truncate(k);
        Ok(hits)
    }
}
