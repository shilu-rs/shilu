//! External f32 feed. Coverage is metadata, independent of segment payloads.
use super::*;
use std::io::{Read, Seek, SeekFrom};

pub(super) fn runs(mut ids: Vec<(Id, Id)>) -> Vec<(Id, Id)> {
    ids.sort_unstable();
    let mut out: Vec<(Id, Id)> = vec![];
    for (a, b) in ids {
        if let Some(last) = out.last_mut()
            && a <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(b);
        } else {
            out.push((a, b));
        }
    }
    out
}
impl Disk {
    pub(super) fn read(path: &Path) -> Result<Self> {
        let m: Self = serde_json::from_slice(&fs::read(path.join("manifest"))?)?;
        ensure!(
            m.version == VERSION
                && ((1..=65536).contains(&m.dim) || (m.files.is_empty() && m.dim == 0)),
            "invalid vector manifest"
        );
        for name in &m.files {
            let (kind, file) = name.split_once('/').context("bad segment")?;
            ensure!(
                matches!(kind, "base" | "delta")
                    && file.len() == 68
                    && file.ends_with(".vec")
                    && file.as_bytes()[..64].iter().all(u8::is_ascii_hexdigit)
            );
            ensure!(path.join(name).is_file(), "missing segment");
        }
        Ok(m)
    }
    pub(super) fn stamp(&self) -> ProjectionManifest {
        ProjectionManifest {
            store_id: self.store,
            input_seq: self.seq,
            input_root: self.root,
            revocation_epoch: self.epoch,
            builder_version: self.version,
        }
    }
    fn checked(
        path: &Path,
        store: &Store,
        plan: &ReadPlan,
        profile: Option<Hash>,
        top: &ProjectionManifest,
    ) -> Result<Self> {
        let domain = store.domain()?;
        ensure!(
            domain == plan.physical_domain && plan.capability == "local",
            "policy"
        );
        let initial = || Self {
            domain,
            store: top.store_id,
            profile: profile.unwrap_or_else(|| hash("default")),
            version: VERSION,
            coverage: Some(vec![]),
            ..Default::default()
        };
        if !path.join("manifest").try_exists()? {
            return Ok(initial());
        }
        let m = Self::read(path)?;
        if m.store == [0; 32]
            && m.domain == [0; 32]
            && m.dim == 0
            && m.files.is_empty()
            && m.seq == 0
        {
            // A pre-feed purge could publish an uninitialized, empty vector.
            return Ok(initial());
        }
        ensure!(
            m.domain == domain && profile.is_none_or(|p| p == m.profile),
            "vector domain or profile mismatch"
        );
        store.check_prefix(&m.stamp(), top)?;
        Ok(m)
    }
    fn ranges(&mut self, path: &Path) -> Result<Vec<(Id, Id)>> {
        if let Some(ranges) = self.coverage.take() {
            ensure!(
                ranges.iter().all(|&(a, b)| a > 0 && a <= b)
                    && ranges.windows(2).all(|r| r[0].1 < r[1].0),
                "invalid vector coverage"
            );
            return Ok(ranges);
        }
        // Pre-feed manifests: seek over f32 payloads and read only owner frames.
        let mut ids = vec![];
        for name in &self.files {
            let mut f = fs::File::open(path.join(name))?;
            let end = f.metadata()?.len();
            let mut pos = 0;
            while pos < end {
                let mut len = [0; 8];
                f.read_exact(&mut len)?;
                let len = u64::from_be_bytes(len);
                ensure!(len <= end - pos - 8, "bad owners");
                let mut frame = Vec::new();
                (&mut f).take(len).read_to_end(&mut frame)?;
                let owners: Vec<Owner> = serde_json::from_slice(&frame)?;
                ids.extend(owners.into_iter().map(|o| (o.w, o.w)));
                pos = f.seek(SeekFrom::Current((self.dim * 4) as i64))?;
                ensure!(pos <= end, "truncated vector");
            }
        }
        Ok(runs(ids))
    }
}

fn visible(
    store: &Store,
    plan: &ReadPlan,
    denied: &BTreeSet<Id>,
    w: Id,
) -> Result<Option<shilu_store::Info>> {
    Ok(store.info(w)?.filter(|i| {
        i.seq <= plan.known_at && !denied.contains(&i.u) && allowed(plan, &i.ns, &i.access)
    }))
}
fn denied(path: &Path) -> Result<BTreeSet<Id>> {
    if path.try_exists()? {
        deny(path)
    } else {
        Ok(BTreeSet::new())
    }
}

/// Append at most one immutable delta. Replays skip covered witnesses.
pub fn append(
    index: &Index,
    store: &Store,
    plan: &ReadPlan,
    profile: Option<Hash>,
    input: Vec<(Id, Vec<f32>)>,
) -> Result<usize> {
    let _guard = index.projection_lock()?;
    let top = store.manifest(VERSION)?;
    ensure!(
        *index.manifest() == top && manifest(&index.db)? == top,
        "stale index"
    );
    let path = index.path().join("vector");
    let mut m = Disk::checked(&path, store, plan, profile, &top)?;
    let ranges = m.ranges(&path)?;
    let denied = denied(&path)?;
    let mut rows = vec![];
    let mut ids = BTreeSet::new();
    for (w, values) in input {
        let i = visible(store, plan, &denied, w)?.context("unavailable witness")?;
        ensure!(ids.insert(w), "duplicate witness");
        if m.dim == 0 {
            m.dim = values.len();
        }
        ensure!(
            (1..=65536).contains(&m.dim)
                && values.len() == m.dim
                && values.iter().all(|v| v.is_finite()),
            "invalid vector"
        );
        if ranges
            .get(ranges.partition_point(|&(_, b)| b < w))
            .is_some_and(|&(a, _)| a <= w)
        {
            continue;
        }
        rows.push(Row {
            owners: vec![Owner {
                u: i.u,
                w,
                s: i.seq,
                ns: i.ns,
                label: i.access,
            }],
            values,
        });
    }
    let n = rows.len();
    ensure!(m.dim > 0, "empty initial vector input");
    for sub in ["base", "delta", "visibility"] {
        directory(&path.join(sub))?;
    }
    if n > 0 {
        m.files
            .push(write_segment(&path, "delta", rows)?.name.clone());
    }
    m.coverage = Some(runs(
        ranges
            .into_iter()
            .chain(ids.into_iter().map(|w| (w, w)))
            .collect(),
    ));
    m.seq = top.input_seq;
    m.root = top.input_root;
    m.epoch = top.revocation_epoch;
    ensure!(store.manifest(VERSION)? == top, "head moved during append");
    atomic(&path.join("manifest"), &serde_json::to_vec(&m)?)?;
    Ok(n)
}

/// Stream coordinates only. Skip whole covered runs via doc's integer primary key.
pub fn pending(
    dir: &Path,
    store: &Store,
    plan: &ReadPlan,
    profile: Option<Hash>,
    limit: Option<usize>,
    out: &mut impl Write,
) -> Result<()> {
    let top = store.manifest(VERSION)?;
    if top.input_seq == 0 && !dir.join("read.db").try_exists()? {
        return Ok(());
    }
    let db = Connection::open_with_flags(
        dir.join("read.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    ensure!(manifest(&db)? == top, "stale index");
    let path = dir.join("vector");
    let mut m = Disk::checked(&path, store, plan, profile, &top)?;
    let ranges = m.ranges(&path)?;
    let denied = denied(&path)?;
    if limit == Some(0) {
        return Ok(());
    }
    let scope = crate::query::scopes(plan)?;
    let first_gap_low = ranges
        .first()
        .filter(|&&(a, _)| a == 1)
        .map_or(0, |&(_, b)| b);
    let mut st = db.prepare(
        "SELECT w FROM doc WHERE w>? AND label=? AND instr(?,','||hex(ns)||',')>0 ORDER BY w",
    )?;
    let mut rows = st.query(params![first_gap_low, plan.capability, scope])?;
    let mut idx = 0;
    let mut emitted = 0;
    while let Some(row) = rows.next()? {
        let w = row.get(0)?;
        while idx < ranges.len() && ranges[idx].1 < w {
            idx += 1;
        }
        if idx < ranges.len() && ranges[idx].0 <= w {
            continue;
        }
        if let Some(i) = visible(store, plan, &denied, w)? {
            let frame = serde_json::json!({"witness_id":w,"kind":i.kind,"start_byte":i.start,"end_byte":i.start+i.len,"offset":0,"length":i.len,"revocation_epoch":top.revocation_epoch});
            store.final_disclosure(&top, &[w], format!("{frame}\n").as_bytes(), out)?;
            emitted += 1;
            if limit.is_some_and(|n| emitted >= n) {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_keeps_holes_and_merges_replays() {
        assert_eq!(
            runs(vec![(7, 8), (2, 2), (3, 4), (2, 3), (8, 8), (10, 10)]),
            [(2, 4), (7, 8), (10, 10)]
        );
    }
}
