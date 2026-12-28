use super::*;
use std::ops::Range;
type Index = HashMap<String, Id>;
fn span(v: &Value, raw: &[u8], digest: &str) -> Result<Range<usize>> {
    let a = v["start_byte"].as_u64().context("start_byte")? as usize;
    let b = v["end_byte"].as_u64().context("end_byte")? as usize;
    ensure!(
        a < b && b <= raw.len() && hex::encode(hash(&raw[a..b])) == v[digest],
        "v6 {digest} or range"
    );
    Ok(a..b)
}
fn one(logical: Vec<u8>, span: Range<usize>, kind: i64, seq: Id) -> Unit {
    let mut w = Witness::new(span, kind);
    w.legacy = Some(seq);
    Unit {
        family: logical.clone(),
        logical,
        kind,
        ranges: vec![],
        private: vec![],
        witnesses: vec![w],
    }
}
fn own(unit: &mut Unit, start: usize, end: usize) {
    if let Some(last) = unit.ranges.last_mut()
        && last.end == start
    {
        last.end = end
    } else {
        unit.ranges.push(start..end)
    }
}
fn media(v: &Value, cache: &Connection, args: &Args, stats: &mut Stats) -> Result<()> {
    stats.media += 1;
    let size = v["byte_len"].as_u64().context("asset size")?;
    let digest = string(v, "asset_sha256")?;
    let family = string(v, "asset_family_id")?.replace(':', "_");
    ensure!(
        family
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    );
    let mut candidates = vec![];
    if let Some(dir) = &args.managed {
        for ext in [
            "jpg", "png", "jpeg", "webp", "pdf", "wav", "mp3", "mp4", "m4a", "aac", "ogg", "flac",
            "bin", "bmp",
        ] {
            candidates.push((dir.clone(), PathBuf::from(format!("{family}.{ext}"))))
        }
    }
    let managed_count = candidates.len();
    let mut st = cache.prepare_cached(
        "SELECT root_path,rel_path FROM asset_path_hints WHERE asset_sha256=? AND byte_len=?",
    )?;
    for hint in st.query_map(rusqlite::params![digest, size], |r| {
        Ok((
            PathBuf::from(r.get::<_, String>(0)?),
            PathBuf::from(r.get::<_, String>(1)?),
        ))
    })? {
        let (root, rel) = hint?;
        if args.asset_root.contains(&root) {
            candidates.push((root, rel))
        }
    }
    let hints = candidates.len() - managed_count;
    let mut found = false;
    for (root, rel) in candidates {
        if rel
            .components()
            .any(|p| !matches!(p, std::path::Component::Normal(_)))
        {
            continue;
        }
        let p = root.join(rel);
        if let Ok(real) = p.canonicalize()
            && real.starts_with(&root)
            && let Ok(f) = fs::File::open(real)
            && let Ok(m) = f.metadata()
            && m.is_file()
            && m.len() == size
        {
            found = true;
            stats.accessible += 1;
            break;
        }
    }
    if !found {
        let reason = if hints == 0 {
            "no matching authorized hint or managed file"
        } else {
            "unavailable or length changed"
        };
        *stats
            .unresolved
            .entry(format!("{reason} / {}", string(v, "media_mime")?))
            .or_default() += 1;
    }
    Ok(())
}
#[derive(Default)]
pub struct Map {
    pub ids: Index,
    pub tombstones: HashSet<Id>,
    pub media_parents: Vec<(Id, String)>,
    pub derived: Vec<(Id, String)>,
}
pub fn migrate(
    db: &Connection,
    cache: Option<&Connection>,
    args: &Args,
    l: &mut Ledger,
    writer: &mut Writer<'_>,
    stats: &mut Stats,
) -> Result<Map> {
    let mut map = Map::default();
    let mut rev_ids = Index::new();
    let mut seen_sources = HashSet::new();
    let mut seen_blobs = HashSet::new();
    let mut media_refs = vec![];
    let mut tombstones = Vec::new();
    let hard: HashMap<_, _> = l
        .rules
        .iter()
        .filter(|r| r.data["mode"] == "hard_forget")
        .map(|r| (r.seq, r.data["target_key"].as_str().unwrap_or_default()))
        .collect();
    for (k, rev) in std::mem::take(&mut l.revs).into_iter().enumerate() {
        if k % 10000 == 0 {
            eprintln!("revision {k}")
        }
        let v = &rev.data;
        let rid = string(v, "revision_id")?;
        let src = string(v, "source_id")?;
        let source = l.sources.get(src).context("missing source")?;
        let ns = string(&source.data, "namespace")?;
        let digest = string(v, "blob_sha256")?;
        let blob = l.blobs.get(digest).context("missing blob")?;
        let erased = l.erased.get(digest);
        let audit = l.audit.contains(ns);
        // A nonempty synthetic span carries only the original logical identity until
        // native revocation removes both its pieces and its key. Never open erased input.
        let raw = if erased.is_some() {
            vec![0]
        } else {
            let b = input::plaintext(db, blob)?;
            stats.raw += b.len();
            b
        };
        let mut units = vec![];
        let mut points = vec![];
        let mut keys = vec![];
        let mut occurrences = l.occurrences.remove(rid).unwrap_or_default();
        ensure!(
            erased.is_none()
                || (occurrences.len() == 1 && occurrences[0].data["context_meta"].is_null()),
            "unsupported erased layout"
        );
        ensure!(!audit || occurrences.is_empty(), "audit layout");
        occurrences.sort_by_key(|x| x.data["start_byte"].as_i64());
        for (i, o) in occurrences.iter().enumerate() {
            let data = &o.data;
            let body = if erased.is_some() {
                0..1
            } else {
                span(data, &raw, "quote_sha256")?
            };
            let mut ident = Wire::default();
            ident
                .bytes(string(data, "record_id")?.as_bytes())
                .bytes(string(data, "quote_sha256")?.as_bytes());
            let mut unit = one(ident.0, body.clone(), 1, o.seq);
            unit.family = string(data, "record_id")?.as_bytes().to_owned();
            let w = &mut unit.witnesses[0];
            w.observed = data["observed_utc_us"].as_i64().unwrap_or(0);
            w.occurred = (
                data["occurred_from_utc_us"].as_i64(),
                data["occurred_to_utc_us"].as_i64(),
            );
            points.push((body, i));
            if !data["context_meta"].is_null() {
                points.push((span(&data["context_meta"], &raw, "sha256")?, i));
                stats.contexts += 1
            }
            pack::add(&mut unit.private, o, stats)?;
            keys.push((string(data, "occurrence_id")?.to_owned(), i));
            units.push(unit);
        }
        if audit {
            units.push(one(rid.as_bytes().to_vec(), 0..raw.len(), 12, rev.seq));
            points.push((0..raw.len(), 0));
            stats.audit_journals += 1;
        }
        let asset = units.is_empty();
        if asset {
            ensure!(
                string(v, "media_type")?.starts_with("application/vnd.boatmem.media-witness"),
                "no occurrence on text"
            );
            let manifest: Value = serde_json::from_slice(&raw)?;
            media(&manifest, cache.context("missing cache")?, args, stats)?;
            let mut unit = one(
                string(&manifest, "opaque_asset_id")?.as_bytes().to_vec(),
                0..raw.len(),
                2,
                rev.seq,
            );
            unit.family = string(&manifest, "asset_family_id")?.as_bytes().to_vec();
            unit.witnesses[0].observed = manifest["observed_utc_us"].as_i64().unwrap_or(0);
            if let Some(parent) = manifest["parent_occurrence_id"].as_str() {
                media_refs.push((rid.to_owned(), parent.to_owned()))
            }
            units.push(unit);
            points.push((0..raw.len(), 0));
        }
        // The framing prefix immediately before each span belongs to that record.
        // Explicit quote and context ranges must never overlap. Final suffix goes to the last owner.
        points.sort_by_key(|(x, _)| x.start);
        let mut cursor = 0;
        for (x, i) in &points {
            ensure!(x.start >= cursor, "overlapping quote/context");
            stats.framing += x.start - cursor;
            own(&mut units[*i], cursor, x.end);
            cursor = x.end;
        }
        if cursor < raw.len() {
            stats.framing += raw.len() - cursor;
            own(
                &mut units[points.last().context("layout")?.1],
                cursor,
                raw.len(),
            )
        }
        let mut anchor_map = HashMap::new();
        for a in l.anchors.remove(rid).unwrap_or_default() {
            let x = if erased.is_some() {
                0..1
            } else {
                span(&a.data, &raw, "quote_sha256")?
            };
            let i = points[points
                .partition_point(|(p, _)| p.end <= x.start)
                .min(points.len() - 1)]
            .1;
            let unit = &mut units[i];
            if args.profile == Profile::Companion && !asset && !audit {
                let quote = &unit.witnesses[0].span;
                ensure!(
                    x.start >= quote.start && x.end <= quote.end,
                    "anchor outside witness"
                );
            }
            let id = string(&a.data, "anchor_id")?.to_owned();
            let mut w = Witness::new(x, 3);
            w.legacy = Some(a.seq);
            anchor_map.insert(id.clone(), (i, unit.witnesses.len()));
            keys.push((id, i));
            unit.witnesses.push(w);
            pack::add(&mut unit.private, &a, stats)?;
        }
        for (i, o) in occurrences.iter().enumerate() {
            for b in l
                .bindings
                .remove(string(&o.data, "occurrence_id")?)
                .unwrap_or_default()
            {
                let d = &b.data;
                let (owner, index) = anchor_map
                    .get(string(d, "span_anchor_id")?)
                    .context("missing span anchor")?;
                ensure!(*owner == i, "cross-unit binding");
                let role = match string(d, "role")? {
                    "speaker" => 1,
                    "mentioned" => 2,
                    _ => bail!("unmapped binding role"),
                };
                let grade = match string(d, "identity_grade")? {
                    "confirmed" => 2,
                    "source_reported" => 1,
                    "inferred" if args.profile == Profile::Companion => 0,
                    _ => bail!("unmapped grade"),
                };
                units[i].witnesses[0].bindings.push(Binding {
                    subject: string(d, "entity_id")?.as_bytes().to_vec(),
                    role,
                    grade,
                    span: Some(*index),
                    from: d["effective_from_utc_us"].as_i64(),
                    to: d["effective_to_utc_us"].as_i64(),
                });
                pack::add(&mut units[i].private, &b, stats)?;
            }
        }
        let frame = &mut units[0].private;
        if seen_sources.insert(src.to_owned()) {
            pack::add(frame, source, stats)?
        }
        if seen_blobs.insert(digest.to_owned()) {
            pack::add(frame, blob, stats)?
        }
        pack::add(frame, &rev, stats)?;
        pack::add(frame, &l.receipts.remove(rid).context("receipt")?, stats)?;
        let parent = v["parent_revision_id"]
            .as_str()
            .map(|p| rev_ids.get(p).copied().context("parent revision"))
            .transpose()?;
        let rev = SourceRevision {
            namespace: ns.to_owned(),
            source: src.as_bytes().to_vec(),
            version: string(v, "upstream_version")?.to_owned(),
            parent,
            format: if audit {
                12
            } else if asset {
                2
            } else {
                1
            },
            access: if audit || erased.is_some() {
                "audit"
            } else {
                "local"
            }
            .into(),
            raw,
            units,
        };
        stats.account(&rev);
        let ins = writer
            .commit_revision(&rev)
            .with_context(|| format!("v6 revision ordinal {k}"))?;
        ensure!(rev_ids.insert(rid.to_owned(), ins.revision).is_none());
        for (id, i) in keys {
            ensure!(
                map.ids.insert(id, ins.first_unit + i as Id).is_none(),
                "duplicate identity"
            )
        }
        ensure!(map.ids.insert(rid.to_owned(), ins.first_unit).is_none());
        if let Some(seq) = erased {
            tombstones.push((ins.first_unit, *seq));
        }
    }
    for (r, id) in media_refs {
        map.media_parents.push((map.ids[&r], id))
    }
    ensure!(
        l.bindings.is_empty()
            && l.anchors.is_empty()
            && l.occurrences.is_empty()
            && l.receipts.is_empty()
            && seen_sources.len() == l.sources.len(),
        "unclaimed record"
    );
    for x in std::mem::take(&mut l.extra) {
        let v = &x.data;
        let (kind, key) = match x.table.as_str() {
            "memory_item" => (4, "item_id"),
            "memory_edge" => (5, "edge_id"),
            "entity_ref" => (6, "entity_id"),
            "entity_alias" => (7, "alias_id"),
            "observation" => (8, "observation_id"),
            _ => bail!("unmapped object"),
        };
        let id = string(v, key)?;
        let mut private = vec![];
        pack::add(&mut private, &x, stats)?;
        let erased = v["body_blob_sha256"].as_str().and_then(|d| l.erased.get(d));
        let raw = if let Some(d) = v["body_blob_sha256"].as_str() {
            let blob = l.blobs.get(d).context("missing body")?;
            if seen_blobs.insert(d.to_owned()) {
                pack::add(&mut private, blob, stats)?
            }
            if erased.is_some() {
                vec![0]
            } else {
                let bytes = input::plaintext(db, blob)?;
                stats.raw += bytes.len();
                bytes
            }
        } else {
            serde_json::to_vec(v)?
        };
        let mut unit = one(id.as_bytes().to_vec(), 0..raw.len(), kind, x.seq);
        own(&mut unit, 0, raw.len());
        let mut refs = vec![];
        for a in l.links.remove(id).unwrap_or_default() {
            for k in ["occurrence_id", "anchor_id", "input_id"] {
                if let Some(p) = a.data[k].as_str() {
                    refs.push(p.to_owned())
                }
            }
            pack::add(&mut private, &a, stats)?;
        }
        if let Some(p) = v["basis_anchor_id"].as_str() {
            refs.push(p.to_owned())
        }
        if kind == 5 {
            for k in ["from_id", "to_id"] {
                refs.push(string(v, k)?.to_owned())
            }
            if v["authority_grade"] == "agent" && v["edge_kind"] == "evolves_replaces" {
                stats.agent.push(json!({"seq":x.seq,"edge_digest":hex::encode(hash(serde_json::to_vec(v)?)),"grade":"agent","kind":"evolves_replaces","mapped":"historical_witness","authority_granted":false}))
            }
        }
        unit.private = private;
        unit.witnesses[0].occurred = (
            v["occurred_from_utc_us"].as_i64(),
            v["occurred_to_utc_us"].as_i64(),
        );
        if let Some(subject) = v["subject_key"].as_str() {
            unit.witnesses[0].bindings.push(Binding {
                subject: subject.as_bytes().to_vec(),
                role: 3,
                grade: 0,
                span: None,
                from: v["valid_from_utc_us"].as_i64(),
                to: v["valid_to_utc_us"].as_i64(),
            })
        }
        let rev = SourceRevision {
            namespace: format!("legacy.{}", x.table),
            source: id.as_bytes().to_vec(),
            version: x.seq.to_string(),
            parent: None,
            format: kind,
            access: if erased.is_some() || l.retracted.contains(id) {
                "audit"
            } else {
                "local"
            }
            .into(),
            raw,
            units: vec![unit],
        };
        stats.account(&rev);
        let ins = writer.commit_revision(&rev)?;
        ensure!(map.ids.insert(id.to_owned(), ins.first_unit).is_none());
        if let Some(seq) = erased {
            tombstones.push((ins.first_unit, *seq));
        }
        for p in refs {
            map.derived.push((ins.first_unit, p))
        }
    }
    ensure!(
        seen_blobs.len() == l.blobs.len() && l.links.is_empty(),
        "unclaimed v6 payload or evidence"
    );
    for (u, id) in map.derived.iter().chain(map.media_parents.iter()) {
        let dst = *map.ids.get(id).context("unresolved evidence reference")?;
        writer.dependency(&Dependency {
            src: *u,
            dst,
            relation: Relation::DependsOn,
        })?;
    }
    for (src, seq) in tombstones {
        map.tombstones.insert(src);
        let dst = *map
            .ids
            .get(*hard.get(&seq).context("missing hard rule")?)
            .context("missing hard target")?;
        if src != dst {
            writer.dependency(&Dependency {
                src,
                dst,
                relation: Relation::DependsOn,
            })?;
        }
    }
    Ok(map)
}
