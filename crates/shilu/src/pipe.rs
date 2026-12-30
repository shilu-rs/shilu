use super::*;
use serde::Deserialize;
use std::{collections::BTreeMap, io::BufReader};

#[derive(Deserialize)]
pub(super) struct Record {
    mode: Option<String>,
    namespace: String,
    source: String,
    version: Option<String>,
    access: Option<String>,
    format: Option<Id>,
    parent_r: Option<Id>,
    auto_parent: Option<bool>,
    idempotency_key: Option<String>,
    #[serde(flatten)]
    body: Body,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Body {
    Single(Item),
    Pack { records: Vec<Item> },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    kind: Option<Id>,
    logical: Option<String>,
    family: Option<String>,
    text: String,
    #[serde(default)]
    observed_us: Id,
    occurred_from: Option<Id>,
    occurred_to: Option<Id>,
    private_meta: Option<Value>,
    #[serde(default)]
    bindings: Vec<Link>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    subject: String,
    role: Option<Id>,
    grade: Option<Id>,
    valid_from: Option<Id>,
    valid_to: Option<Id>,
}
fn jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    let input: Box<dyn BufRead> = if path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        Box::new(BufReader::new(fs::File::open(path)?))
    };
    input
        .lines()
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str(&line?).with_context(|| format!("JSONL line {}", i + 1))
        })
        .collect()
}
impl Record {
    fn revision(self) -> Result<(Hash, SourceRevision)> {
        let items = match self.body {
            Body::Single(item) => vec![item],
            Body::Pack { records } => {
                ensure!(
                    !records.is_empty() && records.iter().all(|r| r.logical.is_some()),
                    "packed records require logical IDs"
                );
                records
            }
        };
        let mut r = SourceRevision {
            namespace: self.namespace,
            source: self.source.into_bytes(),
            version: String::new(),
            parent: self.parent_r,
            format: self.format.unwrap_or(1),
            access: self.access.unwrap_or_else(|| "local".into()),
            raw: vec![],
            units: vec![],
        };
        ensure!(!r.access.is_empty(), "empty access");
        for item in items {
            item.append(&mut r)?;
        }
        r.version = self.version.unwrap_or_else(|| hex::encode(hash(&r.raw)));
        let mut key = Wire::default();
        key.bytes(b"jsonl/v1").bytes(r.namespace.as_bytes());
        if let Some(id) = self.idempotency_key {
            ensure!(!id.is_empty(), "empty idempotency key");
            key.i(1).bytes(id.as_bytes());
        } else {
            key.i(0).bytes(&r.source).bytes(r.version.as_bytes());
        }
        Ok((key.digest(), r))
    }
}
impl Item {
    fn append(self, r: &mut SourceRevision) -> Result<()> {
        ensure!(!self.text.is_empty(), "empty text");
        let logical = self
            .logical
            .as_ref()
            .map_or(r.source.as_slice(), |s| s.as_bytes());
        let mut u = Unit::text(logical, r.raw.len(), &self.text);
        if let Some(family) = self.family {
            ensure!(!family.is_empty(), "empty family");
            u.family = family.into_bytes();
        }
        u.kind = self.kind.unwrap_or(1);
        if let Some(meta) = self.private_meta {
            u.private = serde_json::to_vec(&meta)?;
        }
        let mut links = vec![];
        for b in self.bindings {
            ensure!(
                !b.subject.is_empty() && b.valid_from.zip(b.valid_to).is_none_or(|(a, b)| a < b),
                "invalid binding"
            );
            links.push(Binding {
                subject: b.subject.into_bytes(),
                role: b.role.unwrap_or(1),
                grade: b.grade.unwrap_or(1),
                span: None,
                from: b.valid_from,
                to: b.valid_to,
            });
        }
        ensure!(
            self.occurred_from
                .zip(self.occurred_to)
                .is_none_or(|(a, b)| a <= b),
            "invalid occurrence"
        );
        for w in &mut u.witnesses {
            w.kind = u.kind;
            w.observed = self.observed_us;
            w.occurred = (self.occurred_from, self.occurred_to);
            w.bindings.clone_from(&links);
        }
        r.raw.extend(self.text.as_bytes());
        r.units.push(u);
        Ok(())
    }
}
pub(super) struct Input {
    document: bool,
    rows: Vec<(bool, Hash, SourceRevision)>,
}
pub(super) fn parse(path: &Path) -> Result<Input> {
    let input = jsonl::<Record>(path)?;
    let document = input.len() == 1 && input[0].mode.as_deref() == Some("document");
    let mut rows = Vec::new();
    for row in input {
        ensure!(
            row.mode.is_none()
                || document && row.parent_r.is_none() && row.idempotency_key.is_none(),
            "expected a single document snapshot"
        );
        let auto = row.auto_parent == Some(true);
        let (key, revision) = row.revision()?;
        rows.push((auto, key, revision));
    }
    Ok(Input { document, rows })
}
pub(super) fn import(app: &mut App, input: Input) -> Result<()> {
    let document = input.document;
    let mut planned = BTreeMap::<(String, Vec<u8>), Id>::new();
    let mut seen_keys = BTreeMap::new();
    let mut next_revision = app.store.next_revision()?;
    let mut rows = Vec::new();
    for (auto_parent, key, mut revision) in input.rows {
        ensure!(app.grants.contains(&revision.namespace), "namespace denied");
        if document {
            ensure!(
                revision.units.iter().all(|u| u.logical == revision.source),
                "document logical must be path"
            );
            rows.push((key, revision));
            break;
        }
        app.store.normalize_file_replay(&mut revision)?;
        if auto_parent && revision.parent.is_none() && seen_keys.contains_key(&key) {
            revision.parent = seen_keys[&key];
        } else if auto_parent && revision.parent.is_none() {
            revision.parent = if let Some(parent) = app.store.revision_parent(
                &revision.namespace,
                &revision.source,
                &revision.version,
            )? {
                parent
            } else if let Some(parent) =
                planned.get(&(revision.namespace.clone(), revision.source.clone()))
            {
                Some(*parent)
            } else {
                app.store
                    .latest_revision(&revision.namespace, &revision.source)?
            };
        }
        if seen_keys.insert(key, revision.parent).is_none()
            && !app.store.has_idempotency_key(key)?
            && app
                .store
                .revision_parent(&revision.namespace, &revision.source, &revision.version)?
                .is_none()
        {
            planned.insert(
                (revision.namespace.clone(), revision.source.clone()),
                next_revision,
            );
            next_revision += 1;
        }
        rows.push((key, revision));
    }
    let tags = rows
        .iter()
        .flat_map(|(_, r)| r.units.iter().map(|u| (&r.namespace, &u.logical)))
        .map(|(ns, logical)| {
            app.store
                .tag("logical_record", ns, logical)
                .map(hex::encode)
        })
        .collect::<Result<Vec<_>>>()?;
    let (committed, inserted, ids) = if document {
        app.store.commit_document(&rows[0].1)?
    } else {
        app.store.commit_keyed_revisions(&rows)?
    };
    app.sync(false)?;
    let stamp = app.index.manifest();
    let witnesses: Vec<_> = ids.into_iter().flatten().collect();
    if stamp.revocation_epoch > 0 {
        for &w in &witnesses {
            ensure!(app.store.info(w)?.is_some(), "revoked receipt");
        }
    }
    let receipt = json!({"committed_s":committed,"searchable_s":stamp.input_seq,"inserted":inserted,
        "skipped_idempotent":rows.len()-inserted,"witness_ids":witnesses,"logical_tags":tags});
    // Preserve a single JSON response while observing the disclosure frame limit.
    disclose(&app.store, stamp, receipt)
}

#[derive(Default)]
pub struct Port(Option<(Store, PathBuf, fs::File)>);
impl Port {
    fn store(&self) -> Result<&Store> {
        Ok(&self.0.as_ref().context("closed")?.0)
    }
}
impl shilu_host::KernelPort for Port {
    fn open(&mut self, db: &Path, trust: &Path, init: bool) -> Result<()> {
        if init && !db.try_exists()? {
            Store::init(db, trust, [0; 32])?;
        }
        let gate = cli_gate(trust)?;
        gate.lock()?;
        let db = shilu_store::database_path(db)?;
        let mut store = Store::open(&db, trust, true)?;
        if init {
            store.set_performance_indexes(true)?;
        }
        gate.unlock()?;
        self.0 = Some((store, location(&db), gate));
        Ok(())
    }
    fn cursor_tag(&self, path_key: &str, m: &Value) -> Result<String> {
        let fields = "sha256 size parser_v lines policy resume"
            .split_whitespace()
            .map(|k| &m[k])
            .collect::<Vec<_>>();
        let data = serde_json::to_vec(&fields)?;
        Ok(hex::encode(self.store()?.tag(
            "session-cursor/v1",
            path_key,
            &data,
        )?))
    }
    fn store_id(&self) -> Result<Hash> {
        Ok(self.store()?.manifest(0)?.store_id)
    }
    fn head(&self, ns: &str, source: &str) -> Result<shilu_host::Head> {
        let s = self.store()?;
        let tag = s.tag("source", ns, source.as_bytes())?;
        use shilu_host::Head;
        Ok(match s.revision_at(ns, &tag, Id::MAX)? {
            None => Head::Absent,
            Some((_, false)) => Head::Revoked,
            Some((r, _)) => Head::Live(r),
        })
    }
    fn legacy_head(&self, ns: &str, source: &str, mark: &Value) -> Result<bool> {
        let Some(v) = mark["head"].as_str() else {
            return Ok(false);
        };
        let n = mark["revision"].as_u64().unwrap_or(1);
        let version = if n > 1 {
            format!("{v}:rev:{n}")
        } else {
            v.into()
        };
        self.store()?
            .matches_file_head(ns, source.as_bytes(), &version)
    }
    fn submit(&mut self, rows: Vec<shilu_host::Record>) -> Result<usize> {
        use shilu_host::Mode;
        let (s, _, gate) = self.0.as_mut().context("closed")?;
        let mode = rows.first().context("empty batch")?.mode;
        ensure!(rows.iter().all(|r| r.mode == mode) && (mode == Mode::Keyed || rows.len() == 1));
        let rows = rows
            .into_iter()
            .map(|r| (r.key, r.revision))
            .collect::<Vec<_>>();
        gate.lock()?;
        let result = match mode {
            Mode::Keyed => s.commit_keyed_revisions(&rows).map(|r| r.1),
            Mode::File => s
                .commit_files(std::slice::from_ref(&rows[0].1))
                .map(|r| r.1),
            Mode::Vault => s.commit_vault_note(&rows[0].1).map(|r| r.1),
        };
        gate.unlock()?;
        result
    }
    fn finish(&mut self) -> Result<()> {
        let (store, dir, gate) = self.0.as_mut().context("closed")?;
        gate.lock()?;
        let result = Index::open(dir).and_then(|mut i| i.sync(store));
        gate.unlock()?;
        result
    }
    fn health(&self, db: &Path, trust: &Path) -> Result<Value> {
        let s = Store::open(db, trust, false)?;
        let head = s.manifest(LEXICAL_VERSION)?;
        let mut slots = BTreeMap::new();
        let mut denied = BTreeSet::new();
        s.actions(0, head.input_seq, |a| {
            for w in a.witnesses() {
                if s.witness_erased(w)? || !s.body_visible(w)? {
                    denied.insert(w);
                }
            }
            slots
                .entry((a.scope.clone(), a.subject, a.key.clone()))
                .or_insert_with(Vec::new)
                .push(a);
            Ok(())
        })?;
        let valid_at = now_us()?;
        let active: usize = slots
            .iter()
            .map(|((scope, subject, key), a)| {
                resolve_state(
                    a,
                    &StateQuery {
                        scope,
                        subject: *subject,
                        key,
                        valid_at,
                        known_at: head.input_seq,
                        min_authority: 1,
                        denied_witnesses: &denied,
                    },
                )
                .active
                .len()
            })
            .sum();
        Ok(
            json!({"ok":true,"store_id":hex::encode(head.store_id),"waterline":head.input_seq,"active_decisions":active}),
        )
    }
}
#[cfg(test)]
#[path = "../tests/unit/pipe.rs"]
mod tests;
