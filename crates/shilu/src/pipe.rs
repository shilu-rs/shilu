use super::*;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::BufReader,
};

#[derive(Deserialize)]
struct Record {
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Embedding {
    witness_id: Id,
    vector: Vec<f32>,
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
pub(super) fn import(app: &mut App, path: &Path) -> Result<()> {
    let mut planned = BTreeMap::<(String, Vec<u8>), Id>::new();
    let mut seen_keys = BTreeSet::new();
    let mut next_revision = app.store.next_revision()?;
    let mut rows = Vec::new();
    for row in jsonl::<Record>(path)? {
        ensure!(app.grants.contains(&row.namespace), "namespace denied");
        let auto_parent = row.auto_parent == Some(true);
        let (key, mut revision) = row.revision()?;
        if auto_parent && revision.parent.is_none() {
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
        if seen_keys.insert(key) && !app.store.has_idempotency_key(key)? {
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
    let (committed, inserted, ids) = app.store.commit_keyed_revisions(&rows)?;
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
    let mut out = io::stdout().lock();
    for chunk in format!("{receipt}\n").as_bytes().chunks(6000) {
        app.store.final_disclosure(stamp, &[], chunk, &mut out)?;
    }
    Ok(())
}
pub(super) fn vectors(app: &mut App, path: &Path, profile: Option<Hash>) -> Result<()> {
    let input = jsonl::<Embedding>(path)?
        .into_iter()
        .map(|e| (e.witness_id, e.vector))
        .collect::<Vec<_>>();
    let count = input.len();
    let p = Request::default().plan(&app.store, &app.grants)?;
    app.sync(false)?;
    let n = vector::append(&app.index, &app.store, &p, profile, input)?;
    let stamp = app.index.manifest();
    let receipt = json!({"searchable_s":stamp.input_seq,"inserted":n,"skipped_idempotent":count-n});
    app.store.final_disclosure(
        stamp,
        &[],
        format!("{receipt}\n").as_bytes(),
        &mut io::stdout().lock(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utf8_spans_and_metadata() -> Result<()> {
        let mut row = json!({"namespace":"x","source":"y","text":format!("{}界Rust","a".repeat(4095)),
            "logical":"one","family":"chat","observed_us":11,"occurred_from":5,"occurred_to":9,
            "bindings":[{"subject":"甲","role":3,"grade":4,"valid_from":1,"valid_to":2},{"subject":"乙"}],
            "private_meta":{"flag":true}});
        let (_, r) = serde_json::from_value::<Record>(row.clone())?.revision()?;
        let unit = &r.units[0];
        assert_eq!(unit.logical, b"one");
        assert_eq!(unit.family, b"chat");
        assert_eq!(unit.private, br#"{"flag":true}"#);
        assert_eq!(unit.witnesses.len(), 2);
        assert_eq!(unit.witnesses[0].span, 0..4095);
        assert_eq!(&r.raw[unit.witnesses[1].span.clone()], "界Rust".as_bytes());
        for w in &unit.witnesses {
            assert_eq!((w.observed, w.occurred), (11, (Some(5), Some(9))));
            assert_eq!(w.bindings.len(), 2);
            let b = &w.bindings[0];
            assert_eq!((b.role, b.grade, b.from, b.to), (3, 4, Some(1), Some(2)));
        }
        row["text"] = json!("");
        assert!(serde_json::from_value::<Record>(row)?.revision().is_err());
        Ok(())
    }
}
