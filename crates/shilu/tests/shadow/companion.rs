//! Optional shadow inventory. Both the complete quote and every chunk must match.
use super::*;
type Chunks = HashMap<Hash, BTreeSet<(usize, usize, Hash)>>;
pub(super) struct Inventory {
    public: HashSet<String>,
    chunks: Chunks,
}
impl Inventory {
    pub(super) fn read(v: &rusqlite::Connection) -> Result<Option<Self>> {
        let Some(path) = std::env::var_os("M2_POLICY") else {
            return Ok(None);
        };
        let policy: Value = serde_json::from_slice(&fs::read(path)?)?;
        let public = policy["namespaces"]
            .as_array()
            .context("policy")?
            .iter()
            .filter(|r| r["class"] == "keep_public_witness")
            .map(|r| {
                r["namespace"]
                    .as_str()
                    .context("namespace")
                    .map(str::to_owned)
            })
            .collect::<Result<_>>()?;
        let (id, root, seq): (String, String, Id) = v.query_row(
            "SELECT store_id,prefix_root,built_through_seq FROM projection_vector_meta",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        ensure!(
            policy["source_store_id"] == id
                && policy["head_tx_root"] == root
                && policy["head_tx_seq"] == seq,
            "vector source mismatch"
        );
        let mut chunks = Chunks::new();
        let mut st=v.prepare("SELECT quote_sha256,start_byte,end_byte,text_sha256 FROM units JOIN unit_chunks USING(doc_id)")?;
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            let h = |i: usize| -> Result<Hash> {
                hex::decode(row.get::<_, String>(i)?)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("digest"))
            };
            chunks
                .entry(h(0)?)
                .or_default()
                .insert((row.get(1)?, row.get(2)?, h(3)?));
        }
        Ok(Some(Self { public, chunks }))
    }
    pub(super) fn matched(
        &self,
        d: &shilu_store::Document<'_>,
        vectors: &HashMap<Hash, Vec<u8>>,
    ) -> Result<Vec<Hash>> {
        if d.access != "local" || !self.public.contains(d.ns) {
            return Ok(vec![]);
        }
        let mut out = vec![];
        if let Some(chunks) = self.chunks.get(&hash(d.bytes)) {
            for &(a, b, h) in chunks {
                ensure!(
                    a < b && b <= d.bytes.len() && hash(&d.bytes[a..b]) == h,
                    "chunk mismatch"
                );
                if vectors.contains_key(&h) {
                    out.push(h);
                }
            }
        }
        Ok(out)
    }
}

#[test]
#[ignore]
fn erasure_fixtures() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let mut store = Store::open(&db, &r.join("trust"), true)?;
    let mut ids = vec![];
    store.commit_revisions(hash("pack"), hash("pack"), |wr| {
        let mut packed = SourceRevision::text("benchmark.pack", b"pack", "1", "x");
        packed.units.clear();
        packed.raw.clear();
        for i in 0..2304 {
            let key = format!("row-{i}");
            packed
                .units
                .push(Unit::text(key.as_bytes(), packed.raw.len(), &key));
            packed.raw.extend_from_slice(key.as_bytes());
        }
        ids.push(wr.commit_revision(&packed)?.first_unit);
        for i in 0..24 {
            let repeat =
                SourceRevision::text("benchmark.pack", b"repeat", &i.to_string(), "repeat");
            let id = wr.commit_revision(&repeat)?.first_unit;
            if i == 0 {
                ids.push(id);
            }
        }
        Ok(())
    })?;
    let mut experiments = vec![];
    for ((name, n), id) in [("pack", 1), ("repeat", 24)].into_iter().zip(ids) {
        experiments.push(json!({"name":name,"direct_copies":n,"pack_size":2304,"selector":hex::encode(store.logical_record(id)?)}));
    }
    Index::open(&location(&db))?.sync(&store)?;
    save(&r, "ERASURE_PROOF", json!({"experiments":experiments}))
}
