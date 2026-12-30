use super::*;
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
