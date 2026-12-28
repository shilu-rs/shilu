//! Offline inventory and revocation reconciliation. Finish all checks before opening a DEK.
use super::*;

pub fn side(args: &Args, name: &str, meta: &str) -> Result<Option<Connection>> {
    let path = args.input.join(name);
    if args.profile == Profile::Companion && !path.try_exists()? {
        return Ok(None);
    }
    let db = input::snapshot(&path)?;
    if meta == "sidecar_meta" || args.profile == Profile::Companion {
        ensure!(
            db.query_row(
                &format!("SELECT value FROM {meta} WHERE key='store_id'"),
                [],
                |r| r.get::<_, String>(0)
            )? == args.store_id,
            "side database store mismatch"
        );
    }
    Ok(Some(db))
}

pub(super) fn reconcile(db: &Connection, l: &mut Ledger, stats: &mut Stats) -> Result<()> {
    ensure!(
        db.query_row("SELECT count(*) FROM forget_receipts", [], |r| r
            .get::<_, usize>(0))?
            == l.forget_receipts.len()
    );
    let mut keys = HashMap::new();
    let mut items = HashMap::new();
    let mut targets = HashMap::new();
    let mut hard_sequences = HashSet::new();
    let mut ids = HashSet::new();
    for rule in &l.rules {
        let v = &rule.data;
        let id = string(v, "forget_id")?;
        ensure!(ids.insert(id));
        let target = string(v, "target_key")?;
        match (string(v, "mode")?, string(v, "target_kind")?) {
            ("audit_retract", "memory_item") => {
                ensure!(
                    !l.forget_receipts.contains_key(id) && l.retracted.insert(target.to_owned())
                );
                stats.audit_retracts += 1;
            }
            ("hard_forget", "source_revision") => {
                let rec = l
                    .forget_receipts
                    .get(id)
                    .context("missing erasure receipt")?;
                let d = &rec.data;
                ensure!(
                    rec.seq == rule.seq
                        && hard_sequences.insert(rule.seq)
                        && targets.insert(target, rule.seq).is_none()
                );
                let (seq,k,i):(Id,Vec<u8>,Vec<u8>)=db.query_row("SELECT created_seq,destroyed_key_ids_json,invalidated_derived_json FROM forget_receipts WHERE receipt_id=? AND forget_id=?", [string(d,"receipt_id")?,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
                ensure!(
                    seq == rule.seq
                        && serde_json::from_slice::<Value>(&k)? == d["destroyed_key_ids"]
                        && serde_json::from_slice::<Value>(&i)? == d["invalidated_derived"],
                    "receipt mismatch"
                );
                for key in d["destroyed_key_ids"].as_array().context("keys")? {
                    ensure!(keys.insert(key.as_str().context("key id")?, seq).is_none());
                }
                for item in d["invalidated_derived"].as_array().context("derived")? {
                    ensure!(
                        item["kind"] == "memory_item"
                            && items.insert(string(item, "id")?, seq).is_none()
                    );
                }
                stats.hard_forgets += 1;
            }
            _ => bail!("unknown revocation"),
        }
    }
    ensure!(stats.hard_forgets == l.forget_receipts.len());
    let mut st=db.prepare("SELECT p.sha256,p.key_id,p.erased_seq,k.status,k.destroyed_seq,k.key_bytes IS NULL FROM erasable_payloads p LEFT JOIN payload_keys k USING(key_id) WHERE p.erased_seq IS NOT NULL OR k.status!='active' OR k.key_bytes IS NULL OR k.destroyed_seq IS NOT NULL")?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let digest: String = row.get(0)?;
        let key: String = row.get(1)?;
        let seq: Id = row.get(2)?;
        ensure!(
            keys.remove(key.as_str()) == Some(seq)
                && row.get::<_, String>(3)? == "destroyed"
                && row.get::<_, Id>(4)? == seq
                && row.get::<_, bool>(5)?
                && l.blobs
                    .get(&digest)
                    .is_some_and(|r| r.data["key_id"] == key),
            "unproven erasure"
        );
        ensure!(l.erased.insert(digest, seq).is_none());
    }
    ensure!(keys.is_empty());
    let mut covered = HashSet::new();
    for rev in &l.revs {
        let d = string(&rev.data, "blob_sha256")?;
        if let Some(seq) = targets.remove(string(&rev.data, "revision_id")?) {
            ensure!(l.erased.get(d) == Some(&seq), "hard target not destroyed");
            covered.insert(d);
        }
    }
    ensure!(targets.is_empty());
    let mut retracts = 0;
    for x in &l.extra {
        if x.table != "memory_item" {
            continue;
        }
        let id = string(&x.data, "item_id")?;
        let d = string(&x.data, "body_blob_sha256")?;
        let status: String = db.query_row(
            "SELECT status FROM memory_items WHERE item_id=? AND body_blob_sha256=?",
            [id, d],
            |r| r.get(0),
        )?;
        ensure!(
            l.erased.get(d).copied() == items.remove(id)
                && (status == "forgotten") == l.erased.contains_key(d)
                && (status == "retracted") == l.retracted.contains(id),
            "item disposition mismatch"
        );
        if l.erased.contains_key(d) {
            covered.insert(d);
        }
        retracts += usize::from(status == "retracted");
    }
    ensure!(
        items.is_empty() && retracts == stats.audit_retracts && covered.len() == l.erased.len()
    );
    stats.erased_payloads = l.erased.len();
    Ok(())
}

fn retire(stats: &mut Stats, r: Record) {
    *stats.retired.entry(r.table).or_default() += 1;
}

pub(super) fn classify(l: &mut Ledger, policy: &Value, stats: &mut Stats) -> Result<()> {
    let mut classes = HashMap::new();
    let mut counts = HashMap::new();
    for row in policy["namespaces"].as_array().context("namespaces")? {
        let ns = string(row, "namespace")?;
        let class = string(row, "class")?;
        ensure!(
            match class {
                "keep_public_witness" => ns.starts_with("lx/") && !ns.starts_with("lx/system/"),
                "keep_audit_journal" => ns == "lx/system/forget-journal",
                "retire_compat_cache" => ns.starts_with("lx/compat/"),
                _ => false,
            } && classes.insert(ns, class).is_none(),
            "invalid namespace policy"
        );
        counts.insert(ns, [0usize; 3]);
    }
    let mut retired = HashSet::new();
    for (id, s) in &l.sources {
        let ns = string(&s.data, "namespace")?;
        counts.get_mut(ns).context("unclassified namespace")?[0] += 1;
        match classes[ns] {
            "retire_compat_cache" => {
                retired.insert(id.clone());
            }
            "keep_audit_journal" => {
                l.audit.insert(ns.to_owned());
            }
            _ => (),
        }
    }
    let mut unused = HashSet::new();
    let mut discarded = HashSet::new();
    for rev in std::mem::take(&mut l.revs) {
        let src = string(&rev.data, "source_id")?;
        let ns = string(
            &l.sources.get(src).context("missing source")?.data,
            "namespace",
        )?;
        let rid = string(&rev.data, "revision_id")?;
        let count = counts.get_mut(ns).context("unknown namespace")?;
        count[1] += 1;
        count[2] += l.occurrences.get(rid).map_or(0, Vec::len);
        if !retired.contains(src) {
            l.revs.push(rev);
            continue;
        }
        let d = string(&rev.data, "blob_sha256")?;
        ensure!(
            !l.erased.contains_key(d) && l.blobs.contains_key(d),
            "cannot retire erased or missing blob"
        );
        unused.insert(d.to_owned());
        for row in l.occurrences.remove(rid).unwrap_or_default() {
            let id = string(&row.data, "occurrence_id")?;
            discarded.insert(id.to_owned());
            for b in l.bindings.remove(id).unwrap_or_default() {
                retire(stats, b);
            }
            retire(stats, row);
        }
        for row in l.anchors.remove(rid).unwrap_or_default() {
            discarded.insert(string(&row.data, "anchor_id")?.to_owned());
            retire(stats, row);
        }
        retire(
            stats,
            l.receipts.remove(rid).context("missing retired receipt")?,
        );
        retire(stats, rev);
    }
    for row in policy["namespaces"].as_array().unwrap() {
        let n = counts[string(row, "namespace")?];
        ensure!(
            n[0] > 0
                && row["sources"] == n[0]
                && row["revisions"] == n[1]
                && row["occurrences"] == n[2],
            "inventory counts"
        );
    }
    for id in retired {
        retire(stats, l.sources.remove(&id).context("source")?);
    }
    for x in std::mem::take(&mut l.extra) {
        if x.table == "memory_item" {
            let id = string(&x.data, "item_id")?;
            if let Some(links) = l.links.get(id) {
                let removed = links
                    .iter()
                    .filter(|a| {
                        ["anchor_id", "occurrence_id", "input_id"]
                            .iter()
                            .any(|k| a.data[k].as_str().is_some_and(|v| discarded.contains(v)))
                    })
                    .count();
                if removed > 0 {
                    ensure!(
                        removed == links.len() && !l.retracted.contains(id),
                        "mixed cache evidence"
                    );
                    let d = string(&x.data, "body_blob_sha256")?;
                    ensure!(!l.erased.contains_key(d));
                    unused.insert(d.to_owned());
                    for a in l.links.remove(id).unwrap() {
                        retire(stats, a);
                    }
                    retire(stats, x);
                    continue;
                }
            }
        }
        l.extra.push(x);
    }
    for r in &l.revs {
        unused.remove(string(&r.data, "blob_sha256")?);
    }
    for x in &l.extra {
        if let Some(d) = x.data["body_blob_sha256"].as_str() {
            unused.remove(d);
        }
    }
    for d in unused {
        retire(stats, l.blobs.remove(&d).context("cache blob")?);
    }
    Ok(())
}

pub fn prepare(
    db: &Connection,
    l: &mut Ledger,
    policy: &Value,
    source: &Value,
    side: bool,
    cache: bool,
    stats: &mut Stats,
) -> Result<()> {
    ensure!(
        policy["source_store_id"] == source["store_id"]
            && policy["head_tx_seq"] == source["tx_seq"]
            && policy["head_tx_root"] == source["tx_root"]
            && policy["unknown_namespaces"] == json!([]),
        "inventory identity"
    );
    if !side {
        ensure!(
            db.query_row("SELECT count(*) FROM case_skills", [], |r| r
                .get::<_, usize>(0))?
                == 0,
            "missing sidecar"
        );
    }
    if !cache {
        ensure!(
            !l.revs.iter().any(|r| r.data["media_type"]
                .as_str()
                .is_some_and(|m| m.starts_with("application/vnd.boatmem.media-witness"))),
            "missing media cache"
        );
    }
    reconcile(db, l, stats)?;
    classify(l, policy, stats)
}

pub fn govern(
    store: &mut Store,
    map: &mut convert::Map,
    l: &Ledger,
    stats: &mut Stats,
) -> Result<()> {
    for r in &l.rules {
        let key = string(&r.data, "target_key")?;
        let u = *map.ids.get(key).context("missing revocation target")?;
        let id = string(&r.data, "forget_id")?;
        let extra = l
            .forget_receipts
            .get(id)
            .map_or(&[][..], std::slice::from_ref);
        governance::import_row(store, r, id, 11, extra, &[], stats)?;
        if r.data["mode"] == "hard_forget" {
            let plan = store.prepare(store.logical_record(u)?)?;
            let digest = plan.plan().digest();
            store.revoke(plan, digest)?;
        }
    }
    Ok(())
}

// Verify every surviving leaf against the input commitment using its original
// ordinal. A destroyed key may remove a leaf, but may never renumber its peers.
pub fn verify_live(
    db: &Connection,
    leaves: &[Vec<u8>],
    root: Hash,
    tombstones: &HashSet<Id>,
) -> Result<()> {
    let mut expected = Merkle::default();
    let mut st = db.prepare("SELECT u,status FROM unit_key ORDER BY u")?;
    let mut rows = st.query([])?;
    let mut destroyed = HashSet::new();
    for (i, leaf) in leaves.iter().enumerate() {
        let row = rows.next()?.context("missing unit key")?;
        let u = row.get::<_, Id>(0)?;
        ensure!(u == i as Id + 1);
        if row.get::<_, Id>(1)? == 0 {
            expected.push(leaf);
        } else {
            destroyed.insert(u);
        }
    }
    ensure!(
        rows.next()?.is_none() && tombstones.is_subset(&destroyed) && expected.root() == root,
        "live content or tombstone mismatch"
    );
    Ok(())
}
