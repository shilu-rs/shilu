use super::*;
use std::collections::BTreeMap;
fn shape(db: &Connection) -> Result<Vec<String>> {
    Ok(db
        .prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn matches_schema(db: &Connection, sql: &str) -> Result<bool> {
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(sql)?;
    Ok(shape(db)? == shape(&reference)?)
}

pub(crate) fn schema(db: &Connection) -> Result<()> {
    ensure!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 7
            && db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == 1397247031
            && matches_schema(db, SCHEMA)?,
        "v7 schema mismatch"
    );
    Ok(())
}
#[derive(Debug, Default)]
pub struct Verified {
    pub seq: Id,
    pub root: Hash,
    pub revisions: usize,
    pub live: usize,
    pub erased: usize,
    pub quotes: usize,
    pub bytes: usize,
    pub private_bytes: usize,
    pub content_root: Hash,
    pub bindings: usize,
}
impl Store {
    /// Read-only full inspection under one consistent snapshot.
    pub fn verify(&self) -> Result<Verified> {
        let gate = std::fs::File::open(self.trust.dir.join("journal"))?;
        gate.lock_shared()?;
        self.verify_snapshot(true)
    }

    /// Erasure must still be able to purge damaged or restored caches.
    pub(crate) fn verify_canonical(&self) -> Result<Verified> {
        self.verify_snapshot(false)
    }

    fn verify_snapshot(&self, caches: bool) -> Result<Verified> {
        let tx = self.db.unchecked_transaction()?;
        schema(&tx)?;
        ensure!(
            tx.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
            "integrity_check"
        );
        ensure!(
            tx.prepare("PRAGMA foreign_key_check")?
                .query([])?
                .next()?
                .is_none(),
            "foreign key"
        );
        let mut h = identity(&tx, &self.trust)?;
        let journal = self.trust.entries()?;
        let pins = std::fs::read(self.trust.dir.join("waterline"))?;
        let mut pins = Decoder(&pins);
        ensure!(
            pins.take(32) == Some(hash(h.encode()).as_slice()),
            "genesis waterline"
        );
        let mut erased = BTreeMap::new();
        let mut st = tx.prepare("SELECT * FROM batch ORDER BY s")?;
        let mut rows = st.query([])?;
        while let Some(row) = rows.next()? {
            let s = row.get::<_, Id>(0)?;
            ensure!(s == h.s + 1);
            let t = delta(&tx, s)?;
            let op = row.get(2)?;
            ensure!(
                t.count > 0
                    && t.count == row.get::<_, Id>(5)?
                    && t.root() == row.get::<_, Hash>(6)?,
                "delta_root {s}"
            );
            if op == 3 {
                let (v,selector,base,root,digest,j,signer)=tx.query_row("SELECT v,selector,base_s,base_root,plan_hash,journal_hash,signer FROM revocation WHERE s=? AND selector_kind=1",[s],|r|Ok((r.get::<_,Id>(0)?,r.get::<_,Hash>(1)?,r.get::<_,Id>(2)?,r.get::<_,Hash>(3)?,r.get::<_,Hash>(4)?,r.get::<_,Hash>(5)?,r.get::<_,Hash>(6)?)))?;
                ensure!(
                    v == h.epoch + 1
                        && base == h.s
                        && root == h.root
                        && signer == hash(self.trust.public)
                );
                let entry = journal
                    .get(h.epoch as usize * ENTRY..v as usize * ENTRY)
                    .context("missing revocation")?;
                ensure!(
                    self.trust.check(entry)? == journal_message(&h, digest) && hash(entry) == j,
                    "revocation proof"
                );
                let plan = ErasurePlan {
                    base,
                    root,
                    epoch: h.epoch,
                    selector,
                    targets: erase::targets(&tx, selector, base)?,
                };
                ensure!(!plan.targets.is_empty() && plan.digest() == digest);
                ensure!(
                    tx.query_row("SELECT count(*) FROM erasure_effect WHERE v=?", [v], |r| {
                        r.get::<_, usize>(0)
                    })? == 6 * plan.targets.len()
                );
                for (i, &u) in plan.targets.iter().enumerate() {
                    ensure!(erased.insert(u, s).is_none());
                    ensure!(tx.query_row("SELECT count(*) FROM erasure_effect WHERE v=? AND ordinal=? AND s=? AND target=?",params![v,i,s,u.to_be_bytes()],|r|r.get::<_,usize>(0))?==6);
                }
                h.journal = j;
                h.epoch = v;
            }
            h.root = chain(h.root, s, row.get(1)?, op, row.get(3)?, row.get(4)?, &t);
            ensure!(h.root == row.get::<_, Hash>(7)?, "chain_root {s}");
            h.s = s;
            ensure!(
                pins.take(32) == Some(hash(h.encode()).as_slice()),
                "waterline {s}"
            );
        }
        self.trust.check_head(&h)?;
        let mut report = Verified {
            seq: h.s,
            root: h.root,
            bindings: tx.query_row("SELECT count(*) FROM binding", [], |r| r.get(0))?,
            ..Verified::default()
        };
        let mut content = Merkle::default();
        let mut decoder = zstd::bulk::Decompressor::new()?;
        let mut units=tx.prepare("SELECT u,r,algorithm,status,destroyed_s,key_bytes IS NULL FROM unit LEFT JOIN unit_key USING(u) ORDER BY u")?;
        let mut current = units.query([])?;
        let mut next = current.next()?;
        let mut revisions =
            tx.prepare("SELECT r,raw_len,layout_root,manifest_u FROM revision ORDER BY r")?;
        let mut revs = revisions.query([])?;
        while let Some(rev) = revs.next()? {
            let r = rev.get::<_, Id>(0)?;
            let len: usize = rev.get(1)?;
            let mut layout = Merkle::default();
            let mut spans = vec![];
            let mut partial = false;
            ensure!(next.context("empty revision")?.get::<_, Id>(0)? == rev.get::<_, Id>(3)?);
            while let Some(row) = next {
                if row.get::<_, Id>(1)? != r {
                    break;
                }
                let u = row.get::<_, Id>(0)?;
                ensure!(row.get::<_, Id>(2)? == 1);
                if let Some(s) = erased.remove(&u) {
                    ensure!(
                        row.get::<_, Id>(3)? == 1
                            && row.get::<_, Id>(4)? == s
                            && row.get::<_, bool>(5)?,
                        "revived key"
                    );
                    ensure!(
                        !tx.query_row("SELECT EXISTS(SELECT 1 FROM piece WHERE u=?)", [u], |r| {
                            r.get::<_, bool>(0)
                        })?,
                        "revived piece"
                    );
                    report.erased += 1;
                    partial = true;
                } else {
                    ensure!(
                        row.get::<_, Id>(3)? == 0 && row.get::<_, Option<Id>>(4)?.is_none(),
                        "missing signed erasure"
                    );
                    let opened = payload::decrypt(&tx, &h.id, u, &mut decoder)
                        .with_context(|| format!("unit {u}"))?;
                    payload::layout(&mut layout, u, &opened.ranges);
                    let mut leaf = Wire::default();
                    leaf.i(u)
                        .bytes(&hash(&opened.bytes))
                        .bytes(&hash(&opened.private));
                    content.push(&leaf.0);
                    spans.extend(opened.ranges);
                    report.bytes += opened.bytes.len();
                    report.private_bytes += opened.private.len();
                    report.quotes += opened.quotes;
                    report.live += 1;
                }
                next = current.next()?;
            }
            spans.sort_by_key(|x| x.start);
            let mut pos = 0;
            for x in spans {
                ensure!(
                    x.start >= pos && (partial || x.start == pos) && x.end <= len,
                    "layout"
                );
                pos = x.end
            }
            ensure!(
                partial || (pos == len && layout.root() == rev.get::<_, Hash>(2)?),
                "layout_root"
            );
            report.revisions += 1;
        }
        ensure!(next.is_none() && erased.is_empty());
        report.content_root = content.root();
        if caches {
            memo::verify_caches(self, &h)?;
        }
        Ok(report)
    }
}
