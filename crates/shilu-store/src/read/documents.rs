use super::*;
use rusqlite::Row;
pub(crate) fn select(index: &str, predicate: &str) -> String {
    format!(
        "SELECT w.w,w.u,w.s,w.r,r.namespace,r.access_label,r.source,r.parent_r,u.family,w.kind,w.observed_us,w.occurred_from,w.occurred_to,w.start_byte,w.end_byte FROM witness w {index} JOIN revision r ON r.r=w.r JOIN unit u ON u.u=w.u JOIN unit_key k ON k.u=w.u WHERE {predicate} AND w.s<=? AND k.status=0 ORDER BY w.s,w.w"
    )
}

struct Metadata(EvidenceCoordinates, Vec<envelope::Injection>);
impl Metadata {
    fn new(x: &payload::Opened) -> Self {
        Self(
            coordinates(&x.private),
            std::str::from_utf8(&x.bytes)
                .map(envelope::detect_injection_spans)
                .unwrap_or_default(),
        )
    }
    fn emit(&self, x: &payload::Opened, row: &Row<'_>, f: &mut Visitor<'_>) -> Result<()> {
        let Self(coords, spans) = self;
        let w = row.get(0)?;
        let (_, off, quote) = x.quote(w)?;
        let a: usize = row.get(13)?;
        let b: usize = row.get(14)?;
        f(Document {
            quote,
            start: a,
            w,
            u: row.get(1)?,
            r: row.get(3)?,
            seq: row.get(2)?,
            ns: row.get_ref(4)?.as_str()?,
            access: row.get_ref(5)?.as_str()?,
            kind: row.get(9)?,
            source: row.get(6)?,
            parent_r: row.get(7)?,
            family: row.get(8)?,
            observed_us: row.get(10)?,
            occurred_from: row.get(11)?,
            occurred_to: row.get(12)?,
            family_kind: coords.family_kind.clone(),
            source_order: coords.source_order,
            native_key: coords.native_key.clone(),
            speaker: coords.speaker,
            origin_channel: coords.origin_channel.clone(),
            authority_tier: coords.authority_tier.clone(),
            date_precision: coords.date_precision,
            anchors: coords.anchors.clone(),
            tz_offset_min: coords.tz_offset_min,
            spans: envelope::relative(spans, off, b - a).collect(),
            actor: coords.actor.clone(),
            audience: coords.audience.clone(),
            forward_origin: coords.forward_origin.clone(),
            bytes: &x.bytes[off..off + b - a],
        })
    }
}
pub(crate) type Visitor<'a> = dyn FnMut(Document<'_>) -> Result<()> + 'a;
pub(crate) fn verify_unit(
    rows: &mut rusqlite::Rows<'_>,
    u: Id,
    x: &payload::Opened,
    visit: &mut Visitor<'_>,
) -> Result<()> {
    let m = Metadata::new(x);
    for &(w, _, _) in &x.quotes {
        let row = rows.next()?.context("verification stream")?;
        ensure!(row.get::<_, Id>(1)? == u && row.get::<_, Id>(0)? == w);
        m.emit(x, row, visit)?;
    }
    Ok(())
}
impl Store {
    pub fn documents(
        &self,
        last: Id,
        top: Id,
        f: impl FnMut(Document<'_>) -> Result<()>,
    ) -> Result<()> {
        self.filtered_documents(last, top, |_| true, f)
    }
    pub fn filtered_documents(
        &self,
        last: Id,
        top: Id,
        filter: impl Fn(Id) -> bool,
        f: impl FnMut(Document<'_>) -> Result<()>,
    ) -> Result<()> {
        self.visit_documents(last, top, None, filter, f)
    }
    pub fn visit_documents(
        &self,
        last: Id,
        top: Id,
        witness: Option<Id>,
        filter: impl Fn(Id) -> bool,
        mut f: impl FnMut(Document<'_>) -> Result<()>,
    ) -> Result<()> {
        let (index, predicate) = if witness.is_some() {
            ("", "w.w=?")
        } else {
            ("INDEXED BY witnesses_s", "w.s>?")
        };
        let mut st = self.db.prepare(&select(index, predicate))?;
        let mut rows = st.query([witness.unwrap_or(last), top])?;
        let mut emit = self.unit_reader(false)?;
        while let Some(row) = rows.next()? {
            if filter(row.get(9)?) {
                emit(row, &mut f)?;
            }
        }
        Ok(())
    }
    fn unit_reader(
        &self,
        hot: bool,
    ) -> Result<impl FnMut(&Row<'_>, &mut Visitor<'_>) -> Result<()> + '_> {
        let id = identity(&self.db, &self.trust)?.id;
        let mut dec = zstd::bulk::Decompressor::new()?;
        // Indexing streams adjacent witnesses. A hot page can revisit a unit
        // through a later action. Drop all plaintext at the request boundary.
        let mut cached = Vec::<(Id, Metadata, payload::Opened)>::new();
        Ok(move |row: &Row<'_>, f: &mut Visitor<'_>| {
            let u = row.get(1)?;
            if let Some((_, m, x)) = cached.iter().find(|entry| entry.0 == u) {
                return m.emit(x, row, f);
            }
            if !hot
                || cached
                    .iter()
                    .map(|(_, _, x)| x.bytes.len() + x.private.len())
                    .sum::<usize>()
                    >= 32 << 20
            {
                cached.clear();
            }
            let read = timing::span("read_decrypt_ms");
            timing::count("decrypt_units", 1);
            let x = payload::decrypt(&self.db, &id, u, &mut dec)?;
            let m = Metadata::new(&x);
            drop(read);
            m.emit(&x, row, f)?;
            cached.push((u, m, x));
            Ok(())
        })
    }
    pub(crate) fn change_reader(
        &self,
        top: Id,
    ) -> Result<impl FnMut(Id, &mut Visitor<'_>) -> Result<()> + '_> {
        let mut emit = self.unit_reader(true)?;
        let mut st = self.db.prepare(&select("", "w.w=?"))?;
        Ok(move |w: Id, f: &mut Visitor<'_>| {
            let mut rows = st.query([w, top])?;
            emit(rows.next()?.context("unavailable change")?, f)
        })
    }
    pub fn bindings(
        &self,
        last: Id,
        top: Id,
        mut f: impl FnMut(Bound) -> Result<()>,
    ) -> Result<()> {
        let mut st=self.db.prepare("SELECT b,s,w,subject,span_w,valid_from,valid_to FROM binding INDEXED BY bindings_s WHERE s>? AND s<=?")?;
        let mut rows = st.query([last, top])?;
        while let Some(r) = rows.next()? {
            f(Bound {
                id: r.get(0)?,
                seq: r.get(1)?,
                w: r.get(2)?,
                subject: r.get(3)?,
                alias: r.get(4)?,
                from: r.get(5)?,
                to: r.get(6)?,
            })?
        }
        Ok(())
    }
    pub fn actions(
        &self,
        last: Id,
        top: Id,
        f: impl FnMut(AuthorityAction) -> Result<()>,
    ) -> Result<()> {
        let mut st = self
            .db
            .prepare("SELECT * FROM authority_action INDEXED BY actions_s WHERE s>? AND s<=?")?;
        Self::each_action(st.query([last, top])?, f)
    }

    /// Check all adjacent commit times without charging unrelated batches
    /// against a receipt's slot replay budget.
    pub fn ordered_clock(&self, issued: Id, head: Id, now: Id) -> Result<bool> {
        self.visit_ordered_clock(issued, head, now, |_, _| {})
    }

    /// Visit batches in sequence order. Discard all observations on a failed check.
    pub fn visit_ordered_clock(
        &self,
        issued: Id,
        head: Id,
        now: Id,
        mut visit: impl FnMut(Id, Id),
    ) -> Result<bool> {
        let mut st = self.db.prepare_cached(
            "SELECT s, recorded_us FROM batch WHERE s BETWEEN ? AND ? ORDER BY s",
        )?;
        let mut rows = st.query([issued, head])?;
        let mut previous = 0;
        for seq in issued..=head {
            let Some(row) = rows.next()? else {
                return Ok(false);
            };
            let stamp: Id = row.get(1)?;
            if row.get::<_, Id>(0)? != seq || stamp <= 0 || stamp < previous || stamp > now {
                return Ok(false);
            }
            visit(seq, stamp);
            previous = stamp;
        }
        Ok(true)
    }

    pub fn recorded_us(&self, seq: Id) -> Result<Option<Id>> {
        Ok(self
            .db
            .prepare_cached("SELECT recorded_us FROM batch WHERE s=?")?
            .query_row([seq], |row| row.get(0))
            .optional()?)
    }

    /// Restrict receipt replay before materializing actions in the reader.
    pub fn slot_actions(
        &self,
        scope: &str,
        subject: Hash,
        key: &str,
        top: Id,
        f: impl FnMut(AuthorityAction) -> Result<()>,
    ) -> Result<()> {
        let mut st = self.db.prepare_cached(
            "SELECT * FROM authority_action WHERE scope=? AND subject=? AND key=? AND s<=? ORDER BY s,a")?;
        Self::each_action(st.query(params![scope, subject, key, top])?, f)
    }

    pub(crate) fn each_action(
        mut rows: rusqlite::Rows<'_>,
        mut f: impl FnMut(AuthorityAction) -> Result<()>,
    ) -> Result<()> {
        while let Some(r) = rows.next()? {
            f(Self::authority_row(r)?)?
        }
        Ok(())
    }
    /// Both the canonical and projected action tables use the same column order.
    pub fn authority_row(r: &Row<'_>) -> Result<AuthorityAction> {
        let op = match r.get::<_, Id>(5)? {
            1 => Op::Assert,
            2 => Op::Retire,
            3 => Op::Challenge,
            4 => Op::Reinstate,
            _ => bail!("invalid op"),
        };
        Ok(AuthorityAction {
            id: r.get(0)?,
            known: r.get(1)?,
            scope: r.get(2)?,
            subject: r.get(3)?,
            key: r.get(4)?,
            op,
            actor: r.get(6)?,
            authority: r.get(7)?,
            policy: r.get(8)?,
            basis: r.get(9)?,
            value: r.get(10)?,
            target: r.get(11)?,
            from: r.get(12)?,
            to: r.get(13)?,
        })
    }
    pub fn erasures(&self, last: Id, top: Id) -> Result<Vec<ErasurePlan>> {
        let mut st=self.db.prepare("SELECT v,base_s,base_root,selector,plan_hash FROM revocation WHERE s>? AND s<=? ORDER BY s")?;
        let mut rows = st.query([last, top])?;
        let mut result = vec![];
        while let Some(r) = rows.next()? {
            let v: Id = r.get(0)?;
            let targets = self
                .db
                .prepare(
                    "SELECT target FROM erasure_effect WHERE v=? AND stage=1 ORDER BY ordinal",
                )?
                .query_map([v], |r| Ok(Id::from_be_bytes(r.get(0)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let plan = ErasurePlan {
                epoch: v - 1,
                base: r.get(1)?,
                root: r.get(2)?,
                selector: r.get(3)?,
                targets,
            };
            ensure!(plan.digest() == r.get::<_, Hash>(4)?);
            result.push(plan)
        }
        Ok(result)
    }
    pub fn info(&self, w: Id) -> Result<Option<Info>> {
        Ok(self.db
            .prepare_cached("SELECT w.u,w.r,r.namespace,r.access_label,w.s,w.kind,w.start_byte,w.end_byte-w.start_byte,r.source,r.parent_r,u.family,w.observed_us,w.occurred_from,w.occurred_to FROM witness w JOIN revision r ON r.r=w.r JOIN unit u ON u.u=w.u JOIN unit_key k ON k.u=w.u WHERE w.w=? AND k.status=0")?
            .query_row([w], |row| {
                Ok(Info {
                    u: row.get(0)?,
                    r: row.get(1)?,
                    ns: row.get(2)?,
                    access: row.get(3)?,
                    seq: row.get(4)?,
                    kind: row.get(5)?,
                    start: row.get(6)?,
                    len: row.get(7)?,
                    source: row.get(8)?,
                    parent_r: row.get(9)?,
                    family: row.get(10)?,
                    observed_us: row.get(11)?,
                    occurred_from: row.get(12)?,
                    occurred_to: row.get(13)?,
                    family_kind: "opaque".into(),
                    ..Info::default()
                })
            })
            .optional()?)
    }
    // Schema 7 has no index on witness.r and no constraint on unit order.
    // Prove the range for *every* primary witness once per database generation.
    // Checking just the center and adjacent manifests could omit a stray unit.
    fn window_bounds(&self, r: Id) -> Result<Option<(Id, Id)>> {
        // Bound scratch storage even on sparse, externally migrated rowids.
        const MAX_REVISION: Id = 2_000_000;
        if !(1..=MAX_REVISION).contains(&r) {
            return Ok(None);
        }
        let generation = (
            self.db
                .query_row("PRAGMA data_version", [], |row| row.get(0))?,
            self.db.total_changes(),
        );
        let mut cache = self.layout_check.borrow_mut();
        if cache.generation != Some(generation) {
            let mut by_revision = Vec::new();
            let mut witnesses = self.db.prepare("SELECT r,u FROM witness WHERE kind=1")?;
            let mut rows = witnesses.query([])?;
            while let Some(row) = rows.next()? {
                let rev = row.get::<_, Id>(0)?;
                if !(1..=MAX_REVISION).contains(&rev) {
                    continue;
                }
                let u: Id = row.get(1)?;
                let i = rev as usize;
                if i >= by_revision.len() {
                    by_revision.resize(i + 1, (Id::MAX, Id::MIN));
                }
                let (min, max) = &mut by_revision[i];
                *min = (*min).min(u);
                *max = (*max).max(u);
            }
            *cache = UnitExtents {
                generation: Some(generation),
                by_revision,
            };
        }
        let Some(&(min, max)) = cache.by_revision.get(r as usize) else {
            return Ok(None);
        };
        let bounds = self
            .db
            .prepare_cached(
                "SELECT a.manifest_u, COALESCE(b.manifest_u,9223372036854775807)
            FROM revision a LEFT JOIN revision b ON b.r=a.r+1
            WHERE a.r=? AND (b.r IS NOT NULL OR a.r=(SELECT max(r) FROM revision))",
            )?
            .query_row([r], |row| Ok((row.get::<_, Id>(0)?, row.get::<_, Id>(1)?)))
            .optional()?;
        Ok(bounds.filter(|&(lo, hi)| lo > 0 && lo <= min && min <= max && max < hi))
    }
    /// Neighboring primary turns only. Namespace, label and sequence are
    /// revision-wide. The read layer also verifies each result before release.
    pub fn window(&self, center: Id, before: usize, after: usize) -> Result<Vec<Id>> {
        ensure!(before <= 16 && after <= 16);
        let i = self.info(center)?.context("unavailable witness")?;
        ensure!(i.kind == 1);
        let has_rev_idx: bool = self
            .db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='witnesses_r')",
            )?
            .query_row([], |row| row.get(0))?;
        let bounds = if has_rev_idx {
            None
        } else {
            self.window_bounds(i.r)?
        };
        let (index, range) = if bounds.is_some() {
            ("INDEXED BY witnesses_u", "AND w.u>=?5 AND w.u<?6")
        } else {
            ("", "")
        };
        let mut hits = vec![center];
        for (direction, order, n) in [("<", "DESC", before), (">", "ASC", after)] {
            if n == 0 {
                continue;
            }
            let sql = format!(
                "SELECT w.w FROM witness w {index} JOIN unit_key k ON k.u=w.u
                WHERE w.r=?1 AND w.kind=1 AND k.status=0 {range} AND (w.start_byte,w.w) {direction} (?2,?3)
                ORDER BY w.start_byte {order},w.w {order} LIMIT ?4"
            );
            let mut st = self.db.prepare_cached(&sql)?;
            let mut rows = if let Some((lo, hi)) = bounds {
                st.query(params![i.r, i.start, center, n, lo, hi])?
            } else {
                st.query(params![i.r, i.start, center, n])?
            };
            while let Some(row) = rows.next()? {
                hits.push(row.get(0)?);
            }
        }
        Ok(hits)
    }
    pub fn next_action(&self) -> Result<Id> {
        next(&self.db, "authority_action", "a")
    }
    pub fn open_part(&self, w: Id, offset: usize, len: usize) -> Result<Part> {
        self.read_part(w, offset, len, None)
    }
    pub(crate) fn read_part(
        &self,
        w: Id,
        offset: usize,
        len: usize,
        route: Option<(&mut payload::Route, &mut payload::Meta)>,
    ) -> Result<Part> {
        let info = self.info(w)?.context("unavailable witness")?;
        ensure!(
            offset < info.len && (len > 0 || route.is_some()) && len <= 6000,
            "range"
        );
        payload::part(
            &self.db,
            identity(&self.db, &self.trust)?.id,
            &info,
            w,
            (offset, len.min(info.len - offset)),
            route,
            &mut self.decoder.borrow_mut(),
        )
    }
    /// Lock the stable journal inode, not a replaceable checkpoint. Never open
    /// SQLite here until the denial generation has been checked.
    pub fn final_disclosure(
        &self,
        stamp: &ProjectionManifest,
        deps: &[Id],
        frame: &[u8],
        out: &mut impl Write,
    ) -> Result<()> {
        ensure!(frame.len() <= 6000 && deps.len() <= 64, "frame bounds");
        let gate = File::open(self.trust.dir.join("journal"))?;
        gate.lock_shared()?;
        ensure!(
            gate.metadata()?.len() == stamp.revocation_epoch as u64 * ENTRY as u64,
            "revoked"
        );
        ensure!(
            self.manifest(stamp.builder_version)? == *stamp,
            SnapshotMoved
        );
        for &w in deps {
            ensure!(self.body_visible(w)?, "denied dependency")
        }
        out.write_all(frame)?;
        out.flush()?;
        Ok(())
    }
}

impl Store {
    /// Non-content revocation proof. Unknown identifiers are never tombstones.
    pub fn witness_erased(&self, w: Id) -> Result<bool> {
        let (status, seq): (Id, Option<Id>) = self.db.query_row(
            "SELECT status,destroyed_s FROM witness JOIN unit_key USING(u) WHERE w=?",
            [w],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(matches!((status, seq), (0, None) | (1, Some(1..))));
        Ok(status == 1)
    }
}
