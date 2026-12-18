//! Typed, read-only delta streams. All offsets in the public range API are
//! witness-relative, even when the owning unit has discontiguous spans.
use super::*;
use std::{fs::File, io::Write};

pub struct Document<'a> {
    pub w: Id,
    pub u: Id,
    pub seq: Id,
    pub ns: &'a str,
    pub access: &'a str,
    pub kind: Id,
    pub bytes: &'a [u8],
}
pub struct Bound {
    pub id: Id,
    pub seq: Id,
    pub w: Id,
    pub alias: Option<Id>,
    pub subject: Hash,
    pub from: Option<Id>,
    pub to: Option<Id>,
}
pub struct Info {
    pub u: Id,
    pub r: Id,
    pub ns: String,
    pub access: String,
    pub seq: Id,
    pub kind: Id,
    pub start: usize,
    pub len: usize,
    pub source: Hash,
}
pub struct Part {
    pub bytes: Vec<u8>,
    pub quote: Hash,
    pub pieces: usize,
    pub decrypted: usize,
    pub metadata: usize,
}
impl Store {
    pub fn domain(&self) -> Result<Hash> {
        Ok(self
            .db
            .query_row("SELECT domain_id FROM store WHERE singleton=1", [], |r| {
                r.get(0)
            })?)
    }
    pub fn manifest(&self, version: u32) -> Result<ProjectionManifest> {
        let h = head(&self.db, &self.trust)?;
        Ok(ProjectionManifest {
            store_id: h.id,
            input_seq: h.s,
            input_root: h.root,
            revocation_epoch: h.epoch,
            builder_version: version,
        })
    }
    pub fn check_prefix(&self, prior: &ProjectionManifest, top: &ProjectionManifest) -> Result<()> {
        if *prior == ProjectionManifest::default() {
            return Ok(());
        }
        ensure!(
            prior.store_id == top.store_id
                && prior.input_seq <= top.input_seq
                && prior.revocation_epoch <= top.revocation_epoch
                && prior.builder_version == top.builder_version,
            "incompatible projection"
        );
        let root = if prior.input_seq == 0 {
            identity(&self.db, &self.trust)?.root
        } else {
            self.db.query_row(
                "SELECT chain_root FROM batch WHERE s=?",
                [prior.input_seq],
                |r| r.get(0),
            )?
        };
        ensure!(prior.input_root == root, "projection fork");
        Ok(())
    }
    pub fn subject(&self, raw: &str) -> Result<Hash> {
        Trust::open(&self.trust.dir, true)?.tag("subject", "", raw.as_bytes())
    }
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
        mut f: impl FnMut(Document<'_>) -> Result<()>,
    ) -> Result<()> {
        let id = identity(&self.db, &self.trust)?.id;
        let mut dec = zstd::bulk::Decompressor::new()?;
        let mut st=self.db.prepare("SELECT w.w,w.u,w.s,r.namespace,r.access_label,w.kind,w.start_byte,w.end_byte FROM witness w INDEXED BY witnesses_s JOIN revision r ON r.r=w.r JOIN unit_key k ON k.u=w.u WHERE w.s>? AND w.s<=? AND k.status=0 ORDER BY w.s,w.w")?;
        let mut rows = st.query([last, top])?;
        let mut cached = None;
        while let Some(row) = rows.next()? {
            if !filter(row.get(5)?) {
                continue;
            }
            let u = row.get(1)?;
            if cached.as_ref().is_none_or(|(prev, _)| *prev != u) {
                cached = Some((u, payload::decrypt(&self.db, &id, u, &mut dec)?));
            }
            let x = &cached.as_ref().unwrap().1;
            let a: usize = row.get(6)?;
            let b: usize = row.get(7)?;
            let mut off = 0;
            for range in &x.ranges {
                if range.contains(&a) {
                    off += a - range.start;
                    break;
                }
                off += range.len();
            }
            f(Document {
                w: row.get(0)?,
                u,
                seq: row.get(2)?,
                ns: row.get_ref(3)?.as_str()?,
                access: row.get_ref(4)?.as_str()?,
                kind: row.get(5)?,
                bytes: &x.bytes[off..off + b - a],
            })?;
        }
        Ok(())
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
        mut f: impl FnMut(AuthorityAction) -> Result<()>,
    ) -> Result<()> {
        let mut st = self
            .db
            .prepare("SELECT * FROM authority_action INDEXED BY actions_s WHERE s>? AND s<=?")?;
        let mut rows = st.query([last, top])?;
        while let Some(r) = rows.next()? {
            let op = match r.get::<_, Id>(5)? {
                1 => Op::Assert,
                2 => Op::Retire,
                3 => Op::Challenge,
                4 => Op::Reinstate,
                _ => bail!("invalid op"),
            };
            f(AuthorityAction {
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
            })?
        }
        Ok(())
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
        Ok(self.db.prepare_cached("SELECT w.u,w.r,r.namespace,r.access_label,w.s,w.kind,w.start_byte,w.end_byte-w.start_byte,r.source FROM witness w JOIN revision r ON r.r=w.r JOIN unit_key k ON k.u=w.u WHERE w.w=? AND k.status=0")?.query_row([w],|r|Ok(Info{u:r.get(0)?,r:r.get(1)?,ns:r.get(2)?,access:r.get(3)?,seq:r.get(4)?,kind:r.get(5)?,start:r.get(6)?,len:r.get(7)?,source:r.get(8)?})).optional()?)
    }
    /// Neighboring primary turns only. Namespace, label and sequence are
    /// revision-wide. The read layer also verifies each result before release.
    pub fn window(&self, center: Id, before: usize, after: usize) -> Result<Vec<Id>> {
        ensure!(before <= 16 && after <= 16);
        let i = self.info(center)?.context("unavailable witness")?;
        ensure!(i.kind == 1);
        let mut hits = vec![center];
        for (direction, order, n) in [("<", "DESC", before), (">", "ASC", after)] {
            if n == 0 {
                continue;
            }
            let sql = format!(
                "SELECT w.w FROM witness w JOIN unit_key k ON k.u=w.u
                WHERE w.r=? AND w.kind=1 AND k.status=0 AND (w.start_byte,w.w) {direction} (?,?)
                ORDER BY w.start_byte {order},w.w {order} LIMIT ?"
            );
            let mut st = self.db.prepare_cached(&sql)?;
            for id in st.query_map(params![i.r, i.start, center, n], |r| r.get::<_, Id>(0))? {
                hits.push(id?);
            }
        }
        Ok(hits)
    }
    pub fn next_action(&self) -> Result<Id> {
        next(&self.db, "authority_action", "a")
    }
    pub fn open_part(&self, w: Id, offset: usize, len: usize) -> Result<Part> {
        let info = self.info(w)?.context("unavailable witness")?;
        ensure!(offset < info.len && len > 0 && len <= 6000, "range");
        payload::part(
            &self.db,
            identity(&self.db, &self.trust)?.id,
            &info,
            w,
            offset,
            len.min(info.len - offset),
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
        ensure!(frame.len() <= 6000 && deps.len() <= 32, "frame bounds");
        let gate = File::open(self.trust.dir.join("journal"))?;
        gate.lock_shared()?;
        ensure!(
            gate.metadata()?.len() == stamp.revocation_epoch as u64 * ENTRY as u64,
            "revoked"
        );
        ensure!(
            self.manifest(stamp.builder_version)? == *stamp,
            "stale response"
        );
        for &w in deps {
            ensure!(self.info(w)?.is_some(), "denied dependency")
        }
        out.write_all(frame)?;
        out.flush()?;
        Ok(())
    }
}
