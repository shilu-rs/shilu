//! Typed, read-only delta streams. All offsets in the public range API are
//! witness-relative, even when the owning unit has discontiguous spans.
use super::*;
use serde_json::Value;
use std::{collections::BTreeSet, fs::File, io::Write};

#[derive(Clone, Debug, Default)]
pub struct EvidenceCoordinates {
    pub family_kind: String,
    pub source_order: Option<i64>,
    pub native_key: Option<String>,
    pub actor: Option<String>,
    pub audience: Vec<String>,
    pub forward_origin: Option<String>,
}

fn coordinates(private: &[u8]) -> EvidenceCoordinates {
    let Ok(Value::Object(value)) = serde_json::from_slice(private) else {
        return EvidenceCoordinates {
            family_kind: "opaque".into(),
            ..Default::default()
        };
    };
    let family_kind = match value.get("family_kind").and_then(Value::as_str) {
        Some("append_container") | Some("revision_chain") | Some("structured_primary") => {
            value["family_kind"].as_str().unwrap().into()
        }
        _ => "opaque".into(),
    };
    let actor = ["actor", "speaker"]
        .into_iter()
        .find_map(|key| value.get(key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut audience = value
        .get("audience")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if audience.is_empty()
        && let Some(reference) = value.get("audience_ref").and_then(Value::as_str)
    {
        let reference = reference.trim();
        if !reference.is_empty() && reference != "unknown" {
            audience.push(reference.into());
        }
    }
    EvidenceCoordinates {
        family_kind,
        source_order: value.get("source_order").and_then(Value::as_i64),
        native_key: value
            .get("native_key")
            .and_then(Value::as_str)
            .map(str::to_owned),
        actor,
        audience,
        forward_origin: value
            .get("forward_origin")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }
}

pub struct Document<'a> {
    pub w: Id,
    pub u: Id,
    pub r: Id,
    pub seq: Id,
    pub ns: &'a str,
    pub access: &'a str,
    pub kind: Id,
    pub source: Hash,
    pub parent_r: Option<Id>,
    pub family: Hash,
    pub observed_us: Id,
    pub occurred_from: Option<Id>,
    pub occurred_to: Option<Id>,
    pub family_kind: String,
    pub source_order: Option<i64>,
    pub native_key: Option<String>,
    pub actor: Option<String>,
    pub audience: Vec<String>,
    pub forward_origin: Option<String>,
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
    pub parent_r: Option<Id>,
    pub family: Hash,
    pub observed_us: Id,
    pub occurred_from: Option<Id>,
    pub occurred_to: Option<Id>,
    pub family_kind: String,
    pub source_order: Option<i64>,
    pub native_key: Option<String>,
    pub actor: Option<String>,
    pub audience: Vec<String>,
    pub forward_origin: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RevisionInfo {
    pub r: Id,
    pub ns: String,
    pub source: Hash,
    pub parent_r: Option<Id>,
    pub family_kind: String,
    pub erased: bool,
    pub has_live_primary: bool,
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
        Trust::open_blind(&self.trust.dir)?.tag("subject", "", raw.as_bytes())
    }

    pub fn latest_revision(&self, namespace: &str, raw_source: &[u8]) -> Result<Option<Id>> {
        let source = self.trust.tag("source", namespace, raw_source)?;
        Ok(self
            .db
            .query_row(
                "SELECT r FROM revision
                   WHERE namespace=? AND source=?
                     AND EXISTS(
                         SELECT 1 FROM unit u INDEXED BY units_s
                         JOIN unit_key k ON k.u=u.u
                         WHERE u.s=revision.s AND u.r=revision.r AND k.status=0
                     )
                   ORDER BY r DESC LIMIT 1",
                params![namespace, source],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn revision_parent(
        &self,
        namespace: &str,
        raw_source: &[u8],
        version: &str,
    ) -> Result<Option<Option<Id>>> {
        let source = self.trust.tag("source", namespace, raw_source)?;
        Ok(self
            .db
            .query_row(
                "SELECT parent_r FROM revision WHERE namespace=? AND source=? AND version=?",
                params![namespace, source, version],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn next_revision(&self) -> Result<Id> {
        next(&self.db, "revision", "r")
    }

    pub fn has_idempotency_key(&self, key: Hash) -> Result<bool> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM batch WHERE idem=? AND op=1)",
                [key],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// Return the actual head at a historical cut, including a fully erased
    /// revision. Selecting the last *surviving* document would resurrect its predecessor.
    pub fn revision_at(
        &self,
        namespace: &str,
        source: &Hash,
        cut: Id,
    ) -> Result<Option<(Id, bool)>> {
        Ok(self
            .db
            .prepare_cached(
                "SELECT r, CASE WHEN NOT EXISTS(
                    SELECT 1 FROM unit u INDEXED BY units_s JOIN unit_key k ON k.u=u.u
                    WHERE u.s=revision.s AND u.r=revision.r AND k.status=1
                    AND EXISTS(SELECT 1 FROM revocation)
                ) THEN 1
                ELSE EXISTS(SELECT 1 FROM witness w INDEXED BY witnesses_s
                JOIN unit_key k ON k.u=w.u WHERE w.s=revision.s AND w.r=revision.r
                AND w.kind=1 AND k.status=0) END
             FROM revision WHERE namespace=? AND source=? AND s<=? ORDER BY r DESC LIMIT 1",
            )?
            .query_row(params![namespace, source, cut], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    pub fn erased_revisions(&self) -> Result<Vec<RevisionInfo>> {
        let mut st = self.db.prepare(
            "SELECT DISTINCT r.r,r.namespace,r.source,r.parent_r,
                1 AS erased,
                EXISTS(
                    SELECT 1 FROM witness w INDEXED BY witnesses_s
                    JOIN unit_key k2 ON k2.u=w.u
                    WHERE w.s=r.s AND w.r=r.r AND w.kind=1 AND k2.status=0
                ) AS has_live_primary
             FROM unit_key k
             JOIN unit u ON u.u=k.u
             JOIN revision r ON r.r=u.r
             WHERE k.status=1
             ORDER BY r.r",
        )?;
        let mut rows = st.query([])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            result.push(RevisionInfo {
                r: row.get(0)?,
                ns: row.get(1)?,
                source: row.get(2)?,
                parent_r: row.get(3)?,
                family_kind: "opaque".into(),
                erased: row.get(4)?,
                has_live_primary: row.get(5)?,
            });
        }
        Ok(result)
    }
    pub fn erased_revisions_for(
        &self,
        chains: &BTreeSet<(String, Hash)>,
    ) -> Result<Vec<RevisionInfo>> {
        let mut st = self.db.prepare(
            "SELECT r,namespace,source,parent_r,
                1 AS erased,
                EXISTS(
                    SELECT 1 FROM witness w INDEXED BY witnesses_s
                    JOIN unit_key k ON k.u=w.u
                    WHERE w.s=revision.s AND w.r=revision.r AND w.kind=1 AND k.status=0
                ) AS has_live_primary
             FROM revision
             WHERE namespace=? AND source=?
               AND EXISTS(
                   SELECT 1 FROM unit u INDEXED BY units_s
                   JOIN unit_key k ON k.u=u.u
                   WHERE u.s=revision.s AND u.r=revision.r AND k.status=1
               )
             ORDER BY r",
        )?;
        let mut result = Vec::new();
        for (ns, source) in chains {
            let mut rows = st.query(params![ns, source])?;
            while let Some(row) = rows.next()? {
                result.push(RevisionInfo {
                    r: row.get(0)?,
                    ns: row.get(1)?,
                    source: row.get(2)?,
                    parent_r: row.get(3)?,
                    family_kind: "opaque".into(),
                    erased: row.get(4)?,
                    has_live_primary: row.get(5)?,
                });
            }
        }
        Ok(result)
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
        let mut st=self.db.prepare("SELECT w.w,w.u,w.s,w.r,r.namespace,r.access_label,r.source,r.parent_r,u.family,w.kind,w.observed_us,w.occurred_from,w.occurred_to,w.start_byte,w.end_byte FROM witness w INDEXED BY witnesses_s JOIN revision r ON r.r=w.r JOIN unit u ON u.u=w.u JOIN unit_key k ON k.u=w.u WHERE w.s>? AND w.s<=? AND k.status=0 ORDER BY w.s,w.w")?;
        let mut rows = st.query([last, top])?;
        let mut cached = None;
        while let Some(row) = rows.next()? {
            if !filter(row.get(9)?) {
                continue;
            }
            let u = row.get(1)?;
            if cached.as_ref().is_none_or(|(prev, _, _)| *prev != u) {
                let opened = payload::decrypt(&self.db, &id, u, &mut dec)?;
                let coords = coordinates(&opened.private);
                cached = Some((u, opened, coords));
            }
            let (_, x, coords) = cached.as_ref().unwrap();
            let a: usize = row.get(13)?;
            let b: usize = row.get(14)?;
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
                actor: coords.actor.clone(),
                audience: coords.audience.clone(),
                forward_origin: coords.forward_origin.clone(),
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
                    source_order: None,
                    native_key: None,
                    actor: None,
                    audience: vec![],
                    forward_origin: None,
                })
            })
            .optional()?)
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
        self.read_part(w, offset, len, None)
    }
    pub(super) fn read_part(
        &self,
        w: Id,
        offset: usize,
        len: usize,
        route: Option<&mut payload::Route>,
    ) -> Result<Part> {
        let info = self.info(w)?.context("unavailable witness")?;
        ensure!(offset < info.len && len > 0 && len <= 6000, "range");
        payload::part(
            &self.db,
            identity(&self.db, &self.trust)?.id,
            &info,
            w,
            offset,
            len.min(info.len - offset),
            route,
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
