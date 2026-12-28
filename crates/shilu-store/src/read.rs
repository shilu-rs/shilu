//! Typed, read-only delta streams. All offsets in the public range API are
//! witness-relative, even when the owning unit has discontiguous spans.
use super::*;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
};

#[derive(Clone, Debug, Default)]
pub struct EvidenceCoordinates {
    pub family_kind: String,
    pub source_order: Option<i64>,
    pub native_key: Option<String>,
    pub speaker: &'static str,
    pub origin_channel: String,
    pub tz_offset_min: Option<Id>,
    pub actor: Option<String>,
    pub audience: Vec<String>,
    pub forward_origin: Option<String>,
}

fn coordinates(private: &[u8]) -> EvidenceCoordinates {
    let Ok(Value::Object(value)) = serde_json::from_slice(private) else {
        return EvidenceCoordinates {
            family_kind: "opaque".into(),
            speaker: "import",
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
        speaker: match value
            .get("speaker")
            .and_then(Value::as_str)
            .or(actor.as_deref())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "user" | "owner" => "user",
            "assistant" => "assistant",
            "agent" | "agent_write" => "agent_write",
            _ => "import",
        },
        origin_channel: value
            .get("origin_channel")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        tz_offset_min: value.get("tz_offset_min").and_then(Value::as_i64),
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
    pub speaker: &'static str,
    pub origin_channel: String,
    pub tz_offset_min: Option<Id>,
    pub actor: Option<String>,
    pub audience: Vec<String>,
    pub forward_origin: Option<String>,
    pub bytes: &'a [u8],
    pub spans: Vec<envelope::Injection>,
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
#[derive(Default)]
pub struct Waterline {
    pub namespaces: Vec<String>,
    pub visible_units: usize,
    pub latest_observed_us: Option<Id>,
    pub latest_occurred_us: Option<Id>,
    pub observed_date: Option<String>,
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
    fn visible_names(&self, p: &ReadPlan) -> Result<String> {
        let mut scopes = vec![];
        if self.domain()? == p.physical_domain && p.capability == "local" {
            for ns in &p.namespaces {
                if p.allowed_ownership_set.contains(&hash(ns)) {
                    scopes.push(ns);
                }
            }
        }
        Ok(serde_json::to_string(&scopes)?)
    }

    /// History exists, not necessarily a currently effective or unchallenged decision.
    /// Require every dependency of a visible assertion, even at historical cuts.
    pub fn has_visible_authority(&self, p: &ReadPlan) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached(
                "SELECT EXISTS(
            SELECT 1 FROM authority_action a WHERE a.op=1 AND a.authority>0 AND a.s<=?1 AND
            (SELECT count(*) FROM witness w JOIN revision r USING(r) JOIN unit_key k USING(u)
             WHERE w.w IN (a.policy_w,a.basis_w,a.value_w) AND k.status=0 AND w.s<=?1
             AND r.access_label='local' AND r.namespace IN (SELECT value FROM json_each(?2)))
            = 1 + (a.basis_w<>a.policy_w) + (a.value_w NOT IN (a.policy_w,a.basis_w)))",
            )?
            .query_row(params![p.known_at, self.visible_names(p)?], |row| {
                row.get(0)
            })?)
    }

    /// Same live scope as waterline, without aggregating or opening any payload.
    pub fn has_visible_units(&self, p: &ReadPlan) -> Result<bool> {
        Ok(self.db.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM witness w JOIN unit_key k USING(u) JOIN revision r USING(r)
             WHERE w.s<=?1 AND k.status=0 AND r.access_label='local'
             AND r.namespace IN (SELECT value FROM json_each(?2)))")?
            .query_row(params![p.known_at, self.visible_names(p)?], |row| row.get(0))?)
    }

    pub fn visible_counts(&self, p: &ReadPlan, ns: &str) -> Result<(Id, Id)> {
        ensure!(
            p.namespaces.contains(ns)
                && p.allowed_ownership_set.contains(&hash(ns))
                && p.capability == "local"
        );
        Ok(self.db.prepare_cached("SELECT count(*),count(DISTINCT u) FROM revision r JOIN witness w USING(r) JOIN unit_key k USING(u) WHERE r.namespace=? AND r.access_label=? AND w.s<=? AND k.status=0")?.query_row(params![ns,p.capability,p.known_at],|r|Ok((r.get(0)?,r.get(1)?)))?)
    }
    pub fn waterline(&self, p: &ReadPlan) -> Result<Waterline> {
        let mut totals = Waterline::default();
        let mut stmt=self.db.prepare("SELECT r.namespace,count(DISTINCT w.u),max(nullif(w.observed_us,0)),max(w.occurred_from)
            FROM witness w JOIN unit_key k USING(u) JOIN revision r USING(r)
            WHERE w.s<=?1 AND k.status=0 AND r.access_label='local'
            AND r.namespace IN (SELECT value FROM json_each(?2)) GROUP BY r.namespace ORDER BY r.namespace")?;
        let mut rows = stmt.query(params![p.known_at, self.visible_names(p)?])?;
        while let Some(row) = rows.next()? {
            totals.namespaces.push(row.get(0)?);
            totals.visible_units += row.get::<_, usize>(1)?;
            totals.latest_observed_us = totals.latest_observed_us.max(row.get(2)?);
            totals.latest_occurred_us = totals.latest_occurred_us.max(row.get(3)?);
        }
        totals.observed_date = self.db.query_row(
            "SELECT date(?1 / 1000000 - (?1 % 1000000 < 0),'unixepoch')",
            [totals.latest_observed_us],
            |r| r.get(0),
        )?;
        Ok(totals)
    }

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

    /// Append containers group independent records. A subsequent revision
    /// supersedes a member only when it writes that same logical record.
    pub fn member_is_latest(&self, w: Id, cut: Id) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached(
                "SELECT NOT EXISTS (
                SELECT 1 FROM unit n JOIN revision v ON v.r=n.r
                WHERE n.logical_record=u.logical_record AND n.r>w.r AND n.s<=?2
                  AND v.namespace=r.namespace AND v.source=r.source
             ) FROM witness w JOIN unit u USING(u) JOIN revision r ON r.r=w.r WHERE w.w=?1",
            )?
            .query_row([w, cut], |row| row.get(0))?)
    }

    /// Same cut and liveness as revision_at, restricted to candidate namespaces.
    pub fn revisions_at_batch(
        &self,
        namespaces: &BTreeSet<&str>,
        cut: Id,
    ) -> Result<BTreeMap<(String, Hash), (Id, bool)>> {
        // A batch sequence may contain thousands of revisions. Materialize the
        // two sets once instead of scanning all units at that sequence per head.
        let mut stmt = self.db.prepare_cached(
            "WITH heads AS (
                SELECT namespace, source, max(r) AS r FROM revision
                WHERE s<=?1 AND namespace IN (SELECT value FROM json_each(?2)) GROUP BY namespace, source
             )
             SELECT h.namespace, h.source, h.r, CASE
                WHEN NOT EXISTS(SELECT 1 FROM revocation) THEN 1
                WHEN (v.s,h.r) NOT IN (SELECT u.s,u.r FROM unit u JOIN unit_key k ON k.u=u.u WHERE k.status=1) THEN 1
                ELSE (v.s,h.r) IN (SELECT w.s,w.r FROM witness w JOIN unit_key k ON k.u=w.u WHERE w.kind=1 AND k.status=0)
             END FROM heads h JOIN revision v ON v.r=h.r",
        )?;
        Ok(stmt
            .query_map(params![cut, serde_json::to_string(namespaces)?], |row| {
                Ok(((row.get(0)?, row.get(1)?), (row.get(2)?, row.get(3)?)))
            })?
            .collect::<rusqlite::Result<_>>()?)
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
            if cached.as_ref().is_none_or(|(prev, _, _, _)| *prev != u) {
                let opened = payload::decrypt(&self.db, &id, u, &mut dec)?;
                let coords = coordinates(&opened.private);
                let spans = std::str::from_utf8(&opened.bytes)
                    .map(envelope::detect_injection_spans)
                    .unwrap_or_default();
                cached = Some((u, opened, coords, spans));
            }
            let (_, x, coords, spans) = cached.as_ref().unwrap();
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
                speaker: coords.speaker,
                origin_channel: coords.origin_channel.clone(),
                tz_offset_min: coords.tz_offset_min,
                spans: envelope::relative(spans, off, b - a).collect(),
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

    fn each_action(
        mut rows: rusqlite::Rows<'_>,
        mut f: impl FnMut(AuthorityAction) -> Result<()>,
    ) -> Result<()> {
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
        let bounds = self.window_bounds(i.r)?;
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
