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
    pub authority_tier: String,
    pub date_precision: &'static str,
    pub anchors: BTreeSet<(&'static str, Hash)>,
    pub tz_offset_min: Option<Id>,
    pub actor: Option<String>,
    pub audience: Vec<String>,
    pub forward_origin: Option<String>,
}

// Keep protocol identity separate from text. Only allowlisted keys from
// authenticated metadata can contribute a posting, never a body substring.
impl EvidenceCoordinates {
    pub fn anchor(kind: &str, value: &str) -> Option<(&'static str, Hash)> {
        let raw = value.trim();
        if raw.is_empty()
            || raw.len() > 512
            || raw.chars().any(char::is_control)
            || raw.eq_ignore_ascii_case("unknown")
        {
            return None;
        }
        let kind = kind.to_ascii_lowercase();
        let digest = || {
            (raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| hash(raw.to_ascii_lowercase()))
        };
        let (name, key) = match kind.as_str() {
            "content_sha256" | "artifact_sha256" => ("content_sha256", digest()?),
            "reply_to_sha256" | "message_sha256" => ("reply_to", digest()?),
            "reply_to" | "local_reply_to" | "parent_svrid" | "svrid" | "local_id" => {
                ("reply_to", digest().unwrap_or_else(|| hash(raw)))
            }
            "mail_thread" | "in-reply-to" | "in_reply_to" | "references" | "message-id"
            | "message_id" | "thread" => ("mail_thread", hash(raw)),
            "family" => ("family", hash(raw)),
            "parent_r" => (
                "parent_r",
                hash(raw.parse::<Id>().ok().filter(|x| *x > 0)?.to_string()),
            ),
            "oa_workflow" | "workflow_id" => ("oa_workflow", hash(raw)),
            "event_thread" | "event_id" => ("event_thread", hash(raw)),
            _ => return None,
        };
        Some((name, key))
    }
}
fn protocol(
    map: &serde_json::Map<String, Value>,
    out: &mut BTreeSet<(&'static str, Hash)>,
    depth: u8,
) {
    for (k, v) in map {
        if depth < 3
            && matches!(
                k.as_str(),
                "private_meta" | "context_meta" | "source_reference"
            )
        {
            if let Some(m) = v.as_object() {
                protocol(m, out, depth + 1);
            }
            continue;
        }
        let values = v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice);
        for value in values {
            let number;
            let text = if let Some(s) = value.as_str() {
                s
            } else if value.is_u64() {
                number = value.to_string();
                &number
            } else {
                continue;
            };
            if k.eq_ignore_ascii_case("references")
                || k.eq_ignore_ascii_case("in-reply-to")
                || k.eq_ignore_ascii_case("in_reply_to")
            {
                out.extend(
                    text.split_ascii_whitespace()
                        .filter_map(|id| EvidenceCoordinates::anchor(k, id)),
                );
            } else if let Some(a) = EvidenceCoordinates::anchor(k, text) {
                out.insert(a);
            }
        }
    }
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
    let normalized = |s: Option<&str>| s.unwrap_or_default().trim().to_ascii_lowercase();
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
    let mut anchors = BTreeSet::new();
    protocol(&value, &mut anchors, 0);
    let field = |k: &str| value.get(k).or_else(|| value.get("context_meta")?.get(k));
    let tier = field("authority_tier")
        .and_then(|v| {
            v.as_str()
                .map(|t| t.trim().to_ascii_lowercase())
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .filter(|t| {
            !t.is_empty()
                && t.len() <= 64
                && t.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        });
    EvidenceCoordinates {
        anchors,
        authority_tier: tier.unwrap_or_default(),
        date_precision: match normalized(field("date_precision").and_then(Value::as_str)).as_str() {
            "day" => "day",
            "second" => "second",
            _ => "unknown",
        },
        speaker: match normalized(
            value
                .get("speaker")
                .and_then(Value::as_str)
                .or(actor.as_deref()),
        )
        .as_str()
        {
            "user" | "owner" => "user",
            "assistant" => "assistant",
            "agent" | "agent_write" => "agent_write",
            _ => "import",
        },
        origin_channel: normalized(field("origin_channel").and_then(Value::as_str)),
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
    pub quote: Hash,
    pub start: usize,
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
    pub authority_tier: String,
    pub date_precision: &'static str,
    pub anchors: BTreeSet<(&'static str, Hash)>,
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

#[derive(Default)]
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
    pub(super) fn visible_names(&self, p: &ReadPlan) -> Result<String> {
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
        let mut st=self.db.prepare_cached(
            "SELECT policy_w,basis_w,value_w FROM authority_action a WHERE a.op=1 AND a.authority>0 AND a.s<=?1 AND
            (SELECT count(*) FROM witness w JOIN revision r USING(r) JOIN unit_key k USING(u)
             WHERE w.w IN (a.policy_w,a.basis_w,a.value_w) AND k.status=0 AND w.s<=?1
             AND r.access_label='local' AND r.namespace IN (SELECT value FROM json_each(?2)))
            = 1 + (a.basis_w<>a.policy_w) + (a.value_w NOT IN (a.policy_w,a.basis_w))")?;
        let mut rows = st.query(params![p.known_at, self.visible_names(p)?])?;
        while let Some(row) = rows.next()? {
            let (a, b, v) = (row.get(0)?, row.get(1)?, row.get(2)?);
            if self.body_visible(a)?
                && (a == b || self.body_visible(b)?)
                && (v == a || v == b || self.body_visible(v)?)
            {
                return Ok(true);
            }
        }
        Ok(false)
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
        let sql = "SELECT domain_id FROM store WHERE singleton=1";
        Ok(self.db.query_row(sql, [], |r| r.get(0))?)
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
        let suffix = if self.enhanced { "r" } else { "s" };
        let mut st=self.db.prepare_cached(&format!(
            "SELECT r, CASE WHEN NOT EXISTS(SELECT 1 FROM revocation) THEN 1
             WHEN NOT EXISTS(SELECT 1 FROM unit u INDEXED BY units_{suffix} JOIN unit_key k USING(u)
                WHERE u.s=revision.s AND u.r=revision.r AND k.status=1) THEN 1
             ELSE EXISTS(SELECT 1 FROM witness w INDEXED BY witnesses_{suffix} JOIN unit_key k USING(u)
                WHERE w.s=revision.s AND w.r=revision.r AND w.kind=1 AND k.status=0) END
             FROM revision WHERE namespace=? AND source=? AND s<=? ORDER BY r DESC LIMIT 1"))?;
        Ok(st
            .query_row(params![namespace, source, cut], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }
    pub fn erased_revisions(&self) -> Result<Vec<RevisionInfo>> {
        self.erased(None)
    }
    fn erased_revision(row: &rusqlite::Row<'_>) -> rusqlite::Result<RevisionInfo> {
        Ok(RevisionInfo {
            r: row.get(0)?,
            ns: row.get(1)?,
            source: row.get(2)?,
            parent_r: row.get(3)?,
            family_kind: "opaque".into(),
            erased: row.get(4)?,
            has_live_primary: row.get(5)?,
        })
    }
    pub fn erased_revisions_for(
        &self,
        chains: &BTreeSet<(String, Hash)>,
    ) -> Result<Vec<RevisionInfo>> {
        self.erased(Some(chains))
    }
    fn erased(&self, chains: Option<&BTreeSet<(String, Hash)>>) -> Result<Vec<RevisionInfo>> {
        let mut any = self.db.prepare_cached("SELECT 1 FROM revocation LIMIT 1")?;
        if !any.exists([])? {
            return Ok(vec![]);
        }
        if self.enhanced
            && let Some(keys) = chains
        {
            let mut st = self.db.prepare(
                "SELECT r,namespace,source,parent_r,1,
              EXISTS(SELECT 1 FROM witness w INDEXED BY witnesses_r JOIN unit_key k USING(u)
                 WHERE w.r=revision.r AND w.s=revision.s AND w.kind=1 AND k.status=0)
              FROM revision WHERE namespace=? AND source=? AND EXISTS(
                SELECT 1 FROM unit u INDEXED BY units_r JOIN unit_key k USING(u)
                WHERE u.r=revision.r AND u.s=revision.s AND k.status=1) ORDER BY r",
            )?;
            let mut out = vec![];
            for (ns, src) in keys {
                for row in st.query_map(params![ns, src], Self::erased_revision)? {
                    out.push(row?);
                }
            }
            return Ok(out);
        }
        let mut st=self.db.prepare("SELECT DISTINCT r.r,r.namespace,r.source,r.parent_r,1,
           (r.s,r.r) IN (SELECT w.s,w.r FROM witness w JOIN unit_key k USING(u) WHERE w.kind=1 AND k.status=0)
           FROM unit_key k JOIN unit u USING(u) JOIN revision r ON r.r=u.r AND r.s=u.s
           WHERE k.status=1 ORDER BY r.r")?;
        let mut out = st
            .query_map([], Self::erased_revision)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if let Some(keys) = chains {
            out.retain(|r| keys.contains(&(r.ns.clone(), r.source)));
            out.sort_by(|a, b| (&a.ns, a.source).cmp(&(&b.ns, b.source)));
        }
        Ok(out)
    }
}
pub(crate) mod documents;
#[cfg(test)]
#[path = "../tests/unit/read.rs"]
mod tests;
