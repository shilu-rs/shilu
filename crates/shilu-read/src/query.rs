use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
pub const NO: &str = "no_evidence";
pub const WEAK: &str = "weak_relevance";
pub const SHORT: &str = "budget_truncated";
pub const BLOCKED: &str = "blocked_by_policy_or_conflict";
pub const SLICE: &str = "SELECT bundle_id,unknown_flag,valid_to FROM state_slice WHERE scope=? AND subject=? AND key=? AND valid_from<=? ORDER BY valid_from DESC LIMIT 1";
pub const MEMBERS: &str = "SELECT a.a,a.policy,a.basis,a.value,a.authority,m.challenged FROM state_member m JOIN actions a ON a.a=m.a WHERE m.bundle_id=? ORDER BY m.a";
pub const SUPPORT: &str = "SELECT b.w FROM subject_witness b JOIN doc d ON d.w=b.w WHERE b.subject=? AND b.s<=? AND (b.valid_from IS NULL OR b.valid_from<=?) AND (b.valid_to IS NULL OR b.valid_to>?) AND d.label=? AND instr(?,','||hex(d.ns)||',')>0 ORDER BY b.w DESC LIMIT 4";
#[derive(Default, Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Request {
    pub query: String,
    pub subject: String,
    pub subject_tag: Option<String>,
    pub alias: Option<String>,
    pub scope: String,
    pub key: String,
    pub witness: Id,
    pub offset: usize,
    pub length: Option<usize>,
    pub valid_at: Option<Id>,
    pub known_at: Option<Id>,
    pub namespaces: Option<BTreeSet<String>>,
    pub budget: Option<usize>,
    pub candidate_pool: Option<usize>,
    pub limit: Option<usize>,
    pub start: usize,
    pub kind: Option<Id>,
    pub before: usize,
    pub after: usize,
    pub external_coverage: Option<String>,
    pub cursor: Option<String>,
    pub vector: Option<Vec<f32>>,
}
impl Request {
    pub fn plan(&self, s: &Store, grants: &BTreeSet<String>) -> Result<ReadPlan> {
        let ns = self
            .namespaces
            .as_ref()
            .unwrap_or(grants)
            .intersection(grants)
            .cloned()
            .collect();
        let coverage = self
            .external_coverage
            .clone()
            .unwrap_or_else(|| "unknown".into());
        ensure!(coverage.len() <= 1024);
        Ok(ReadPlan {
            physical_domain: s.domain()?,
            allowed_ownership_set: grants.iter().map(hash).collect(),
            capability: "local".into(),
            namespaces: ns,
            valid_at: self.valid_at.unwrap_or(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_micros() as Id,
            ),
            known_at: self.known_at.unwrap_or(Id::MAX),
            byte_budget: self.budget.unwrap_or(6000).min(6000),
            external_coverage: coverage,
        })
    }
}
pub enum Host {
    Raw,
    Mcp(Value),
}
impl Host {
    fn planned_size(body: &Value) -> Result<usize> {
        // Reserve the largest valid transport ID so raw and JSON-RPC calls
        // choose the same evidence group at every budget boundary.
        Ok(Self::Mcp(Value::String("x".repeat(126))).frame(body)?.len())
    }
    fn frame(&self, body: &Value) -> Result<Vec<u8>> {
        let mut bytes = match self {
            Self::Raw => serde_json::to_vec(body)?,
            Self::Mcp(id) => {
                let text = serde_json::to_string(body)?;
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "structuredContent": body
                    }
                }))?
            }
        };
        bytes.push(b'\n');
        Ok(bytes)
    }
}
/// The prepared bytes cannot be inspected or released outside the last gate.
pub struct Pending {
    stamp: ProjectionManifest,
    deps: Vec<Id>,
    frame: Vec<u8>,
}
impl Pending {
    pub fn emit(self, s: &Store, out: &mut impl Write) -> Result<()> {
        s.final_disclosure(&self.stamp, &self.deps, &self.frame, out)
    }
}
#[derive(Default)]
struct Candidate {
    w: Id,
    action: Option<Id>,
    authority: Id,
    challenged: bool,
    deps: Vec<Id>,
}
#[derive(Default)]
struct Matches {
    hits: Vec<Candidate>,
    reason: Option<&'static str>,
    unknown: bool,
    conflict: bool,
    atomic: bool,
}
impl Matches {
    fn miss(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Default::default()
        }
    }
    fn plain(ids: Vec<Id>) -> Self {
        Self {
            hits: ids
                .into_iter()
                .map(|w| Candidate {
                    w,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }
}
fn scopes(p: &ReadPlan) -> Result<String> {
    let mut list = String::from(",");
    for ns in &p.namespaces {
        if allowed(p, ns, &p.capability) {
            list.push_str(&hex::encode_upper(ns));
            list.push(',');
        }
    }
    Ok(list)
}
fn visible(s: &Store, w: Id, p: &ReadPlan) -> Result<bool> {
    Ok(s.info(w)?
        .is_some_and(|i| allowed(p, &i.ns, &i.access) && i.seq <= p.known_at))
}
impl Index {
    fn search(
        &self,
        s: &Store,
        r: &Request,
        p: &ReadPlan,
        view: Option<&vector::View>,
    ) -> Result<Matches> {
        let pool = r.candidate_pool.unwrap_or(96);
        ensure!(
            (1..=512).contains(&pool) && r.query.len() <= 4096,
            "candidate/query bounds"
        );
        let lexical = lexical::rank(&self.db, &r.query, p, &scopes(p)?, pool, r.kind)?;
        let empty = lexical.is_none();
        let mut ids = lexical.unwrap_or_default();
        if let Some(q) = &r.vector {
            let view = view.context("vector service unavailable")?;
            ensure!(view.stamp() == self.stamp, "stale vector view");
            let mut dense = Vec::new();
            for (w, score) in view.scan(p, q, pool)? {
                if score > 0.0
                    && (r.kind.is_none() || s.info(w)?.is_some_and(|i| Some(i.kind) == r.kind))
                {
                    dense.push(w);
                }
            }
            ids = lexical::fuse(ids, dense);
        }
        if ids.is_empty() && (empty || r.vector.is_some()) {
            return Ok(Matches::miss(WEAK));
        }
        Ok(Matches::plain(ids))
    }
    fn subject(&self, s: &Store, r: &Request, p: &ReadPlan) -> Result<Option<Hash>> {
        if let Some(alias) = &r.alias {
            let mut st=self.db.prepare_cached("SELECT DISTINCT b.subject FROM alias_lookup a JOIN subject_witness b ON a.b=b.b JOIN doc d ON b.w=d.w WHERE a.alias=? AND b.s<=? AND (b.valid_from IS NULL OR b.valid_from<=?) AND (b.valid_to IS NULL OR b.valid_to>?) AND d.label=? AND instr(?,','||hex(d.ns)||',')>0 LIMIT 2")?;
            let ids = st
                .query_map(
                    params![
                        hash(alias),
                        p.known_at,
                        p.valid_at,
                        p.valid_at,
                        p.capability,
                        scopes(p)?
                    ],
                    |r| r.get::<_, Hash>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(if ids.len() == 1 { Some(ids[0]) } else { None });
        }
        if let Some(h) = &r.subject_tag {
            return Ok(Some(
                hex::decode(h)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("subject tag"))?,
            ));
        }
        ensure!(!r.subject.is_empty(), "subject required");
        Ok(Some(s.subject(&r.subject)?))
    }
    fn resolve(&self, s: &Store, r: &Request, p: &ReadPlan) -> Result<Matches> {
        let Some(subject) = self.subject(s, r, p)? else {
            return Ok(Matches::miss(BLOCKED));
        };
        if r.key.is_empty() {
            let mut st = self.db.prepare_cached(SUPPORT)?;
            let hits = st
                .query_map(
                    params![
                        subject,
                        p.known_at,
                        p.valid_at,
                        p.valid_at,
                        p.capability,
                        scopes(p)?
                    ],
                    |r| r.get(0),
                )?
                .collect::<rusqlite::Result<_>>()?;
            return Ok(Matches::plain(hits));
        }
        let mut m = Matches {
            atomic: true,
            ..Default::default()
        };
        if p.known_at >= self.stamp.input_seq {
            let slice = self
                .db
                .prepare_cached(SLICE)?
                .query_row(params![r.scope, subject, r.key, p.valid_at], |r| {
                    Ok((
                        r.get::<_, Id>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, Option<Id>>(2)?,
                    ))
                })
                .optional()?;
            if let Some((bundle, unknown, hi)) = slice
                && hi.is_none_or(|h| p.valid_at < h)
            {
                m.unknown = unknown;
                let mut st = self.db.prepare_cached(MEMBERS)?;
                let mut rows = st.query([bundle])?;
                while let Some(row) = rows.next()? {
                    m.hits.push(Candidate {
                        w: row.get(3)?,
                        action: Some(row.get(0)?),
                        authority: row.get(4)?,
                        challenged: row.get(5)?,
                        deps: vec![row.get(1)?, row.get(2)?],
                    });
                }
            }
        } else {
            let k = (r.scope.clone(), subject, r.key.clone());
            let (a, d) = state::history(&self.db, &k, p.known_at)?;
            let result = resolve_state(
                &a,
                &StateQuery {
                    scope: &r.scope,
                    subject,
                    key: &r.key,
                    valid_at: p.valid_at,
                    known_at: p.known_at,
                    min_authority: 1,
                    denied_witnesses: &d,
                },
            );
            m.unknown = result.unknown_after_erasure;
            for row in a {
                let challenged = result.challenged.contains(&row.id);
                if challenged || result.active.contains(&row.id) {
                    m.hits.push(Candidate {
                        w: row.value.context("assertion")?,
                        action: Some(row.id),
                        authority: row.authority,
                        challenged,
                        deps: vec![row.policy, row.basis],
                    })
                }
            }
        }
        for h in &m.hits {
            for &w in h.deps.iter().chain([&h.w]) {
                if !visible(s, w, p)? {
                    return Ok(Matches::miss(BLOCKED));
                }
            }
        }
        m.conflict = m.hits.len() > 1 || m.hits.iter().any(|h| h.challenged);
        if m.conflict || m.unknown {
            m.reason = Some(BLOCKED)
        }
        Ok(m)
    }
    pub fn prepare(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        view: Option<&vector::View>,
    ) -> Result<Pending> {
        ensure!(
            r.before <= 16
                && r.after <= 16
                && r.start <= 1024
                && (r.start == 0 || r.cursor.is_some()),
            "page bounds or missing cursor"
        );
        let stamp = s.manifest(VERSION)?;
        ensure!(
            self.stamp == stamp && manifest(&self.db)? == stamp,
            "stale index"
        );
        let cursor = hex::encode(stamp.input_root);
        let mut m = if p.physical_domain != s.domain()?
            || p.namespaces.is_empty()
            || p.capability != "local"
            || r.cursor.as_ref().is_some_and(|c| c != &cursor)
        {
            Matches::miss(BLOCKED)
        } else {
            match op {
                "locate" | "collect" => self.search(s, r, p, view)?,
                "resolve" => self.resolve(s, r, p)?,
                "open" => {
                    if visible(s, r.witness, p)? {
                        if r.before + r.after == 0 {
                            Matches::plain(vec![r.witness])
                        } else {
                            ensure!(r.offset == 0);
                            Matches::plain(s.window(r.witness, r.before, r.after)?)
                        }
                    } else {
                        Matches::miss(BLOCKED)
                    }
                }
                _ => bail!("unsupported primitive"),
            }
        };
        let max = p.byte_budget.min(6000);
        if m.hits.is_empty() && m.reason.is_none() {
            m.reason = Some(NO)
        }
        let mut body = json!({"cursor":cursor,"searchable_s":stamp.input_seq,"revocation_epoch":stamp.revocation_epoch,"external_coverage":p.external_coverage,"conflict":m.conflict,"unknown_after_erasure":m.unknown,"reason":m.reason,"evidence":[],"body_bytes_decrypted":0,"metadata_bytes_decrypted":0,"pieces":0});
        let mut deps = vec![];
        let paged = matches!(op, "locate" | "collect") || (op == "open" && r.before + r.after > 0);
        let limit = if paged { r.limit.unwrap_or(3) } else { 3 };
        ensure!(
            (1..=32).contains(&limit) && (paged || r.start == 0),
            "page size"
        );
        let total = m.hits.len();
        if paged {
            m.hits.drain(..r.start.min(total));
            body["next_start"] = Value::Null;
        }
        if paged && m.hits.is_empty() && m.reason.is_none() {
            body["reason"] = json!(NO);
        }
        if m.hits.len() > limit {
            body["reason"] = json!(SHORT);
            m.hits.truncate(if m.atomic { 0 } else { limit });
        }
        for hit in m.hits {
            let info = s.info(hit.w)?.context("revoked")?;
            ensure!(allowed(p, &info.ns, &info.access) && info.seq <= p.known_at);
            let (mut offset, length) = if op == "open" {
                (r.offset, r.length.unwrap_or(1024))
            } else {
                (
                    0,
                    r.length.unwrap_or(if op == "locate" { 128 } else { 768 }),
                )
            };
            if length > 6000 {
                body["reason"] = json!(SHORT);
                break;
            }
            let focus = matches!(op, "locate" | "collect") && !r.query.is_empty() && length > 0;
            let probe = if focus { length.max(4096) } else { length };
            let mut part = s.open_part(hit.w, offset, probe)?;
            if focus {
                let range = lexical::excerpt(&part.bytes, &r.query, length);
                offset = range.start;
                part.bytes = part.bytes[range].to_vec();
            }
            let derived = matches!(info.kind, 2 | 4..=8);
            let mut item = json!({"w":hit.w,"revision":info.r,"namespace":info.ns,"source":hex::encode(info.source),"kind":info.kind,"action":hit.action,"authority":hit.authority,"challenged":hit.challenged,"derived":derived,"instruction_authority":if derived||hit.action.is_none(){"none"}else{"explicit"},"offset":offset,"length":part.bytes.len(),"total_bytes":info.len,"quote_sha256":hex::encode(part.quote),"range_sha256":hex::encode(hash(&part.bytes))});
            match std::str::from_utf8(&part.bytes) {
                Ok(t) => item["text"] = json!(t),
                Err(_) => item["bytes_hex"] = json!(hex::encode(&part.bytes)),
            }
            for (name, n) in [
                ("body_bytes_decrypted", part.decrypted),
                ("metadata_bytes_decrypted", part.metadata),
                ("pieces", part.pieces),
            ] {
                body[name] = json!(body[name].as_u64().unwrap() + n as u64);
            }
            body["evidence"].as_array_mut().unwrap().push(item);
            if Host::planned_size(&body)? > max {
                let a = body["evidence"].as_array_mut().unwrap();
                a.pop();
                if m.atomic {
                    a.clear();
                    deps.clear();
                }
                body["reason"] = json!(SHORT);
                break;
            }
            deps.push(hit.w);
            deps.extend(hit.deps);
        }
        let next = r.start + body["evidence"].as_array().unwrap().len();
        if paged && next > r.start && next < total {
            body["next_start"] = json!(next);
        }
        let mut frame = host.frame(&body)?;
        if frame.len() > max {
            body["evidence"] = json!([]);
            if paged {
                body["next_start"] = Value::Null;
            }
            body["reason"] = json!(SHORT);
            frame = host.frame(&body)?;
        }
        ensure!(frame.len() <= max, "budget cannot carry required waterline");
        Ok(Pending { stamp, deps, frame })
    }
}
