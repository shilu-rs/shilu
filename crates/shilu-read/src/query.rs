use super::*;
mod span_page;
mod spans;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
pub const NO: &str = "no_evidence";
pub const WEAK: &str = "weak_relevance";
pub const SHORT: &str = "budget_truncated";
pub const BLOCKED: &str = "blocked_by_policy_or_conflict";
pub const SLICE: &str = "SELECT bundle_id,unknown_flag,valid_to FROM state_slice WHERE scope=? AND subject=? AND key=? AND valid_from<=? ORDER BY valid_from DESC LIMIT 1";
pub const MEMBERS: &str = "SELECT a.a,a.policy,a.basis,a.value,a.authority,m.challenged FROM state_member m JOIN actions a ON a.a=m.a WHERE m.bundle_id=? ORDER BY m.a";
pub const SUPPORT: &str = "SELECT b.w FROM subject_witness b JOIN doc d ON d.w=b.w WHERE b.subject=? AND b.s<=? AND (b.valid_from IS NULL OR b.valid_from<=?) AND (b.valid_to IS NULL OR b.valid_to>?) AND d.label=? AND instr(?,','||hex(d.ns)||',')>0 ORDER BY b.w DESC LIMIT ?7";
#[derive(Default, Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Request {
    pub query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_injected: Option<bool>,
    pub subject: String,
    pub subject_tag: Option<String>,
    pub alias: Option<String>,
    pub scope: String,
    pub key: String,
    pub witness: Id,
    pub witnesses: Option<Vec<Id>>,
    /// Explicit witness-relative UTF-8 byte slices for spans.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ranges: Option<Vec<Value>>,
    /// Required request-bound continuation for subsequent span pages in addition to the snapshot root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    pub offset: usize,
    pub length: Option<usize>,
    pub valid_at: Option<Id>,
    pub known_at: Option<Id>,
    /// Raw SDK checks bind (sequence, chain root, revocation epoch) to this store.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_from: Option<(Id, String, Id)>,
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
    pub time_from: Option<Id>,
    pub time_to: Option<Id>,
    pub strict_time: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_only: Option<bool>,
    pub order: Option<String>,
    pub collapse: Option<String>,
    pub max_per_family: Option<usize>,
    pub fields: Option<String>,
    pub perspective_in: Option<Vec<String>>,
}
impl Request {
    pub fn plan(&self, s: &Store, grants: &BTreeSet<String>) -> Result<ReadPlan> {
        ensure!(
            self.time_from.zip(self.time_to).is_none_or(|(a, b)| a <= b),
            "invalid time range"
        );
        ensure!(
            self.order
                .as_deref()
                .is_none_or(|v| matches!(v, "relevance" | "recent" | "scan")),
            "invalid order"
        );
        ensure!(
            self.collapse
                .as_deref()
                .is_none_or(|v| matches!(v, "none" | "source" | "revision_chain")),
            "invalid collapse"
        );
        ensure!(
            self.fields
                .as_deref()
                .is_none_or(|v| matches!(v, "excerpt" | "index" | "outline")),
            "invalid fields"
        );
        ensure!(
            self.order.as_deref() != Some("scan") || self.fields.as_deref() == Some("index"),
            "scan order requires fields=index"
        );
        ensure!(
            self.max_per_family.is_none_or(|v| (1..=32).contains(&v)),
            "invalid family cap"
        );
        ensure!(
            self.witnesses
                .as_ref()
                .is_none_or(|v| (1..=32).contains(&v.len())),
            "invalid witness batch"
        );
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
    McpTextOnly(Value),
}
impl Host {
    pub(super) fn planned_size(&self, body: &Value) -> Result<usize> {
        // The largest legal ID and handle have fixed serialized widths.
        // Measure the envelope once. Structured JSON replaces its null slot.
        static OVERHEAD: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        if matches!(self, Self::McpTextOnly(_)) {
            return Ok(Self::McpTextOnly(Value::String("x".repeat(126)))
                .frame(body)?
                .len());
        }
        let overhead = OVERHEAD.get_or_init(|| {
            Self::Mcp(Value::String("x".repeat(126)))
                .frame(&Value::Null)
                .expect("fixed envelope")
                .len()
                - 4
        });
        Ok(serde_json::to_vec(body)?.len() + overhead)
    }
    pub(super) fn frame(&self, body: &Value) -> Result<Vec<u8>> {
        let mut bytes = match self {
            Self::Raw => serde_json::to_vec(body)?,
            Self::Mcp(id) => {
                let handle = format!(
                    "shilu-v7-frame:{}",
                    hex::encode(hash(serde_json::to_vec(body)?))
                );
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": handle}],
                        "structuredContent": body
                    }
                }))?
            }
            Self::McpTextOnly(id) => {
                let text = serde_json::to_string(body)?;
                serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"content": [{"type": "text", "text": text}]}
                }))?
            }
        };
        bytes.push(b'\n');
        Ok(bytes)
    }
}
// The full item is already known to overflow. JSON escaping and the decimal
// length field are monotone on UTF-8 prefixes. The digest has constant width.
fn fit_prefix(
    host: &Host,
    body: &mut Value,
    text: &str,
    max: usize,
    spans: &[envelope::Injection],
) -> Result<bool> {
    let mut lo = 0;
    let offset = body["evidence"].as_array().unwrap().last().unwrap()["offset"]
        .as_u64()
        .unwrap() as usize;
    let mut hi = text.len();
    while lo < hi {
        let mid = text.ceil_char_boundary(lo + (hi - lo).div_ceil(2));
        let item = body["evidence"].as_array_mut().unwrap().last_mut().unwrap();
        item["length"] = json!(mid);
        item["text"] = json!(envelope::display(&text[..mid], offset, spans));
        if host.planned_size(body)? <= max {
            lo = mid;
        } else {
            hi = text.floor_char_boundary(mid - 1);
        }
    }
    if lo == 0 {
        return Ok(false);
    }
    let item = body["evidence"].as_array_mut().unwrap().last_mut().unwrap();
    item["length"] = json!(lo);
    item["text"] = json!(envelope::display(&text[..lo], offset, spans));
    item["range_sha256"] = json!(hex::encode(hash(&text.as_bytes()[..lo])));
    Ok(host.planned_size(body)? <= max)
}
/// The prepared bytes cannot be inspected or released outside the last gate.
pub struct Pending {
    stamp: ProjectionManifest,
    deps: Vec<Id>,
    frame: Vec<u8>,
}
pub(super) fn pending(stamp: ProjectionManifest, deps: Vec<Id>, frame: Vec<u8>) -> Pending {
    Pending { stamp, deps, frame }
}
impl Pending {
    pub fn emit(self, s: &Store, out: &mut impl Write) -> Result<()> {
        // A compact conflict can reference more than 64 distinct policy,
        // basis and value witnesses. Check each bounded group at the same
        // signed head. Only the last check may release bytes, so any intervening
        // commit or revocation invalidates the entire response.
        let mut deps = self.deps.as_slice();
        while deps.len() > 64 {
            s.final_disclosure(&self.stamp, &deps[..64], &[], &mut std::io::sink())?;
            deps = &deps[64..];
        }
        s.final_disclosure(&self.stamp, deps, &self.frame, out)
    }
}
#[derive(Default, Clone)]
struct Candidate {
    w: Id,
    action: Option<Id>,
    authority: Id,
    challenged: bool,
    deps: Vec<Id>,
}
#[derive(Default, Clone)]
pub(super) struct Matches {
    hits: Vec<Candidate>,
    reason: Option<&'static str>,
    unknown: bool,
    conflict: bool,
    atomic: bool,
    unknown_count: usize,
    lexical_total: usize,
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
pub(crate) fn scopes(p: &ReadPlan) -> Result<String> {
    let mut list = String::from(",");
    for ns in &p.namespaces {
        if allowed(p, ns, &p.capability) {
            list.push_str(&hex::encode_upper(ns));
            list.push(',');
        }
    }
    Ok(list)
}
pub(super) fn visible_empty(s: &Store, p: &ReadPlan, body: &Value) -> Result<bool> {
    Ok(body["unknown_after_erasure"] == false
        && matches!(body["reason"].as_str(), Some(NO | WEAK))
        && !s.has_visible_units(p)?)
}

fn visible(s: &Store, w: Id, p: &ReadPlan) -> Result<bool> {
    Ok(s.info(w)?
        .is_some_and(|i| allowed(p, &i.ns, &i.access) && i.seq <= p.known_at))
}
pub(super) fn time_basis(observed_us: Id, occurred_from: Option<Id>) -> &'static str {
    if occurred_from.is_some() {
        "occurred"
    } else if observed_us != 0 {
        "observed"
    } else {
        "missing"
    }
}
fn effective_time(observed_us: Id, occurred_from: Option<Id>) -> Option<Id> {
    occurred_from.or((observed_us != 0).then_some(observed_us))
}
fn in_time(meta: &lexical::DocMeta, time: Option<(Option<Id>, Option<Id>)>) -> bool {
    let Some(value) = effective_time(meta.observed_us, meta.occurred_from) else {
        return false;
    };
    time.is_none_or(|(from, to)| from.is_none_or(|x| value >= x) && to.is_none_or(|x| value < x))
}
pub(super) fn audience_set(items: Option<&[String]>) -> Option<BTreeSet<String>> {
    items.map(|items| {
        items
            .iter()
            .map(|item| item.trim())
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    })
}
fn in_perspective(meta: &lexical::DocMeta, perspective: Option<&BTreeSet<String>>) -> bool {
    perspective.is_none_or(|wanted| {
        !wanted.is_empty()
            && meta
                .audience
                .iter()
                .any(|audience| wanted.contains(audience))
    })
}
#[derive(Default)]
struct Related {
    duplicates: Vec<Id>,
    duplicate: bool,
    neighbors: Vec<Id>,
}

impl lexical::DocMeta {
    fn describe(&self, item: &mut Value) {
        if self.head_erased {
            item["head_erased"] = json!(true);
        }
        if let Some(actor) = &self.actor {
            item["actor"] = json!(actor);
        }
        if !self.audience.is_empty() {
            item["audience"] = json!(self.audience);
        }
        if self.forward_origin != "unknown" {
            item["forward_origin"] = json!(self.forward_origin);
        }
    }
    pub(super) fn index_row(&self, w: Id) -> Value {
        let mut item = json!({
            "w": w,"speaker":self.speaker,
            "revision": self.r,
            "namespace": self.ns,
            "source": hex::encode(self.source),
            "kind": self.kind,
            "observed_us": self.observed_us,
            "quote_sha256": hex::encode(self.quote),
            "total_bytes": self.len
        });
        if self.observed_us != 0 || self.occurred_from.is_some() {
            item["time_basis"] = json!(time_basis(self.observed_us, self.occurred_from));
        }
        if let Some(occurred_from) = self.occurred_from {
            item["occurred_from"] = json!(occurred_from);
        }
        if self.family_kind != "opaque" {
            item["family_kind"] = json!(self.family_kind);
        }
        if !self.is_latest || self.family_kind == "revision_chain" {
            item["is_latest"] = json!(self.is_latest);
        }
        item
    }
    pub(super) fn link(&self, item: &mut Value, deps: &mut Vec<Id>, r: &Request) {
        item["speaker"] = json!(self.speaker);
        if let Some(w) = self.prev
            && r.perspective_in.is_none()
            && r.time_from.is_none()
            && r.time_to.is_none()
        {
            item["prev_user_w"] = json!(w);
            deps.push(w);
        }
        if self.echo {
            item["echo_of_injection"] = json!(true);
        }
    }
}
impl Index {
    /// Link coordinates only. Never copy a neighbor body into a posting or a quote.
    fn related(
        &self,
        hits: &[Candidate],
        request: &Request,
        plan: &ReadPlan,
    ) -> Result<BTreeMap<Id, Related>> {
        let mut out = BTreeMap::<Id, Related>::new();
        let ids = hits.iter().map(|h| h.w).collect::<Vec<_>>();
        if ids.is_empty() {
            return Ok(out);
        }
        let encoded = serde_json::to_string(&ids)?;
        // The full reader needs each coordinate, including repeated utterances.
        let preserve = request.fields.as_deref() == Some("index")
            && request.collapse.as_deref() == Some("revision_chain");
        let mut by_quote = BTreeMap::<(Hash, String, Id), Vec<Id>>::new();
        let mut q = self.db.prepare_cached(
            "SELECT d.w,d.quote,d.speaker FROM json_each(?) j JOIN doc d ON d.w=j.value ORDER BY j.key",
        )?;
        let mut rows = q.query([&encoded])?;
        while let Some(row) = rows.next()? {
            let w = row.get(0)?;
            let group = by_quote
                .entry((row.get(1)?, row.get(2)?, if preserve { w } else { 0 }))
                .or_default();
            if !group.is_empty() {
                out.entry(w).or_default().duplicate = true;
            }
            if group.len() < 4 {
                group.push(w);
            }
        }
        for same in by_quote.values().filter(|g| g.len() > 1) {
            out.entry(same[0])
                .or_default()
                .duplicates
                .extend_from_slice(&same[1..]);
        }
        // Only a native, visible, adjacent turn in the same revision can be
        // context. Gaps left by erasure are never bridged.
        let mut q = self.db.prepare_cached(
            "SELECT a.w,b.w FROM json_each(?1) j JOIN doc a ON a.w=j.value
             JOIN doc b ON b.r=a.r AND b.u<>a.u AND b.w IN (
               (SELECT max(w) FROM doc INDEXED BY doc_turn WHERE r=a.r AND w<a.w AND kind=1 AND (family_kind=2 OR actor IS NOT NULL)),
               (SELECT min(w) FROM doc INDEXED BY doc_turn WHERE r=a.r AND w>a.w AND kind=1 AND (family_kind=2 OR actor IS NOT NULL)))
             WHERE a.kind=1 AND (a.family_kind=2 OR a.actor IS NOT NULL)
             AND b.kind=1 AND (b.family_kind=2 OR b.actor IS NOT NULL)
             AND (abs(a.w-b.w)=1 OR
                 (SELECT count(*) FROM doc n WHERE n.w>min(a.w,b.w) AND n.w<max(a.w,b.w)
                  AND n.r=a.r AND n.kind=3)=abs(a.w-b.w)-1)
             AND b.origin_channel<>'external_memory' AND b.injected_only=0 AND b.ns=a.ns AND b.source=a.source AND b.label=?2 AND b.s<=?3
             AND (?4 IS NULL OR coalesce(b.occurred_from,nullif(b.observed_us,0))>=?4)
             AND (?5 IS NULL OR coalesce(b.occurred_from,nullif(b.observed_us,0))<?5)
             AND (?6 IS NULL OR EXISTS(SELECT 1 FROM doc_audience u WHERE u.w=b.w
                  AND u.audience IN (SELECT value FROM json_each(?6)))) ORDER BY a.w,b.w",
        )?;
        let strict = request.strict_time.unwrap_or(false);
        let audience = audience_set(request.perspective_in.as_deref())
            .map(|v| serde_json::to_string(&v))
            .transpose()?;
        let mut rows = q.query(params![
            encoded,
            plan.capability,
            plan.known_at,
            request.time_from.filter(|_| strict),
            request.time_to.filter(|_| strict),
            audience
        ])?;
        while let Some(row) = rows.next()? {
            out.entry(row.get(0)?)
                .or_default()
                .neighbors
                .push(row.get(1)?);
        }
        Ok(out)
    }

    fn search(
        &self,
        s: &Store,
        r: &Request,
        p: &ReadPlan,
        view: Option<&vector::View>,
    ) -> Result<Matches> {
        let collapse = r.collapse.as_deref().unwrap_or("none");
        let requested_pool = r.candidate_pool.unwrap_or(96);
        let pool = if collapse != "none" && r.candidate_pool.is_none() {
            requested_pool.clamp(256, 512)
        } else {
            requested_pool
        };
        ensure!(
            (1..=512).contains(&pool) && r.query.len() <= 4096,
            "candidate/query bounds"
        );
        let time =
            (r.time_from.is_some() || r.time_to.is_some()).then_some((r.time_from, r.time_to));
        if r.time_from.is_some() && r.time_from == r.time_to {
            return Ok(Matches::miss(NO));
        }
        let strict = r.strict_time.unwrap_or(false) && time.is_some();
        let perspective = audience_set(r.perspective_in.as_deref());
        let rank_time = strict.then_some(time).flatten();
        let scopes = scopes(p)?;
        let mut global = lexical::rank(
            &self.db,
            &r.query,
            p,
            &lexical::RankOptions {
                scopes: &scopes,
                pool,
                kind: r.kind,
                time: rank_time,
                codes: r.order.as_deref() != Some("recent"),
                recency: strict || (time.is_none() && lexical::wants_tail(&r.query)),
                perspective: r.perspective_in.as_deref(),
            },
        )?;
        let empty = global.is_none();
        let unknown_count = global.as_ref().map_or(0, |ranked| ranked.unknown_count);
        let lexical_total = global.as_ref().map_or(0, |r| r.total);
        let mut channels = vec![
            global
                .as_ref()
                .map_or_else(Vec::new, |ranked| ranked.ids.clone()),
        ];
        let scores = global
            .as_mut()
            .map(|r| std::mem::take(&mut r.scores))
            .unwrap_or_default();
        let mut tail = global.map(|ranked| ranked.tail).unwrap_or_default();
        if time.is_some()
            && !strict
            && let Some(ranked) = lexical::rank(
                &self.db,
                &r.query,
                p,
                &lexical::RankOptions {
                    scopes: &scopes,
                    pool,
                    kind: r.kind,
                    time,
                    codes: false,
                    recency: true,
                    perspective: r.perspective_in.as_deref(),
                },
            )?
        {
            channels.push(ranked.ids);
            tail = ranked.tail;
        }
        let mut ids = lexical::fuse_channels(&channels);
        // Fuse the global and occurrence-window ranks once. Reserve at most
        // one in three later positions for recent evidence; a weak recent
        // match cannot outvote the lexical head or bypass recent-order limits.
        if r.order.as_deref() != Some("recent") {
            for (i, w) in tail.into_iter().enumerate() {
                let slot = 2 + 3 * i;
                if let Some(pos) = ids.iter().position(|id| *id == w) {
                    if pos <= slot {
                        continue;
                    }
                    ids.remove(pos);
                }
                ids.insert(slot.min(ids.len()), w);
            }
        }
        let include_audience = perspective.is_some();
        let mut metadata = lexical::metadata_batch(&self.db, &ids, include_audience)?;
        // Fuse before chain selection, recency ordering and family limits.
        // Filter ranked dense hits in pages before charging the candidate cap.
        if let Some(q) = &r.vector {
            let view = view.context("vector service unavailable")?;
            ensure!(
                view.stamp()
                    == ProjectionManifest {
                        builder_version: VECTOR_VERSION,
                        ..self.stamp
                    },
                "stale vector view"
            );
            let mut dense = Vec::new();
            let ranked = view.scan(p, q, usize::MAX)?;
            for page in ranked.chunks(256) {
                if dense.len() == pool || page[0].1 <= 0.0 {
                    break;
                }
                let missing: Vec<_> = page
                    .iter()
                    .filter_map(|(w, score)| {
                        (*score > 0.0 && !metadata.contains_key(w)).then_some(*w)
                    })
                    .collect();
                metadata.extend(lexical::metadata_batch(
                    &self.db,
                    &missing,
                    include_audience,
                )?);
                for &(w, score) in page {
                    if score > 0.0
                        && metadata.get(&w).is_some_and(|meta| {
                            !meta.excluded
                                && meta.seq <= p.known_at
                                && allowed(p, &meta.ns, &meta.label)
                                && r.kind.is_none_or(|k| meta.kind == k)
                                && in_perspective(meta, perspective.as_ref())
                                && (!strict || in_time(meta, time))
                        })
                    {
                        dense.push(w);
                        if dense.len() == pool {
                            break;
                        }
                    }
                }
            }
            ids = lexical::fuse(ids, dense);
        }
        let chains = if collapse != "none" {
            lexical::chain_heads_batch(&self.db, s, &ids, p.known_at)?
        } else {
            BTreeMap::new()
        };
        let mut chain_erased = false;
        if strict {
            ids.retain(|w| metadata.get(w).is_some_and(|meta| in_time(meta, time)));
        }
        if collapse != "none" {
            let mut best_latest_hit = BTreeMap::new();
            for &w in &ids {
                let Some(meta) = metadata.get(&w) else {
                    continue;
                };
                let key = (meta.ns.clone(), meta.source);
                let Some(chain) = chains.get(&key) else {
                    continue;
                };
                let latest = if meta.family_kind == "append_container" {
                    s.member_is_latest(w, p.known_at)?
                } else {
                    !chain.head_erased && meta.r == chain.latest_r
                };
                if latest {
                    best_latest_hit.entry(key).or_insert(w);
                }
            }
            let primary_ids: Vec<_> = ids
                .iter()
                .filter_map(|w| {
                    let meta = metadata.get(w)?;
                    let key = (meta.ns.clone(), meta.source);
                    let chain = chains.get(&key)?;
                    (chain.latest_r > meta.r
                        && meta.family_kind != "append_container"
                        && !chain.head_erased
                        && !best_latest_hit.contains_key(&key))
                    .then_some(chain.latest_primary_w?)
                })
                .collect();
            let missing_primary_ids: Vec<_> = primary_ids
                .iter()
                .copied()
                .filter(|w| !metadata.contains_key(w))
                .collect();
            metadata.extend(lexical::metadata_batch(
                &self.db,
                &missing_primary_ids,
                include_audience,
            )?);
            let mut replaced = Vec::with_capacity(ids.len());
            let mut seen_chains = BTreeSet::new();
            for w in ids {
                let Some(meta) = metadata.get(&w) else {
                    continue;
                };
                if collapse == "revision_chain" && meta.family_kind == "append_container" {
                    replaced.push(w);
                    continue;
                }
                let key = (meta.ns.clone(), meta.source);
                if !seen_chains.insert(key.clone()) {
                    continue;
                }
                let (chosen, from_ids) = if let Some(chain) = chains.get(&key) {
                    if let Some(&best) = best_latest_hit.get(&key) {
                        (Some(best), true)
                    } else if meta.family_kind == "append_container" {
                        (Some(w), true)
                    } else if chain.head_erased {
                        chain_erased = true;
                        (None, false)
                    } else if chain.latest_r > meta.r {
                        (chain.latest_primary_w, false)
                    } else {
                        (Some(w), true)
                    }
                } else {
                    (Some(w), true)
                };
                if let Some(chosen) = chosen {
                    let Some(chosen_meta) = metadata.get(&chosen) else {
                        continue;
                    };
                    if (from_ids || chosen_meta.kind == 1)
                        && !chosen_meta.excluded
                        && chosen_meta.seq <= p.known_at
                        && allowed(p, &chosen_meta.ns, &chosen_meta.label)
                        && r.kind.is_none_or(|kind| chosen_meta.kind == kind)
                        && in_perspective(chosen_meta, perspective.as_ref())
                        && (!strict || in_time(chosen_meta, time))
                    {
                        replaced.push(chosen);
                    }
                }
            }
            ids = replaced;
        }
        if r.order.as_deref() == Some("recent") {
            let limit = r.limit.unwrap_or(32);
            let recent_window = r
                .candidate_pool
                .unwrap_or_else(|| limit.saturating_mul(2).max(48))
                .max(limit);
            // Recent ordering is a presentation of relevant candidates.  It
            // must not sort the entire default BM25 pool and promote rank-96
            // noise over a strong hit.
            ids.truncate(recent_window);
            ids.sort_by(|a, b| {
                let ta = metadata
                    .get(a)
                    .and_then(|m| effective_time(m.observed_us, m.occurred_from));
                let tb = metadata
                    .get(b)
                    .and_then(|m| effective_time(m.observed_us, m.occurred_from));
                tb.cmp(&ta).then_with(|| b.cmp(a))
            });
        }
        if let Some(cap) = r.max_per_family {
            let mut counts = BTreeMap::<(String, Id), usize>::new();
            ids.retain(|w| {
                let Some(meta) = metadata.get(w) else {
                    return false;
                };
                let key = (
                    meta.ns.clone(),
                    if collapse == "revision_chain" {
                        meta.family
                    } else {
                        lexical::hash_hi(meta.source)
                    },
                );
                let count = counts.entry(key).or_default();
                if *count >= cap {
                    false
                } else {
                    *count += 1;
                    true
                }
            });
        }
        // Keep the best two genuine replies. A tail seat moves only if
        // there is another competitive witness to occupy it.
        ids.retain(|w| metadata.contains_key(w));
        ids.sort_by_key(|w| metadata[w].echo);
        if r.order.as_deref() != Some("recent") {
            let k = r.limit.unwrap_or(if r.fields.as_deref() == Some("index") {
                32
            } else {
                3
            });
            let top = ids
                .first()
                .and_then(|w| scores.get(w))
                .copied()
                .unwrap_or(f64::INFINITY);
            let mut left = (k / 3).max(1);
            for i in 2..ids.len().min(k) {
                if metadata[&ids[i]].speaker != "assistant" {
                    continue;
                }
                if left > 0 {
                    left -= 1;
                    continue;
                }
                if let Some(j) = (i + 1..ids.len()).find(|j| {
                    let w = &ids[*j];
                    metadata[w].speaker != "assistant"
                        && scores.get(w).is_some_and(|score| *score >= top * 0.5)
                }) {
                    ids[i..=j].rotate_right(1);
                }
            }
        }
        if ids.is_empty() && (empty || r.vector.is_some()) {
            let mut miss = Matches::miss(WEAK);
            miss.unknown = chain_erased;
            miss.unknown_count = unknown_count;
            miss.lexical_total = lexical_total;
            return Ok(miss);
        }
        let mut result = Matches::plain(ids);
        result.unknown = chain_erased;
        result.unknown_count = unknown_count;
        result.lexical_total = lexical_total;
        Ok(result)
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
    // Replay only for an authorized, currently unambiguous assertion. Do not
    // expose a list of intervening writes or any historical witness contents.
    fn replay(
        &self,
        s: &Store,
        r: &Request,
        p: &ReadPlan,
        m: &Matches,
        issued: Id,
    ) -> Result<Value> {
        if m.reason.is_some() || m.hits.len() != 1 {
            return Ok(Value::Null);
        }
        let subject = s.subject(&r.subject)?;
        let current = m.hits[0].action.context("missing active assertion")?;
        let mut actions = Vec::new();
        let head = self.stamp.input_seq;
        s.slot_actions(&r.scope, subject, &r.key, head, |a| {
            actions.push(a);
            Ok(())
        })?;
        if !actions
            .iter()
            .any(|a| a.id == current && a.known <= issued && a.value == Some(m.hits[0].w))
        {
            return Ok(Value::Null);
        }
        let mut clock = Vec::new();
        s.visit_ordered_clock(issued, head, p.valid_at, |seq, t| clock.push((seq, t)))?;
        let mut denied = BTreeSet::new();
        let mut hidden = BTreeSet::new();
        for w in actions
            .iter()
            .flat_map(|a| [Some(a.policy), Some(a.basis), a.value])
            .flatten()
            .collect::<BTreeSet<_>>()
        {
            match s.info(w)? {
                None => {
                    denied.insert(w);
                }
                Some(i) if !allowed(p, &i.ns, &i.access) || i.seq > p.known_at => {
                    hidden.insert(w);
                }
                _ => {}
            }
        }
        dependency::History {
            actions,
            denied,
            hidden,
            clock,
        }
        .replay(current, issued, head, p.valid_at)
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
                        scopes(p)?,
                        r.limit.unwrap_or(4).clamp(1, 32)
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
        self.prepare_with(s, op, r, p, host, view, fit_prefix)
    }
    #[allow(clippy::too_many_arguments)]
    fn prepare_with(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        view: Option<&vector::View>,
        fit: fn(&Host, &mut Value, &str, usize, &[envelope::Injection]) -> Result<bool>,
    ) -> Result<Pending> {
        let spans = op == "open" && (r.ranges.is_some() || !r.query.is_empty());
        ensure!(
            spans
                || !matches!(op, "open" | "resolve")
                || (r.time_from.is_none() && r.time_to.is_none() && r.strict_time.is_none()),
            "time filters require locate, collect, or open with query/ranges"
        );
        ensure!(
            op != "open" || spans || !(r.witness > 0 && r.witnesses.is_some()),
            "choose witness or witnesses"
        );
        ensure!(
            spans
                || !matches!(op, "open" | "resolve")
                || r.limit.is_none_or(|v| (1..=32).contains(&v)),
            "page size"
        );
        let scan_mode = r.order.as_deref() == Some("scan");
        let outline_mode = r.fields.as_deref() == Some("outline");
        ensure!(
            r.event_only != Some(true) || scan_mode || outline_mode,
            "event_only requires scan or outline"
        );
        ensure!(
            spans || (r.ranges.is_none() && r.page_token.is_none()),
            "unsupported read options"
        );
        ensure!(
            !(scan_mode || outline_mode) || matches!(op, "locate" | "collect"),
            "scan/outline supported only for locate/collect"
        );
        let max_start = if scan_mode || outline_mode {
            scan::MAX_SCAN_START
        } else {
            1024
        };
        ensure!(
            r.before <= 16
                && r.after <= 16
                && (spans || r.start <= max_start)
                && (r.start == 0 || r.cursor.is_some()),
            "page bounds or missing cursor"
        );
        if let Some(witnesses) = &r.witnesses {
            ensure!(
                op == "open" && r.before == 0 && r.after == 0,
                "batch open bounds"
            );
            ensure!((1..=32).contains(&witnesses.len()), "batch witness bounds");
        }
        let stamp = s.manifest(LEXICAL_VERSION)?;
        ensure!(
            !self.needs_rebuild
                && self.stamp.builder_version == LEXICAL_VERSION
                && self.schema_current
                && self.stamp == stamp
                && manifest(&self.db)? == stamp,
            "stale index"
        );
        if let Some((seq, root, epoch)) = &r.replay_from {
            ensure!(
                matches!(host, Host::Raw)
                    && r.cursor.is_some()
                    && r.known_at.is_none()
                    && !scan_mode
                    && !outline_mode
                    && (op == "locate"
                        || op == "resolve"
                            && !r.key.is_empty()
                            && r.alias.is_none()
                            && r.subject_tag.is_none()),
                "invalid replay"
            );
            let prior = ProjectionManifest {
                input_seq: *seq,
                input_root: hex::decode(root)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid root"))?,
                revocation_epoch: *epoch,
                ..stamp
            };
            ensure!(
                *seq >= 0
                    && *epoch >= 0
                    && (*seq != stamp.input_seq || *epoch == stamp.revocation_epoch)
                    && s.check_prefix(&prior, &stamp).is_ok(),
                "waterline rollback"
            );
        }
        if spans {
            return self.prepare_spans(s, r, p, host, stamp);
        }
        if outline_mode {
            return scan::prepare_outline(&self.candidates.outline, &self.db, s, stamp, r, p, host);
        }
        if scan_mode {
            return scan::prepare_scan(&self.candidates.scan, &self.db, s, stamp, r, p, host);
        }
        let cursor = hex::encode(stamp.input_root);
        let mut batch_infos = BTreeMap::<Id, shilu_store::Info>::new();
        let mut m = if p.physical_domain != s.domain()?
            || p.namespaces.is_empty()
            || p.capability != "local"
            || r.cursor.as_ref().is_some_and(|c| c != &cursor)
        {
            Matches::miss(BLOCKED)
        } else {
            match op {
                "locate" if r.vector.is_none() => {
                    let key = PageKey::new(stamp, r, p)?;
                    let mut slot = self.candidates.ranked.borrow_mut();
                    if let Some((k, hits)) = slot.as_ref()
                        && *k == key
                    {
                        hits.clone()
                    } else {
                        let hits = self.search(s, r, p, view)?;
                        *slot = Some((key, hits.clone()));
                        hits
                    }
                }
                "locate" | "collect" => self.search(s, r, p, view)?,
                "resolve" => self.resolve(s, r, p)?,
                "open" => {
                    if let Some(witnesses) = &r.witnesses {
                        let mut visible_all = true;
                        for &w in witnesses {
                            if let Some(info) = s.info(w)? {
                                if allowed(p, &info.ns, &info.access) && info.seq <= p.known_at {
                                    batch_infos.insert(w, info);
                                } else {
                                    visible_all = false;
                                }
                            } else {
                                visible_all = false;
                            }
                        }
                        if visible_all {
                            Matches::plain(witnesses.clone())
                        } else {
                            Matches::miss(BLOCKED)
                        }
                    } else if visible(s, r.witness, p)? {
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
        let external_coverage = if op == "open" && p.external_coverage.len() > 256 {
            let end = p.external_coverage.floor_char_boundary(253);
            format!("{}…", &p.external_coverage[..end])
        } else {
            p.external_coverage.clone()
        };
        let mut body = json!({"has_visible_authority":s.has_visible_authority(p)?,"cursor":cursor,"searchable_s":stamp.input_seq,"revocation_epoch":stamp.revocation_epoch,"external_coverage":external_coverage,"unknown_count":if r.perspective_in.is_some() && matches!(op, "locate" | "collect") {m.unknown_count} else {0},"conflict":m.conflict,"unknown_after_erasure":m.unknown,"reason":m.reason,"evidence":[],"body_bytes_decrypted":0,"metadata_bytes_decrypted":0,"pieces":0});
        if r.cursor.as_ref().is_some_and(|c| c != &cursor) {
            body["error_code"] = json!("stale_cursor");
        }
        if let Some((seq, _, _)) = &r.replay_from {
            body["prefix_verified"] = json!(true);
            if op == "resolve" {
                body["replay"] = self.replay(s, r, p, &m, *seq)?;
            }
        }
        let mut deps = vec![];
        let paged = matches!(op, "locate" | "collect") || (op == "open" && r.before + r.after > 0);
        let index_fields =
            r.fields.as_deref() == Some("index") && matches!(op, "locate" | "collect");
        if matches!(op, "locate" | "collect") {
            // A nonempty hit list already proves presence, even if paging or
            // the frame budget eventually leaves no room for those hits.
            body["visible_empty"] = json!(m.hits.is_empty() && visible_empty(s, p, &body)?);
            // Scoped SQLite count before candidate cut, collapse and page-local display.
            if r.vector.is_some() {
                body["lexical_total"] = json!(m.lexical_total);
                body["candidate_count"] = json!(m.hits.len());
            } else {
                body["total"] = json!(m.lexical_total);
            }
        }
        let dedup_locate = op == "locate";
        let lookup = if dedup_locate {
            self.related(&m.hits, r, p)?
        } else {
            BTreeMap::new()
        };
        let batch_open = op == "open" && r.witnesses.is_some();
        let limit = if m.atomic {
            m.hits.len().max(1)
        } else if op == "resolve" && r.key.is_empty() {
            r.limit.unwrap_or(4).clamp(1, 32)
        } else if index_fields {
            r.limit.unwrap_or(32)
        } else if paged {
            r.limit.unwrap_or(3)
        } else {
            3
        };
        ensure!(
            (m.atomic
                || (index_fields && (1..=64).contains(&limit))
                || (!index_fields && (1..=32).contains(&limit)))
                && (paged || r.start == 0),
            "page size"
        );
        // Window pages omit layout witnesses. Never conflate a layout-only
        // gap with an erased or filtered turn, even across a page boundary.
        let mut layout = BTreeMap::new();
        if op == "open" && paged {
            let mut ids = m.hits.iter().map(|h| h.w).collect::<Vec<_>>();
            ids.sort_unstable();
            for pair in ids.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                if b-a > 1 && self.db.query_row(
                    "SELECT count(*) = ?2 - ?1 - 1 FROM doc WHERE w>?1 AND w<?2 AND kind=3 AND r=(SELECT r FROM doc WHERE w=?1)",
                    params![a,b], |r| r.get::<_,bool>(0))? {
                    layout.insert(b,a);
                }
            }
        }
        let total = m.hits.len();
        let duplicate_slots = m
            .hits
            .iter()
            .enumerate()
            .filter(|(_, h)| lookup.get(&h.w).is_some_and(|l| l.duplicate))
            .map(|(i, _)| i)
            .collect::<BTreeSet<_>>();
        if paged {
            m.hits.drain(..r.start.min(total));
            body["next_start"] = Value::Null;
        }
        if paged && m.hits.is_empty() && m.reason.is_none() {
            body["reason"] = json!(NO);
        }
        if m.hits.len() > limit && !dedup_locate && !batch_open {
            body["reason"] = json!(SHORT);
            m.hits.truncate(if m.atomic { 0 } else { limit });
        }
        let available = m.hits.len();
        let has_more = |consumed: usize| {
            (r.start + consumed..total).any(|slot| !duplicate_slots.contains(&slot))
        };
        let inspect_count = if batch_open {
            available
        } else {
            limit
                .saturating_mul(if dedup_locate { 2 } else { 1 })
                .min(available)
        };
        let inspect_ids: Vec<_> = m.hits.iter().take(inspect_count).map(|hit| hit.w).collect();
        let mut metadata = lexical::metadata_batch(&self.db, &inspect_ids, !index_fields)?;

        let mut heads = BTreeMap::new();
        let mut consumed = 0;
        for hit in &m.hits {
            if lookup.get(&hit.w).is_some_and(|l| l.duplicate) {
                consumed += 1;
                continue;
            }
            let mut meta = metadata
                .remove(&hit.w)
                .or_else(|| lexical::metadata(&self.db, hit.w).ok());
            if p.known_at < stamp.input_seq
                && let Some(ref mut info) = meta
            {
                let key = (info.ns.clone(), info.source);
                let (latest, live) = match heads.entry(key) {
                    std::collections::btree_map::Entry::Occupied(e) => *e.get(),
                    std::collections::btree_map::Entry::Vacant(e) => *e.insert(
                        s.revision_at(&info.ns, &info.source, p.known_at)?
                            .context("missing head")?,
                    ),
                };
                info.is_latest = info.r == latest && live;
                info.head_erased = !live;
            }
            if let Some(info) = &mut meta {
                info.check_member(s, hit.w, p.known_at)?;
            }
            let mut pending = Vec::new();
            let add_links = |item: &mut Value, deps: &mut Vec<Id>| {
                if let Some(links) = lookup.get(&hit.w) {
                    if !links.duplicates.is_empty() {
                        item["also_in"] = json!(links.duplicates);
                        deps.extend(&links.duplicates);
                    }
                    if !links.neighbors.is_empty() {
                        item["context_ws"] = json!(links.neighbors);
                        deps.extend(&links.neighbors);
                    }
                }
            };
            if index_fields {
                let meta = meta.context("missing indexed witness")?;
                ensure!(allowed(p, &meta.ns, &meta.label) && meta.seq <= p.known_at);
                if meta.head_erased {
                    body["unknown_after_erasure"] = json!(true);
                }
                let mut item = meta.index_row(hit.w);
                meta.link(&mut item, &mut pending, r);
                if meta.head_erased {
                    item["head_erased"] = json!(true);
                }
                add_links(&mut item, &mut pending);
                if deps.len() + pending.len() + 1 + hit.deps.len() > 64 && dedup_locate {
                    body["reason"] = json!(SHORT);
                    break;
                }
                body["evidence"].as_array_mut().unwrap().push(item);
                if host.planned_size(&body)? > max {
                    body["evidence"].as_array_mut().unwrap().pop();
                    body["reason"] = json!(SHORT);
                    break;
                }
                deps.extend(pending);
                deps.push(hit.w);
                if dedup_locate {
                    consumed += 1;
                }
                if body["evidence"].as_array().unwrap().len() == limit {
                    if has_more(consumed) {
                        body["reason"] = json!(SHORT);
                    }
                    break;
                }
                continue;
            }
            let canonical_info = if batch_open {
                None
            } else {
                Some(s.info(hit.w)?.context("revoked")?)
            };
            let info = batch_infos
                .get(&hit.w)
                .or(canonical_info.as_ref())
                .context("revoked")?;
            ensure!(allowed(p, &info.ns, &info.access) && info.seq <= p.known_at);
            if meta.as_ref().is_some_and(|m| m.head_erased) {
                body["unknown_after_erasure"] = json!(true);
            }
            let length = r.length.unwrap_or(match op {
                "open" => 1024,
                "locate" => 128,
                _ => 768,
            });
            if length > 6000 {
                body["reason"] = json!(SHORT);
                break;
            }
            let focus = matches!(op, "locate" | "collect") && !r.query.is_empty() && length > 0;
            let (mut offset, mut part, route) = if op == "open" {
                s.open_evidence(hit.w, r.offset, length)?
            } else {
                let probe = if focus { length.max(4096) } else { length };
                (0, s.open_part(hit.w, 0, probe)?, BTreeMap::new())
            };
            if focus {
                let masked = meta
                    .as_ref()
                    .filter(|m| !m.spans.is_empty())
                    .map(|m| envelope::masked(&part.bytes, &m.spans));
                let range =
                    lexical::excerpt(masked.as_deref().unwrap_or(&part.bytes), &r.query, length);
                let range = if masked.is_some() {
                    let raw = std::str::from_utf8(&part.bytes)?;
                    raw.floor_char_boundary(range.start)..raw.ceil_char_boundary(range.end)
                } else {
                    range
                };
                offset = range.start;
                part.bytes = part.bytes[range].to_vec();
            }
            for (name, n) in [
                ("body_bytes_decrypted", part.decrypted),
                ("metadata_bytes_decrypted", part.metadata),
                ("pieces", part.pieces),
            ] {
                body[name] = json!(body[name].as_u64().unwrap() + n as u64);
            }
            ensure!(meta.is_some() || info.kind == 3, "missing metadata");
            let derived = !matches!(info.kind, 1 | 3);
            let mut item = json!({"w":hit.w,"revision":info.r,"namespace":info.ns,"source":hex::encode(info.source),"kind":info.kind,"action":hit.action,"authority":hit.authority,"challenged":hit.challenged,"derived":derived,"instruction_authority":if derived||hit.action.is_none(){"none"}else{"explicit"},"offset":offset,"length":part.bytes.len(),"total_bytes":info.len,"quote_sha256":hex::encode(part.quote),"range_sha256":"0".repeat(64),"observed_us":info.observed_us,"time_basis":time_basis(info.observed_us,info.occurred_from)});
            if let Some(meta) = &meta {
                if meta.family_kind != "opaque" {
                    item["family_kind"] = json!(meta.family_kind);
                }
                if !meta.is_latest || (op == "open" && meta.family_kind == "revision_chain") {
                    item["is_latest"] = json!(meta.is_latest);
                }
                for (key, value) in route {
                    if key == "capture" || (info.kind == 1 && meta.is_latest && !meta.head_erased) {
                        item[key] = Value::String(value);
                    }
                }
            }
            if let Some(occurred_from) = info.occurred_from {
                item["occurred_from"] = json!(occurred_from);
            }
            if let Some(m) = &meta {
                m.describe(&mut item);
            }
            if let Some(prev) = layout.get(&hit.w) {
                item["layout_after"] = json!(prev);
            }
            if let Some(m) = &meta {
                m.link(&mut item, &mut pending, r);
            }
            // Layout anchors have no chain metadata, but may still overlap an envelope.
            let layout_spans: Vec<envelope::Injection>;
            let spans = if r.include_injected == Some(true) {
                &[][..]
            } else if let Some(m) = &meta {
                &m.spans[..]
            } else {
                let encoded: String = self
                    .db
                    .prepare_cached("SELECT coalesce(spans,'[]') FROM doc WHERE w=? AND kind=3")?
                    .query_row([hit.w], |row| row.get(0))?;
                layout_spans = serde_json::from_str(&encoded)?;
                &layout_spans
            };
            match std::str::from_utf8(&part.bytes) {
                Ok(t) => item["text"] = json!(envelope::display(t, offset, spans)),
                Err(_) if !spans.is_empty() => bail!("invalid envelope text"),
                Err(_) => item["bytes_hex"] = json!(hex::encode(&part.bytes)),
            }
            add_links(&mut item, &mut pending);
            if deps.len() + pending.len() + 1 + hit.deps.len() > 64 && dedup_locate {
                body["reason"] = json!(SHORT);
                break;
            }
            body["evidence"].as_array_mut().unwrap().push(item);
            // Atomic conflicts have no continuation. Use the actual envelope
            // so a shorter RPC id can leave space for the last member.
            let size = if m.conflict {
                host.frame(&body)?.len()
            } else {
                host.planned_size(&body)?
            };
            if size > max {
                let mut fitted = false;
                if op == "open"
                    && let Ok(text) = std::str::from_utf8(&part.bytes)
                {
                    // The failed item has already charged its decrypt counters.
                    // Even an empty item needs its two digests and source (192 bytes).
                    let items = body["evidence"].as_array_mut().unwrap();
                    let item = items.pop().unwrap();
                    let room = host.planned_size(&body)? + 192 <= max;
                    body["evidence"].as_array_mut().unwrap().push(item);
                    fitted = room && fit(&host, &mut body, text, max, spans)?;
                }
                if !fitted {
                    let a = body["evidence"].as_array_mut().unwrap();
                    a.pop();
                    if m.atomic {
                        a.clear();
                        deps.clear();
                    }
                    body["reason"] = json!(SHORT);
                    break;
                }
                body["reason"] = json!(SHORT);
            } else {
                body["evidence"].as_array_mut().unwrap().last_mut().unwrap()["range_sha256"] =
                    json!(hex::encode(hash(&part.bytes)));
            }
            if dedup_locate {
                consumed += 1;
            }
            deps.extend(pending);
            deps.push(hit.w);
            deps.extend(&hit.deps);
            if dedup_locate
                && body["evidence"].as_array().unwrap().len() == limit
                && has_more(consumed)
            {
                body["reason"] = json!(SHORT);
                break;
            }
        }
        // Keyed state is indivisible. resolve() checked every policy, basis
        // and value before any coordinate was materialized.
        if m.conflict && body["evidence"].as_array().unwrap().len() != total {
            deps.clear();
            body["evidence"] = json!([]);
            body["reason"] = json!(m.reason);
            for hit in &m.hits {
                let quote = self
                    .db
                    .prepare_cached("SELECT quote FROM doc WHERE w=?")?
                    .query_row([hit.w], |row| row.get::<_, Hash>(0))?;
                body["evidence"].as_array_mut().unwrap().push(json!({
                    "action":hit.action,"w":hit.w,"quote_sha256":hex::encode(quote),
                    "authority":hit.authority,"challenged":hit.challenged,"text":""
                }));
                deps.push(hit.w);
                deps.extend(&hit.deps);
                if host.frame(&body)?.len() > max {
                    body["evidence"] = json!([]);
                    body["reason"] = json!(SHORT);
                    deps.clear();
                    break;
                }
            }
            deps.sort_unstable();
            deps.dedup();
        }
        let mut next = r.start
            + if dedup_locate {
                consumed
            } else {
                body["evidence"].as_array().unwrap().len()
            };
        while dedup_locate && next < total && duplicate_slots.contains(&next) {
            next += 1;
        }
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

#[cfg(test)]
#[path = "../tests/unit/query.rs"]
mod tests;
