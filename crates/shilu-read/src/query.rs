use super::*;
mod changes;
pub use changes::Changes;
pub(super) mod delivery;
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
pub const SUPPORT: &str = "SELECT b.w FROM subject_witness b JOIN doc d ON d.w=b.w WHERE b.subject=:subject AND b.s<=:known AND (b.valid_from IS NULL OR b.valid_from<=:cut) AND (b.valid_to IS NULL OR b.valid_to>:cut) AND d.label=:cap AND instr(:scope,','||hex(d.ns)||',')>0 ORDER BY b.w DESC LIMIT :limit";
#[derive(Default, Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Request {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes_since: Option<changes::Changes>,
    pub query: String,
    pub must_terms: Option<Vec<String>>,
    pub must_phrases: Option<Vec<String>>,
    pub should_terms: Option<Vec<String>>,
    pub actor_in: Option<Vec<String>>,
    pub speaker_in: Option<Vec<String>>,
    pub time_basis: Option<String>,
    pub time_mode: Option<String>,
    pub ranking_window: Option<usize>,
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
    /// Binds the snapshot, filters, ranking window and next position independently of page size.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_precision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurred_from: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_us: Option<Id>,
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
    fn strict(&self) -> bool {
        self.strict_time == Some(true) || self.time_mode.as_deref() == Some("filter")
    }
    pub(super) fn exact(&self) -> bool {
        self.anchor_kind.is_some()
            || self.anchor_value.is_some()
            || self.origin_channel.is_some()
            || self.authority_tier.is_some()
            || self.date_precision.is_some()
            || self.occurred_from.is_some()
            || self.observed_us.is_some()
    }
    fn constrained(&self) -> bool {
        self.actor_in.is_some()
            || self.speaker_in.is_some()
            || self.must_terms.is_some()
            || self.must_phrases.is_some()
    }
    fn clock(&self, m: &lexical::DocMeta) -> Option<Id> {
        let observed = (m.observed_us != 0).then_some(m.observed_us);
        match self.time_basis.as_deref() {
            Some("observed") => observed,
            Some("occurred") => m.occurred_from,
            _ => m.occurred_from.or(observed),
        }
    }
    fn in_time(&self, m: &lexical::DocMeta) -> bool {
        self.clock(m).is_some_and(|t| {
            self.time_from.is_none_or(|a| a <= t) && self.time_to.is_none_or(|b| t < b)
        })
    }
    fn window(&self) -> usize {
        // Stable defaults preserve the five-seat assistant diversity policy and
        // the 40-hit recent index horizon, even on a one-item final page.
        let index = self.fields.as_deref() == Some("index");
        self.ranking_window.unwrap_or_else(|| {
            if self.order.as_deref() == Some("recent") {
                self.candidate_pool.unwrap_or(if index { 80 } else { 48 })
            } else if index {
                5
            } else {
                3
            }
        })
    }
    pub fn plan(&self, s: &Store, grants: &BTreeSet<String>) -> Result<ReadPlan> {
        ensure!(
            self.ranking_window.is_none_or(|k| (1..=512).contains(&k))
                && matches!(
                    self.time_basis.as_deref(),
                    None | Some("effective" | "observed" | "occurred")
                )
                && matches!(self.time_mode.as_deref(), None | Some("boost" | "filter")),
            "invalid ranking options"
        );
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
            self.collapse.as_deref().is_none_or(|v| matches!(
                v,
                "none"
                    | "source"
                    | "revision_chain"
                    | "latest_matching"
                    | "matched_with_head"
                    | "all_revisions"
            )),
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
#[derive(Clone)]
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
        Ok(serde_json::to_vec(&delivery::account(body))?.len() + overhead)
    }
    pub(super) fn frame(&self, body: &Value) -> Result<Vec<u8>> {
        let body = &delivery::account(body);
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
fn account_part(body: &mut Value, part: &shilu_store::Part) {
    for (key, n) in [
        ("body_bytes_decrypted", part.decrypted),
        ("metadata_bytes_decrypted", part.metadata),
        ("pieces", part.pieces),
    ] {
        body[key] = json!(body[key].as_u64().unwrap() + n as u64);
    }
}

pub(super) fn family(item: &mut Value, kind: &str, latest: bool, show_head: bool) {
    if kind != "opaque" {
        item["family_kind"] = json!(kind);
    }
    if !latest || (show_head && kind == "revision_chain") {
        item["is_latest"] = json!(latest);
    }
}

fn progress(item: &mut Value, end: usize) {
    let complete = item["total_bytes"] == end;
    item["complete"] = json!(complete);
    item["next_offset"] = json!((!complete).then_some(end));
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
        progress(item, offset + mid);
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
    progress(item, offset + lo);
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
    revisions: BTreeMap<Id, (Id, Id)>,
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
    pub(super) fn describe_origin(&self, item: &mut Value) {
        item["authority_tier"] = json!(self.authority_tier);
        item["date_precision"] = json!(self.date_precision);
        if !self.origin_channel.is_empty() {
            item["origin_channel"] = json!(self.origin_channel);
        }
    }
    fn describe(&self, item: &mut Value) {
        self.describe_origin(item);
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
            "w":w, "speaker":self.speaker, "revision":self.r, "namespace":self.ns,
            "source":hex::encode(self.source), "kind":self.kind, "observed_us":self.observed_us,
            "quote_sha256":hex::encode(self.quote), "total_bytes":self.len
        });
        if self.observed_us != 0 || self.occurred_from.is_some() {
            item["time_basis"] = json!(time_basis(self.observed_us, self.occurred_from));
        }
        if let Some(occurred_from) = self.occurred_from {
            item["occurred_from"] = json!(occurred_from);
        }
        family(&mut item, &self.family_kind, self.is_latest, true);
        self.describe(&mut item);
        // Keep undated, unclassified rows as compact as v7.
        if self.authority_tier == "unknown" {
            item.as_object_mut().unwrap().remove("authority_tier");
        }
        if self.occurred_from.is_none() {
            item.as_object_mut().unwrap().remove("date_precision");
        }
        item
    }
    pub(super) fn link(&self, item: &mut Value, deps: &mut Vec<Id>, r: &Request) {
        item["speaker"] = json!(self.speaker);
        if let Some(w) = self.prev
            && !r.exact()
            && !r.constrained()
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
mod dispatch;
mod page;
mod retrieval;

#[cfg(test)]
#[path = "../tests/unit/query.rs"]
mod tests;
