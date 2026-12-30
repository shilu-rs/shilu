//! Positive receipts over a single authenticated snapshot. No I/O or durable state.
pub mod coverage;
use super::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Default)]
pub struct History {
    pub actions: Vec<AuthorityAction>,
    pub denied: BTreeSet<Id>,
    pub hidden: BTreeSet<Id>,
    // A live assertion with an unverifiable ancestor still blocks competing claims.
    pub quarantined: BTreeSet<Id>,
    pub clock: Vec<(Id, Id)>,
}

impl History {
    pub fn state(&self, anchor: &AuthorityAction, known_at: Id, valid_at: Id) -> Result<State> {
        let mut state = resolve_state(
            &self.actions,
            &StateQuery {
                scope: &anchor.scope,
                subject: anchor.subject,
                key: &anchor.key,
                known_at,
                valid_at,
                min_authority: 1,
                denied_witnesses: &self.denied,
            },
        );
        for a in &self.actions {
            if state.active.contains(&a.id) || state.challenged.contains(&a.id) {
                state.unknown_after_erasure |= a.witnesses().any(|w| self.quarantined.contains(&w));
                ensure!(
                    !a.witnesses().any(|w| self.hidden.contains(&w)),
                    "unauthorized_dependency"
                );
            }
        }
        Ok(state)
    }

    /// Only distinct intervening writes in this slot spend the replay budget.
    pub fn replay(&self, current: Id, issued: Id, head: Id, now: Id) -> Result<Value> {
        let anchor = self
            .actions
            .iter()
            .find(|a| a.id == current && a.known <= issued)
            .context("invalid anchor")?;
        let changes: BTreeSet<_> = self
            .actions
            .iter()
            .map(|a| a.known)
            .filter(|&s| s > issued && s <= head)
            .collect();
        let gap = || json!({"kind":"replay_window_exceeded","issued_seq":issued,"head_seq":head});
        let overflow = changes.iter().nth(512).copied().filter(|&s| s < head);
        let mut edges = self
            .actions
            .iter()
            .flat_map(|a| [Some(a.from), a.to])
            .flatten()
            .filter(|&t| t <= now)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .peekable();
        // Ancestors can be revoked without another write to this slot.
        let mut probes = BTreeSet::from([(head, now)]);
        let mut previous = 0;
        if self.clock.len() as i64 != head - issued + 1 {
            return Ok(gap());
        }
        for (i, &(seq, stamp)) in self.clock.iter().enumerate() {
            if seq != issued + i as Id || stamp <= 0 || stamp < previous || stamp > now {
                return Ok(gap());
            }
            previous = stamp;
            let changed = changes.contains(&seq);
            if changed {
                probes.insert((seq, stamp));
            }
            while let Some(t) = edges.next_if(|&t| t <= stamp) {
                if seq == issued {
                    continue;
                }
                probes.insert((seq, stamp));
                // A validity edge may expire before the next commit. Probe the
                // preceding sequence too, retaining the first commit on ties.
                if t < stamp && (changed || edges.peek().is_some_and(|&next| next <= stamp)) {
                    probes.insert((seq - 1, t));
                }
            }
        }
        probes.extend(edges.map(|t| (head, t)));
        let mut ambiguous = false;
        for (seq, valid_at) in probes {
            if overflow.is_some_and(|limit| seq >= limit) {
                return Ok(gap());
            }
            let at = self.state(anchor, seq, valid_at)?;
            if at.active != [current] || !at.challenged.is_empty() || at.unknown_after_erasure {
                if seq == issued {
                    ambiguous = true;
                    continue;
                }
                return Ok(json!({"kind":"premise_changed","seq":seq}));
            }
        }
        Ok(if ambiguous {
            gap()
        } else {
            json!({"kind":"unchanged"})
        })
    }
}

pub fn digest(v: &Value) -> String {
    hex::encode(hash(v.to_string()))
}
fn valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn check_hash(v: &Value, field: &str) -> Result<()> {
    let mut value = v.clone();
    let pin = value
        .as_object_mut()
        .context("object")?
        .remove(field)
        .context("receipt_hash")?;
    ensure!(pin == digest(&value), "receipt_hash");
    Ok(())
}
#[derive(Clone, Deserialize, Serialize, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Premise {
    pub scope: String,
    pub subject: String,
    pub key: String,
    pub namespace: String,
    pub action_id: Id,
    pub witness_id: Id,
    pub length: usize,
    pub quote_sha256: String,
}
#[derive(Clone, Deserialize)]
pub struct Mark {
    pub head_seq: Id,
    pub head_root: String,
    pub revocation_epoch: Id,
    pub dependency_versions: Option<BTreeMap<String, String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageScope {
    pub namespaces: BTreeSet<String>,
    #[serde(default)]
    pub sources: BTreeSet<String>,
    #[serde(default)]
    pub after_seq: Id,
    pub waterline: Id,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub coverage_scope: Option<CoverageScope>,
    pub receipt_sha256: String,
    pub head_seq: Id,
    pub head_root: String,
    pub revocation_epoch: Id,
    pub grants: Vec<String>,
    pub premises: Vec<Premise>,
    pub conclusion: Option<String>,
    pub conclusion_sha256: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub receipt_id: String,
    pub receipt: Receipt,
    pub depends_on: Vec<String>,
    pub parent_hashes: BTreeMap<String, String>,
    pub dependency_sha256: String,
    pub previous_dependency_sha256: Option<String>,
    pub parent_witnesses: Option<Vec<Id>>,
    pub action_kind: Option<String>,
    pub cursor_seq: Option<Id>,
    pub revocation_epoch: Option<Id>,
    pub binding: Option<Binding>,
    pub support: Option<Vec<Id>>,
    pub sealed: Option<String>,
}
/// A host supplies the independently authorized action and time cut again at use.
#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub action_sha256: String,
    pub authorization_version: String,
    pub valid_at: Id,
    pub known_at: Id,
}
impl Binding {
    fn check(&self, seq: Id) -> Result<()> {
        ensure!(
            valid(&self.action_sha256)
                && !self.authorization_version.trim().is_empty()
                && self.known_at == seq
                && self.valid_at > 0,
            "invalid binding"
        );
        Ok(())
    }
}
pub fn envelope(
    receipt: Value,
    parents: &[String],
    action: Value,
    id: &str,
    previous: Option<&str>,
    binding: Option<&Binding>,
    nodes: &BTreeMap<String, Envelope>,
) -> Result<Value> {
    check_hash(&receipt, "receipt_sha256")?;
    let mut pins = BTreeMap::new();
    let mut support = BTreeSet::new();
    for p in parents {
        let n = nodes.get(p).context("missing dependency")?;
        pins.insert(p, &n.dependency_sha256);
        support.extend(
            n.support
                .as_ref()
                .context("missing support")?
                .iter()
                .copied(),
        );
    }
    let mut v = json!({"receipt_id":id,"receipt":receipt,"action_kind":action,"depends_on":parents,"parent_hashes":pins,
        "cursor_seq":receipt["head_seq"],"revocation_epoch":receipt["revocation_epoch"]});
    if let Some(old) = previous {
        v["previous_dependency_sha256"] = json!(old);
    }
    if !support.is_empty() {
        v["parent_witnesses"] = json!(support);
    }
    if let Some(b) = binding {
        v["binding"] = json!(b);
    }
    v["dependency_sha256"] = json!(digest(&v));
    Ok(v)
}
pub fn parse(raw: &Value, stored: bool) -> Result<(Envelope, Value)> {
    let mut v = raw.clone();
    if !stored {
        if v.get("receipt").is_none() {
            let id = raw["receipt_sha256"].as_str().context("receipt_hash")?;
            v = envelope(v, &[], Value::Null, id, None, None, &BTreeMap::new())?;
        }
        check_hash(&v, "dependency_sha256")?;
        check_hash(&v["receipt"], "receipt_sha256")?;
        ensure!(
            v.get("support").is_none() && v.get("sealed").is_none(),
            "invalid envelope"
        );
    }
    let n: Envelope = serde_json::from_value(v.clone()).context("invalid snapshot")?;
    let r = &n.receipt;
    ensure!(
        valid(&n.receipt_id)
            && valid(&n.dependency_sha256)
            && valid(&r.receipt_sha256)
            && valid(&r.head_root)
            && n.previous_dependency_sha256.as_deref().is_none_or(valid)
            && n.action_kind.as_ref().is_none_or(|s| !s.trim().is_empty())
            && n.depends_on.iter().collect::<BTreeSet<_>>() == n.parent_hashes.keys().collect()
            && n.depends_on.len() == n.parent_hashes.len()
            && n.parent_hashes.values().all(|s| valid(s)),
        "invalid envelope"
    );
    ensure!(
        r.head_seq > 0
            && r.revocation_epoch >= 0
            && match (v.get("cursor_seq"), v.get("revocation_epoch")) {
                (None, None) => true,
                (Some(s), Some(e)) => s == r.head_seq && e == r.revocation_epoch,
                _ => false,
            },
        "invalid snapshot"
    );
    if let Some(b) = &n.binding {
        b.check(r.head_seq)?
    }
    ensure!(
        !r.premises.is_empty()
            && !r.grants.is_empty()
            && r.premises.iter().all(|p| p.witness_id > 0
                && p.action_id > 0
                && p.length > 0
                && valid(&p.quote_sha256)
                && [&p.scope, &p.key, &p.subject, &p.namespace]
                    .iter()
                    .all(|s| !s.trim().is_empty())
                && r.grants.contains(&p.namespace)),
        "invalid premise"
    );
    if let Some(ws) = &n.parent_witnesses {
        ensure!(
            !n.depends_on.is_empty()
                && !ws.is_empty()
                && ws[0] > 0
                && ws.windows(2).all(|p| p[0] < p[1]),
            "invalid support"
        );
    }
    if !stored {
        ensure!(
            matches!((&r.conclusion,&r.conclusion_sha256),(Some(s),None) if !s.trim().is_empty())
                || matches!((&r.conclusion,&r.conclusion_sha256),(None,Some(h)) if valid(h)),
            "invalid conclusion"
        );
    }
    Ok((n, v))
}

pub type Nodes = BTreeMap<String, Envelope>;
pub fn order(nodes: &Nodes) -> Result<Vec<(usize, String)>> {
    ensure!(
        nodes.len() <= 16384
            && nodes
                .values()
                .map(|n| n.depends_on.len() + n.receipt.premises.len())
                .sum::<usize>()
                <= 65536,
        "graph limits"
    );
    let mut pending = BTreeMap::new();
    let mut children: BTreeMap<&String, Vec<&String>> = BTreeMap::new();
    let mut ready = BTreeSet::new();
    for (id, n) in nodes {
        pending.insert(id, n.depends_on.len());
        if n.depends_on.is_empty() {
            ready.insert((0, id));
        }
        for p in &n.depends_on {
            ensure!(nodes.contains_key(p), "missing dependency");
            children.entry(p).or_default().push(id);
        }
    }
    let mut out = Vec::new();
    while let Some((depth, id)) = ready.pop_first() {
        ensure!(depth <= 512, "graph limits");
        out.push((depth, id.clone()));
        for &c in children.get(id).into_iter().flatten() {
            let left = pending.get_mut(c).unwrap();
            *left -= 1;
            if *left == 0 {
                ready.insert((depth + 1, c));
            }
        }
    }
    ensure!(out.len() == nodes.len(), "dependency cycle");
    Ok(out)
}

mod evaluation;
pub use evaluation::*;
/// Reject duplicate (including escaped) keys, floats and lossy JS integers.
pub struct WireValue(pub Value);
impl<'de> Deserialize<'de> for WireValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::*;
        struct Strict;
        impl<'de> Visitor<'de> for Strict {
            type Value = WireValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("strict JSON")
            }
            fn visit_bool<E: Error>(self, x: bool) -> Result<WireValue, E> {
                Ok(WireValue(json!(x)))
            }
            fn visit_str<E: Error>(self, x: &str) -> Result<WireValue, E> {
                Ok(WireValue(json!(x)))
            }
            fn visit_unit<E: Error>(self) -> Result<WireValue, E> {
                Ok(WireValue(Value::Null))
            }
            fn visit_i64<E: Error>(self, x: i64) -> Result<WireValue, E> {
                if x.unsigned_abs() >= 1 << 53 {
                    return Err(E::custom("invalid snapshot"));
                }
                Ok(WireValue(json!(x)))
            }
            fn visit_u64<E: Error>(self, x: u64) -> Result<WireValue, E> {
                self.visit_i64(x.try_into().map_err(E::custom)?)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<WireValue, A::Error> {
                let mut v = vec![];
                while let Some(WireValue(x)) = a.next_element()? {
                    v.push(x);
                }
                Ok(WireValue(Value::Array(v)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<WireValue, A::Error> {
                let mut v = serde_json::Map::new();
                while let Some((k, WireValue(x))) = a.next_entry::<String, WireValue>()? {
                    if v.insert(k, x).is_some() {
                        return Err(A::Error::custom("duplicate key"));
                    }
                }
                Ok(WireValue(Value::Object(v)))
            }
        }
        d.deserialize_any(Strict)
    }
}
