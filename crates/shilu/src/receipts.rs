//! One local, read-only invocation. The host owns the latest authenticated
//! floor and publishes the returned envelope set only after a successful write.
use super::*;
use serde::Deserialize;
use shilu_core::dependency::{self as dep, *};
use std::{collections::BTreeMap, io::Read as _, process::ExitCode};

struct Native<'a> {
    store: &'a Store,
    top: ProjectionManifest,
    plan: ReadPlan,
}
impl Snapshot for Native<'_> {
    fn prefix(&self, seq: Id, root: &str, epoch: Id) -> Result<()> {
        let prior = ProjectionManifest {
            input_seq: seq,
            input_root: hex::decode(root)?.try_into().ok().context("invalid root")?,
            revocation_epoch: epoch,
            ..self.top
        };
        self.store.verify_dependency_prefix(Some(&prior), &self.top)
    }
    fn erased(&self, w: Id) -> Result<bool> {
        self.store.witness_erased(w)
    }
    fn history(&self, p: &Premise, issued: Id) -> Result<History> {
        let mut actions = vec![];
        let head = self.top.input_seq;
        self.store.slot_actions(
            &p.scope,
            self.store.subject(&p.subject)?,
            &p.key,
            head,
            |a| {
                if a.authority > 0 {
                    actions.push(a);
                }
                Ok(())
            },
        )?;
        let mut clock = vec![];
        self.store
            .visit_ordered_clock(issued, head, self.plan.valid_at, |s, t| clock.push((s, t)))?;
        let mut denied = BTreeSet::new();
        let mut hidden = BTreeSet::new();
        for w in actions
            .iter()
            .flat_map(|a| [Some(a.policy), Some(a.basis), a.value])
            .flatten()
            .collect::<BTreeSet<_>>()
        {
            match self.store.info(w)? {
                None => {
                    ensure!(self.erased(w)?);
                    denied.insert(w);
                }
                Some(i)
                    if !self.plan.namespaces.contains(&i.ns)
                        || i.access != self.plan.capability =>
                {
                    hidden.insert(w);
                }
                _ => {}
            }
        }
        Ok(History {
            actions,
            clock,
            denied,
            hidden,
        })
    }
    fn original(&self, w: Id) -> Result<(String, String)> {
        let info = self.store.info(w)?.context("unavailable")?;
        ensure!(
            self.plan.namespaces.contains(&info.ns)
                && info.access == self.plan.capability
                && info.kind == 1
                && self.store.owner_eligible(w)?,
            "unauthorized_dependency"
        );
        let mut bytes = vec![];
        let mut quote = None;
        while bytes.len() < info.len {
            let part = self.store.open_part(w, bytes.len(), 6000)?;
            ensure!(!part.bytes.is_empty() && quote.is_none_or(|q| q == part.quote));
            quote = Some(part.quote);
            bytes.extend(part.bytes);
        }
        ensure!(bytes.len() == info.len && quote == Some(hash(&bytes)));
        Ok((info.ns, String::from_utf8(bytes)?))
    }
}
impl Native<'_> {
    fn detached(&self, n: &Envelope, ws: &[Id], data: Value, open: bool) -> Result<Value> {
        let cap = self.store.capability(&self.plan)?;
        let theta = hex::decode(&n.dependency_sha256)?
            .try_into()
            .ok()
            .context("digest")?;
        let input = if open {
            hex::decode(data.as_str().context("sealed payload")?)?
        } else {
            serde_json::to_vec(&data)?
        };
        let mut out = Value::Null;
        self.store
            .detached_memo(&cap, theta, ws, input, open, |b| {
                out = if open {
                    serde_json::from_slice(b)?
                } else {
                    json!(hex::encode(b))
                };
                Ok(())
            })?;
        Ok(out)
    }
    fn reveal(&self, n: &Envelope) -> Result<Value> {
        if let Some(sealed) = &n.sealed {
            return self.detached(
                n,
                n.support.as_ref().context("support")?,
                json!(sealed),
                true,
            );
        }
        Ok(json!([n.receipt.conclusion, n.action_kind]))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    protocol: u8,
    op: String,
    conclusion: Option<String>,
    premises: Option<Vec<Address>>,
    #[serde(default)]
    records: Vec<Value>,
    floor: Option<Value>,
    target: Option<Value>,
    expected_dependency_sha256: Option<String>,
    receipt: Option<Value>,
    depends_on: Option<Vec<String>>,
    action_kind: Option<String>,
    binding: Option<dep::Binding>,
    cursor_seq: Option<Id>,
    #[serde(default)]
    stored: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Address {
    scope: String,
    subject: String,
    key: String,
}
fn identify(v: &Value, nodes: &Nodes) -> Result<String> {
    if let Some(id) = v.as_str() {
        return Ok(id.to_owned());
    }
    let (n, _) = parse(v, false)?;
    if v.get("receipt").is_none() {
        let mut ids = nodes
            .values()
            .filter(|a| a.receipt.receipt_sha256 == n.receipt.receipt_sha256);
        let id = ids.next().context("receipt_hash")?.receipt_id.clone();
        ensure!(ids.next().is_none(), "receipt_hash");
        return Ok(id);
    }
    ensure!(
        nodes
            .get(&n.receipt_id)
            .is_some_and(|a| a.dependency_sha256 == n.dependency_sha256),
        "receipt_hash"
    );
    Ok(n.receipt_id)
}
fn dispatch(live: &Native, q: Input) -> Result<(Value, u8)> {
    let ctx = ContextAt {
        head: live.top.input_seq,
        epoch: live.top.revocation_epoch,
        now: live.plan.valid_at,
        grants: &live.plan.namespaces,
        snapshot: live,
    };
    let mut head = json!({"head_seq":ctx.head,"head_root":hex::encode(live.top.input_root),"revocation_epoch":ctx.epoch});
    let floor: Option<Mark> = q.floor.clone().map(serde_json::from_value).transpose()?;
    let op = q.op.as_str();
    ensure!(
        q.protocol == 1
            && matches!(
                op,
                "prefix"
                    | "issue"
                    | "chain"
                    | "check"
                    | "validate"
                    | "execute"
                    | "affected"
                    | "reopen"
                    | "inspect"
                    | "register"
                    | "rebuild"
            ),
        "invalid protocol"
    );
    if let Some(f) = &floor {
        ensure!(
            q.floor
                .as_ref()
                .unwrap()
                .get("pending_dependency")
                .is_none(),
            "receipt_hash"
        );
        ctx.floor(f)?;
    }
    ensure!(
        (0..=ctx.head).contains(&q.cursor_seq.unwrap_or(0)),
        "waterline_rollback"
    );
    let mut out = json!({"protocol":1,"head":head,"checked_at_us":ctx.now});
    if op == "issue" {
        let conclusion = q.conclusion.context("conclusion")?;
        let mut bound = vec![];
        for a in q.premises.context("premises")? {
            let mut p = Premise {
                scope: a.scope,
                subject: a.subject,
                key: a.key,
                namespace: String::new(),
                length: 0,
                quote_sha256: String::new(),
                action_id: 0,
                witness_id: 0,
            };
            let h = live.history(&p, ctx.head)?;
            let anchor = h.actions.first().context("inactive premise")?;
            let at = h.state(anchor, ctx.head, ctx.now)?;
            ensure!(at.active.len() == 1 && at.challenged.is_empty() && !at.unknown_after_erasure);
            p.action_id = at.active[0];
            p.witness_id = h
                .actions
                .iter()
                .find(|a| a.id == p.action_id)
                .and_then(|a| a.value)
                .context("value")?;
            let (ns, text) = live.original(p.witness_id)?;
            p.namespace = ns;
            p.length = text.len();
            p.quote_sha256 = hex::encode(hash(text));
            bound.push(p);
        }
        head["grants"] = json!(ctx.grants);
        head["premises"] = json!(bound);
        head["conclusion"] = json!(conclusion);
        head["receipt_sha256"] = json!(digest(&head));
        parse(&head, false)?;
        out["result"] = head;
        return Ok((out, 0));
    }
    if op == "prefix" {
        return Ok((out, 0));
    }
    let pins = floor.as_ref().and_then(|f| f.dependency_versions.as_ref());
    let write = matches!(op, "register" | "rebuild");
    if q.stored {
        ensure!(
            pins.is_some()
                && q.floor.as_ref().unwrap()["collection_sha256"] == digest(&json!(q.records)),
            "receipt_hash"
        );
    }
    let mut nodes = Nodes::new();
    let mut raw = BTreeMap::new();
    let mut registered = false;
    for v in &q.records {
        let (n, item) = parse(v, q.stored)?;
        registered |= v.get("cursor_seq").is_some();
        raw.insert(n.receipt_id.clone(), item);
        ensure!(
            nodes.insert(n.receipt_id.clone(), n).is_none(),
            "duplicate receipt"
        );
    }
    let versions = |nodes: &Nodes| {
        nodes
            .iter()
            .map(|(id, n)| (id.clone(), n.dependency_sha256.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    if op == "check" {
        ensure!(
            q.records.len() == 1 && !q.stored && q.records[0].get("receipt").is_none(),
            "invalid receipt"
        );
    } else if op == "chain" {
        ensure!(
            !q.stored && !nodes.is_empty() && (!registered || pins.is_some()),
            "receipt_hash"
        );
    } else if let Some(p) = pins {
        ensure!(p == &versions(&nodes), "receipt_hash");
    } else {
        ensure!(
            op == "rebuild" || op == "register" && q.records.is_empty() && !q.stored,
            "receipt_hash"
        );
    }
    let mut target = match op {
        "validate" | "reopen" | "execute" => {
            Some(identify(q.target.as_ref().context("target")?, &nodes)?)
        }
        _ => None,
    };
    if op == "execute" || q.binding.is_some() && op != "register" {
        let id = target.as_ref().context("target")?;
        ensure!(
            q.binding.is_some() && nodes.get(id).context("target")?.binding == q.binding,
            "authorization_mismatch"
        );
    }
    if op == "execute" {
        let n = &nodes[target.as_ref().context("target")?];
        ensure!(
            q.expected_dependency_sha256.as_ref() == Some(&n.dependency_sha256),
            "authorization_mismatch"
        );
    } else {
        ensure!(
            q.expected_dependency_sha256.is_none(),
            "unexpected execution pin"
        );
    }
    if op == "register" {
        ensure!(q.stored || nodes.is_empty(), "receipt_hash");
        if let Some(t) = &q.target {
            let id = identify(t, &nodes)?;
            let mut seen = BTreeSet::new();
            let mut pending = vec![&id];
            while let Some(k) = pending.pop() {
                if seen.insert(k) {
                    let current = nodes.get(k).context("receipt_hash")?;
                    ensure!(
                        current
                            .receipt
                            .grants
                            .iter()
                            .all(|g| ctx.grants.contains(g)),
                        "unauthorized_dependency"
                    );
                    pending.extend(&current.depends_on);
                }
            }
        }
        let receipt = q.receipt.context("receipt")?;
        let id = match q.target.as_ref() {
            Some(t) => identify(t, &nodes)?,
            None => receipt["receipt_sha256"]
                .as_str()
                .context("receipt_hash")?
                .to_string(),
        };
        let old = nodes.get(&id);
        ensure!(q.target.is_none() || old.is_some(), "receipt_hash");
        let mut action = json!(q.action_kind);
        if let Some(n) = old
            && q.target.is_some()
            && action.is_null()
            && n.receipt.revocation_epoch == ctx.epoch
        {
            action = live.reveal(n)?[1].take();
        }
        let parents = q
            .depends_on
            .unwrap_or_else(|| old.map(|n| n.depends_on.clone()).unwrap_or_default());
        let previous = old.and_then(|n| {
            if q.target.is_some() {
                Some(n.dependency_sha256.as_str())
            } else {
                n.previous_dependency_sha256.as_deref()
            }
        });
        let item = envelope(
            receipt,
            &parents,
            action,
            &id,
            previous,
            q.binding.as_ref(),
            &nodes,
        )?;
        let (n, _) = parse(&item, false)?;
        let duplicate =
            old.is_some_and(|a| a.dependency_sha256 != n.dependency_sha256) && q.target.is_none();
        nodes.insert(id.clone(), n);
        order(&nodes)?;
        ensure!(!duplicate, "use reissue");
        raw.insert(id.clone(), item.clone());
        out["result"] = item;
        target = Some(id);
    }
    let mode = Mode {
        single: op == "check",
        reopen: op == "reopen",
    };
    let ev = dep::verify(
        &ctx,
        &nodes,
        if write || mode.single {
            None
        } else {
            floor.as_ref()
        },
        mode,
        target.as_deref(),
    )?;
    let mut rows = ev.rows;
    let mut code = rows.iter().map(dep::exit).max().unwrap_or(0);
    if write {
        ensure!(
            code != 3 && (op == "rebuild" || code == 0),
            "unverified dependency"
        );
        for row in &rows {
            let id = row["receipt_id"].as_str().unwrap();
            let n = &nodes[id];
            if n.support.is_some() {
                continue;
            }
            let item = raw.get_mut(id).unwrap();
            let payload = json!([
                item["receipt"]["conclusion"].take(),
                item["action_kind"].take()
            ]);
            let ws = &ev.support[id];
            item["support"] = json!(ws);
            if dep::exit(row) == 0 && !payload[0].is_null() {
                item["sealed"] = live.detached(n, ws, payload, false)?;
            }
        }
        out["records"] = json!(raw.into_values().collect::<Vec<_>>());
        head["dependency_versions"] = json!(versions(&nodes));
        head["collection_sha256"] = json!(digest(&out["records"]));
        out["head"] = head;
        if op == "rebuild" {
            out["result"] = json!({"registered":nodes.len(),"cursor_seq":ctx.head,"revocation_epoch":ctx.epoch});
        }
        return Ok((out, 0));
    }
    out["result"] = match op {
        "affected" => {
            rows.retain(|r| dep::exit(r) != 0);
            head["next_cursor_seq"] = json!(ctx.head);
            head["affected"] = json!(rows);
            head
        }
        "chain" | "inspect" => json!(rows),
        _ => {
            let mut row = rows.pop().context("target")?;
            code = dep::exit(&row);
            let n = &nodes[row["receipt_id"].as_str().unwrap()];
            if code == 0 && q.stored && op != "execute" {
                row["conclusion"] = live.reveal(n)?[0].take();
            }
            if op == "execute" {
                row["conclusion"] = Value::Null;
            }
            if mode.reopen {
                row["reopen_slices"] = json!(ev.slices);
            }
            row
        }
    };
    Ok((out, code))
}
fn process(a: Args) -> Result<ExitCode> {
    const MAX: u64 = 32 * 1024 * 1024;
    let mut buf = vec![];
    io::stdin().take(MAX + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 <= MAX);
    let WireValue(v) = serde_json::from_slice(&buf).context("invalid snapshot")?;
    if v["protocol"] == 1
        && v["op"] == "coverage"
        && a.db == Path::new("-")
        && a.trust == Path::new("-")
    {
        let plan = coverage::plan(v["receipt"].clone(), v["head"].clone())?;
        println!("{}", json!({"protocol":1,"plan":plan}));
        return Ok(ExitCode::from(dep::exit(&plan)));
    }
    let q: Input = serde_json::from_value(v)?;
    let gate = cli_gate(&a.trust)?;
    gate.lock_shared()?;
    let store = Store::open(&shilu_store::database_path(&a.db)?, &a.trust, false)?;
    let top = store.manifest(0)?;
    let plan = Request::default().plan(&store, &a.allow.into_iter().collect())?;
    let live = Native {
        store: &store,
        top,
        plan,
    };
    // dispatch checks supplied floors and receipt prefixes. Store::open
    // authenticates the tip. Leave the full forensic scan to verify/doctor.
    if q.floor.is_none() {
        store.verify_dependency_prefix(None, &top)?;
    }
    let (out, code) = dispatch(&live, q)?;
    ensure!(store.manifest(0)? == top, "snapshot changed");
    println!("{out}");
    Ok(ExitCode::from(code))
}
pub fn run(a: Args) -> ExitCode {
    process(a).unwrap_or_else(|e| {
        let message = e.to_string();
        let reason = match message.as_str() {
            "waterline rollback" | "waterline_rollback" | "checkpoint rollback or divergence" => {
                "waterline_rollback"
            }
            "unauthorized_dependency"
            | "receipt_hash"
            | "dependency cycle"
            | "invalid snapshot"
            | "duplicate receipt"
            | "missing dependency"
            | "authorization_mismatch"
            | "use reissue" => &message,
            _ => "verification_failed",
        };
        println!(
            "{}",
            json!({"protocol":1,"error":reason,"result":dep::denied(reason)})
        );
        ExitCode::from(3)
    })
}
