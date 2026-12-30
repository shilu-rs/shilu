use super::*;
/// Implementations must read a single authenticated store at one fixed head.
pub trait Snapshot {
    fn prefix(&self, seq: Id, root: &str, epoch: Id) -> Result<()>;
    fn coverage(&self, _scope: &CoverageScope, _issued: Id) -> Result<Vec<Value>> {
        anyhow::bail!("coverage unavailable")
    }
    fn erased(&self, w: Id) -> Result<bool>;
    fn history(&self, p: &Premise, issued: Id) -> Result<History>;
    fn original(&self, w: Id) -> Result<(String, String)>;
}
pub struct ContextAt<'a> {
    pub head: Id,
    pub epoch: Id,
    pub now: Id,
    pub grants: &'a BTreeSet<String>,
    pub snapshot: &'a dyn Snapshot,
}
impl ContextAt<'_> {
    pub fn floor(&self, mark: &Mark) -> Result<()> {
        if let Some(pins) = &mark.dependency_versions {
            ensure!(
                pins.iter().all(|(k, v)| valid(k) && valid(v)),
                "receipt_hash"
            );
        }
        self.snapshot
            .prefix(mark.head_seq, &mark.head_root, mark.revocation_epoch)
    }
    fn observe(
        &self,
        p: &Premise,
        issued: Id,
        cut: Option<Id>,
        mode: Mode,
    ) -> Result<(Option<Value>, Vec<Value>)> {
        let h = self.snapshot.history(p, issued)?;
        let anchor = h
            .actions
            .iter()
            .find(|a| {
                a.id == p.action_id
                    && a.known <= issued
                    && a.value == Some(p.witness_id)
                    && a.op == Op::Assert
            })
            .context("invalid anchor")?;
        let at = h.state(anchor, self.head, self.now)?;
        let gone = h.denied.contains(&p.witness_id) || at.unknown_after_erasure;
        if let Some(t) = cut
            && !gone
        {
            ensure!(t <= self.now, "invalid effective time");
            let prior = h.state(anchor, issued, t)?;
            ensure!(
                prior.active == [p.action_id]
                    && prior.challenged.is_empty()
                    && !prior.unknown_after_erasure,
                "unbound time cut"
            );
        }
        let witnesses: Vec<_> = h
            .actions
            .iter()
            .filter(|a| at.active.contains(&a.id) || at.challenged.contains(&a.id))
            .filter_map(|a| a.value)
            .collect();
        let conflict = witnesses.len() > 1 || !at.challenged.is_empty();
        let mut cause = json!({"key":p.key,"old_w":p.witness_id});
        let mut slices = vec![];
        if !mode.single {
            cause["scope"] = json!(p.scope);
            cause["subject"] = json!(p.subject);
            cause["namespace"] = json!(p.namespace);
        }
        let mut slice = json!({"key":p.key,"scope":p.scope,"subject":p.subject,"current_text":null,"current_witness":null,"current_quote_sha256":null});
        if gone {
            cause["kind"] = json!("premise_erased");
            cause["revocation_epoch"] = json!(self.epoch);
            slice["status"] = json!("ERASED");
            slice["body_bytes_decrypted"] = json!(0);
            slice["metadata_bytes_decrypted"] = json!(0);
        } else if witnesses.is_empty() {
            cause["kind"] = json!("premise_retired");
            slice["status"] = json!("RETIRED");
        } else {
            if conflict {
                cause["kind"] = json!("premise_conflict");
                if !mode.single {
                    cause["witnesses"] = json!(witnesses);
                }
            }
            if !conflict || mode.reopen {
                for &w in &witnesses {
                    let (ns, text) = self.snapshot.original(w)?;
                    let sha = hex::encode(hash(&text));
                    if mode.reopen {
                        slice["status"] = json!(if conflict { "CONFLICT" } else { "ACTIVE" });
                        slice["current_witness"] = json!(w);
                        slice["current_text"] = json!(text);
                        slice["current_quote_sha256"] = json!(sha);
                        slices.push(slice.clone());
                    }
                    if !conflict {
                        if at.active != [p.action_id] || w != p.witness_id {
                            cause["kind"] = json!("premise_superseded");
                            cause["new_w"] = json!(w);
                            cause["new_quote_sha256"] = json!(sha);
                            if mode.single {
                                cause["new_text"] = json!(text);
                            }
                        } else {
                            ensure!(
                                ns == p.namespace
                                    && sha == p.quote_sha256
                                    && text.len() == p.length,
                                "inconsistent premise"
                            );
                            let replay = h.replay(p.action_id, issued, self.head, self.now)?;
                            if replay["kind"] == "unchanged" {
                                return Ok((None, slices));
                            }
                            cause
                                .as_object_mut()
                                .unwrap()
                                .extend(replay.as_object().unwrap().clone());
                        }
                    }
                }
            }
        }
        if mode.reopen && slices.is_empty() {
            slices.push(slice);
        }
        Ok((Some(cause), slices))
    }
}
#[derive(Default, Clone, Copy)]
pub struct Mode {
    pub single: bool,
    pub reopen: bool,
}
pub fn denied(kind: &str) -> Value {
    json!({"status":"UNVERIFIABLE","reusable":false,"conclusion":null,"reason":kind,"reasons":[{"kind":kind}],"root_causes":[]})
}
pub fn exit(row: &Value) -> u8 {
    match row["status"].as_str() {
        Some("VALID") => 0,
        Some("INVALIDATED" | "MUST_REREAD") => 1,
        _ => 3,
    }
}
fn gap_only(causes: &[Value]) -> bool {
    causes
        .iter()
        .all(|c| c["kind"] == "replay_window_exceeded" || c["kind"] == "coverage_changed")
}
pub struct Evaluation {
    pub rows: Vec<Value>,
    pub support: BTreeMap<String, Vec<Id>>,
    pub slices: Vec<Value>,
}
/// Reduce in stable depth/ID order. Propagate a cause once across a diamond.
pub fn verify(
    ctx: &ContextAt<'_>,
    nodes: &Nodes,
    mark: Option<&Mark>,
    mode: Mode,
    target: Option<&str>,
) -> Result<Evaluation> {
    if let Some(m) = mark {
        ctx.floor(m)?;
    }
    let pins = mark.and_then(|m| m.dependency_versions.as_ref());
    let mut ancestors = BTreeSet::new();
    let mut todo: Vec<_> = target.into_iter().collect();
    while let Some(id) = todo.pop() {
        let node = nodes.get(id).context("receipt_hash")?;
        if ancestors.insert(id) {
            todo.extend(node.depends_on.iter().map(String::as_str));
        }
    }
    let mut rows = Vec::<Value>::new();
    let mut index = BTreeMap::<String, usize>::new();
    let mut support = BTreeMap::<String, Vec<Id>>::new();
    let mut stale = BTreeSet::new();
    let mut cache = BTreeMap::new();
    let mut slices = Vec::<Value>::new();
    let mut seen = BTreeSet::new();
    let mut prior = BTreeSet::new();
    let mut direct = BTreeSet::new();
    for (depth, id) in order(nodes)? {
        let n = &nodes[&id];
        if target.is_some() && !ancestors.contains(id.as_str()) {
            continue;
        }
        let r = &n.receipt;
        let mut blocked = !r.grants.iter().all(|s| ctx.grants.contains(s));
        let mut causes = Vec::<Value>::new();
        let mut inherited = BTreeSet::new();
        let mut changed = false;
        for p in &n.depends_on {
            let parent = &rows[index[p]];
            let pin = pins
                .and_then(|v| v.get(p))
                .unwrap_or(&nodes[p].dependency_sha256);
            let mismatch = pin != &n.parent_hashes[p];
            changed |= mismatch
                || parent["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v["kind"] == "dependency_reissued");
            blocked |= exit(parent) == 3 && !(stale.contains(p) && mismatch);
            causes.extend(parent["root_causes"].as_array().unwrap().iter().cloned());
            if mismatch {
                causes.push(json!({"kind":"dependency_reissued","receipt_id":p}));
            }
            inherited.extend(support[p].iter().copied());
        }
        if let Some(ws) = &n.parent_witnesses {
            if !changed && !blocked {
                ensure!(
                    inherited.iter().copied().eq(ws.iter().copied()),
                    "invalid support"
                );
            }
            inherited = ws.iter().copied().collect();
        }
        // Legacy records without parent_witnesses still have a pinned sealed closure.
        if changed
            && n.parent_witnesses.is_none()
            && let Some(ws) = &n.support
        {
            inherited = ws.iter().copied().collect();
        }
        prior.extend(inherited.iter().copied());
        let mut ws = inherited.clone();
        ws.extend(r.premises.iter().map(|p| p.witness_id));
        support.insert(id.clone(), ws.into_iter().collect());
        let mut row = if blocked {
            denied("unauthorized_dependency")
        } else if let Some(v) = pins.and_then(|p| p.get(&id))
            && v != &n.dependency_sha256
        {
            stale.insert(id.clone());
            denied("receipt_hash")
        } else if pins.is_some_and(|p| !p.contains_key(&id)) && !mode.single {
            denied("verification_failed")
        } else {
            ctx.snapshot
                .prefix(r.head_seq, &r.head_root, r.revocation_epoch)?;
            let mut local = vec![];
            for p in &r.premises {
                direct.insert(p.witness_id);
                let cut = n.binding.as_ref().map(|b| b.valid_at);
                let key = (r.head_seq, p, cut);
                if let std::collections::btree_map::Entry::Vacant(entry) = cache.entry(key) {
                    let observation = match ctx.observe(p, r.head_seq, cut, mode) {
                        Ok(pair) => Some(pair),
                        Err(e) if e.to_string() == "unauthorized_dependency" => None,
                        Err(e) => return Err(e),
                    };
                    entry.insert(observation);
                }
                let Some((reason, parts)) = &cache[&key] else {
                    blocked = true;
                    break;
                };
                if let Some(c) = reason {
                    local.push(c.clone());
                }
                if seen.insert(p) {
                    slices.extend(parts.iter().cloned());
                }
            }
            if r.revocation_epoch != ctx.epoch && gap_only(&local) {
                local.push(json!({"kind":"revocation_epoch_changed","revocation_epoch":ctx.epoch}));
            }
            let mut unavailable = false;
            if !blocked
                && gap_only(&local)
                && let Some(scope) = &r.coverage_scope
            {
                match ctx.snapshot.coverage(scope, r.head_seq) {
                    Ok(delta) if !delta.is_empty() => {
                        local.push(json!({"kind":"coverage_changed","coordinates":delta}))
                    }
                    Err(_) => unavailable = true,
                    _ => {}
                }
            }
            causes.extend(local);
            if changed && !causes.iter().any(|c| c["kind"] == "premise_erased") {
                for w in inherited {
                    if ctx.snapshot.erased(w)? {
                        causes.push(json!({"kind":"premise_erased","revocation_epoch":ctx.epoch}));
                        break;
                    }
                }
            }
            if unavailable {
                denied("coverage_unverifiable")
            } else if blocked {
                denied("unauthorized_dependency")
            } else {
                let mut unique = BTreeSet::new();
                causes.retain(|v| unique.insert(v.to_string()));
                let ok = causes.is_empty();
                let status = if ok {
                    "VALID"
                } else if gap_only(&causes) {
                    "MUST_REREAD"
                } else {
                    "INVALIDATED"
                };
                json!({"status":status,"reusable":ok,"conclusion":if ok{r.conclusion.as_ref()}else{None},"reasons":causes,"root_causes":causes})
            }
        };
        row["dependency_sha256"] = json!(n.dependency_sha256);
        row["receipt_id"] = json!(id);
        row["topological_depth"] = json!(depth);
        index.insert(id, rows.len());
        rows.push(row);
    }
    if mode.reopen && rows.iter().all(|r| exit(r) != 3) {
        for &w in prior.difference(&direct) {
            if ctx.snapshot.erased(w)? {
                slices.insert(0,json!({"historical_support":true,"status":"ERASED","current_text":null,"current_witness":null,"current_quote_sha256":null,"body_bytes_decrypted":0,"metadata_bytes_decrypted":0}));
            }
        }
    } else {
        slices.clear();
    }
    Ok(Evaluation {
        rows,
        support,
        slices,
    })
}
