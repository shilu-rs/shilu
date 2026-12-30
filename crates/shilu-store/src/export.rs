//! Local, scoped projections. No SQL, payloads or key material on the wire.
use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Export {
    Visibility {
        witnesses: Option<Vec<Id>>,
        logical: Option<String>,
    },
    Authority {
        scope: Option<String>,
        subject: Option<String>,
        key: Option<String>,
        as_of: Option<Id>,
        valid_at: Option<Id>,
    },
    Erasures {
        after_epoch: Option<Id>,
        limit: Option<usize>,
    },
    Diagnostics {
        client_name: Option<String>,
        allow_write: Option<bool>,
    },
}

impl Store {
    fn coordinates_for(&self, w: Id, grants: &BTreeSet<String>) -> Result<Option<Value>> {
        let mut stmt=self.db.prepare_cached("SELECT r.namespace,w.u,w.r,w.s,k.status,k.destroyed_s,u.logical_record,r.source,r.version,r.parent_r,w.kind,w.observed_us,u.family
          FROM witness w JOIN unit_key k USING(u) JOIN revision r USING(r) JOIN unit u USING(u)
          WHERE w.w=? AND r.access_label='local'")?;
        let mut rows = stmt.query([w])?;
        let Some(x) = rows.next()? else {
            return Ok(None);
        };
        let ns = x.get::<_, String>(0)?;
        if !grants.contains(&ns) {
            return Ok(None);
        }
        let destroyed = x.get::<_, bool>(4)?;
        Ok(Some(
            json!({"w":w,"namespace":ns,"u":x.get::<_,Id>(1)?,"r":x.get::<_,Id>(2)?,
            "seq":x.get::<_,Id>(3)?,"visible":!destroyed,"destroyed":destroyed,"destroyed_s":x.get::<_,Option<Id>>(5)?,
            "logical":hex_hash(x.get(6)?),"family":hex_hash(x.get(12)?),"source":hex_hash(x.get(7)?),"version":x.get::<_,String>(8)?,
            "parent_r":x.get::<_,Option<Id>>(9)?,"kind":x.get::<_,Id>(10)?,"observed_us":x.get::<_,Id>(11)?}),
        ))
    }

    pub fn export(&self, query: &Export, allow: &BTreeSet<String>) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        let h = head(&tx, &self.trust)?;
        let domain: Hash =
            tx.query_row("SELECT domain_id FROM store WHERE singleton=1", [], |r| {
                r.get(0)
            })?;
        let mut out = json!({"protocol":1,"store_id":hex_hash(h.id),"domain_id":hex_hash(domain),"root":hex_hash(h.root),"epoch":h.epoch,"seq":h.s});
        if h.s > 0 {
            out["batch"]=tx.query_row("SELECT recorded_us,op,row_count FROM batch WHERE s=?",[h.s],|r|
                Ok(json!({"recorded_us":r.get::<_,Id>(0)?,"op":r.get::<_,Id>(1)?,"row_count":r.get::<_,Id>(2)?})))?;
        }
        let mut rows = vec![];
        match query {
            Export::Visibility { witnesses, logical } => {
                let tag = logical.as_deref().map(parse_hash).transpose()?;
                let ids = if let Some(ws) = witnesses {
                    ensure!(!ws.is_empty() && ws.len() <= 1024);
                    ws.clone()
                } else {
                    tx.prepare("SELECT w FROM unit JOIN witness USING(u) WHERE logical_record=? ORDER BY w")?
                        .query_map([tag.context("logical or witnesses required")?],|r|r.get(0))?.collect::<rusqlite::Result<Vec<Id>>>()?
                };
                for w in ids {
                    if let Some(row) = self.coordinates_for(w, allow)?
                        && tag.is_none_or(|t| row["logical"] == hex_hash(t))
                    {
                        rows.push(row)
                    }
                }
            }
            Export::Authority {
                scope,
                subject,
                key,
                as_of,
                valid_at,
            } => {
                let top = as_of.unwrap_or(h.s);
                ensure!((0..=h.s).contains(&top));
                let mut slots = BTreeMap::new();
                let mut denied = BTreeSet::new();
                let mut incomplete = BTreeSet::new();
                let subject = subject
                    .as_deref()
                    .map(|s| parse_hash(s).or_else(|_| self.subject(s)))
                    .transpose()?;
                let mut st=tx.prepare("SELECT * FROM authority_action WHERE s>0 AND s<=?1
                    AND (?2 IS NULL OR scope=?2) AND (?3 IS NULL OR subject=?3) AND (?4 IS NULL OR key=?4) ORDER BY s,a")?;
                Self::each_action(st.query(params![top, scope, subject, key])?, |a| {
                    let slot = (a.scope.clone(), a.subject, a.key.clone());
                    let mut links = BTreeMap::new();
                    let mut erased = false;
                    let mut quarantined = false;
                    for w in a.witnesses().collect::<BTreeSet<_>>() {
                        let Some(row) = self.coordinates_for(w, allow)? else {
                            // A hidden retirement or conflicting assertion cannot
                            // make the remaining history look authoritative.
                            incomplete.insert(slot);
                            return Ok(());
                        };
                        if row["destroyed"] == true {
                            denied.insert(w);
                            erased = true;
                        } else {
                            quarantined |= !self.body_visible(w)?;
                        }
                        links.insert(w, row);
                    }
                    if quarantined {
                        slots.entry(slot.clone()).or_insert_with(Vec::new);
                        incomplete.insert(slot);
                        return Ok(());
                    }
                    rows.push(json!({"a":a.id,"seq":a.known,"scope":a.scope,"subject":hex_hash(a.subject),"key":a.key,
                        "op":a.op as Id,"actor":hex_hash(a.actor),"authority":a.authority,"policy_w":a.policy,"basis_w":a.basis,
                        "value_w":a.value,"target_a":a.target,"valid_from":a.from,"valid_to":a.to,"erased":erased,"witnesses":links}));
                    slots.entry(slot).or_insert_with(Vec::new).push(a);
                    Ok(())
                })?;
                let mut heads = vec![];
                let valid_at = valid_at.unwrap_or(now()?);
                for ((scope, subject, key), actions) in slots {
                    if incomplete.contains(&(scope.clone(), subject, key.clone())) {
                        heads.push(json!({"scope":scope,"subject":hex_hash(subject),"key":key,"incomplete":true,"active":[]}));
                        continue;
                    }
                    let state = resolve_state(
                        &actions,
                        &StateQuery {
                            scope: &scope,
                            subject,
                            key: &key,
                            valid_at,
                            known_at: top,
                            min_authority: 1,
                            denied_witnesses: &denied,
                        },
                    );
                    heads.push(json!({"scope":scope,"subject":hex_hash(subject),"key":key,"active":state.active,
                        "conflict":state.active.len()>1,"challenged":state.challenged,"unknown_after_erasure":state.unknown_after_erasure}));
                }
                out["heads"] = json!(heads);
            }
            Export::Erasures { after_epoch, limit } => {
                let after = after_epoch.unwrap_or(0);
                let limit = limit.unwrap_or(64);
                ensure!((0..=h.epoch).contains(&after) && (1..=256).contains(&limit));
                let mut stmt=tx.prepare("SELECT v,s,plan_hash,journal_hash,chain_root FROM revocation JOIN batch USING(s) WHERE v>? ORDER BY v LIMIT ?")?;
                let mut events = stmt.query(params![after, limit])?;
                let mut page = BTreeMap::new();
                out["next_epoch"] = json!(after);
                while let Some(ev) = events.next()? {
                    let v = ev.get::<_, Id>(0)?;
                    out["next_epoch"] = json!(v);
                    let mut effects = vec![];
                    let mut impact=tx.prepare("SELECT target,proof_hash FROM erasure_effect WHERE v=? AND stage=6 ORDER BY ordinal")?;
                    let mut units = impact.query([v])?;
                    while let Some(unit) = units.next()? {
                        let u = Id::from_be_bytes(unit.get(0)?);
                        let mut ids =
                            tx.prepare_cached("SELECT w FROM witness WHERE u=? ORDER BY w")?;
                        for w in ids.query_map([u], |r| r.get(0))? {
                            if let Some(row) = self.coordinates_for(w?, allow)? {
                                effects.push(json!({"witness":row,"proof":hex_hash(unit.get(1)?)}));
                            }
                        }
                    }
                    if !effects.is_empty() {
                        for e in &effects {
                            page.insert(e["witness"]["w"].as_i64().unwrap(), rows.len());
                        }
                        rows.push(json!({"epoch":v,"seq":ev.get::<_,Id>(1)?,"plan":hex_hash(ev.get(2)?),
                            "journal":hex_hash(ev.get(3)?),"root":hex_hash(ev.get(4)?),"retired_action_ids":[],"effects":effects}));
                    }
                }
                if !page.is_empty() {
                    let ids = serde_json::to_string(&page.keys().collect::<Vec<_>>())?;
                    let mut st=tx.prepare("WITH erased AS (SELECT value FROM json_each(?1))
                        SELECT a,policy_w,basis_w,value_w FROM authority_action WHERE policy_w IN erased OR basis_w IN erased OR value_w IN erased ORDER BY a")?;
                    let mut actions = st.query([ids])?;
                    while let Some(a) = actions.next()? {
                        let id = a.get::<_, Id>(0)?;
                        for col in 1..=3 {
                            if let Some(i) = a.get::<_, Option<Id>>(col)?.and_then(|w| page.get(&w))
                            {
                                let list = rows[*i]["retired_action_ids"].as_array_mut().unwrap();
                                if list.last() != Some(&json!(id)) {
                                    list.push(json!(id));
                                }
                            }
                        }
                    }
                }
            }
            Export::Diagnostics { .. } => {}
        }
        out["rows"] = json!(rows);
        out["projection_sha256"] = json!(hex_hash(hash(serde_json::to_vec(&(allow, &out))?)));
        Ok(out)
    }
}
