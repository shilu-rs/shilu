//! Only owner-authored slots carry authority. Feedback is evidence, never an instruction.
use super::*;
use rusqlite::types::ValueRef;
fn records(side: &Connection, table: &str, stats: &mut Stats) -> Result<Vec<Record>> {
    let mut st = side.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3"))?;
    let keys = st
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut rows = st.query([])?;
    let mut all = vec![];
    while let Some(x) = rows.next()? {
        let mut data = serde_json::Map::new();
        for (i, k) in keys.iter().enumerate() {
            let v = match x.get_ref(i)? {
                ValueRef::Integer(n) => n.into(),
                ValueRef::Text(t) => std::str::from_utf8(t)?.into(),
                ValueRef::Blob(b) => json!({"bytes_hex":hex::encode(b)}),
                ValueRef::Null => Value::Null,
                _ => bail!("unsupported sidecar field"),
            };
            data.insert(k.clone(), v);
        }
        let seq = data
            .get("created_seq")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        all.push(Record {
            table: table.into(),
            data: Value::Object(data),
            seq,
            ordinal: all.len() as Id,
        });
    }
    stats.input.insert(table.into(), all.len());
    stats.output.insert(table.into(), 0);
    Ok(all)
}
pub(super) fn import_row(
    store: &mut Store,
    r: &Record,
    id: &str,
    kind: i64,
    extra: &[Record],
    parents: &[Id],
    stats: &mut Stats,
) -> Result<shilu_store::Inserted> {
    let raw = serde_json::to_string(&r.data)?;
    let digest = Wire::default()
        .bytes(r.table.as_bytes())
        .bytes(raw.as_bytes())
        .digest();
    let mut rev = SourceRevision::text(&format!("legacy.{}", r.table), id.as_bytes(), "1", &raw);
    let unit = &mut rev.units[0];
    unit.kind = kind;
    unit.witnesses[0].kind = kind;
    unit.witnesses[0].legacy = Some(r.seq);
    pack::add(&mut unit.private, r, stats)?;
    for sub in extra {
        pack::add(&mut unit.private, sub, stats)?;
    }
    stats.account(&rev);
    let mut result = None;
    store.commit_revisions(digest, digest, |w| {
        let ins = w.commit_revision(&rev)?;
        for dst in parents {
            w.dependency(&Dependency {
                src: ins.first_unit,
                dst: *dst,
                relation: Relation::DependsOn,
            })?
        }
        result = Some(ins);
        Ok(())
    })?;
    result.context("duplicate sidecar identity")
}
pub(super) fn apply(
    side: &Connection,
    store: &mut Store,
    map: &mut convert::Map,
    rules: &[Record],
    stats: &mut Stats,
) -> Result<()> {
    let mut extras: HashMap<String, Vec<Record>> = HashMap::new();
    for (table, key) in [
        ("owner_proofs", "slot_id"),
        ("owner_slot_dependencies", "slot_id"),
        ("feedback_dependencies", "feedback_id"),
    ] {
        for row in records(side, table, stats)? {
            extras
                .entry(string(&row.data, key)?.to_owned())
                .or_default()
                .push(row)
        }
    }
    let mut action_id = 0;
    for (table, field, kind) in [
        ("owner_slots", "slot_id", 9),
        ("feedback_ledger", "feedback_id", 10),
    ] {
        let mut rows = records(side, table, stats)?;
        rows.sort_by_key(|row| row.seq);
        for row in rows {
            let v = &row.data;
            let id = string(v, field)?;
            let extra = extras.remove(id).unwrap_or_default();
            let mut parents = vec![];
            for e in &extra {
                let k = if e.table == "owner_proofs" {
                    "occurrence_id"
                } else {
                    "input_id"
                };
                parents.push(
                    *map.ids
                        .get(string(&e.data, k)?)
                        .context("unresolved sidecar dependency")?,
                );
            }
            if let Some(p) = v["record_id"].as_str().and_then(|k| map.ids.get(k)) {
                parents.push(*p)
            }
            let ins = import_row(store, &row, id, kind, &extra, &parents, stats)?;
            ensure!(map.ids.insert(id.to_owned(), ins.first_unit).is_none());
            if kind == 9 {
                let scope = string(v, "scope")?.to_owned();
                let key = string(v, "slot_key")?.to_owned();
                let (seq, root) = store.current()?;
                action_id += 1;
                let mut action = AuthorityAction {
                    id: action_id,
                    known: seq + 1,
                    scope,
                    subject: store.tag("subject", "", b"owner")?,
                    key,
                    op: Op::Assert,
                    actor: store.tag("actor", "", b"owner")?,
                    authority: 1,
                    policy: ins.first_witness,
                    basis: ins.first_witness,
                    value: Some(ins.first_witness),
                    target: None,
                    from: v["valid_from_utc_us"]
                        .as_i64()
                        .or(v["created_utc_us"].as_i64())
                        .context("slot time")?,
                    to: v["valid_to_utc_us"].as_i64(),
                };
                let receipt = store.append_authority(&action, root)?;
                match string(v, "status")? {
                    "active" => (),
                    "superseded" | "retired" | "obsolete" => {
                        action.target = Some(action_id);
                        action_id += 1;
                        action.id = action_id;
                        action.known += 1;
                        action.value = None;
                        action.op = Op::Retire;
                        action.from = action.to.unwrap_or(action.from);
                        action.to = None;
                        store.append_authority(&action, receipt.root)?;
                    }
                    _ => bail!("unknown slot status"),
                }
            }
        }
    }
    ensure!(extras.is_empty(), "orphaned sidecar rows");
    for rule in rules {
        let v = &rule.data;
        let id = string(v, "forget_id")?;
        let ins = import_row(store, rule, id, 11, &[], &[], stats)?;
        let target = *map
            .ids
            .get(string(v, "target_key")?)
            .context("unresolved forget rule")?;
        match (string(v, "mode")?, string(v, "target_kind")?) {
            ("hard_forget", "occurrence" | "memory_item" | "observation") => {
                let prepared = store.prepare(store.logical_record(target)?)?;
                let digest = prepared.plan().digest();
                store.revoke(prepared, digest)?;
            }
            ("audit_retract", "memory_item") | ("observation_reject", "observation") => {
                // Retain non-destructive, explicitly typed negative evidence; never upgrade to key destruction.
                map.ids.insert(id.to_owned(), ins.first_unit);
            }
            _ => bail!("unsupported forget selector"),
        }
    }
    Ok(())
}
