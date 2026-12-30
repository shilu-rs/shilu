use super::*;

#[derive(Default)]
pub(super) struct Resume {
    pub session: Option<String>,
    pub context: Value,
    pub counts: BTreeMap<String, [usize; 3]>,
    pub valid: bool,
}

// The watcher retains hashes and scalar byte ranges, never literal session IDs,
// paths, branch names or message bodies. Unsupported encodings replay in full.
fn restore(raw: &str, prev: &Value) -> Option<(usize, Resume)> {
    let mut state: Value = serde_json::from_str(prev["resume"].as_str()?).ok()?;
    let len = prev["size"].as_u64()? as usize;
    let prefix = raw.get(..len)?;
    if prev["parser_v"] != 1 || !prefix.ends_with('\n') || prev["sha256"] != sha(prefix) {
        return None;
    }
    let mut ctx = json!({});
    for (k, range) in state["context"].as_object()? {
        let [a, b]: [usize; 2] = serde_json::from_value(range.clone()).ok()?;
        ctx[k] = Value::String(serde_json::from_str(prefix.get(a..b)?).ok()?);
    }
    let session = ctx.as_object_mut()?.remove("session").map(|v| strv(&v).to_owned());
    let counts = serde_json::from_value(state["counts"].take()).ok()?;
    Some((len, Resume { session, context: ctx, counts, valid: false }))
}

pub(crate) fn turns(
    kind: &str,
    path: &str,
    raw: &str,
    c: &mut Counts,
    excluded: &Exclusions,
    prev: &Value,
    mark: &mut Value,
) -> Result<Vec<Value>> {
    let (offset, mut state) = restore(raw, prev).unwrap_or_default();
    let prior = if offset > 0 { prev["lines"].as_u64().unwrap_or(0) } else { 0 };
    if offset > 0 && !raw[offset..].trim_start().starts_with('{') {
        return turns(kind, path, raw, c, excluded, &Value::Null, mark);
    }
    let mut extra = Counts::default();
    let sid = state.session.clone();
    let rows = process(kind, path, &raw[offset..], &mut extra, excluded, &mut state)?;
    // Copilot headers apply to the whole file, even if they arrive late.
    if offset > 0 && kind == "copilot-cli" && sid != state.session {
        return turns(kind, path, raw, c, excluded, &Value::Null, mark);
    }
    for (field, n) in
        [("external_memory", &mut c.external_memory), ("omitted_attachments", &mut c.omitted_attachments)]
    {
        if offset > 0 && state.valid {
            *n += prev[field].as_u64().unwrap_or(0) as usize;
        }
    }
    c.omitted_attachments += extra.omitted_attachments;
    c.external_memory += extra.external_memory;
    mark["parser_v"] = json!(1);
    mark["lines"] = json!(prior + raw[offset..].lines().count() as u64);
    if state.valid && raw.ends_with('\n') && raw.trim_start().starts_with('{') {
        if let Some(s) = state.session {
            state.context["session"] = json!(s);
        }
        for value in state.context.as_object_mut().unwrap().values_mut() {
            let scalar = value.to_string();
            let Some(a) = raw.find(&scalar) else { return Ok(rows) };
            *value = json!([a, a + scalar.len()]);
        }
        let state = json!({"context":state.context,"counts":state.counts});
        mark["resume"] = Value::String(state.to_string());
    }
    Ok(rows)
}
