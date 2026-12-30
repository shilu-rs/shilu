use super::*;
use codec::{digest, micros};
type Exclusions = BTreeSet<String>;

fn strv(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn id(layers: &[&Value], keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|&k| {
        layers.iter().find_map(|r| match &r[k] {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Number(n) if !n.is_f64() => Some(n.to_string()),
            _ => None,
        })
    })
}
fn hidden(v: &Value) -> bool {
    const FLAGS: &str = concat!(
        "incognito ephemeral private isMeta isCompaction is_compaction compaction derived host_injected ",
        "hidden synthetic isSynthetic is_synthetic is_injected isHidden is_hidden isInjected injected ",
        "isContext isSummary thought is_archived is_visually_hidden_from_conversation"
    );
    [v, &v["metadata"]].iter().any(|x| {
        FLAGS.split_whitespace().any(|k| x[k] == true)
            || x["visible"] == false
            || matches!(strv(&x["visibility"]), "hidden" | "private")
            || matches!(strv(&x["provenance"]), "derived" | "synthetic" | "host_injected" | "compaction")
            || ["functionCall", "functionResponse", "thoughtSignature"].iter().any(|k| x.get(k).is_some())
    })
}
fn private(s: &str) -> String {
    let mut out = String::new();
    let lower = s.to_ascii_lowercase();
    let mut depth = 0u32;
    let mut start = 0;
    for (i, _) in lower.match_indices('<') {
        if i < start {
            continue;
        }
        let tail = &lower[i + 1..];
        let close = tail.starts_with('/');
        let Some(rest) = tail.strip_prefix('/').unwrap_or(tail).strip_prefix("private") else { continue };
        if rest.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
            continue;
        }
        if depth == 0 {
            out.push_str(&s[start..i]);
            out.push_str("[private content removed]")
        }
        depth = if close { depth.saturating_sub(1) } else { depth + 1 };
        start = tail.find('>').map_or(s.len(), |p| i + p + 2);
    }
    if depth == 0 {
        out.push_str(&s[start..])
    }
    out
}
fn credential(s: &str, boundary: bool) -> Option<usize> {
    if let Some(rest) = s.strip_prefix("-----begin ")
        && rest.split(['\n', '\r']).next()?.contains("private key-----")
    {
        return Some(
            rest.find("-----end ")
                .and_then(|i| rest[i..].find("private key-----").map(|n| 11 + i + n + 16))
                .unwrap_or(s.len()),
        );
    }
    if boundary {
        let prefixes = "sk- xoxb- xoxa- xoxp- xoxr- xoxs- ghp_ gho_ ghu_ ghs_ ghr_ ghp- gho- ghu- ghs- ghr-";
        for key in prefixes.split_whitespace() {
            if let Some(v) = s.strip_prefix(key) {
                let n = v.bytes().take_while(|b| b.is_ascii_alphanumeric() || b"-_".contains(b)).count();
                if n >= 8 {
                    return Some(key.len() + n);
                }
            }
        }
    }
    fn bearer(v: &str) -> Option<&str> {
        v.strip_prefix("bearer").filter(|t| t.starts_with(char::is_whitespace)).map(str::trim_start)
    }
    let value = if let Some(v) = bearer(s) {
        v
    } else {
        let keys = "api_key apikey api-key access_token access-token accesstoken password passwd secret token authorization cookie";
        let tail = keys.split_whitespace().find_map(|k| s.strip_prefix(k))?;
        let v = tail.strip_prefix(['\'', '"']).unwrap_or(tail).trim_start().strip_prefix([':', '='])?.trim_start();
        bearer(v).unwrap_or(v)
    };
    let start = s.len() - value.len();
    let quote = value.chars().next()?;
    if matches!(quote, '\'' | '"') {
        let mut esc = false;
        for (i, ch) in value.char_indices().skip(1) {
            if esc {
                esc = false
            } else if ch == '\\' {
                esc = true
            } else if ch == quote {
                return Some(start + i + 1);
            }
        }
        return Some(s.len());
    }
    let n = value.find(|ch: char| ch.is_whitespace() || matches!(ch, ',' | ';')).unwrap_or(value.len());
    (n > 0).then_some(start + n)
}
pub fn clean(s: &str) -> String {
    let text = private(s);
    let lower = text.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap();
        if matches!(ch.to_ascii_lowercase(), 'a' | 'b' | 'c' | 'g' | 'p' | 's' | 't' | 'x' | '-')
            && let Some(n) =
                credential(&lower[i..], !lower[..i].ends_with(|v: char| v.is_alphanumeric() || v == '_'))
        {
            out.push_str("[credential masked]");
            i += n;
        } else {
            out.push(ch);
            i += ch.len_utf8()
        }
    }
    out
}
fn strip(mut text: &str) -> &str {
    for name in ["system-reminder", "environment_context", "user_memories"] {
        let (a, b) = (format!("<{name}>"), format!("</{name}>"));
        while let Some(t) = text.trim_start().strip_prefix(&a) {
            let Some((_, rest)) = t.split_once(&b) else { break };
            if !rest.is_empty() && !rest.starts_with(['\r', '\n']) {
                break;
            }
            text = rest.trim_start_matches(['\r', '\n'])
        }
        if let Some(t) = text.trim_end().strip_suffix(&b)
            && let Some((left, _)) = t.rsplit_once(&a)
            && left.ends_with('\n')
        {
            text = left.trim_end_matches(['\r', '\n'])
        }
    }
    text
}
fn text(body: &Value, c: &mut Counts) -> String {
    c.omitted_attachments += array(&body["attachments"]).len() + array(&body["files"]).len();
    let Some(v) = ["content", "text", "message", "prompt", "response"].iter().find_map(|k| body.get(k)) else {
        return String::new();
    };
    if hidden(v) {
        return String::new();
    }
    let v = v.get("parts").or_else(|| v.get("text")).unwrap_or(v);
    if let Some(s) = v.as_str() {
        return s.into();
    }
    let mut parts = vec![];
    for p in array(v).iter().filter(|p| !hidden(p)) {
        let k = p.get("type").unwrap_or(&p["content_type"]);
        if !matches!(k.as_str(), None | Some("text" | "input_text" | "output_text")) {
            let media = ["image", "screenshot", "file", "attachment", "audio", "document", "video"];
            c.omitted_attachments += usize::from(media.iter().any(|t| strv(k).contains(t)));
        } else if let Some(t) = p.as_str().or_else(|| p["text"].as_str()) {
            parts.push(t)
        } else if !p["inlineData"].is_null() || !p["fileData"].is_null() {
            c.omitted_attachments += 1
        }
    }
    if parts.is_empty() && array(v).is_empty() { strv(&body["text"]).to_owned() } else { parts.join("\n") }
}
fn stamp(layers: &[&Value]) -> Result<Option<i64>> {
    let keys = ["timestamp", "created_at", "create_time", "createdAt", "time", "ts"];
    let value = layers.iter().flat_map(|r| keys.map(|k| &r[k])).find(|v| !v.is_null());
    value.map(|v| micros(v.as_str().unwrap_or(&v.to_string())).context("timestamp")).transpose()
}
fn role(s: &str) -> Option<&'static str> {
    match s {
        "user" | "human" | "user_message" | "user.message" | "user/message" => Some("user"),
        "assistant" | "agent_message" | "assistant.message" | "assistant/message" | "model" | "gemini" => {
            Some("assistant")
        }
        _ => None,
    }
}
fn tree(rows: Vec<Value>) -> Result<Vec<Value>> {
    let mut map = BTreeMap::new();
    let mut next = None;
    for r in rows {
        if r.get("parentId").is_some()
            && let Some(key) = id(&[&r], &["id"])
        {
            next = Some(key.clone());
            ensure!(map.insert(key, r).is_none())
        }
    }
    let mut out = vec![];
    while let Some(k) = next {
        let r = map.remove(&k).context("branch")?;
        next = id(&[&r], &["parentId"]);
        if r["type"] == "message" {
            out.push(r)
        }
    }
    out.reverse();
    Ok(out)
}
fn gemini(rows: Vec<Value>) -> Vec<Value> {
    // Stable positions avoid shifting the suffix on every removal. Snapshot
    // duplicates (including null IDs) retain first-match semantics.
    let mut active = BTreeMap::<usize, Value>::new();
    let mut ids = std::collections::HashMap::<Value, BTreeSet<usize>>::new();
    let mut next = 0;
    for mut r in rows.into_iter().filter(|r| !hidden(r)) {
        if r.get("$set").is_some() {
            r = r["$set"].take()
        }
        if let Some(target) = r.get("$rewindTo") {
            let at = ids.get(target).and_then(|v| v.first()).copied().unwrap_or(0);
            for (i, m) in active.split_off(&at) {
                ids.get_mut(&m["id"]).unwrap().remove(&i);
            }
        } else if let Some(p) = r.get("$patch") {
            for k in array(&p["removeIds"]) {
                for i in ids.remove(k).unwrap_or_default() {
                    active.remove(&i);
                }
            }
            for update in std::iter::once(p).chain(array(&p["updates"])) {
                if let Some(t) = update.get("content")
                    && let Some(i) = ids.get(&update["id"]).and_then(|v| v.first())
                {
                    let m = active.get_mut(i).unwrap();
                    m["content"] = t.clone();
                    if hidden(update) {
                        m["hidden"] = json!(true)
                    }
                }
            }
            for k in array(&p["orderIds"]) {
                if let Some(positions) = ids.get_mut(k)
                    && let Some(i) = positions.pop_first()
                {
                    let m = active.remove(&i).unwrap();
                    active.insert(next, m);
                    positions.insert(next);
                    next += 1;
                }
            }
        } else {
            let messages = if r["messages"].is_array() {
                ids.clear();
                active.clear();
                array(&r["messages"]).to_vec()
            } else if r.get("type").is_some() {
                if !r["id"].is_null()
                    && let Some(i) = ids.get(&r["id"]).and_then(|v| v.first())
                {
                    active.insert(*i, r);
                    continue;
                }
                vec![r]
            } else {
                continue;
            };
            for m in messages {
                ids.entry(m["id"].clone()).or_default().insert(next);
                active.insert(next, m);
                next += 1;
            }
        }
    }
    active.into_values().collect()
}
fn clean_turn(who: &str, t: &str) -> String {
    clean(if who == "assistant" { t } else { strip(t) })
}
fn skip_invalid(c: &mut Counts) -> Result<()> {
    c.chatgpt_invalid_selection += 1;
    Ok(())
}
fn export(kind: &str, conv: &Value, c: &mut Counts, out: &mut Vec<Value>, excluded: &Exclusions) -> Result<()> {
    if hidden(conv) {
        return Ok(());
    }
    if cards(conv) {
        c.external_memory += 1;
        return Ok(());
    }
    if conv["conversations"].is_array() {
        for item in array(&conv["conversations"]) {
            export(kind, item, c, out, excluded)?
        }
        return Ok(());
    }
    let gpt = kind == "chatgpt";
    let cid = id(&[conv], &["id", "conversation_id", "uuid"]).context("conversation id")?;
    if excluded.contains(&cid) {
        return Ok(());
    }
    let mut list = vec![];
    if gpt {
        let nodes = conv["mapping"].as_object().context("mapping")?;
        let parents: BTreeSet<_> = nodes.values().map(|n| strv(&n["parent"])).collect();
        let mut key = strv(&conv["current_node"]);
        let inferred = !nodes.contains_key(key);
        if inferred {
            let mut leaves = nodes.keys().filter(|k| !parents.contains(k.as_str()));
            let (Some(leaf), None) = (leaves.next(), leaves.next()) else {
                return skip_invalid(c);
            };
            key = leaf;
        }
        let mut seen = BTreeSet::new();
        while let Some(n) = nodes.get(key) {
            ensure!(seen.insert(key));
            if !hidden(n) {
                list.push((key.to_owned(), &n["message"]))
            }
            match &n["parent"] {
                Value::Null => break,
                Value::String(p) if nodes.contains_key(p.as_str()) => key = p.as_str(),
                _ => {
                    return skip_invalid(c);
                }
            }
        }
        let mut omitted_branches = 0usize;
        for (nid, node) in nodes {
            if seen.contains(nid.as_str()) || hidden(node) {
                continue;
            }
            let m = &node["message"];
            let who = strv(&m["author"]["role"]);
            if hidden(m) || !matches!(who, "user" | "assistant") {
                continue;
            }
            if !clean_turn(who, &text(m, &mut Counts::default())).trim().is_empty() {
                omitted_branches += 1;
            }
        }
        if inferred && omitted_branches > 0 {
            return skip_invalid(c);
        }
        if omitted_branches > 0 {
            c.chatgpt_omitted_branch_nodes += omitted_branches;
            c.chatgpt_conversations_with_omitted_branches += 1;
        } else if inferred {
            c.chatgpt_inferred_single_leaf_conversations += 1;
        } else {
            c.chatgpt_single_branch_conversations += 1;
        }
        list.reverse()
    } else {
        for (i, m) in conv["chat_messages"].as_array().context("chat_messages")?.iter().enumerate() {
            list.push((id(&[m], &["uuid"]).unwrap_or(i.to_string()), m))
        }
        list.sort_by_key(|(_, m)| stamp(&[m]).ok().flatten().unwrap_or(i64::MAX))
    }
    let cid = clean(&cid);
    let logical = format!("{kind}:{cid}");
    for (node, m) in list {
        let who = strv(if gpt { &m["author"]["role"] } else { &m["sender"] });
        if hidden(m) || !(who == "assistant" || who == if gpt { "user" } else { "human" }) {
            continue;
        }
        let mut t = text(m, c);
        if !gpt && !strv(&m["text"]).trim().is_empty() && !array(&m["content"]).iter().any(hidden) {
            t = strv(&m["text"]).into()
        }
        let t = clean_turn(who, &t);
        if t.trim().is_empty() {
            continue;
        }
        let source = format!("{logical}:{}", clean(&node));
        let (title, field) = if gpt { ("title", "role") } else { ("name", "sender") };
        let meta_title = clean(strv(&conv[title]));
        let version = if meta_title.is_empty() { sha(&t) } else { sha(json!([t, meta_title]).to_string()) };
        out.push(json!({"namespace":kind,"logical":logical,"source":source,"family":source,"text":t,"version":version,"auto_parent":true,"observed_us":now(),"occurred_from":stamp(&[m])?,
 "private_meta":{(title):meta_title,"conversation_id":cid,(field):who,"actor":if who=="assistant"{"assistant"}else{"owner"},"family_kind":"append_container"}}))
    }
    Ok(())
}
fn cards(r: &Value) -> bool {
    ["memories", "project_memories", "conversations_memory"].iter().any(|k| r.get(k).is_some())
}

mod append;
pub(crate) use append::turns;
pub fn decode(kind: &str, path: &str, raw: &str, c: &mut Counts, excluded: &Exclusions) -> Result<Vec<Value>> {
    process(kind, path, raw, c, excluded, &mut append::Resume::default())
}
fn process(
    kind: &str,
    path: &str,
    raw: &str,
    c: &mut Counts,
    excluded: &Exclusions,
    state: &mut append::Resume,
) -> Result<Vec<Value>> {
    let mut rows = match serde_json::from_str(raw) {
        Ok(Value::Array(v)) => v,
        Ok(v) => vec![v],
        Err(_) => raw
            .lines()
            .filter(|s| !s.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<Vec<Value>, _>>()?,
    };
    let mut out = vec![];
    if matches!(kind, "chatgpt" | "claude") {
        for r in &rows {
            export(kind, r, c, &mut out, excluded)?
        }
        return Ok(out);
    }
    let base = matches!(kind, "codex" | "cursor" | "claude-code");
    let mut session = state.session.take();
    let sid_keys = ["session_id", "sessionId", "conversation_id", "conversationId", "thread_id"];
    if kind == "hermes-export" {
        let mut flat = vec![];
        for r in rows.into_iter().filter(|r| !hidden(r)) {
            let sid = id(&[&r], &["sessionId", "session_id", "id"]);
            for mut msg in array(&r["messages"]).to_vec() {
                ensure!(msg.is_object());
                msg["session_id"] = json!(sid);
                flat.push(msg)
            }
        }
        rows = flat
    } else {
        for r in &rows {
            let header = matches!(
                strv(&r["type"]),
                "session" | "session_meta" | "header" | "session.start" | "session/header"
            );
            let d = r.get("$set").or_else(|| r.get("payload")).or_else(|| r.get("data")).unwrap_or(r);
            if header || d.get("messages").is_some() {
                if hidden(r) || hidden(d) || d["origin"] == "subagent" || r["origin"] == "subagent" {
                    return Ok(out);
                }
                if !base {
                    session = id(&[r, d], &sid_keys).or_else(|| id(&[r, d], &["id"])).or(session);
                }
            } else if !base && session.is_none() {
                session = id(&[r, d], &sid_keys)
            }
        }
    }
    rows = match kind {
        "pi" | "openclaw-archive" => tree(rows)?,
        "gemini-cli" => gemini(rows),
        _ => rows,
    };
    if state.context.is_null() {
        state.context = json!({});
    }
    let context = &mut state.context;
    for r in &rows {
        if !hidden(r) && !hidden(&r["payload"]) {
            for key in ["cwd", "gitBranch"] {
                if let Some(s) = id(&[r, &r["payload"], &r["data"], &r["message"]], &[key]) {
                    context[key] = json!(clean(&s))
                }
            }
            if let Some(branch) = r["payload"]["git"]["branch"].as_str() {
                context["gitBranch"] = json!(clean(branch))
            }
        }
        let label = strv(&r["type"]);
        if base && label == "session_meta" {
            session = id(&[r, &r["payload"]], &sid_keys).or_else(|| id(&[r, &r["payload"]], &["id"]));
            continue;
        }
        let d = match (kind, label) {
            ("codex", "response_item") if r["payload"]["type"] == "message" => &r["payload"],
            ("codex", "event_msg") if matches!(strv(&r["payload"]["type"]), "user_message" | "agent_message") => {
                &r["payload"]
            }
            ("claude-code", "user" | "assistant") if r.get("message").is_some() => r,
            ("pi" | "openclaw-archive", "message") => r,
            ("copilot-cli", "user.message" | "assistant.message") => &r["data"],
            ("gemini-cli", "user" | "model" | "gemini") => r,
            ("deepseek-harness", "user/message" | "assistant/message")
                if r.get("surfaceOp").is_none_or(|v| v == "append") =>
            {
                &r["data"]
            }
            ("antigravity" | "hermes-export" | "deepseek-harness", "message" | "user" | "assistant" | "") => r,
            (_, "") if base => r.get("payload").unwrap_or(r),
            _ => continue,
        };
        let b = d.get("message").filter(|m| m.is_object()).unwrap_or(d);
        let layers = [r, d, b];
        if layers.iter().any(|v| cards(v)) {
            c.external_memory += 1;
            continue;
        }
        if layers.iter().any(|v| hidden(v))
            || hidden(&b["content"])
            || matches!(strv(&b["source"]["kind"]), "host_injected" | "synthetic" | "system" | "memory")
        {
            continue;
        }
        if !std::ptr::eq(b, r)
            && !matches!(
                strv(&b["type"]),
                "" | "message" | "user_message" | "agent_message" | "user" | "assistant"
            )
        {
            continue;
        }
        let mut who = role(label).or_else(|| role(strv(&b["type"])));
        let mut conflict = false;
        fn roles(l: &Value) -> [&Value; 3] {
            [&l["role"], &l["sender"], l["author"].get("role").unwrap_or(&l["author"])]
        }
        for a in layers.into_iter().flat_map(roles).filter(|a| !a.is_null()) {
            let value = role(&strv(a).to_ascii_lowercase());
            conflict |= value.is_none() || who.is_some() && who != value;
            who = value;
        }
        let Some(who) = who else { continue };
        let src = b.get("source").unwrap_or(&r["source"]);
        if conflict
            || kind == "deepseek-harness"
                && who == "user"
                && !src.is_null()
                && src.get("kind").unwrap_or(src) != "user"
        {
            continue;
        }
        let sid = id(&layers, &sid_keys).or_else(|| session.clone());
        if sid.as_ref().is_some_and(|k| excluded.contains(k)) {
            continue;
        }
        let t = text(b, c);
        if t.trim().is_empty() {
            continue;
        }
        let scope = sid.map_or_else(|| json!(["path", path]), |s| json!(["session", s]));
        let anchor = digest(json!([scope, who, t]));
        // The nth copy on either stream owns the same slot. First arrival wins even on a full replay.
        let counts = state.counts.entry(anchor.clone()).or_default();
        let stream = usize::from(label == "event_msg");
        counts[stream] += 1;
        if counts[stream] <= counts[1 - stream] {
            continue;
        }
        let event = if base {
            id(&layers, &["event_id", "uuid", "message_id", "id", "request_id", "requestId"])
        } else {
            id(&[r], &["id", "messageId", "message_id", "seq"])
                .or_else(|| id(&[b], &["id", "messageId", "message_id"]))
        };
        let mut key = event.map_or_else(
            || {
                counts[2] += 1;
                json!(["content", anchor, counts[2]])
            },
            |e| json!(["event", scope, who, e]),
        );
        if !base {
            key = json!(["producer", kind, key])
        }
        let source = format!("turn:{}", digest(key));
        let t = clean_turn(who, &t);
        if t.trim().is_empty() {
            continue;
        }
        let format = if base && label.is_empty() { "jsonl" } else { kind };
        out.push(json!({"namespace":"session","source":source,"logical":source,"family":source,"text":t,"observed_us":now(),"occurred_from":stamp(&layers)?,"version":sha(&t),
 "private_meta":{"actor":who,"role":who,"format":format,"family_kind":"append_container"}}));
        for (key, value) in context.as_object().unwrap() {
            out.last_mut().unwrap()["private_meta"][key] = value.clone();
        }
    }
    state.session = session;
    state.valid = true;
    Ok(out)
}
