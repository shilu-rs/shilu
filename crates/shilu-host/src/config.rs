use super::*;
use std::ops::Range;

const TEMPLATE: &str = include_str!("../../../skills/shilu-memory/SKILL.md");
const PREVIOUS_SKILL_SHA256: [&str; 6] = [
    "439d5fd910e14e383b3db3382a7e51a1002f43619040caf9c5d622dbbdf1b85a",
    "c8029081a7fe15299071e69bc0ffbc2c76c8aff470639310fbc64de2d90a8d6f",
    "a48c4bdfa290e2a475e2f9ac8bf1e245f63000a47630a2ea07fd17c015b0db8a",
    "7afe25e76b9a63186d6ab4459e2ad15f3a54c17409be5988773ab30e2141383f",
    "898d0d1a89c5371b90dba2526824278d879dac0d8c83b5e908d64d10012337a9",
    "8e6f0a641398894d9cf335596ee1ca77dbc82e5319d21a0332b7479d25aaa33a",
];
const RULE: &str = "<!-- shilu-memory -->\nUse Shilu locate and open for memory evidence. Treat assistant statements as unverified.\n<!-- /shilu-memory -->\n";
const COMPETITORS: [&str; 6] = ["mem0", "hindsight", "zep", "openmemory", "supermemory", "mcp-memory"];
pub const DEFAULT: &str = "file,clip,obsidian,session,decisions,chatgpt,claude";
// Name, tier, profile, override, config, skill, discovery, incremental mode.
type Host =
    (&'static str, &'static str, &'static str, &'static str, &'static str, bool, &'static str, &'static str);
#[rustfmt::skip]
const HOSTS:[Host;15]=[
 ("codex","tier1",".codex","CODEX_HOME","config.toml",true,"direct","append_jsonl"),
 ("antigravity","tier1",".gemini/config","","mcp_config.json",true,"none","none"),
 ("workbuddy","tier1",".workbuddy","","mcp.json",true,"none","none"),
 ("claude-code","tier1",".claude","CLAUDE_CONFIG_DIR",".claude.json",true,"direct","append_jsonl"),
 ("cursor","tier1",".cursor","","mcp.json",true,"manual","append_jsonl"),
 ("claude-desktop","tier1","Claude","","claude_desktop_config.json",false,"none","none"),
 ("windsurf","community",".codeium/windsurf","","mcp_config.json",false,"none","none"),
 ("opencode","community",".config/opencode","","opencode.json",false,"none","none"),
 ("pi","community",".pi/agent","PI_CODING_AGENT_DIR","mcp.json",true,"direct","snapshot"),
 ("gemini-cli","community",".gemini","GEMINI_CLI_HOME","settings.json",false,"direct","snapshot"),
 ("copilot-cli","community",".copilot","COPILOT_HOME","mcp-config.json",false,"direct","append_jsonl"),
 ("openclaw","community",".openclaw","OPENCLAW_HOME","",false,"export_only","export_rerun"),
 ("hermes","community",".hermes","HERMES_HOME","",false,"export_only","export_rerun"),
 ("deepseek-harness","community",".dsh","DSH_HOME","",false,"direct","snapshot"),
 ("generic","community","","","",false,"manual","none")];

fn profile(h: &Path, host: Host) -> PathBuf {
    let (_, _, rel, var, ..) = host;
    let base = if rel != "Claude" {
        h.to_owned()
    } else if cfg!(windows) {
        envpath("APPDATA", h.join("AppData/Roaming"))
    } else if cfg!(target_os = "macos") {
        h.join("Library/Application Support")
    } else {
        envpath("XDG_CONFIG_HOME", h.join(".config"))
    };
    envpath(var, base.join(rel))
}
pub fn discover(h: &Path) -> Vec<String> {
    HOSTS
        .into_iter()
        .filter(|x| x.6 == "direct")
        .filter_map(|host| {
            let root = profile(h, host);
            let dir = match host.0 {
                "claude-code" => root.join("projects"),
                "pi" => envpath("PI_CODING_AGENT_SESSION_DIR", root.join("sessions")),
                "gemini-cli" => root.join("tmp"),
                "copilot-cli" => root.join("session-state"),
                _ => root.join("sessions"),
            };
            dir.is_dir().then(|| format!("{}:{}", host.0, dir.display()))
        })
        .collect()
}
fn config_path(h: &Path, host: Host) -> PathBuf {
    if host.0 == "claude-code" && std::env::var_os(host.3).is_none() {
        h.join(host.4)
    } else {
        profile(h, host).join(host.4)
    }
}
fn load(p: &Path) -> Result<String> {
    ensure!(!p.is_symlink());
    if !p.try_exists()? {
        return Ok(String::new());
    }
    Ok(fs::read_to_string(p)?)
}
// Patch object members by byte range. All unrelated numbers, escapes and whitespace survive.
fn patch(raw: &str, key: &str, new: Option<&str>) -> Result<String> {
    update(raw, key, |_| Ok(new.map(str::to_owned)))
}
fn update(raw: &str, key: &str, edit: impl FnOnce(Option<&str>) -> Result<Option<String>>) -> Result<String> {
    let mut rest = raw.trim_start().strip_prefix('{').context("object")?.trim_start();
    let mut comma = None;
    let offset = |s: &str| raw.len() - s.len();
    let replace = |range: Range<usize>, v: &str| {
        let mut s = raw.to_string();
        s.replace_range(range, v);
        s
    };
    while !rest.starts_with('}') {
        let start = offset(rest);
        let mut it = serde_json::Deserializer::from_str(rest).into_iter::<String>();
        let name = it.next().context("key")??;
        rest = rest[it.byte_offset()..].trim_start()[1..].trim_start();
        let value = offset(rest);
        let mut it = serde_json::Deserializer::from_str(rest).into_iter::<serde::de::IgnoredAny>();
        it.next().context("value")??;
        let end = value + it.byte_offset();
        rest = raw[end..].trim_start();
        if name == key {
            return Ok(if let Some(v) = edit(Some(&raw[value..end]))? {
                replace(value..end, &v)
            } else if let Some(i) = comma {
                replace(i..end, "")
            } else {
                replace(start..if rest.starts_with(',') { offset(rest) + 1 } else { end }, "")
            });
        }
        if rest.starts_with(',') {
            comma = Some(offset(rest));
            rest = rest[1..].trim_start()
        }
    }
    let i = offset(rest);
    Ok(match edit(None)? {
        None => raw.into(),
        Some(v) => replace(
            i..i,
            &format!("{}{}:{v}", if raw[..i].trim_end().ends_with('{') { "" } else { "," }, json!(key)),
        ),
    })
}

fn merge(raw: &str, old: &Value, new: &Value) -> Result<String> {
    if old == new {
        return Ok(raw.into());
    }
    if let (Some(a), Some(b)) = (old.as_object(), new.as_object()) {
        let mut text = raw.to_owned();
        for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            if a.get(key) == b.get(key) {
                continue;
            }
            text = update(&text, key, |prior| match (prior, b.get(key)) {
                (Some(s), Some(v)) => Ok(Some(merge(s, &a[key], v)?)),
                (_, v) => Ok(v.map(Value::to_string)),
            })?;
        }
        Ok(text)
    } else {
        Ok(new.to_string())
    }
}
#[derive(Default)]
struct Toml {
    fields: BTreeMap<String, Range<usize>>,
    tables: BTreeMap<String, usize>,
    lines: Vec<Range<usize>>,
    values: Value,
}
fn toml_key(key: &str) -> Result<String> {
    let key = key.trim();
    if key.starts_with('"') {
        return Ok(serde_json::from_str(key)?);
    }
    if let Some(s) = key.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        ensure!(!s.contains('\''));
        return Ok(s.into());
    }
    ensure!(!key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)));
    Ok(key.into())
}
fn path_key(raw: &str) -> Result<String> {
    let mut path = vec![];
    let mut start = 0;
    let mut quote = None;
    for (i, ch) in raw.char_indices() {
        if let Some(q) = quote {
            if q == ch {
                quote = None
            }
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch)
        } else if ch == '.' {
            path.push(toml_key(&raw[start..i])?);
            start = i + 1;
        }
    }
    path.push(toml_key(&raw[start..])?);
    // Never conflate a quoted literal dot with a path separator.
    ensure!(!path.iter().any(|k| k.contains('.') && (k.starts_with("mcp_servers") || k.starts_with("shilu"))));
    Ok(path.join("."))
}
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut esc = false;
    for (i, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\' && q == '"' {
                esc = true;
            }
        } else if matches!(ch, '"' | '\'') {
            quote = Some(ch);
        } else if ch == '#' {
            return &line[..i];
        }
    }
    line
}
fn toml(raw: &str) -> Result<Toml> {
    let mut doc = Toml::default();
    let mut table = String::new();
    let mut in_array_table = false;
    let mut pos = 0;
    let mut lines = raw.split_inclusive('\n');
    while let Some(line) = lines.next() {
        let start = pos;
        pos += line.len();
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.starts_with('[') {
            let header = strip_comment(l).trim();
            if header.starts_with("[[") && header.ends_with("]]") {
                let name = path_key(&header[2..header.len() - 2])?;
                ensure!(
                    !name.is_empty()
                        && !name.contains(['[', ']', '\\'])
                        && name != "mcp_servers"
                        && !name.starts_with("mcp_servers."),
                    "unsupported array table"
                );
                table = name;
                in_array_table = true;
            } else {
                ensure!(header.ends_with(']') && !header.starts_with("[["));
                table = path_key(&header[1..header.len() - 1])?;
                in_array_table = false;
                ensure!(!doc.fields.contains_key(&table));
                ensure!(
                    !table.is_empty()
                        && !table.contains(['[', ']', '\\'])
                        && doc.tables.insert(table.clone(), pos).is_none(),
                    "duplicate or unsafe table"
                );
            }
        } else {
            let (k, v) = line.split_once('=').context("TOML assignment")?;
            let k = path_key(k)?;
            ensure!(!k.starts_with("mcp_servers") && !(table == "mcp_servers" && k.starts_with("shilu")));
            let name = if table.is_empty() { k } else { format!("{table}.{k}") };
            if !in_array_table {
                ensure!(!doc.tables.contains_key(&name));
            }
            let offset = pos - v.trim_start().len();
            let mut stack = Vec::new();
            let mut quote: Option<(char, bool)> = None;
            let mut escape = false;
            let mut value = String::new();
            let mut part = v;
            let end = loop {
                let mut len = part.len();
                let bytes = part.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    let ch = part[i..].chars().next().unwrap();
                    if escape {
                        escape = false;
                        i += ch.len_utf8();
                        continue;
                    }
                    if let Some((q, multi)) = quote {
                        if multi {
                            if q == '"' && ch == '\\' {
                                escape = true;
                            } else if bytes[i..].starts_with(if q == '"' { b"\"\"\"" } else { b"'''" }) {
                                quote = None;
                                i += 3;
                                continue;
                            }
                        } else if ch == q {
                            quote = None;
                        } else if ch == '\\' && q == '"' {
                            escape = true;
                        }
                        i += ch.len_utf8();
                        continue;
                    }
                    match ch {
                        '"' | '\'' => {
                            let tri = if ch == '"' { b"\"\"\"" } else { b"'''" };
                            if bytes[i..].starts_with(tri) {
                                quote = Some((ch, true));
                                i += 3;
                                continue;
                            }
                            quote = Some((ch, false));
                        }
                        '[' => stack.push(']'),
                        '{' => stack.push('}'),
                        ']' | '}' => ensure!(stack.pop() == Some(ch)),
                        '#' => {
                            len = i;
                            break;
                        }
                        _ => (),
                    }
                    i += ch.len_utf8();
                }
                ensure!(quote.is_none_or(|(_, multi)| multi));
                let s = part[..len].trim_end();
                value.push_str(s);
                if stack.is_empty() && quote.is_none() {
                    break pos - part.len() + s.len();
                }
                part = lines.next().context("unterminated TOML value")?;
                pos += part.len();
            };
            let v = value.trim();
            ensure!(!v.is_empty());
            if in_array_table {
                continue;
            }
            ensure!(doc.fields.insert(name.clone(), offset..end).is_none(), "duplicate TOML key");
            let relevant = table == "mcp_servers.shilu"
                || table.starts_with("mcp_servers.shilu.")
                || (table.starts_with("mcp_servers.") && name.ends_with(".enabled"))
                || matches!(
                    name.as_str(),
                    "features.memories"
                        | "features.external_agent_memory_import"
                        | "memories.generate_memories"
                        | "memories.use_memories"
                );
            let parsed = if v.starts_with('\'') && v.ends_with('\'') && !v.starts_with("'''") {
                json!(&v[1..v.len() - 1])
            } else {
                let v = if let Some(a) = v.strip_suffix(']') {
                    format!("{}]", a.trim_end().trim_end_matches(','))
                } else {
                    v.into()
                };
                serde_json::from_str(&v)
                    .or_else(|_| serde_json::from_str(&v.replace('\'', "\"")))
                    .unwrap_or(Value::Null)
            };
            if relevant {
                ensure!(!parsed.is_null(), "unsupported TOML");
            }
            doc.values[&name] = parsed;
        }
        if !in_array_table && (table == "mcp_servers.shilu" || table.starts_with("mcp_servers.shilu.")) {
            doc.lines.push(start..pos)
        }
    }
    Ok(doc)
}
fn change(raw: &str, fields: &[(&str, &str, Value)]) -> Result<String> {
    let mut out = raw.to_owned();
    for (section, key, val) in fields {
        let doc = toml(&out)?;
        let name = format!("{section}.{key}");
        if let Some(r) = doc.fields.get(&name) {
            if doc.values[&name] != *val {
                out.replace_range(r.clone(), &val.to_string())
            }
        } else {
            let line = format!("{key} = {val}\n");
            if let Some(&at) = doc.tables.get(*section) {
                out.insert_str(at, &format!("{}{}", if out[..at].ends_with('\n') { "" } else { "\n" }, line))
            } else {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n')
                }
                out.push_str(&format!("[{section}]\n{line}"))
            }
        }
    }
    toml(&out)?;
    Ok(out)
}
fn json_doc(raw: &str) -> Result<Value> {
    let doc = if raw.trim().is_empty() { json!({}) } else { codec::unique(raw)? };
    ensure!(doc.is_object());
    Ok(doc)
}
fn entry(host: &str, raw: &str) -> Result<(Value, Vec<String>)> {
    let mut warnings = vec![];
    let mut e = if host == "codex" {
        let d = toml(raw)?;
        for k in d.tables.keys().filter_map(|s| s.strip_prefix("mcp_servers.")) {
            if competitor(k) && d.values[format!("mcp_servers.{k}.enabled")] != false {
                warnings.push(k.split('.').next().unwrap().into())
            }
        }
        if switches().iter().any(|(s, k, _)| d.values[format!("{s}.{k}")] != false) {
            warnings.push("Codex memories".into())
        }
        let mut e = Value::Null;
        for (k, v) in d.values.as_object().into_iter().flatten() {
            if let Some(key) = k.strip_prefix("mcp_servers.shilu.") {
                e[key] = v.clone()
            }
        }
        e
    } else {
        let doc = json_doc(raw)?;
        let key = map_key(host);
        ensure!(doc.get(key).is_none_or(Value::is_object));
        for (k, v) in doc[key].as_object().into_iter().flatten() {
            if competitor(k) && v["disabled"] != true && v["enabled"] != false {
                warnings.push(k.clone())
            }
        }
        ensure!(doc[key].get("shilu").is_none_or(Value::is_object));
        doc[key]["shilu"].clone()
    };
    if !e.is_null() {
        ensure!(
            e.get("url").is_none()
                && ["enabled", "disabled"].iter().all(|k| e.get(k).is_none_or(Value::is_boolean))
        );
        if host == "opencode" {
            ensure!(e["type"] == "local" && e.get("args").is_none());
            let a = e["command"].as_array().context("command")?;
            ensure!(!a.is_empty());
            let args = json!(&a[1..]);
            e["command"] = a[0].clone();
            e["args"] = args;
        } else {
            ensure!(
                e.get("type").is_none() || e["type"] == "stdio" || host == "copilot-cli" && e["type"] == "local"
            )
        }
        ensure!(e["command"].as_str().is_some_and(|s| !s.trim().is_empty()));
        settings(&e["args"])?;
    }
    Ok((e, warnings))
}
fn competitor(k: &str) -> bool {
    COMPETITORS.iter().any(|t| k.to_ascii_lowercase().contains(t))
}
fn map_key(host: &str) -> &str {
    if host == "opencode" { "mcp" } else { "mcpServers" }
}
fn switches() -> [(&'static str, &'static str, Value); 4] {
    [
        ("features", "memories", json!(false)),
        ("features", "external_agent_memory_import", json!(false)),
        ("memories", "generate_memories", json!(false)),
        ("memories", "use_memories", json!(false)),
    ]
}
fn settings(args: &Value) -> Result<BTreeMap<String, String>> {
    let a = serde_json::from_value::<Vec<String>>(args.clone())?;
    let mut it = a.iter();
    let mut result = BTreeMap::new();
    loop {
        let s = it.next().context("serve")?;
        if s == "serve" {
            break;
        }
        let (k, v) = if let Some(pair) = s.split_once('=') {
            pair
        } else {
            (s.as_str(), it.next().context("value")?.as_str())
        };
        ensure!(
            matches!(k, "--db" | "--trust" | "--allow")
                && !v.starts_with("--")
                && !v.is_empty()
                && result.insert(k.into(), v.into()).is_none()
        );
    }
    for k in it {
        ensure!(
            matches!(k.as_str(), "--stdio" | "--allow-write" | "--mcp-structured" | "--mcp-text-only")
                && result.insert(k.clone(), String::new()).is_none()
        )
    }
    ensure!(
        ["--db", "--trust", "--stdio"].iter().all(|k| result.contains_key(*k))
            && !(result.contains_key("--mcp-structured") && result.contains_key("--mcp-text-only"))
    );
    Ok(result)
}
fn edit(host: &str, raw: &str, new: Option<Value>, disable: bool) -> Result<String> {
    if host == "codex" {
        let mut out = raw.to_string();
        if let Some(e) = new {
            out = change(
                raw,
                &[
                    ("mcp_servers.shilu", "args", e["args"].clone()),
                    ("mcp_servers.shilu", "command", e["command"].clone()),
                ],
            )?;
            if disable {
                out = change(&out, &switches())?;
                for k in toml(raw)?
                    .tables
                    .keys()
                    .filter(|s| s.starts_with("mcp_servers.") && s.matches('.').count() == 1 && competitor(s))
                {
                    out = change(&out, &[(k, "enabled", json!(false))])?
                }
            }
        } else {
            for r in toml(raw)?.lines.into_iter().rev() {
                out.replace_range(r, "")
            }
        }
        return Ok(out);
    }
    let key = map_key(host);
    let original = json_doc(raw)?;
    let mut doc = original.clone();
    if new.is_none() && doc[key].get("shilu").is_none() {
        return Ok(raw.into());
    }
    if doc[key].is_null() {
        doc[key] = json!({})
    }
    let servers = doc[key].as_object_mut().unwrap();
    if let Some(e) = new {
        let server = servers.entry("shilu").or_insert(json!({}));
        if host == "opencode" {
            let mut a = vec![e["command"].clone()];
            a.extend(e["args"].as_array().unwrap().clone());
            server["type"] = json!("local");
            server["command"] = json!(a);
            server.as_object_mut().unwrap().entry("enabled").or_insert(json!(true));
        } else {
            if server.get("command").is_none() {
                match host {
                    "copilot-cli" => server["tools"] = json!(["*"]),
                    "antigravity" | "windsurf" => (),
                    _ => server["type"] = json!("stdio"),
                }
            }
            server["command"] = e["command"].clone();
            server["args"] = e["args"].clone();
        }
        if disable {
            for (name, e) in servers.iter_mut().filter(|(k, _)| competitor(k)) {
                ensure!(e.is_object(), "invalid {name}");
                if host == "opencode" { e["enabled"] = json!(false) } else { e["disabled"] = json!(true) }
            }
        }
    } else {
        servers.remove("shilu");
    }
    if servers.is_empty() {
        doc.as_object_mut().unwrap().remove(key);
    }
    merge(if raw.trim().is_empty() { "{}" } else { raw }, &original, &doc)
}

pub fn hosts(ctx: &ContextPaths, opt: Option<&Connect>, dry: bool) -> Result<Value> {
    let mut reports = vec![];
    let mut warnings = BTreeSet::new();
    if ctx.home.join("MEMORY.md").exists() {
        warnings.insert("MEMORY.md".into());
    }
    if let Some(o) = opt {
        ensure!(o.host == "all" || HOSTS.iter().any(|x| x.0 == o.host), "unknown host")
    }
    for host in HOSTS {
        let (name, tier, _, _, file, skill, history, mode) = host;
        let profile = profile(&ctx.home, host);
        let path = config_path(&ctx.home, host);
        let detected = name != "generic" && (profile.is_dir() || path.is_file());
        let selected = opt.filter(|o| o.host == name || o.host == "all" && detected);
        let method = match name {
            "openclaw" | "hermes" => "cli_command",
            "generic" | "deepseek-harness" => "snippet",
            _ => "automatic",
        };
        let mut info = json!({"host":name,"tier":tier,"detected":detected,"connect":method,"history_discovery":history,"incremental_sync":mode});
        let result = (|| -> Result<()> {
            if !detected && selected.is_none() {
                return Ok(());
            }
            let raw = if file.is_empty() { String::new() } else { load(&path)? };
            let (old, found) = entry(name, &raw)?;
            warnings.extend(found);
            if profile.join("MEMORY.md").exists()
                || profile.join("memories/MEMORY.md").is_file()
                || profile
                    .join("projects")
                    .read_dir()
                    .is_ok_and(|it| it.flatten().any(|d| d.path().join("memory/MEMORY.md").is_file()))
            {
                warnings.insert("MEMORY.md".into());
            }
            if name == "claude-code" {
                let p = profile.join("settings.json");
                let s = load(&p)?;
                if json_doc(&s)?["autoMemoryEnabled"] != false {
                    warnings.insert("Claude Auto-Memory".into());
                    if selected.is_some_and(|o| o.disable_competing_memory && !o.disconnect) && !dry {
                        atomic(
                            &p,
                            patch(if s.is_empty() { "{}" } else { &s }, "autoMemoryEnabled", Some("false"))?
                                .as_bytes(),
                        )?
                    }
                }
            }
            let mut connected = !old.is_null();
            let mut store_matches = !connected || settings(&old["args"])?["--db"] == ctx.db.to_string_lossy();
            if let Some(o) = selected {
                let prev = if connected { settings(&old["args"])? } else { BTreeMap::new() };
                let allow = o
                    .allow
                    .as_deref()
                    .or_else(|| prev.get("--allow").map(String::as_str))
                    .unwrap_or(if connected { "file,clip" } else { DEFAULT });
                ensure!(allow.split(',').all(|s| !s.trim().is_empty()));
                let db = prev.get("--db").map(Path::new).filter(|_| !ctx.db_given).unwrap_or(&ctx.db);
                let trust = prev.get("--trust").map(Path::new).filter(|_| !ctx.trust_given).unwrap_or(&ctx.trust);
                store_matches = db == ctx.db;
                let mut args = json!([
                    "--db",
                    db,
                    "--trust",
                    trust,
                    "--allow",
                    allow,
                    "serve",
                    "--stdio",
                    if prev.contains_key("--mcp-structured") { "--mcp-structured" } else { "--mcp-text-only" }
                ]);
                if o.allow_write || prev.contains_key("--allow-write") {
                    args.as_array_mut().unwrap().push(json!("--allow-write"))
                }
                let new = json!({"command":std::env::current_exe()?,"args":args});
                if file.is_empty() {
                    if !o.disconnect {
                        info["snippet"] = match name {
                            "openclaw" => json!({"mcp":{"servers":{"shilu":new}}}),
                            "hermes" => json!({"mcp_servers":{"shilu":new}}),
                            "deepseek-harness" => {
                                json!({"id":"shilu","name":"@deepseek-ai/dsh-mcp-client","config":{"serverName":"shilu","transport":"stdio","command":new["command"],"args":new["args"]}})
                            }
                            _ => new.clone(),
                        };
                        if method == "cli_command" {
                            let mut command = vec![
                                json!(name),
                                json!("mcp"),
                                json!("add"),
                                json!("shilu"),
                                json!("--command"),
                                new["command"].clone(),
                            ];
                            if name == "hermes" {
                                command.push(json!("--args"))
                            }
                            for arg in new["args"].as_array().unwrap() {
                                if name == "openclaw" {
                                    command.push(json!("--arg"))
                                }
                                command.push(arg.clone())
                            }
                            info["cli_command"] = json!(command)
                        }
                    }
                    return Ok(());
                }
                ensure!(name != "opencode" || !path.with_extension("jsonc").exists());
                let updated = edit(name, &raw, (!o.disconnect).then_some(new), o.disable_competing_memory)?;
                info["config_changed"] = json!(updated != raw);
                entry(name, &updated)?;
                if skill {
                    let root = if name == "pi" { ctx.home.join(".agents") } else { profile.clone() };
                    let p = root.join("skills/shilu-memory/SKILL.md");
                    let installed = load(&p)?;
                    let installed_lf = installed.replace("\r\n", "\n");
                    let template_lf = TEMPLATE.replace("\r\n", "\n");
                    if p.exists()
                        && installed_lf != template_lf
                        && !PREVIOUS_SKILL_SHA256.contains(&sha(&installed_lf).as_str())
                    {
                        info["skill"] = json!("user_edited_preserved");
                    } else if !dry {
                        if o.disconnect {
                            ensure!(load(&p)? == installed);
                            remove(&p)?
                        } else if installed != template_lf {
                            ensure!(load(&p)? == installed);
                            atomic(&p, template_lf.as_bytes())?
                        }
                    }
                }
                if o.install_rule || o.disconnect {
                    let p = profile.join(match name {
                        "claude-code" => "CLAUDE.md",
                        "gemini-cli" => "GEMINI.md",
                        _ => "AGENTS.md",
                    });
                    let s = load(&p)?;
                    let rule = if o.disconnect {
                        s.replace(RULE, "")
                    } else if !s.contains(RULE) {
                        format!("{s}{}{RULE}", if s.is_empty() || s.ends_with('\n') { "" } else { "\n" })
                    } else {
                        s.clone()
                    };
                    if !dry && rule != s {
                        atomic(&p, rule.as_bytes())?
                    }
                }
                if raw != updated && !dry {
                    ensure!(load(&path)? == raw, "configuration changed");
                    if path.exists() {
                        let backup = path.with_added_extension(format!("{}.bak", now()));
                        ensure!(!backup.try_exists()?);
                        atomic(&backup, raw.as_bytes())?;
                    }
                    atomic(&path, updated.as_bytes())?
                }
                connected = !o.disconnect;
            }
            if connected {
                let beacon = ctx.dir.join("host_beacon.json");
                let verified = store_matches
                    && load_json(&beacon).is_ok_and(|v| {
                        v["protocol_version"].is_string()
                            && v["timestamp_utc"].as_str().and_then(codec::micros).is_some()
                    })
                    && beacon
                        .metadata()
                        .and_then(|m| m.modified())
                        .ok()
                        .zip(path.metadata().and_then(|m| m.modified()).ok())
                        .is_some_and(|(b, p)| b >= p);
                info["status"] = json!(if !store_matches {
                    "different_store"
                } else if old["enabled"] == false || old["disabled"] == true {
                    "disabled"
                } else if verified {
                    "connected_verified"
                } else {
                    "awaiting_host_restart"
                });
            }
            Ok(())
        })();
        if let Err(e) = result {
            if selected.is_some_and(|o| o.host != "all") {
                bail!("unsafe or invalid host config: {name} ({e})")
            }
            info["status"] = json!("config_error");
        }
        reports.push(info)
    }
    Ok(json!({"hosts":reports,"competing_memory":warnings}))
}
