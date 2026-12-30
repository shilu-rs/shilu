use super::*;
#[derive(Default)]
pub(super) struct Toml {
    pub(super) fields: BTreeMap<String, Range<usize>>,
    pub(super) tables: BTreeMap<String, usize>,
    pub(super) lines: Vec<Range<usize>>,
    pub(super) values: Value,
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
pub(super) fn shilu_table(table: &str) -> bool {
    table == "mcp_servers.shilu" || table.starts_with("mcp_servers.shilu.")
}
pub(super) fn toml(raw: &str) -> Result<Toml> {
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
                    let delimiter = if ch == '"' { b"\"\"\"" } else { b"'''" };
                    let triple = bytes[i..].starts_with(delimiter);
                    match ch {
                        _ if escape => escape = false,
                        '\\' if matches!(quote, Some(('"', _))) => escape = true,
                        _ if quote == Some((ch, true)) && triple => {
                            i += 2;
                            quote = None;
                        }
                        _ if quote == Some((ch, false)) => quote = None,
                        _ if quote.is_some() => (),
                        '"' | '\'' => {
                            quote = Some((ch, triple));
                            if triple {
                                i += 2;
                            }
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
            let relevant = shilu_table(&table)
                || (table.starts_with("mcp_servers.") && name.ends_with(".enabled"))
                || switches().iter().any(|(s, k, _)| name == format!("{s}.{k}"));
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
        if !in_array_table && shilu_table(&table) {
            doc.lines.push(start..pos)
        }
    }
    Ok(doc)
}
pub(super) fn change(raw: &str, fields: &[(&str, &str, Value)]) -> Result<String> {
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
