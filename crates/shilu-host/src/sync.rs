use super::*;
use serde::{Deserialize, Serialize};
use std::io::Read;

const LIMIT: u64 = 64 << 20;
const DOCS: &str = "pdf pptx docx xlsx ppt doc xls png jpg jpeg gif webp heic tif tiff bmp svg rtf odt epub";
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub oversized: usize,
    pub cloud_placeholder: usize,
    pub symlink: usize,
    pub sensitive_name: usize,
    pub unsupported_doc: BTreeMap<String, usize>,
    pub unsupported_encoding: usize,
    pub locked_busy: usize,
    pub external_memory: usize,
    pub missing_from_disk: usize,
    pub omitted_attachments: usize,
    pub errors: usize,
    pub scanned: usize,
    pub imported: usize,
    pub unchanged: usize,
    pub ignored: usize,
    pub sources: usize,
    pub status: String,
    pub needs_parsers_hint: bool,
}
fn sensitive(s: &str) -> bool {
    ["credential", "secret", ".env", "id_rsa", "id_ed25519", "id_ecdsa", "private_key", "private-key"]
        .iter()
        .any(|x| s.contains(x))
        || [".pem", ".key", ".p12", ".pfx"].iter().any(|x| s.ends_with(x))
}
pub fn memory(p: &Path) -> bool {
    let names = p.iter().map(|s| s.to_string_lossy().to_ascii_lowercase()).collect::<Vec<_>>();
    names.iter().any(|s| {
        matches!(
            s.as_str(),
            "memory.md"
                | "memories.json"
                | "conversations_memory"
                | "project_memories"
                | "project_memories.json"
                | "conversations_memory.json"
        )
    }) || names.last().is_some_and(|n| n == "user.md") && names.iter().any(|n| n == "memories")
        || names.windows(2).any(|w| w == [".claude", "projects"]) && names.iter().any(|s| s == "memory")
}
fn cloud(m: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        m.st_flags() & 0x40000000 != 0
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & (0x1000 | 0x00400000 | 0x00040000) != 0
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = m;
        false
    }
}
fn mark(m: &fs::Metadata, _f: &fs::File) -> Result<Value> {
    let mut v =
        json!({"size":m.len(),"mtime_ns":m.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos() as u64});
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(m.nlink() == 1);
        v["dev"] = json!(m.dev());
        v["ino"] = json!(m.ino());
        v["ctime_ns"] = json!(m.ctime() * 1000000000 + m.ctime_nsec());
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::*;
        let mut i = BY_HANDLE_FILE_INFORMATION::default();
        ensure!(unsafe { GetFileInformationByHandle(_f.as_raw_handle(), &mut i) } != 0 && i.nNumberOfLinks == 1);
        v["file_index"] = json!((u64::from(i.nFileIndexHigh) << 32) | u64::from(i.nFileIndexLow));
    }
    Ok(v)
}
fn read(p: &Path, m: &fs::Metadata) -> Result<(Vec<u8>, Value)> {
    let mut o = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x00200000);
    }
    let f = o.read(true).open(p)?;
    let mut v = mark(m, &f)?;
    ensure!(v == mark(&f.metadata()?, &f)?);
    let mut bytes = vec![];
    (&f).take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == m.len() && mark(&f.metadata()?, &f)? == v && mark(&p.symlink_metadata()?, &f)? == v
    );
    v["sha256"] = json!(sha(&bytes));
    Ok((bytes, v))
}
pub fn decode_text(b: &[u8]) -> Result<String> {
    if b.starts_with(&[255, 254]) || b.starts_with(&[254, 255]) {
        ensure!(b.len().is_multiple_of(2));
        let words = b[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| if b[0] == 255 { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) })
            .collect::<Vec<_>>();
        return Ok(String::from_utf16(&words)?);
    }
    ensure!(!b.contains(&0));
    Ok(std::str::from_utf8(b.strip_prefix(&[239, 187, 191]).unwrap_or(b))?.into())
}
pub fn note(path: &str, s: &str, vault: bool) -> Value {
    let mut text = sessions::clean(s);
    let mut meta = json!({"tags":[],"aliases":[],"date":null,"wikilinks":[],"decisions":[],"preferences":[]});
    if vault
        && text.starts_with("---")
        && let Some((front, body)) = text.split_once("\n---")
    {
        for line in front.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && matches!(k.trim(), "tags" | "aliases" | "date")
            {
                let v = v.trim().trim_matches(['\'', '"']);
                meta[k.trim()] = if v.starts_with('[') && v.ends_with(']') {
                    json!(
                        v[1..v.len() - 1]
                            .split(',')
                            .map(|t| t.trim().trim_matches(['\'', '"']))
                            .filter(|t| !t.is_empty())
                            .collect::<Vec<_>>()
                    )
                } else {
                    json!(v)
                };
            }
        }
        text = body.trim_start_matches('\n').into()
    }
    for part in text.split("[[").skip(1) {
        if let Some((link, _)) = part.split_once("]]") {
            let (target, label) = link.split_once('|').unwrap_or((link, ""));
            let target = target.split('#').next().unwrap();
            if !target.is_empty() {
                meta["wikilinks"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"target":target,"label":if label.is_empty(){target}else{label}}))
            }
        }
    }
    for line in text.lines() {
        if let Some((k, v)) = line.split_once([':', '：']) {
            let field = match k.trim().to_ascii_lowercase().as_str() {
                "decision" | "拍板" | "决定" => "decisions",
                "preference" | "偏好" => "preferences",
                _ => continue,
            };
            if !v.trim().is_empty() {
                meta[field].as_array_mut().unwrap().push(json!(v.trim()))
            }
        }
    }
    let version = if vault { sha(json!([text, meta]).to_string()) } else { sha(&text) };
    let mut row = json!({"namespace":if vault{"obsidian"}else{"file"},"source":path,"version":version,"text":text,"observed_us":now()});
    if vault {
        meta["family_kind"] = json!("revision_chain");
        row["private_meta"] = meta
    }
    row
}
fn generation(p: &Path) -> Option<u32> {
    let s = p.file_name()?.to_str()?.strip_suffix(".jsonl")?;
    if s == "session" { Some(0) } else { s.strip_prefix("session.v")?.parse().ok() }
}
fn archive(kind: &str, raw: &[u8], c: &mut Counts) -> Result<Vec<Vec<u8>>> {
    let prior = c.external_memory;
    let (mut files, skipped) = zip::entries_matching(raw, |name| {
        if kind == "deepseek-harness" {
            !name.contains('/') && generation(Path::new(name)).is_some()
        } else {
            Path::new(name).file_name().is_some_and(|v| v == "conversations.json")
        }
    })?;
    let mut chunks = vec![];
    for name in skipped {
        if memory(Path::new(&name)) { c.external_memory += 1 } else { c.ignored += 1 }
    }
    if kind == "deepseek-harness" {
        let k = files
            .keys()
            .filter(|k| !k.contains('/') && generation(Path::new(k)).is_some())
            .max_by_key(|k| generation(Path::new(k)))
            .context("main log")?
            .clone();
        chunks.push(files.remove(&k).unwrap())
    } else {
        for (k, bytes) in files {
            let p = Path::new(&k);
            if memory(p) { c.external_memory += 1 } else { chunks.push(bytes) }
        }
    }
    ensure!(!chunks.is_empty() || c.external_memory != prior, "no conversations");
    Ok(chunks)
}
struct Scan<'a> {
    port: &'a mut dyn KernelPort,
    kind: &'a str,
    scope: String,
    store: &'a [u8],
    cursor: &'a mut Value,
    excluded: &'a BTreeSet<String>,
    policy: &'a Value,
    seen: BTreeSet<String>,
    c: &'a mut Counts,
    dry: bool,
    pause: PathBuf,
}
fn key(store: &[u8], kind: &str, p: &Path) -> String {
    sha([store, kind.as_bytes(), b":", p.as_os_str().as_encoded_bytes()].concat())
}
impl Scan<'_> {
    fn visit(&mut self, p: &Path, depth: usize) -> Result<()> {
        ensure!(depth < 96 && !self.pause.try_exists()?);
        let kind = self.kind;
        let c = &mut self.c;
        let k = key(self.store, kind, p);
        let name = p.file_name().context("root")?.to_string_lossy().to_ascii_lowercase();
        if sensitive(&name) {
            c.sensitive_name += 1;
            return Ok(());
        }
        let m = p.symlink_metadata()?;
        self.seen.insert(k.clone());
        if cloud(&m) || name.ends_with(".icloud") {
            c.cloud_placeholder += 1;
            return Ok(());
        }
        if m.is_symlink() {
            c.symlink += 1;
            return Ok(());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                c.symlink += 1;
                return Ok(());
            }
        }
        if memory(p) {
            c.external_memory += 1;
            return Ok(());
        }
        if depth > 0
            && (name.starts_with('.')
                || matches!(name.as_str(), "node_modules" | "session_projcache")
                || kind == "deepseek-harness"
                    && matches!(
                        name.as_str(),
                        "subagents" | "sub-agents" | "agents" | "media" | "files" | "attachments"
                    ))
        {
            c.ignored += 1;
            return Ok(());
        }
        if m.is_dir() {
            if match kind {
                "gemini-cli" => depth > 2 || depth == 2 && name != "chats",
                "copilot-cli" => depth > 1,
                "openclaw-archive" => depth > 0,
                _ => false,
            } {
                c.ignored += 1;
                return Ok(());
            }
            let mut names = vec![];
            for item in p.read_dir()? {
                match item {
                    Ok(e) => names.push(e.path()),
                    Err(_) => c.errors += 1,
                }
            }
            names.sort();
            let newest = names.iter().filter_map(|p| generation(p)).max();
            for child in names {
                if kind == "deepseek-harness" && generation(&child).is_some_and(|v| Some(v) != newest) {
                    self.c.ignored += 1;
                    continue;
                }
                if let Err(e) = self.visit(&child, depth + 1) {
                    self.error(&e)
                }
            }
            return Ok(());
        }
        let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
        let notes = matches!(kind, "markdown" | "obsidian");
        if m.len() > LIMIT {
            c.oversized += 1;
            return Ok(());
        }
        if DOCS.split_whitespace().any(|t| t == ext) {
            *c.unsupported_doc.entry(ext.into()).or_default() += 1;
            return Ok(());
        }
        let valid = match kind {
            "markdown" | "obsidian" => matches!(ext, "md" | "markdown" | "txt" | "text"),
            "chatgpt" | "claude" => ext == "zip" || name == "conversations.json" || depth == 0 && ext == "json",
            "deepseek-harness" => generation(p).is_some() || ext == "zip",
            "hermes-export" => matches!(ext, "json" | "jsonl"),
            "gemini-cli" => ext == "jsonl" || ext == "json" && (depth == 0 || name.starts_with("session-")),
            "copilot-cli" => name == "events.jsonl" || depth <= 1 && ext == "jsonl",
            _ => ext == "jsonl",
        };
        let path = p.to_str().context("path")?;
        if !m.is_file() || !valid || self.excluded.contains(path) {
            c.ignored += 1;
            return Ok(());
        }
        c.scanned += 1;
        let (raw, mut mark) = read(p, &m)?;
        mark["scope"] = json!(self.scope);
        mark["policy"] = self.policy.clone();
        let prev = &self.cursor[&k];
        let ns = if kind == "markdown" { "file" } else { kind };
        let head = if notes && !self.dry { self.port.head(ns, path)? } else { None };
        if prev["sha256"] == mark["sha256"]
            && prev["policy"] == *self.policy
            && (!notes
                || head.is_some()
                    && (prev["store_head"] == json!(head)
                        || prev.get("store_head").is_none() && self.port.legacy_head(ns, path, prev)?))
        {
            c.unchanged += 1;
            for field in ["omitted_attachments", "external_memory", "head", "revision"] {
                mark[field] = prev[field].clone()
            }
            c.omitted_attachments += prev["omitted_attachments"].as_u64().unwrap_or(0) as usize;
            c.external_memory += prev["external_memory"].as_u64().unwrap_or(0) as usize;
            mark["store_head"] = json!(head);
            self.cursor[k] = mark;
            return Ok(());
        }
        let before = (c.omitted_attachments, c.external_memory);
        // A previous watcher may have committed only a complete JSONL prefix. Decode
        // both with the same ordinal rules, and submit only turns beyond that cut.
        let mut committed = 0;
        if matches!(kind, "codex" | "cursor" | "claude-code" | "copilot-cli")
            && prev["policy"] == *self.policy
            && let Some(len) = prev["size"].as_u64().map(|n| n as usize)
            && let Some(prefix) = raw.get(..len)
            && prefix.ends_with(b"\n")
            && prev["sha256"] == sha(prefix)
        {
            committed =
                sessions::decode(kind, path, &decode_text(prefix)?, &mut Counts::default(), self.excluded)?.len();
        }
        let chunks = if ext == "zip" { archive(kind, &raw, c)? } else { vec![raw] };
        for bytes in chunks {
            let Ok(s) = decode_text(&bytes) else {
                c.unsupported_encoding += 1;
                return Ok(());
            };
            let rows = if notes {
                let row = note(path, &s, kind == "obsidian");
                if row["text"].as_str().unwrap().trim().is_empty() {
                    c.ignored += 1;
                    return Ok(());
                }
                mark["head"] = row["version"].clone();
                mark["revision"] = json!(prev["revision"].as_u64().unwrap_or(0) + 1);
                vec![row]
            } else {
                let source = if kind == "deepseek-harness" && generation(p).is_some() {
                    p.parent().unwrap().to_str().unwrap()
                } else {
                    path
                };
                let rows = sessions::decode(kind, source, &s, c, self.excluded)?;
                rows.into_iter().skip(committed).collect()
            };
            if rows.is_empty() && committed == 0 {
                c.ignored += 1
            }
            if !self.dry && !rows.is_empty() {
                ensure!(!self.pause.try_exists()?);
                c.imported += self.port.submit(rows, notes)?;
                if notes {
                    mark["store_head"] = json!(self.port.head(ns, path)?)
                }
            }
        }
        mark["omitted_attachments"] = json!(c.omitted_attachments - before.0);
        mark["external_memory"] = json!(c.external_memory - before.1);
        self.cursor[k] = mark;
        Ok(())
    }
    fn error(&mut self, e: &anyhow::Error) {
        if e.to_string() == "oversized" {
            self.c.oversized += 1
        } else if e.chain().any(|c| {
            c.downcast_ref::<std::io::Error>().is_some_and(|e| {
                e.kind() == std::io::ErrorKind::WouldBlock || cfg!(windows) && e.raw_os_error() == Some(32)
            })
        }) {
            self.c.locked_busy += 1
        } else {
            self.c.errors += 1
        }
    }
}
fn namespace(kind: &str) -> Result<&str> {
    Ok(match kind {
        "markdown" => "file",
        "obsidian" | "chatgpt" | "claude" => kind,
        "pi" | "codex" | "cursor" | "claude-code" | "gemini-cli" | "copilot-cli" | "hermes-export"
        | "openclaw-archive" | "deepseek-harness" => "session",
        _ => bail!("unknown adapter"),
    })
}
pub fn run(ctx: &ContextPaths, opts: &Sync, port: &mut dyn KernelPort, dry: bool, onboard: bool) -> Result<Value> {
    let path = ctx.dir.join("sync-sources.json");
    let legacy = ctx.dir.join("watch.json");
    let mut cfg = if path.try_exists()? {
        load_json(&path)?
    } else if legacy.try_exists()? {
        load_json(&legacy)?
    } else {
        json!({"sources":[]})
    };
    let mut sources: Vec<String> = serde_json::from_value(cfg["sources"].clone())?;
    for s in opts
        .source
        .iter()
        .cloned()
        .chain(opts.dir.iter().map(|p| format!("markdown:{}", p.display())))
        .chain(if onboard { config::discover(&ctx.home) } else { vec![] })
    {
        let (kind, p) = s.split_once(':').context("expected kind:path")?;
        let kind = match kind {
            "openclaw" => "openclaw-archive",
            "hermes" => "hermes-export",
            "text" | "notes" => "markdown",
            _ => kind,
        };
        namespace(kind)?;
        ensure!(!p.is_empty());
        let p = if let Some(rel) = p.strip_prefix("~/") { ctx.home.join(rel) } else { std::path::absolute(p)? };
        let s = format!("{kind}:{}", p.display());
        if !sources.contains(&s) {
            sources.push(s)
        }
    }
    cfg["sources"] = json!(sources);
    let state = ctx.db.with_added_extension("watch.state.json");
    let mut cursor =
        if state.try_exists()? { load_json(&state)? } else { cfg.get("cursor").cloned().unwrap_or(json!({})) };
    ensure!(
        cursor
            .as_object()
            .is_some_and(|o| o.iter().all(|(k, v)| v.is_object() || k == "exclusions_required" && v.is_boolean()))
    );
    if let Some(obj) = cfg.as_object_mut() {
        obj.remove("cursor");
    }
    let mut excluded = BTreeSet::new();
    let mut policy = Value::Null;
    if let Some(p) = cfg.get("exclude_sessions") {
        let p = Path::new(p.as_str().context("exclusion path")?).canonicalize()?;
        let raw = fs::read(&p)?;
        for s in serde_json::from_slice::<Vec<String>>(&raw)? {
            excluded.insert(p.parent().unwrap().join(&s).to_string_lossy().into_owned());
            excluded.insert(s);
        }
        policy = json!(sha([p.as_os_str().as_encoded_bytes(), b"\0", &raw].concat()));
        cursor["exclusions_required"] = json!(true)
    } else {
        ensure!(cursor["exclusions_required"] != true, "exclusions required")
    }
    let store = if dry { [0; 32] } else { port.store_id()? };
    let mut counts = BTreeMap::<String, Counts>::new();
    for s in &sources {
        let (kind, root) = s.split_once(':').context("source")?;
        let ns = namespace(kind)?;
        let root = if let Some(p) = root.strip_prefix("~/") { ctx.home.join(p) } else { PathBuf::from(root) };
        ensure!(
            root.is_absolute()
                && !ctx.home.starts_with(&root)
                && !root.components().any(|c| c == std::path::Component::ParentDir),
            "unsafe source"
        );
        let c = counts.entry(ns.into()).or_default();
        c.sources += 1;
        if root.ancestors().any(|p| p.is_symlink()) {
            c.symlink += 1;
            continue;
        }
        if root.iter().any(|s| sensitive(&s.to_string_lossy().to_ascii_lowercase())) {
            c.sensitive_name += 1;
            continue;
        }
        if root
            .iter()
            .any(|p| matches!(p.to_str(), Some("session_projcache" | ".ssh" | ".gnupg" | ".git" | ".shilu")))
        {
            c.ignored += 1;
            continue;
        }
        if root.file_name().is_some_and(|s| s.to_string_lossy().to_ascii_lowercase().ends_with(".icloud"))
            || root.symlink_metadata().is_ok_and(|m| cloud(&m))
        {
            c.cloud_placeholder += 1;
            continue;
        }
        let root = root.canonicalize().unwrap_or(root);
        let scope = key(&store, kind, &root);
        let mut scan = Scan {
            port,
            kind,
            scope: scope.clone(),
            store: &store,
            cursor: &mut cursor,
            excluded: &excluded,
            policy: &policy,
            seen: BTreeSet::new(),
            c,
            dry,
            pause: ctx.db.with_added_extension("watch.pause"),
        };
        let errors = scan.c.errors;
        if let Err(e) = scan.visit(&root, 0) {
            scan.error(&e)
        }
        if (scan.c.errors == errors && scan.c.locked_busy == 0 && scan.c.cloud_placeholder == 0)
            || matches!(root.try_exists(), Ok(false))
        {
            for (k, m) in scan.cursor.as_object_mut().unwrap() {
                if m["scope"] == scope && !scan.seen.contains(k) {
                    scan.c.missing_from_disk += 1;
                    m["missing"] = json!(true)
                }
            }
        }
    }
    if !dry {
        port.finish()?;
        atomic(&state, &serde_json::to_vec(&cursor)?)?;
        atomic(&path, &serde_json::to_vec(&cfg)?)?;
    }
    summary(ctx, counts, dry)
}
pub(crate) fn failed(ctx: &ContextPaths) {
    let mut counts = BTreeMap::new();
    if let Ok(v) = water(&ctx.dir)
        && let Some(ns) = v["namespaces"].as_object()
    {
        for (k, c) in ns {
            let mut c = serde_json::from_value::<Counts>(c.clone()).unwrap_or_default();
            c.errors = c.errors.saturating_add(1);
            counts.insert(k.clone(), c);
        }
    }
    if counts.is_empty() {
        for ns in ["file", "session", "obsidian", "chatgpt", "claude"] {
            counts.insert(ns.to_string(), Counts { errors: 1, ..Default::default() });
        }
    }
    let _ = summary(ctx, counts, false);
}
fn summary(ctx: &ContextPaths, mut counts: BTreeMap<String, Counts>, dry: bool) -> Result<Value> {
    let t = now() / 1000000;
    for c in counts.values_mut() {
        c.status = if c.errors + c.locked_busy > 0 { "failed" } else { "ok" }.into();
        c.needs_parsers_hint = !c.unsupported_doc.is_empty();
    }
    let mut v = json!({"schema_version":1,"synced_at_utc":codec::utc(t),"valid_until_utc":codec::utc(t+3600),
 "namespaces":counts,"skipped_external_memory":counts.values().map(|c|c.external_memory).sum::<usize>(),
 "omitted_attachments":counts.values().map(|c|c.omitted_attachments).sum::<usize>(),
 "missing_from_disk":counts.values().map(|c|c.missing_from_disk).sum::<usize>(),
 "needs_parsers_hint":counts.values().any(|c|c.needs_parsers_hint)});
    if !dry {
        atomic(&ctx.dir.join("sync_waterline.json"), &serde_json::to_vec(&v)?)?
    }
    v["dry_run"] = json!(dry);
    Ok(v)
}
pub fn water(dir: &Path) -> Result<Value> {
    let path = dir.join("sync_waterline.json");
    if !path.try_exists()? {
        return Ok(json!({}));
    }
    ensure!(path.metadata()?.len() < 1024 * 1024);
    let mut v = load_json(&path)?;
    ensure!(v["schema_version"] == 1);
    if v["valid_until_utc"].as_str().and_then(codec::micros).is_none_or(|t| now() > t) {
        for c in v["namespaces"].as_object_mut().context("namespaces")?.values_mut() {
            ensure!(c.is_object());
            c["status"] = json!("stale")
        }
    }
    Ok(v)
}
pub fn coverage(db: &Path, allow: &BTreeSet<String>, args: &Value) -> Option<String> {
    let water = water(db.parent()?).ok()?;
    let mut parts = vec![];
    for ns in ["file", "obsidian", "session", "chatgpt", "claude"] {
        if !allow.contains(ns) || args["namespaces"].as_array().is_some_and(|a| !a.contains(&json!(ns))) {
            continue;
        }
        let Ok(c) = serde_json::from_value::<Counts>(water["namespaces"][ns].clone()) else { continue };
        if !matches!(c.status.as_str(), "ok" | "stale" | "failed") {
            continue;
        }
        let mut fields = vec![format!("{ns}={}", c.status)];
        for key in [
            "missing_from_disk",
            "omitted_attachments",
            "oversized",
            "cloud_placeholder",
            "symlink",
            "sensitive_name",
            "unsupported_encoding",
            "locked_busy",
            "external_memory",
            "errors",
        ] {
            if let Some(n) = water["namespaces"][ns][key].as_u64().filter(|n| *n > 0) {
                fields.push(format!("{key}={n}"))
            }
        }
        let docs = DOCS
            .split_whitespace()
            .filter_map(|k| c.unsupported_doc.get(k).map(|n| format!("{k}:{n}")))
            .collect::<Vec<_>>();
        if !docs.is_empty() {
            fields.push(format!("unsupported_doc={}", docs.join(",")))
        }
        parts.push(fields.join(" "))
    }
    let s = parts.join("; ");
    (!s.is_empty()).then(|| s[..s.len().min(1024)].into())
}
