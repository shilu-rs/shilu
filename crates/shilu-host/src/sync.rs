use super::*;
use serde::{Deserialize, Serialize};
use std::io::Read;

const LIMIT: u64 = 64 << 20;
const PARSERS: &str = "pdf docx pptx csv tsv xlsx jpg jpeg png webp heic tiff tif bmp";
const DOCS: &str =
    "pdf pptx docx xlsx csv tsv ppt doc xls png jpg jpeg gif webp heic tif tiff bmp svg rtf odt epub";
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub oversized: usize,
    pub cloud_placeholder: usize,
    pub symlink: usize,
    pub sensitive_name: usize,
    pub unsupported_doc: BTreeMap<String, usize>,
    pub parser_gaps: BTreeMap<String, usize>,
    pub unsupported_encoding: usize,
    pub locked_busy: usize,
    pub external_memory: usize,
    pub missing_from_disk: usize,
    pub omitted_attachments: usize,
    pub chatgpt_omitted_branch_nodes: usize,
    pub chatgpt_conversations_with_omitted_branches: usize,
    pub chatgpt_single_branch_conversations: usize,
    pub chatgpt_inferred_single_leaf_conversations: usize,
    pub chatgpt_invalid_selection: usize,
    pub errors: usize,
    pub scanned: usize,
    pub imported: usize,
    pub unchanged: usize,
    pub ignored: usize,
    pub sources: usize,
    pub status: String,
    pub needs_parsers_hint: bool,
}
impl Counts {
    fn gpt_mut(&mut self) -> [(&'static str, &mut usize); 5] {
        [
            ("chatgpt_omitted_branch_nodes", &mut self.chatgpt_omitted_branch_nodes),
            ("chatgpt_conversations_with_omitted_branches", &mut self.chatgpt_conversations_with_omitted_branches),
            ("chatgpt_single_branch_conversations", &mut self.chatgpt_single_branch_conversations),
            ("chatgpt_inferred_single_leaf_conversations", &mut self.chatgpt_inferred_single_leaf_conversations),
            ("chatgpt_invalid_selection", &mut self.chatgpt_invalid_selection),
        ]
    }
}
fn sensitive(s: &str) -> bool {
    ["credential", "secret", ".env", "id_rsa", "id_ed25519", "id_ecdsa", "private_key", "private-key"]
        .iter()
        .any(|x| s.contains(x))
        || [".pem", ".key", ".p12", ".pfx"].iter().any(|x| s.ends_with(x))
}
pub fn memory(p: &Path) -> bool {
    let names = p.iter().map(|s| s.to_string_lossy().to_ascii_lowercase()).collect::<Vec<_>>();
    let files = [
        "memory.md",
        "memories.json",
        "conversations_memory",
        "project_memories",
        "project_memories.json",
        "conversations_memory.json",
    ];
    names.iter().any(|s| files.contains(&s.as_str()))
        || names.last().is_some_and(|n| n == "user.md") && names.iter().any(|n| n == "memories")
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
    v["birth"] = json!(
        m.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t| t.as_nanos() as u64)
    );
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
        v["dev"] = json!(i.dwVolumeSerialNumber);
        v["file_index"] = json!((u64::from(i.nFileIndexHigh) << 32) | u64::from(i.nFileIndexLow));
    }
    Ok(v)
}
pub fn decode_text(b: &[u8]) -> Result<String> {
    if b.starts_with(&[255, 254]) || b.starts_with(&[254, 255]) {
        ensure!(b.len().is_multiple_of(2));
        let decode = if b[0] == 255 { u16::from_le_bytes } else { u16::from_be_bytes };
        let words = b[2..].as_chunks::<2>().0.iter().copied().map(decode).collect::<Vec<_>>();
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
                fn trim(v: &str) -> &str {
                    v.trim().trim_matches(['\'', '"'])
                }
                let v = trim(v);
                meta[k.trim()] = if v.starts_with('[') && v.ends_with(']') {
                    json!(v[1..v.len() - 1].split(',').map(trim).filter(|t| !t.is_empty()).collect::<Vec<_>>())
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
                let label = if label.is_empty() { target } else { label };
                meta["wikilinks"].as_array_mut().unwrap().push(json!({"target":target,"label":label}))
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
    let (files, skipped) = zip::entries_matching(raw, |name| {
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
        let (_, log) = files.into_iter().max_by_key(|(k, _)| generation(Path::new(k))).context("main log")?;
        chunks.push(log)
    } else {
        for (k, bytes) in files {
            let p = Path::new(&k);
            if memory(p) { c.external_memory += 1 } else { chunks.push(bytes) }
        }
    }
    ensure!(!chunks.is_empty() || c.external_memory != prior, "no conversations");
    Ok(chunks)
}
fn parser(op: &str, arg: &Path, input: Vec<u8>) -> Result<Value> {
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    let exe = profile::parser().context("missing_parser")?;
    let mut cmd = Command::new(exe);
    cmd.env_clear().env("PYTHONNOUSERSITE", "1").env("PYTHONSAFEPATH", "1");
    for k in ["SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd
        .arg(op)
        .arg(arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("parser_spawn")?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if stdout.take((16 << 20) + 1).read_to_end(&mut buf).is_ok() {
            let _ = tx.send(buf);
        }
    });
    let end = Instant::now() + Duration::from_secs(if op == "parse-v1" { 35 } else { 5 });
    let mut output = None;
    loop {
        if output.is_none() {
            output = rx.try_recv().ok();
        }
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "parser_crash");
            let bytes = output
                .or_else(|| rx.recv_timeout(end.saturating_duration_since(Instant::now())).ok())
                .context("parser_timeout")?;
            ensure!(bytes.len() <= 16 << 20, "parser_limit");
            return serde_json::from_slice(&bytes).context("parser_protocol");
        }
        if Instant::now() >= end || output.as_ref().is_some_and(|b| b.len() > 16 << 20) {
            #[cfg(unix)]
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            child.wait()?;
            bail!("parser_timeout")
        }
        thread::sleep(Duration::from_millis(10));
    }
}
pub fn cache(db: &Path, store: &[u8]) -> Result<PathBuf> {
    let dir = db.canonicalize()?.with_added_extension(format!("parsers-{}", hex::encode(store)));
    ensure!(!dir.is_symlink());
    Ok(dir)
}
pub fn purge(dir: &Path, revisions: BTreeSet<i64>) -> Result<()> {
    let keys = revisions.iter().map(i64::to_string).collect::<Vec<_>>();
    let reply = parser("purge", &dir.join("pages.db"), serde_json::to_vec(&revisions)?)?;
    ensure!(reply == json!({"purged":keys}), "cache withdrawal unverified");
    Ok(())
}
fn skip(count: &mut usize) -> Result<()> {
    *count += 1;
    Ok(())
}
fn gap(c: &mut Counts, ext: &str, code: &str) {
    let code =
        if code.len() <= 40 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()) {
            code
        } else {
            "parser_error"
        };
    *c.parser_gaps.entry(format!("{ext}:{code}")).or_default() += 1;
}
mod scan;
use scan::*;
fn namespace(kind: &str) -> Result<&str> {
    match kind {
        "markdown" => Ok("file"),
        "obsidian" | "chatgpt" | "claude" => Ok(kind),
        "antigravity" | "pi" | "codex" | "cursor" | "claude-code" | "gemini-cli" | "copilot-cli"
        | "hermes-export" | "openclaw-archive" | "deepseek-harness" => Ok("session"),
        _ => bail!("unknown adapter"),
    }
}
fn root_skip(root: &Path) -> Option<fn(&mut Counts) -> &mut usize> {
    if root.ancestors().any(|p| p.is_symlink()) {
        Some(|c| &mut c.symlink)
    } else if root.iter().any(|s| sensitive(&s.to_string_lossy().to_ascii_lowercase())) {
        Some(|c| &mut c.sensitive_name)
    } else if root
        .iter()
        .any(|p| matches!(p.to_str(), Some("session_projcache" | ".ssh" | ".gnupg" | ".git" | ".shilu")))
    {
        Some(|c| &mut c.ignored)
    } else if root.file_name().is_some_and(|s| s.to_string_lossy().to_ascii_lowercase().ends_with(".icloud"))
        || root.symlink_metadata().is_ok_and(|m| cloud(&m))
    {
        Some(|c| &mut c.cloud_placeholder)
    } else {
        None
    }
}
fn normalize_spec(ctx: &ContextPaths, s: &str) -> Result<(String, String)> {
    let (kind, p) = s.split_once(':').context("expected kind:path")?;
    let kind = match kind {
        "openclaw" => "openclaw-archive",
        "hermes" => "hermes-export",
        "text" | "notes" | "file" => "markdown",
        _ => kind,
    };
    let ns = namespace(kind)?.to_string();
    ensure!(!p.trim().is_empty());
    let p = if let Some(rel) = p.strip_prefix("~/") { ctx.home.join(rel) } else { std::path::absolute(p)? };
    ensure!(
        p.is_absolute()
            && !ctx.home.starts_with(&p)
            && !p.components().any(|c| c == std::path::Component::ParentDir),
        "unsafe source"
    );
    Ok((format!("{kind}:{}", p.display()), ns))
}
fn explicit(opts: &Sync) -> impl Iterator<Item = String> + '_ {
    opts.source.iter().cloned().chain(opts.dir.iter().map(|p| format!("markdown:{}", p.display())))
}
pub(crate) fn validate_explicit(ctx: &ContextPaths, opts: &Sync) -> Result<Option<String>> {
    let mut set = BTreeSet::new();
    for s in explicit(opts) {
        let (spec, ns) = normalize_spec(ctx, &s)?;
        let root = Path::new(spec.split_once(':').unwrap().1);
        ensure!(root.try_exists()? && root_skip(root).is_none(), "ineligible source");
        if ns != "session" {
            set.insert(ns);
        }
    }
    Ok((!set.is_empty()).then(|| set.into_iter().collect::<Vec<_>>().join(",")))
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
    let discovered = if onboard { config::discover(&ctx.home) } else { vec![] };
    for s in explicit(opts).chain(discovered) {
        let (s, _) = normalize_spec(ctx, &s)?;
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
        let (_, ns) = normalize_spec(ctx, s)?;
        let root = if let Some(p) = root.strip_prefix("~/") { ctx.home.join(p) } else { PathBuf::from(root) };
        let c = counts.entry(ns).or_default();
        c.sources += 1;
        if let Some(count) = root_skip(&root) {
            *count(c) += 1;
            continue;
        }
        let root = root.canonicalize().unwrap_or(root);
        let scope = key(&store, kind, &root);
        let mut prior = BTreeMap::new();
        if matches!(kind, "markdown" | "obsidian") {
            for (key, m) in cursor.as_object().unwrap() {
                if let Some(id) = m["identity"].as_str() {
                    ensure!(prior.insert(id.to_owned(), (key.clone(), m.clone())).is_none(), "ambiguous identity");
                }
            }
        }
        let mut scan = Scan {
            prior,
            replacements: Some(vec![]),
            db: &ctx.db,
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
        scan.scan(&root, 0);
        for path in scan.replacements.take().unwrap() {
            scan.scan(&path, 0)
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
    if let Some(g) = counts.get("chatgpt") {
        let explicit = g.chatgpt_single_branch_conversations;
        let inferred = g.chatgpt_inferred_single_leaf_conversations;
        let seen = g.chatgpt_conversations_with_omitted_branches + explicit + inferred;
        let invalid = g.chatgpt_invalid_selection > 0 || g.errors + g.locked_busy > 0;
        let status = match () {
            _ if invalid => "incomplete_or_invalid_selection",
            _ if seen == 0 => "uninspected_or_no_conversations",
            _ if g.chatgpt_omitted_branch_nodes > 0 => "side_branches_omitted_in_export",
            _ if inferred > 0 && explicit == 0 => "inferred_single_leaf_no_current_node",
            _ if inferred > 0 => "mixed_explicit_and_inferred_single_leaf",
            _ => "single_branch_in_export_or_upstream_omitted",
        };
        v["chatgpt_branch_scope"] = json!({"scope":"current_node_path_only","status":status,
 "omitted_branch_nodes":g.chatgpt_omitted_branch_nodes,"conversations_with_omitted_branches":g.chatgpt_conversations_with_omitted_branches,
 "single_branch_conversations":g.chatgpt_single_branch_conversations,"inferred_single_leaf_conversations":g.chatgpt_inferred_single_leaf_conversations,
 "invalid_selection_conversations":g.chatgpt_invalid_selection,
 "note":"Per-import scope follows current_node only (or unambiguous single-leaf recovery when current_node is absent); off-path side branches are not imported. Previously imported node records remain unless erased."});
    }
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
        if ns == "chatgpt"
            && let Some(st) = water["chatgpt_branch_scope"]["status"].as_str()
            && st.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        {
            fields.push(format!("chatgpt_branch_scope={st}"));
        }
        for key in "missing_from_disk omitted_attachments chatgpt_omitted_branch_nodes chatgpt_invalid_selection oversized cloud_placeholder symlink sensitive_name unsupported_encoding locked_busy external_memory errors".split_whitespace() {
            if let Some(n) = water["namespaces"][ns][key].as_u64().filter(|n| *n > 0) {
                fields.push(format!("{key}={n}"))
            }
        }
        for (key, n) in c.parser_gaps {
            if key.len() <= 48
                && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'_'))
            {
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
