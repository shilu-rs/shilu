use super::*;
pub(super) struct Scan<'a> {
    pub(super) db: &'a Path,
    pub(super) port: &'a mut dyn KernelPort,
    pub(super) kind: &'a str,
    pub(super) scope: String,
    pub(super) store: &'a [u8],
    pub(super) cursor: &'a mut Value,
    pub(super) prior: BTreeMap<String, (String, Value)>,
    pub(super) replacements: Option<Vec<PathBuf>>,
    pub(super) excluded: &'a BTreeSet<String>,
    pub(super) policy: &'a Value,
    pub(super) seen: BTreeSet<String>,
    pub(super) c: &'a mut Counts,
    pub(super) dry: bool,
    pub(super) pause: PathBuf,
}
pub(super) fn key(store: &[u8], kind: &str, p: &Path) -> String {
    sha([store, kind.as_bytes(), b":", p.as_os_str().as_encoded_bytes()].concat())
}
impl Scan<'_> {
    fn document(&mut self, path: &Path, k: String, ext: &str, raw: Vec<u8>, mut mark: Value) -> Result<()> {
        let ns = namespace(self.kind)?;
        let c = &mut self.c;
        let id = sha(json!([self.store, self.kind, mark["dev"], mark["ino"], mark["file_index"], mark["birth"]])
            .to_string());
        // Resolve moves against the original scan, before assigning replacement paths.
        // Otherwise a copy at the vacated path can steal the moved file's identity.
        let prev = if let Some((old, prev)) = self.prior.remove(&id) {
            if self.cursor[&old]["identity"] == id {
                self.cursor.as_object_mut().unwrap().remove(&old);
            }
            prev
        } else {
            if let Some(queue) = &mut self.replacements
                && self.cursor[&k]["document"].is_string()
            {
                queue.push(path.into());
                c.scanned -= 1;
                return Ok(());
            }
            self.cursor[&k].clone()
        };
        let source = prev["document"].as_str().unwrap_or(&id);
        mark["document"] = json!(source);
        mark["identity"] = json!(id);
        let head = if self.dry {
            None
        } else {
            match self.port.head(ns, source)? {
                Head::Live(r) => Some(r),
                Head::Revoked => {
                    self.cursor[k] = mark;
                    return skip(&mut c.ignored);
                }
                Head::Absent => None,
            }
        };
        if head.is_some()
            && prev["store_head"] == json!(head)
            && prev["sha256"] == mark["sha256"]
            && prev["policy"] == *self.policy
            && prev["ext"] == ext
        {
            mark["store_head"] = json!(head);
            mark["fingerprint"] = prev["fingerprint"].clone();
            mark["ext"] = json!(ext);
            self.cursor[k] = mark;
            return skip(&mut c.unchanged);
        }
        // Keep the committed fingerprint across transient parser failures.
        mark["store_head"] = prev["store_head"].clone();
        mark["fingerprint"] = prev["fingerprint"].clone();
        self.cursor[&k] = mark.clone();
        let reply = match parser("parse-v1", Path::new(ext), raw) {
            Ok(v) => v,
            Err(e) => {
                gap(c, ext, &e.to_string());
                *c.unsupported_doc.entry(ext.into()).or_default() += 1;
                return Ok(());
            }
        };
        ensure!(reply["sha256"] == mark["sha256"], "parser_protocol");
        let gaps = reply["gaps"].as_array().context("parser_protocol")?;
        for g in gaps {
            gap(c, ext, g.as_str().context("parser_protocol")?)
        }
        let blocks = reply["blocks"].as_array().context("parser_protocol")?;
        ensure!(blocks.len() <= 20000 && (!blocks.is_empty() || !gaps.is_empty()));
        if blocks.is_empty() || self.dry {
            return Ok(());
        }
        let fingerprint = sha(json!([ext, mark["sha256"], blocks]).to_string());
        let version = sha(json!([head, fingerprint]).to_string());
        let mut revision = shilu_core::SourceRevision::text(ns, source.as_bytes(), &version, "");
        revision.parent = head;
        revision.units.clear();
        let observed = now();
        let mut visual = false;
        for block in blocks {
            let text = block["text"].as_str().filter(|s| !s.trim().is_empty()).context("empty block")?;
            let mut unit = shilu_core::Unit::text(&revision.source, revision.raw.len(), text);
            unit.kind = match block["kind"].as_str() {
                Some("text" | "notes") if matches!(ext, "pdf" | "docx" | "pptx") => 1,
                Some("row") if matches!(ext, "csv" | "tsv" | "xlsx") => 1,
                Some("ocr") => {
                    visual = true;
                    2
                }
                Some("schema") => 2,
                _ => bail!("parser_protocol"),
            };
            unit.private = serde_json::to_vec(
                &json!({"family_kind":"revision_chain","coordinate":block["coordinate"],"source_sha256":mark["sha256"],"block_type":block["kind"],"backend":block["backend"]}),
            )?;
            for w in &mut unit.witnesses {
                w.kind = unit.kind;
                w.observed = observed;
            }
            revision.raw.extend(text.as_bytes());
            revision.units.push(unit);
        }
        let dir = cache(self.db, self.store)?;
        if visual {
            // Publish cache presence before commit. A racing forget can now
            // fence this revision even before the first projection is written.
            mkdir(&dir)?;
        }
        ensure!(!self.pause.try_exists()?);
        if head.is_none() || prev["store_head"] != json!(head) || prev["fingerprint"] != fingerprint {
            let key = hash(json!(["document/v1", ns, source, version]).to_string());
            match self.port.submit(vec![Record { mode: Mode::Keyed, key, revision }]) {
                Ok(n) => c.imported += n,
                Err(e) if e.to_string() == "revoked record" => {
                    gap(c, ext, "revoked_record");
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        } else {
            c.unchanged += 1;
        }
        let Head::Live(r) = self.port.head(ns, source)? else { return Ok(()) };
        mark["store_head"] = json!(r);
        mark["fingerprint"] = json!(fingerprint);
        self.cursor[&k] = mark.clone();
        if visual {
            let payload = serde_json::to_vec(&json!({"revision":r,"blocks":blocks}))?;
            if !parser("retain", &dir.join("pages.db"), payload)
                .is_ok_and(|v| v == json!({"retained":r.to_string()}))
            {
                gap(c, ext, "cache_failure");
                return Ok(());
            }
        }
        if gaps.is_empty() {
            self.cursor[k]["ext"] = json!(ext);
        }
        Ok(())
    }
    fn visit(&mut self, p: &Path, depth: usize) -> Result<()> {
        ensure!(depth < 96 && !self.pause.try_exists()?);
        let kind = self.kind;
        let c = &mut self.c;
        macro_rules! skip_if {
            ($condition:expr, $counter:ident) => {
                if $condition {
                    return skip(&mut c.$counter);
                }
            };
        }
        let k = key(self.store, kind, p);
        let name = p.file_name().context("root")?.to_string_lossy().to_ascii_lowercase();
        skip_if!(sensitive(&name), sensitive_name);
        let m = p.symlink_metadata()?;
        self.seen.insert(k.clone());
        skip_if!(cloud(&m) || name.ends_with(".icloud"), cloud_placeholder);
        skip_if!(m.is_symlink(), symlink);
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            skip_if!(m.file_attributes() & 0x400 != 0, symlink);
        }
        skip_if!(memory(p), external_memory);
        let private = ["subagents", "sub-agents", "agents", "media", "files", "attachments"];
        let ignored = name.starts_with('.')
            || matches!(name.as_str(), "node_modules" | "session_projcache")
            || kind == "deepseek-harness" && private.contains(&name.as_str());
        skip_if!(depth > 0 && ignored, ignored);
        if m.is_dir() {
            if match kind {
                "gemini-cli" => depth > 2 || depth == 2 && name != "chats",
                "copilot-cli" => depth > 1,
                "antigravity" | "openclaw-archive" => depth > 0,
                _ => false,
            } {
                return skip(&mut c.ignored);
            }
            let mut names: Vec<_> = p
                .read_dir()?
                .filter_map(|entry| entry.inspect_err(|_| c.errors += 1).ok().map(|e| e.path()))
                .collect();
            names.sort();
            let newest = names.iter().filter_map(|p| generation(p)).max();
            for child in names {
                if kind == "deepseek-harness" && generation(&child).is_some_and(|v| Some(v) != newest) {
                    self.c.ignored += 1;
                    continue;
                }
                self.scan(&child, depth + 1);
            }
            return Ok(());
        }
        let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
        let notes = matches!(kind, "markdown" | "obsidian");
        skip_if!(m.len() > LIMIT, oversized);
        let document = notes && PARSERS.split_whitespace().any(|t| t == ext);
        if !document && DOCS.split_whitespace().any(|t| t == ext) {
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
        skip_if!(!m.is_file() || !(valid || document) || self.excluded.contains(path), ignored);
        c.scanned += 1;
        let prev = &self.cursor[&k];
        let ns = if kind == "markdown" { "file" } else { kind };
        let owner = if document { prev["document"].as_str() } else { Some(path) };
        let head = if notes
            && !self.dry
            && let Some(source) = owner
        {
            match self.port.head(ns, source)? {
                Head::Live(r) => Some(r),
                Head::Revoked if !document => return skip(&mut c.ignored),
                Head::Revoked => None,
                Head::Absent => None,
            }
        } else {
            None
        };
        let compatible = prev["parser_v"].is_null() || prev["parser_v"] == 1;
        let prior = (compatible
            && (!document || prev["ext"] == ext && prev["identity"].is_string())
            && head.is_some()
            && prev["store_head"] == json!(head)
            && prev["policy"] == *self.policy)
            .then_some(prev);
        let (raw, mut mark) = read(p, &m, prior)?;
        mark["scope"] = json!(self.scope);
        mark["policy"] = self.policy.clone();
        if document {
            if raw.is_empty() && m.len() > 0 {
                self.prior.remove(prev["identity"].as_str().unwrap());
                self.cursor[&k].as_object_mut().unwrap().remove("missing");
                self.cursor[k]["scope"] = json!(self.scope);
                return skip(&mut c.unchanged);
            }
            return self.document(p, k, ext, raw, mark).inspect_err(|_| gap(self.c, ext, "document_failed"));
        }
        if prev["sha256"] == mark["sha256"]
            && compatible
            && prev["policy"] == *self.policy
            && (kind != "chatgpt" || prev["branch_meta_v"] == 1)
            && (!notes
                || head.is_some()
                    && (prev["store_head"] == json!(head)
                        || prev.get("store_head").is_none() && self.port.legacy_head(ns, path, prev)?))
        {
            c.unchanged += 1;
            for f in
                "omitted_attachments external_memory branch_meta_v head revision resume checkpoint lines parser_v"
                    .split_whitespace()
            {
                mark[f] = prev[f].clone();
            }
            c.omitted_attachments += prev["omitted_attachments"].as_u64().unwrap_or(0) as usize;
            c.external_memory += prev["external_memory"].as_u64().unwrap_or(0) as usize;
            for (f, n) in c.gpt_mut() {
                mark[f] = prev[f].clone();
                *n += prev[f].as_u64().unwrap_or(0) as usize;
            }
            mark["store_head"] = json!(head);
            self.cursor[k] = mark;
            return Ok(());
        }
        let before = (c.omitted_attachments, c.external_memory, c.gpt_mut().map(|(_, n)| *n));
        let append = matches!(kind, "codex" | "cursor" | "claude-code" | "copilot-cli");
        let chunks = if ext == "zip" { archive(kind, &raw, c)? } else { vec![raw] };
        for bytes in chunks {
            let Ok(s) = decode_text(&bytes) else {
                return skip(&mut c.unsupported_encoding);
            };
            let rows = if notes {
                let row = note(path, &s, kind == "obsidian");
                skip_if!(row["text"].as_str().unwrap().trim().is_empty(), ignored);
                mark["head"] = row["version"].clone();
                mark["revision"] = json!(prev["revision"].as_u64().unwrap_or(0) + 1);
                vec![row]
            } else if append && bytes.as_slice() == s.as_bytes() {
                let resume = !self.dry
                    && prev["policy"] == *self.policy
                    && prev["resume"].is_string()
                    && prev["checkpoint"] == self.port.cursor_tag(&k, prev)?;
                let rows = sessions::turns(
                    kind,
                    path,
                    &s,
                    c,
                    self.excluded,
                    if resume { prev } else { &Value::Null },
                    &mut mark,
                )?;
                if !self.dry && mark["resume"].is_string() {
                    mark["checkpoint"] = json!(self.port.cursor_tag(&k, &mark)?);
                }
                rows
            } else {
                let source = if kind == "deepseek-harness" && generation(p).is_some() {
                    p.parent().unwrap().to_str().unwrap()
                } else {
                    path
                };
                sessions::decode(kind, source, &s, c, self.excluded)?
            };
            if rows.is_empty() && (!append || prev["resume"].is_null()) {
                c.ignored += 1
            }
            if !self.dry && !rows.is_empty() {
                ensure!(!self.pause.try_exists()?);
                let mode = match kind {
                    "obsidian" => Mode::Vault,
                    "markdown" => Mode::File,
                    _ => Mode::Keyed,
                };
                let mut records = Vec::new();
                for row in rows {
                    if kind == "antigravity"
                        && matches!(
                            self.port.head("session", row["source"].as_str().context("turn")?)?,
                            Head::Revoked
                        )
                    {
                        c.ignored += 1;
                        continue;
                    }
                    records.push(Record::parse(row, mode)?)
                }
                if !records.is_empty() {
                    c.imported += self.port.submit(records)?;
                }
                if notes && let Head::Live(r) = self.port.head(ns, path)? {
                    mark["store_head"] = json!(r)
                }
            }
        }
        mark["omitted_attachments"] = json!(c.omitted_attachments - before.0);
        mark["external_memory"] = json!(c.external_memory - before.1);
        if kind == "chatgpt" {
            mark["branch_meta_v"] = json!(1);
            for ((f, n), b) in c.gpt_mut().into_iter().zip(before.2) {
                mark[f] = json!(*n - b);
            }
        }
        self.cursor[k] = mark;
        Ok(())
    }
    pub(super) fn scan(&mut self, path: &Path, depth: usize) {
        let Err(e) = self.visit(path, depth) else { return };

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

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn local(f: &fs::File) -> bool {
    use std::os::fd::AsRawFd;
    let mut info = std::mem::MaybeUninit::uninit();
    // fstatfs initializes the output on success. Unknown and remote mounts rehash.
    unsafe {
        if libc::fstatfs(f.as_raw_fd(), info.as_mut_ptr()) != 0 {
            return false;
        }
        let info = info.assume_init();
        #[cfg(target_os = "macos")]
        return info.f_flags & libc::MNT_LOCAL as u32 != 0
            && info.f_fstypename.starts_with(&[97, 112, 102, 115, 0]);
        #[cfg(target_os = "linux")]
        matches!(info.f_type as u32, 0xef53 | 0x58465342 | 0x9123683e | 0x01021994)
    }
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn local(_: &fs::File) -> bool {
    false
}
fn read(p: &Path, m: &fs::Metadata, prior: Option<&Value>) -> Result<(Vec<u8>, Value)> {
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
    let stable = prior.filter(|old| {
        let second = now() / 1_000_000;
        old["sha256"].as_str().is_some_and(|s| s.len() == 64)
            && v.as_object().unwrap().iter().all(|(k, x)| old[k] == *x)
            && ["mtime_ns", "ctime_ns"].iter().all(|k| {
                v[k].as_i64().is_some_and(|t| t > 0 && t / 1_000_000_000 < second && t % 1_000_000_000 != 0)
            })
            && local(&f)
    });
    if stable.is_none() {
        (&f).take(LIMIT + 1).read_to_end(&mut bytes)?;
    }
    ensure!(
        (stable.is_some() || bytes.len() as u64 == m.len())
            && mark(&f.metadata()?, &f)? == v
            && mark(&p.symlink_metadata()?, &f)? == v
    );
    v["sha256"] = stable.map_or_else(|| json!(sha(&bytes)), |old| old["sha256"].clone());
    Ok((bytes, v))
}

#[cfg(test)]
#[path = "../../tests/unit/static_file.rs"]
mod tests;
