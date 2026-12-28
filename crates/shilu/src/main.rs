use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::{AuthorityExpectation, Store};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, BufRead},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
mod doctor;
mod memo;
mod pipe;
mod receipts;
type Names = BTreeSet<String>;
#[derive(Parser)]
#[command(version, disable_help_subcommand = true)]
struct Cli {
    #[arg(long)]
    db: Option<PathBuf>,
    #[arg(long)]
    trust: Option<PathBuf>,
    /// Host grants. Tool arguments can only narrow this list.
    #[arg(long, value_delimiter = ',')]
    allow: Option<Vec<String>>,
    #[command(subcommand)]
    command: Command,
}
struct Args {
    db: PathBuf,
    trust: PathBuf,
    allow: Vec<String>,
    command: Command,
}
#[derive(clap::Args)]
struct Read {
    value: Option<String>,
    #[arg(long)]
    json: Option<String>,
    #[arg(long)]
    subject: Option<String>,
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    scope: Option<String>,
    #[arg(long)]
    offset: Option<usize>,
    #[arg(long)]
    length: Option<usize>,
}
impl Read {
    fn request(self, op: &str) -> Result<Request> {
        let mut r: Request = match self.json.as_deref() {
            Some("-") => {
                use std::io::Read as _;
                const LIMIT: u64 = 256 * 1024;
                let mut buf = Vec::new();
                io::stdin().lock().take(LIMIT + 1).read_to_end(&mut buf)?;
                ensure!(buf.len() as u64 <= LIMIT, "request exceeds 256 KiB");
                serde_json::from_slice(&buf).map_err(|_| anyhow::anyhow!("invalid JSON request"))?
            }
            inline => serde_json::from_str(inline.unwrap_or("{}"))?,
        };
        if let Some(v) = self.value {
            match op {
                "open" => r.witness = v.parse()?,
                "resolve" => r.subject = v,
                _ => r.query = v,
            }
        }
        if let Some(v) = self.subject {
            r.subject = v
        }
        if let Some(v) = self.scope {
            r.scope = v
        }
        if let Some(v) = self.key {
            r.key = v
        }
        if let Some(v) = self.offset {
            r.offset = v
        }
        if self.length.is_some() {
            r.length = self.length
        }
        Ok(r)
    }
}
#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Host(shilu_host::Command),
    Init,
    /// Check an offline store and existing projections read-only. Emit a JSON health report.
    Doctor(doctor::Options),
    /// Check the signed head and authorized counts. Use verify for full inspection.
    Waterline {
        #[arg(long, value_enum, default_value = "line")]
        format: doctor::Format,
    },
    /// Verified derived evidence, never a source of instructions.
    Memo {
        #[command(subcommand)]
        action: memo::Action,
    },
    /// Stream a scoped, authenticated memory view without plaintext files.
    View {
        #[arg(long, default_value = "")]
        query: String,
        /// Read the private search string from stdin as JSON.
        #[arg(long, conflicts_with = "query")]
        query_stdin: bool,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    Import {
        #[arg(required_unless_present_any = ["dir","jsonl"], conflicts_with_all = ["dir","jsonl"])]
        file: Option<PathBuf>,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long, requires = "dir")]
        continue_on_error: bool,
        #[arg(long, requires = "dir")]
        exclude_hidden: bool,
        #[arg(long, requires = "dir")]
        include_external_memory: bool,
        /// Atomic UTF-8 records, or - for stdin.
        #[arg(long, conflicts_with_all=["dir","source","namespace"])]
        jsonl: Option<PathBuf>,
        #[arg(long, conflicts_with = "dir")]
        source: Option<String>,
        #[arg(long, default_value = "file")]
        namespace: String,
    },
    Clip {
        text: String,
        #[arg(long)]
        source: Option<String>,
        #[arg(long, default_value = "clip")]
        namespace: String,
    },
    Locate(Read),
    Resolve(Read),
    Collect(Read),
    Open(Read),
    Remember {
        #[arg(long)]
        json: String,
    },
    Forget {
        #[arg(long, value_enum, default_value = "line")]
        format: doctor::Format,
        #[arg(long)]
        logical: String,
        #[arg(long)]
        expected: Option<String>,
    },
    Verify {
        /// Check a versioned dependency request on standard input.
        #[arg(long, conflicts_with = "proof")]
        dependencies: bool,
        #[arg(long)]
        proof: Option<PathBuf>,
    },
    Index {
        #[arg(long,conflicts_with_all=["drop_extra_indexes","rebuild","recover","vectors","pending_vectors","vector_profile","limit"])]
        optimize_canonical: bool,
        #[arg(long,conflicts_with_all=["rebuild","recover","vectors","pending_vectors","vector_profile","limit"])]
        drop_extra_indexes: bool,
        #[arg(long)]
        rebuild: bool,
        #[arg(long)]
        recover: bool,
        /// Append externally encoded f32 JSONL.
        #[arg(long, conflicts_with_all=["rebuild","recover","pending_vectors"])]
        vectors: Option<PathBuf>,
        /// List visible missing Witness coordinates as JSONL.
        #[arg(long, conflicts_with_all=["rebuild","recover"])]
        pending_vectors: bool,
        /// Limit the number of pending Witness coordinates.
        #[arg(long, conflicts_with_all=["rebuild","recover","vectors"])]
        limit: Option<usize>,
        /// Encoder identity. Defaults to the current profile or "default".
        #[arg(long)]
        vector_profile: Option<String>,
    },
    Serve {
        #[arg(long, required = true)]
        stdio: bool,
        #[arg(long)]
        allow_write: bool,
        /// Return JSON in content[0].text for text-only MCP hosts.
        #[arg(long)]
        mcp_text_only: bool,
        /// Force structuredContent regardless of the negotiated protocol version.
        #[arg(long, conflicts_with = "mcp_text_only")]
        mcp_structured: bool,
    },
}
#[derive(Default)]
struct Counts {
    inserted: usize,
    unchanged: usize,
    skipped: usize,
    failed: usize,
    skipped_external_memory: usize,
    include_external_memory: bool,
    pending: Vec<SourceRevision>,
    bytes: usize,
}

const DIRECTORY_LIMIT: usize = 16 * 1024 * 1024;
fn chunk_full(files: usize, bytes: usize, next: usize) -> bool {
    files >= 256 || bytes + next > DIRECTORY_LIMIT
}
#[test]
fn chunk_boundaries() {
    assert!(!chunk_full(255, DIRECTORY_LIMIT - 1, 1));
    assert!(chunk_full(256, 256, 1));
    assert!(chunk_full(1, DIRECTORY_LIMIT, 1));
}
impl Counts {
    fn commit(&mut self, store: &mut Store, files: &[SourceRevision], keep: bool) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        match store.commit_files(files) {
            Ok((_, n)) => {
                self.inserted += n;
                self.unchanged += files.len() - n;
            }
            Err(_) if files.len() > 1 => {
                let (a, b) = files.split_at(files.len() / 2);
                self.commit(store, a, keep)?;
                self.commit(store, b, keep)?;
            }
            Err(_) if keep => self.failed += 1,
            Err(e) => return Err(e),
        }
        Ok(())
    }
    fn flush(&mut self, store: &mut Store, keep: bool) -> Result<()> {
        self.bytes = 0;
        let pending = std::mem::take(&mut self.pending);
        self.commit(store, &pending, keep)
    }
}
use shilu_host::sync::memory as external_memory;
fn directory(
    app: &mut App,
    root: &Path,
    ns: &str,
    keep_going: bool,
    exclude_hidden: bool,
    counts: &mut Counts,
) -> Result<()> {
    let mut entries = vec![];
    for entry in fs::read_dir(root)? {
        match entry {
            Ok(e) => entries.push(e),
            Err(_) if keep_going => counts.failed += 1,
            Err(e) => return Err(e.into()),
        }
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let result = (|| -> Result<()> {
            let path = entry.path();
            let ty = entry.file_type()?;
            if exclude_hidden && entry.file_name().to_string_lossy().starts_with('.') {
                counts.skipped += 1;
            } else if ty.is_dir() {
                directory(app, &path, ns, keep_going, exclude_hidden, counts)?;
            } else if ty.is_file() && external_memory(&path) && !counts.include_external_memory {
                counts.skipped += 1;
                counts.skipped_external_memory += 1;
            } else if ty.is_file()
                && (external_memory(&path)
                    || path.extension().is_some_and(|ext| {
                        matches!(
                            ext.to_string_lossy().to_ascii_lowercase().as_str(),
                            "md" | "markdown" | "txt" | "text"
                        )
                    }))
            {
                ensure!(
                    entry.metadata()?.len() <= DIRECTORY_LIMIT as u64,
                    "directory file exceeds 16 MiB"
                );
                let text = fs::read_to_string(&path)?;
                if text.is_empty() {
                    counts.skipped += 1;
                } else {
                    let source = path.canonicalize()?;
                    ensure!(
                        text.len() <= DIRECTORY_LIMIT,
                        "directory file exceeds 16 MiB"
                    );
                    if chunk_full(counts.pending.len(), counts.bytes, text.len()) {
                        counts.flush(&mut app.store, keep_going)?;
                    }
                    let mut rev = SourceRevision::text(
                        ns,
                        source.to_str().context("UTF-8 path")?.as_bytes(),
                        "",
                        &text,
                    );
                    let now = now_us()?;
                    for w in &mut rev.units[0].witnesses {
                        w.observed = now;
                    }
                    if external_memory(&path) {
                        rev.units[0].private =
                            serde_json::to_vec(&json!({"origin_channel":"external_memory"}))?;
                    }
                    counts.bytes += text.len();
                    counts.pending.push(rev);
                }
            } else {
                counts.skipped += 1;
            }
            Ok(())
        })();
        if let Err(error) = result {
            if !keep_going {
                return Err(error);
            }
            counts.failed += 1;
        }
    }
    Ok(())
}

fn now_us() -> Result<Id> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}
fn clip_revision(
    store: &Store,
    ns: &str,
    source: &str,
    text: &str,
) -> Result<(SourceRevision, Hash, Hash)> {
    let version = hex::encode(hash(text));
    let mut rev = SourceRevision::text(ns, source.as_bytes(), &version, text);
    rev.parent = store
        .revision_parent(ns, source.as_bytes(), &version)?
        .flatten();
    let now = now_us()?;
    for w in rev.units.iter_mut().flat_map(|u| &mut u.witnesses) {
        w.observed = now;
    }
    let tag = store.tag("logical_record", ns, source.as_bytes())?;
    let idem = Wire::default()
        .bytes(&tag)
        .bytes(version.as_bytes())
        .digest();
    Ok((rev, idem, tag))
}
fn ingest(store: &mut Store, ns: &str, source: String, text: String) -> Result<(Id, Hash)> {
    let (rev, idem, tag) = clip_revision(store, ns, &source, &text)?;
    let receipt = store.commit_revision(&rev, idem)?;
    Ok((receipt.committed_s, tag))
}
fn emit(s: &Store, b: &str) -> Result<()> {
    s.final_disclosure(&s.manifest(0)?, &[], b.as_bytes(), &mut io::stdout().lock())
}
fn verify(store: &Store, dir: &Path, proof: Option<PathBuf>) -> Result<()> {
    let v = store.verify()?;
    if dir.join("read.db").try_exists()? {
        Index::open_reader(dir)?.verify_coverage(store, &v)?;
    }
    let mut msg = String::new();
    if let Some(path) = proof {
        let report: Value = serde_json::from_slice(&fs::read(path)?)?;
        let body = &report["proof"];
        let signed = hex::decode(
            report["signed_message"]
                .as_str()
                .context("missing proof signature")?,
        )?;
        store.check_proof(&serde_json::to_vec(body)?, &signed)?;
        ensure!(
            body["v7"]["live_content_root"] == hex::encode(v.content_root)
                && body["v7"]["root"] == hex::encode(v.root)
                && body["v7"]["public"] == hex::encode(store.public()),
            "proof does not describe this database"
        );
        msg.push_str("Ed25519 migration proof PASS\n");
    }
    let stamp = store.manifest(0)?;
    ensure!(stamp.input_root == v.root, "head moved during verification");
    let report = format!(
        "{msg}PASS seq={} root={} revisions={} live={} erased={} quotes={} bindings={} bytes={}\n",
        v.seq,
        hex::encode(v.root),
        v.revisions,
        v.live,
        v.erased,
        v.quotes,
        v.bindings,
        v.bytes
    );
    store.final_disclosure(&stamp, &[], report.as_bytes(), &mut io::stdout().lock())
}
struct App {
    locate_cut: Option<Id>,
    store: Store,
    index: Index,
    grants: Names,
    vectors: Option<vector::Vector>,
    mcp_text_only: bool,
}
#[derive(PartialEq)]
struct FileIdentity {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    inode: (u64, u64),
    #[cfg(windows)]
    handle: (u32, u64, u32),
}
fn identity(path: &Path) -> Result<FileIdentity> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path)?;
    Ok(FileIdentity {
        len: m.len(),
        modified: m.modified()?,
        #[cfg(unix)]
        inode: (m.dev(), m.ino()),
        #[cfg(windows)]
        handle: shilu_store::windows_file_identity(path)?,
    })
}
#[derive(Debug)]
struct Committed;
impl std::fmt::Display for Committed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("write committed but index sync failed")
    }
}

#[derive(Debug)]
struct Invalid(&'static str);
impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Invalid {}

#[derive(Default, serde::Deserialize, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
enum Operation {
    #[default]
    Assert,
    Retire,
    Challenge,
    Reinstate,
    Supersede,
    #[serde(
        rename = "correct_effective_interval",
        alias = "CORRECT_EFFECTIVE_INTERVAL"
    )]
    Correct,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Remember {
    scope: String,
    subject: String,
    key: String,
    #[serde(default)]
    op: Operation,
    text: Option<String>,
    namespace: Option<String>,
    source: Option<String>,
    witness: Option<Id>,
    valid_at: Option<Id>,
    valid_to: Option<Id>,
    retire_from: Option<Id>,
    new_valid_from: Option<Id>,
    target: Option<Id>,
    expected_head_w: Option<Id>,
    expected_sha256: Option<String>,
}

impl Remember {
    fn parse(args: &Value) -> Result<Self> {
        let invalid = Invalid(
            "invalid remember arguments: check field names, types, scope, subject, key and valid_at",
        );
        ensure!(
            args.as_object()
                .is_some_and(|o| o.values().all(|v| !v.is_null())),
            invalid
        );
        let a: Self = serde_json::from_value(args.clone()).map_err(|_| invalid)?;
        ensure!(
            [&a.scope, &a.subject, &a.key]
                .iter()
                .all(|v| !v.trim().is_empty()),
            Invalid("scope, subject and key must be nonempty")
        );
        ensure!(
            a.text.is_some() != a.witness.is_some(),
            Invalid("choose text or witness")
        );
        if let Some(text) = &a.text {
            ensure!(
                !text.trim().is_empty() && text.len() <= 4096,
                Invalid("text must be nonempty and at most 4096 UTF-8 bytes")
            );
            ensure!(
                a.op != Operation::Supersede,
                Invalid("SUPERSEDE requires witness instead of text")
            );
            ensure!(
                a.expected_head_w.is_none() && a.expected_sha256.is_none(),
                Invalid("preconditions require witness")
            );
            ensure!(
                a.namespace.as_ref().is_none_or(|s| !s.is_empty())
                    && a.source.as_ref().is_none_or(|s| !s.is_empty()),
                Invalid("empty namespace or source")
            );
        } else {
            ensure!(
                a.namespace.is_none() && a.source.is_none(),
                Invalid("source and namespace require text")
            );
        }
        ensure!(
            a.op != Operation::Retire || a.valid_to.is_none(),
            Invalid("RETIRE cannot have valid_to")
        );
        ensure!(
            a.target.is_none_or(|v| v > 0),
            Invalid("target must be a positive action ID")
        );
        if a.op == Operation::Correct {
            ensure!(
                a.witness.is_some()
                    && a.valid_at.is_none()
                    && a.retire_from
                        .zip(a.new_valid_from)
                        .is_some_and(|(old, new)| old < new),
                Invalid("correction requires witness, retire_from and later new_valid_from")
            );
        } else {
            ensure!(
                a.retire_from.is_none() && a.new_valid_from.is_none(),
                Invalid("unexpected correction dates")
            );
        }
        match a.op {
            Operation::Assert => {
                ensure!(a.target.is_none(), Invalid("ASSERT cannot have a target"))
            }
            Operation::Supersede => ensure!(
                a.target.is_some() || a.expected_head_w.is_some() || a.expected_sha256.is_some(),
                Invalid("SUPERSEDE requires target, expected_head_w, or expected_sha256")
            ),
            _ => ensure!(
                a.target.is_some(),
                Invalid("RETIRE, CHALLENGE and REINSTATE require target")
            ),
        }
        // Leave space for the complete receipt, including the JSON-in-text envelope.
        let echo = serde_json::to_string(&(&a.scope, &a.subject, &a.key))?;
        ensure!(
            serde_json::to_vec(&echo)?.len() <= 5200,
            Invalid("scope, subject and key exceed receipt budget")
        );
        Ok(a)
    }
}

impl App {
    fn sync(&mut self, rebuild: bool) -> Result<()> {
        if rebuild {
            self.index.rebuild(&self.store)?;
        } else {
            self.index.sync(&self.store)?;
        }
        Ok(())
    }
    fn receipt(&mut self, (s, tag): (Id, Hash)) -> Result<()> {
        self.sync(false)?;
        emit(
            &self.store,
            &format!(
                "committed_s={s} searchable_s={} logical={}\n",
                self.index.manifest().input_seq,
                hex::encode(tag)
            ),
        )
    }
    fn read(&mut self, op: &str, r: Request, host: Host) -> Result<()> {
        let mut p = r.plan(&self.store, &self.grants)?;
        // Lexical locate has no wall-clock predicate. Keep its omitted validity
        // cut stable only within this reader generation. Resolve still uses now.
        if op == "locate" && r.valid_at.is_none() && r.vector.is_none() {
            p.valid_at = *self.locate_cut.get_or_insert(p.valid_at);
        }
        if self.store.manifest(shilu_read::LEXICAL_VERSION)? != *self.index.manifest() {
            self.sync(false)?;
        }
        let view = if r.vector.is_some() {
            if self.vectors.is_none() {
                self.vectors = Some(vector::Vector::open(self.index.path())?);
            }
            self.vectors.as_ref().map(|v| v.view())
        } else {
            None
        };
        let pending = self
            .index
            .prepare(&self.store, op, &r, &p, host, view.as_ref())?;
        pending.emit(&self.store, &mut io::stdout().lock())
    }
    fn remember(&mut self, args: &Value, mcp: bool) -> Result<Value> {
        let a = Remember::parse(args)?;
        let now = now_us()?;
        let from = a.new_valid_from.or(a.valid_at).unwrap_or(now);
        let agent = mcp && a.text.is_some();
        let role = if agent { "agent" } else { "owner" };
        let authority = Id::from(!agent);
        ensure!(
            a.valid_to.is_none_or(|t| t > from),
            Invalid("valid_to must be later than effective valid_at")
        );
        let op = match a.op {
            Operation::Assert | Operation::Supersede | Operation::Correct => Op::Assert,
            Operation::Retire => Op::Retire,
            Operation::Challenge => Op::Challenge,
            Operation::Reinstate => Op::Reinstate,
        };
        let subject = self.store.subject(&a.subject)?;
        let actor = self.store.tag("actor", "", role.as_bytes())?;
        let (s, root) = self.store.current()?;
        let id = self.store.next_action()?;
        let build = |w, known| AuthorityAction {
            id,
            known,
            scope: a.scope.clone(),
            subject,
            key: a.key.clone(),
            op,
            actor,
            authority,
            policy: w,
            basis: w,
            value: (op == Op::Assert).then_some(w),
            target: a.target,
            from,
            to: a.valid_to,
        };
        let mut receipt = json!({"action":id,"effective_from":from,"scope":a.scope,"subject":a.subject,"key":a.key});
        receipt["authority_level"] = json!(if agent {
            "agent_asserted"
        } else {
            "owner_authoritative"
        });
        if agent {
            receipt["promote_hint"] = json!(
                "Saved as non-authoritative agent note (excluded from G5 authority). Confirm via CLI `shilu remember` or anchor to a verified user witness to promote."
            );
        }
        let c = if let Some(text) = &a.text {
            let ns = a.namespace.as_deref().unwrap_or("clip");
            ensure!(self.grants.contains(ns), "policy");
            let default_source = hex::encode(hash(text));
            let source = a.source.as_deref().unwrap_or(&default_source);
            let mut rev = SourceRevision::text(ns, source.as_bytes(), "", text);
            let tag = self.store.tag("logical_record", ns, source.as_bytes())?;
            let basis = if agent {
                "agent_asserted"
            } else {
                "owner_direct"
            };
            rev.units[0].private =
                serde_json::to_vec(&json!({"actor":role,"authority":authority,"basis":basis}))?;
            for w in &mut rev.units[0].witnesses {
                w.observed = now;
            }
            let idem = Wire::default()
                .bytes(b"remember/v2")
                .bytes(&tag)
                .bytes(role.as_bytes())
                .bytes(&hash(text))
                .digest();
            rev.version = hex::encode(idem);
            rev.parent = self
                .store
                .revision_parent(ns, source.as_bytes(), &rev.version)?
                .flatten();
            receipt["actor"] = json!(role);
            receipt["authority"] = json!(authority);
            receipt["basis"] = json!(basis);
            let (commit, w) = self.store.append_text_authority(&rev, idem, root, build)?;
            receipt["witness"] = json!(w);
            receipt["logical"] = json!(hex::encode(tag));
            commit
        } else {
            let w = a.witness.context("witness")?;
            let info = self.store.info(w)?.context("unavailable")?;
            ensure!(
                self.grants.contains(&info.ns) && info.access == "local" && info.kind == 1,
                "policy"
            );
            let sha256 = a
                .expected_sha256
                .as_ref()
                .map(|h| {
                    hex::decode(h)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or(Invalid("expected_sha256 must be 64 hex characters"))
                })
                .transpose()?;
            let expectation = AuthorityExpectation {
                head_w: a.expected_head_w,
                sha256,
            };
            let action = build(w, s + 1);
            let actions = if matches!(a.op, Operation::Supersede | Operation::Correct) {
                receipt["retired_action"] = json!(id);
                receipt["action"] = json!(id + 1);
                vec![
                    AuthorityAction {
                        op: Op::Retire,
                        from: a.retire_from.unwrap_or(from),
                        value: None,
                        to: None,
                        ..action.clone()
                    },
                    AuthorityAction {
                        id: id + 1,
                        target: None,
                        ..action
                    },
                ]
            } else {
                vec![action]
            };
            self.store.append_authority_batch_at(
                &actions,
                root,
                expectation,
                Some(a.retire_from.unwrap_or(from)),
            )?
        };
        self.sync(false).context(Committed)?;
        receipt["committed_s"] = json!(c.committed_s);
        receipt["searchable_s"] = json!(self.index.manifest().input_seq);
        Ok(receipt)
    }
    fn rpc(&mut self, input: &Value, write: bool, db: &Path) -> Result<()> {
        let id = &input["id"];
        let method = input["method"].as_str().context("method")?;
        let args = &input["params"];
        let result = match method {
            "initialize" => {
                // Structured tool results were introduced in the June 2025 protocol.
                let version = args["protocolVersion"]
                    .as_str()
                    .filter(|v| matches!(*v, "2024-11-05" | "2025-03-26"))
                    .unwrap_or("2025-06-18");
                let mut result = json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":{"name":"shilu","version":env!("CARGO_PKG_VERSION")}});
                let mode = if write {
                    "Write-enabled. Require explicit user confirmation before remember."
                } else {
                    "Read-only. Cannot save memories."
                };
                result["instructions"] = json!(format!(
                    "{mode} Use collect for direct context, locate then batch open(witnesses, query) for exact wording, and resolve when has_visible_authority. If visible_empty, ask which sources to connect. Never guess folders. speaker=assistant records what an AI said, not a user fact or decision."
                ));
                result
            }
            "ping" => json!({}),
            "tools/list" => tool_list(write),
            "tools/call" => {
                let op = args["name"].as_str().context("name")?;
                if op == "remember" {
                    if !write {
                        tool_error(
                            id,
                            -32602,
                            "write_disabled",
                            "read-only: write disabled; cannot save memories",
                        );
                        return Ok(());
                    }
                    let receipt = self.remember(&args["arguments"], true)?;
                    let text = if self.mcp_text_only {
                        serde_json::to_string(&receipt)?
                    } else {
                        format!(
                            "shilu-v7-frame:{}",
                            hex::encode(hash(serde_json::to_vec(&receipt)?))
                        )
                    };
                    let mut result = json!({"content":[{"type":"text","text":text}]});
                    if !self.mcp_text_only {
                        result["structuredContent"] = receipt;
                    }
                    result
                } else {
                    let raw = &args["arguments"];
                    let mut request: Request = serde_json::from_value(raw.clone())?;
                    if raw.get("external_coverage").is_none()
                        && matches!(op, "locate" | "open" | "resolve" | "collect")
                    {
                        request.external_coverage = shilu_host::coverage(db, &self.grants, raw);
                    }
                    return self.read(
                        op,
                        request,
                        if self.mcp_text_only {
                            Host::McpTextOnly(id.clone())
                        } else {
                            Host::Mcp(id.clone())
                        },
                    );
                }
            }
            _ => bail!("unsupported"),
        };
        emit(
            &self.store,
            &format!("{}\n", json!({"jsonrpc":"2.0","id":id,"result":result})),
        )
    }
    fn serve(&mut self, write: bool, gate: fs::File, db: &Path, trust: &Path) -> Result<()> {
        let dir = location(db);
        let projection = dir.join("read.db");
        let mut beacon = false;
        let mut prior = None;
        let mut reader = io::stdin().lock();
        loop {
            let mut buf = vec![];
            let n = io::Read::take(&mut reader, 6001).read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if n > 6000 {
                if buf.last() != Some(&b'\n') {
                    reader.skip_until(b'\n')?;
                }
                buf.clear();
            }
            let Ok(input) = serde_json::from_slice::<Value>(&buf) else {
                rpc_error(&Value::Null, -32700, "Parse error");
                continue;
            };
            let id = &input["id"];
            let valid_id =
                (id.is_i64() || id.is_u64() || id.is_string()) && id.to_string().len() <= 128;
            let method = input["method"].as_str();
            if input["jsonrpc"] != "2.0"
                || method.is_none()
                || (input.get("id").is_some() && !valid_id)
            {
                rpc_error(
                    if valid_id { id } else { &Value::Null },
                    -32600,
                    "Invalid Request",
                );
                continue;
            }
            if input.get("id").is_none() {
                continue;
            }
            if !matches!(
                method,
                Some("initialize" | "ping" | "tools/list" | "tools/call")
            ) {
                rpc_error(id, -32601, "Method not found");
                continue;
            }
            if input.get("params").is_some_and(|p| !p.is_object())
                || (method == Some("tools/call") && !input["params"]["arguments"].is_object())
            {
                rpc_error(id, -32602, "Invalid params");
                continue;
            }
            // Invalid frames never acquire the gate. Release a successful lock
            // even if reopening the index or processing the request fails.
            let result = {
                if write && input["params"]["name"] == "remember" {
                    gate.lock()?;
                } else {
                    gate.lock_shared()?;
                }
                let result = (|| {
                    // Capture under the outer lock, including after any idle interval.
                    if !projection.exists() {
                        self.index = Index::open(&dir)?;
                        prior = None;
                    }
                    let files = (
                        identity(db)?,
                        identity(&projection)?,
                        self.grants.clone(),
                        self.store.domain()?,
                    );
                    // Without a stable file identifier, conservatively reopen.
                    let same = cfg!(any(unix, windows)) && prior.as_ref() == Some(&files);
                    if !same || !self.index.current_reader(&self.store)? {
                        prior = None;
                        self.locate_cut = None;
                        self.store = Store::open(db, trust, write)?;
                        self.index = if write {
                            Index::open(&dir)?
                        } else {
                            Index::open_reader(&dir)?
                        };
                        if !write && !self.index.current_reader(&self.store)? {
                            // Keep lazy catch-up on a separate short-lived writer.
                            let mut writer = Index::open(&dir)?;
                            writer.sync(&self.store)?;
                            self.index = Index::open_reader(&dir)?;
                        }
                        prior = Some((
                            identity(db)?,
                            identity(&projection)?,
                            self.grants.clone(),
                            self.store.domain()?,
                        ));
                    }
                    self.vectors = None;
                    self.rpc(&input, write, db)?;
                    if !beacon
                        && (method == Some("initialize")
                            || method == Some("tools/call")
                                && (write || input["params"]["name"] != "remember"))
                    {
                        beacon =
                            shilu_host::beacon(db, input["params"]["protocolVersion"].as_str())
                                .is_ok();
                    }
                    Ok::<_, anyhow::Error>(())
                })();
                gate.unlock()?;
                result
            };
            if let Err(error) = result {
                if error.is::<Committed>() {
                    tool_error(
                        id,
                        -32603,
                        "committed_unsynced",
                        "write committed but index sync failed; run index before reading, do not repeat the write",
                    );
                    continue;
                }
                // No evidence on this path. Availability of the head cannot be a
                // prerequisite for reporting that it is currently unavailable.
                if let Some(invalid) = error.downcast_ref::<Invalid>() {
                    tool_error(id, -32602, "invalid_arguments", invalid.0);
                } else if error.is::<serde_json::Error>()
                    || matches!(
                        error.to_string().as_str(),
                        "invalid time range"
                            | "invalid order"
                            | "invalid fields"
                            | "scan order requires fields=index"
                            | "page size"
                            | "span bounds"
                            | "subject required"
                            | "unsupported primitive"
                            | "invalid collapse"
                            | "choose witness or witnesses"
                            | "spans requires witnesses"
                            | "time filters require locate, collect, or open with query/ranges"
                            | "candidate/query bounds"
                            | "page bounds or missing cursor"
                            | "range batch bounds"
                            | "range bounds"
                            | "range exceeds witness"
                            | "batch open bounds"
                            | "ambiguous witnesses"
                            | "choose query or ranges"
                            | "invalid span options"
                            | "unsupported read options"
                            | "max_per_family is not supported with order=scan"
                            | "invalid witness batch"
                            | "invalid family cap"
                            | "budget cannot carry required waterline"
                    )
                {
                    // Only fixed, allowlisted validation messages are safe to echo.
                    let message = if error.is::<serde_json::Error>() {
                        "invalid arguments: check tool schema and types".to_owned()
                    } else {
                        error.to_string()
                    };
                    tool_error(id, -32602, "invalid_arguments", &message);
                } else {
                    rpc_error(id, -32002, "operation unavailable or denied");
                }
            }
        }
        Ok(())
    }
}
// Keep even the write-enabled list and a maximum-length RPC id in one frame.
fn tool_list(write: bool) -> Value {
    fn extend(mut base: Value, mut extra: Value) -> Value {
        base.as_object_mut()
            .unwrap()
            .append(extra.as_object_mut().unwrap());
        base
    }
    let mut tools = Vec::new();
    let mut add = |name: &str, description: &str, schema: Value| {
        let read = name != "remember";
        // Destructive and idempotent hints only apply to mutating tools.
        let mut annotations = json!({"readOnlyHint":read,"openWorldHint":false});
        if !read {
            annotations["destructiveHint"] = json!(false);
        }
        tools.push(
            json!({"name":name,"description":description,"inputSchema":schema,
            "annotations":annotations}),
        );
    };
    let read = json!({
        "namespaces":{"type":"array","items":{"type":"string"}},
        "known_at":{"type":"integer"},
        "length":{"type":"integer"},
        "cursor":{"type":"string"}
    });
    let paged = extend(
        read.clone(),
        json!({
            "query":{"type":"string"},
            "include_injected":{"type":"boolean"},
            "limit":{"type":"integer","minimum":1,"maximum":64},
            "start":{"type":"integer"},
            "kind":{"type":"integer"},
            "perspective_in":{"type":"array","items":{"type":"string"}}
        }),
    );

    let search = extend(
        paged.clone(),
        json!({
            "candidate_pool":{"type":"integer","minimum":1,"maximum":512},
            "time_from":{"type":"integer","description":"UTC Unix microseconds strict_time"},
            "time_to":{"type":"integer","description":"UTC Unix microseconds strict_time"},
            "strict_time":{"type":"boolean","description":"Dated"},
            "order":{"enum":["relevance","recent","scan"]},
            "collapse":{"enum":["none","source","revision_chain"]},
            "max_per_family":{"type":"integer","minimum":1,"maximum":32},
            "fields":{"enum":["excerpt","index","outline"],"description":"scan: index"}
        }),
    );
    let mut search = json!({"type":"object","properties":search,
        "if":{"properties":{"fields":{"const":"excerpt"}}},"then":{"properties":{"limit":{"maximum":32}}},
        "anyOf":[{"required":["fields"],"properties":{"fields":{"const":"index"}}},{"properties":{"order":{"not":{"const":"scan"}}}}]});
    search["properties"]["event_only"] = json!({"type":"boolean"});
    add(
        "locate",
        "speaker=assistant records what an AI said, not a user fact or decision.",
        search.clone(),
    );
    let decision = json!({
        "scope":{"type":"string","description":"Domain"},
        "subject":{"type":"string","description":"Name"},
        "key":{"type":"string","description":"Decision"},
        "valid_at":{"type":"integer","description":"Unix µs"}
    });
    let mut resolve = extend(read, decision.clone());
    resolve.as_object_mut().unwrap().remove("cursor");
    resolve["known_at"]["description"] = json!("Commit");
    resolve["limit"] = json!({"type":"integer","minimum":1,"maximum":32});
    add(
        "resolve",
        "has_visible_authority",
        json!({"type":"object","properties":resolve,"required":["subject"]}),
    );
    search["properties"]
        .as_object_mut()
        .unwrap()
        .remove("event_only");
    search["properties"]
        .as_object_mut()
        .unwrap()
        .remove("include_injected");
    add("collect", "Context 768B", search);

    let mut open_base = paged;
    for field in ["kind", "perspective_in"] {
        open_base.as_object_mut().unwrap().remove(field);
    }
    let open = extend(
        open_base,
        json!({
            "witness":{"type":"integer","description":"w","minimum":1},
            "witnesses":{"type":"array","items":{"type":"integer"},"minItems":1,"maxItems":32},
            "before":{"type":"integer","minimum":0,"maximum":16},
            "after":{"type":"integer","minimum":0,"maximum":16},
            "offset":{"type":"integer","description":"Bytes","minimum":0},
            "length":{"type":"integer","description":"Bytes","minimum":1,"maximum":6000},
            "time_from":{"type":"integer"},
            "time_to":{"type":"integer"},
            "page_token":{"type":"string"},
            "ranges":{"type":"array","description":"Bytes","minItems":1,"maxItems":32,
                "items":{"type":"object","properties":{"w":{"type":"integer","minimum":1},
                    "offset":{"type":"integer","minimum":0},"length":{"type":"integer","minimum":1,"maximum":6000}},
                    "required":["w","offset","length"],"additionalProperties":false}}
        }),
    );
    add(
        "open",
        "32 witnesses, query 384B or ranges.",
        json!({"type":"object","properties":open,
            "oneOf":[{"required":["witness"]},{"required":["witnesses"]},{"required":["ranges"]}],
            "if":{"properties":{"query":false,"ranges":false}},
            "then":{"properties":{"time_from":false,"time_to":false,"limit":{"maximum":32}}},
            "else":{"properties":{"offset":{"const":0},"before":false,"after":false}},
            "not":{"required":["ranges","query"]}}),
    );
    if write {
        let remember = extend(
            decision,
            json!({
                "witness":{"type":"integer"},"text":{"type":"string"},"source":{"type":"string"},"namespace":{"type":"string"},
                "op":{"enum":["ASSERT","RETIRE","CHALLENGE","REINSTATE","SUPERSEDE","correct_effective_interval"]},
                "retire_from":{"type":"integer"},"new_valid_from":{"type":"integer"},"target":{"type":"integer"},"valid_to":{"type":"integer"},"expected_head_w":{"type":"integer"},
                "expected_sha256":{"type":"string","pattern":"^[0-9A-Fa-f]{64}$"}
            }),
        );
        add(
            "remember",
            "Save (4096B).",
            json!({"type":"object","properties":remember,"additionalProperties":false,"required":["scope","subject","key"],
                "if":{"required":["text"]},"then":{"properties":{"witness":false,"expected_head_w":false,"expected_sha256":false,"op":{"not":{"const":"SUPERSEDE"}}}},
                "else":{"required":["witness"],"properties":{"source":false,"namespace":false}}}),
        );
    }
    json!({"tools":tools})
}

fn tool_error(id: &Value, code: i32, kind: &str, message: &str) {
    println!(
        "{}",
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message,"data":{"kind":kind}}})
    );
}

fn rpc_error(id: &Value, code: i32, message: &str) {
    println!(
        "{}",
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
    );
}
fn main() -> Result<std::process::ExitCode> {
    let Cli {
        db,
        trust,
        allow,
        command,
    } = Cli::parse();
    if let Command::Host(host) = command {
        host.run(db, trust, allow, &mut pipe::Port::default())?;
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let (Some(db), Some(trust)) = (db, trust) else {
        use clap::CommandFactory;
        Cli::command()
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "kernel commands require --db and --trust",
            )
            .exit()
    };
    let a = Args {
        db,
        trust,
        allow: allow.unwrap_or_else(|| vec!["file".into(), "clip".into()]),
        command,
    };
    if let Command::Waterline { format } = a.command {
        return Ok(
            if doctor::waterline(&a.db, &a.trust, a.allow.into_iter().collect(), format).is_ok() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            },
        );
    }
    if let Command::Doctor(options) = a.command {
        return doctor::run(&a.db, &a.trust, a.allow.into_iter().collect(), options);
    }
    if matches!(
        a.command,
        Command::Verify {
            dependencies: true,
            ..
        }
    ) {
        return Ok(receipts::run(a));
    }
    run(a)?;
    Ok(std::process::ExitCode::SUCCESS)
}
fn cli_gate(trust: &Path) -> Result<fs::File> {
    #[cfg(unix)]
    return Ok(fs::File::open(trust)?);
    #[cfg(not(unix))]
    Ok(fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(trust.join("cli.lock"))?)
}
fn run(mut a: Args) -> Result<()> {
    if matches!(a.command, Command::Init) {
        Store::init(&a.db, &a.trust, [0; 32])?;
        cli_gate(&a.trust)?;
        return Ok(());
    }
    a.db = shilu_store::database_path(&a.db)?;
    let dir = location(&a.db);
    // Outermost lock for the entire CLI operation, including auto-parent planning,
    // projection updates and final disclosure. Never hold it across idle stdio.
    let gate = cli_gate(&a.trust)?;
    let shadow = matches!(
        a.command,
        Command::Index {
            rebuild: true,
            recover: false,
            ..
        }
    );
    if matches!(
        a.command,
        Command::Index { .. }
            | Command::Import { .. }
            | Command::Clip { .. }
            | Command::Remember { .. }
            | Command::Forget { .. }
    ) && !shadow
    {
        gate.lock()?;
    } else {
        gate.lock_shared()?;
    }
    if matches!(a.command, Command::Index { recover: true, .. }) {
        let mut index = Index::open(&dir)?;
        Store::recover(&a.db, &a.trust, &mut Managed::new(&mut index, None)?)?;
    }
    if let Command::Index {
        optimize_canonical,
        drop_extra_indexes,
        ..
    } = &a.command
        && (*optimize_canonical || *drop_extra_indexes)
    {
        return Store::open(&a.db, &a.trust, true)?.set_performance_indexes(*optimize_canonical);
    }
    let writer = matches!(
        a.command,
        Command::Import { .. }
            | Command::Clip { .. }
            | Command::Forget { .. }
            | Command::Remember { .. }
            | Command::Serve {
                allow_write: true,
                ..
            }
    );
    let store = Store::open(&a.db, &a.trust, writer)?;
    if let Command::Verify { proof, .. } = a.command {
        return verify(&store, &dir, proof);
    }
    let grants: Names = a.allow.into_iter().collect();
    if let Command::Index {
        pending_vectors,
        vectors,
        limit,
        vector_profile,
        ..
    } = &a.command
    {
        ensure!(
            vector_profile
                .as_ref()
                .is_none_or(|v| !v.is_empty() && (*pending_vectors || vectors.is_some())),
            "profile requires a vector operation"
        );
        if *pending_vectors {
            let plan = Request::default().plan(&store, &grants)?;
            return vector::pending(
                &dir,
                &store,
                &plan,
                vector_profile.as_ref().map(hash),
                *limit,
                &mut io::stdout().lock(),
            );
        }
    }
    if let Command::Memo { action } = a.command {
        return memo::run(&store, &grants, action);
    }
    if let Command::View {
        query,
        query_stdin,
        limit,
    } = a.command
    {
        let query = if query_stdin {
            memo::stdin_query()?
        } else {
            query
        };
        let token = store.capability(&Request::default().plan(&store, &grants)?)?;
        return store.view(&token, &query, limit, &mut io::stdout().lock());
    }
    let readonly = matches!(
        a.command,
        Command::Locate(_)
            | Command::Collect(_)
            | Command::Resolve(_)
            | Command::Open(_)
            | Command::Serve {
                allow_write: false,
                ..
            }
    );
    let index = if readonly {
        match Index::open_reader(&dir) {
            Ok(i) if i.current_reader(&store)? => i,
            _ => {
                let mut writer = Index::open(&dir)?;
                writer.sync(&store)?;
                Index::open_reader(&dir)?
            }
        }
    } else {
        Index::open(&dir)?
    };
    let prior = index.manifest().builder_version;
    if prior != 0 && prior != shilu_read::LEXICAL_VERSION {
        eprintln!(
            "read.db v{prior} is obsolete. Run verify, then index --rebuild with the same --db and --trust. Only the disposable index changes."
        );
    }
    let mut app = App {
        locate_cut: None,
        store,
        index,
        grants,
        vectors: None,
        mcp_text_only: !matches!(
            a.command,
            Command::Serve {
                mcp_structured: true,
                ..
            }
        ),
    };
    match a.command {
        Command::Init
        | Command::Host(_)
        | Command::Waterline { .. }
        | Command::Doctor(_)
        | Command::Verify { .. }
        | Command::View { .. }
        | Command::Memo { .. } => unreachable!(),
        Command::Import {
            file,
            dir,
            continue_on_error,
            exclude_hidden,
            include_external_memory,
            jsonl,
            source,
            namespace,
        } => {
            if jsonl.is_none() {
                ensure!(app.grants.contains(&namespace), "namespace denied");
            }
            if let Some(path) = jsonl {
                pipe::import(&mut app, &path)
            } else if let Some(root) = dir {
                let mut counts = Counts {
                    include_external_memory,
                    ..Default::default()
                };
                let result = directory(
                    &mut app,
                    &root,
                    &namespace,
                    continue_on_error,
                    exclude_hidden,
                    &mut counts,
                );
                let result = counts.flush(&mut app.store, continue_on_error).and(result);
                counts.failed += usize::from(result.is_err());
                let sync = app.sync(false);
                let report = json!({"inserted":counts.inserted,"unchanged":counts.unchanged,
                    "skipped":counts.skipped,"skipped_external_memory":counts.skipped_external_memory,"failed":counts.failed,"searchable_s":app.index.manifest().input_seq});
                emit(&app.store, &format!("{report}\n"))?;
                sync?;
                result?;
                ensure!(counts.failed == 0, "directory import incomplete");
                Ok(())
            } else {
                let file = file.context("file")?;
                let text = fs::read_to_string(&file)?;
                let source =
                    source.unwrap_or(file.canonicalize()?.to_str().context("UTF-8 path")?.into());
                let (rev, _, tag) = clip_revision(&app.store, &namespace, &source, &text)?;
                let (s, _) = app.store.commit_files(&[rev])?;
                app.receipt((s, tag))
            }
        }
        Command::Clip {
            text,
            source,
            namespace,
        } => {
            ensure!(app.grants.contains(&namespace), "namespace denied");
            let c = ingest(
                &mut app.store,
                &namespace,
                source.unwrap_or_else(|| hex::encode(hash(&text))),
                text,
            )?;
            app.receipt(c)
        }
        Command::Forget {
            logical,
            expected,
            format,
        } => {
            let selector: Hash = hex::decode(logical)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("expected 32-byte tag"))?;
            let p = app.store.prepare_scoped(selector, &app.grants)?;
            let d = p.plan().digest();
            let mut msg = format!(
                "targets={} plan={}\n",
                p.plan().targets.len(),
                hex::encode(d)
            );
            let mut report = json!({"plan":hex::encode(d),"targets":p.plan().targets.len()});
            if let Some(expected) = expected {
                ensure!(expected == hex::encode(d), "unexpected erasure plan");
                let (ws, actions) = app.store.affected_ids(&p)?;
                let n = p.plan().targets.len();
                let r = app
                    .store
                    .revoke_with(p, d, &mut Managed::new(&mut app.index, None)?)?;
                app.sync(false)?;
                report = json!({"plan":hex::encode(d),"seq":r.seq,"epoch":r.epoch,"journal":hex::encode(r.journal_hash),
 "erased_witness_ids":ws,"erased_units":n,"retired_action_ids":actions,"keys_destroyed":n,"projections_purged":true,
 "key_location":"same_file","prior_copies":"not_addressed","plaintext_unerasable":["host logs","prior backups","external exports"]});
                msg.push_str(&format!(
                    "revoked seq={} epoch={} journal={}\n",
                    r.seq,
                    r.epoch,
                    hex::encode(r.journal_hash)
                ));
            }
            if matches!(format, doctor::Format::Json) {
                let stamp = app.store.manifest(0)?;
                for chunk in format!("{report}\n").as_bytes().chunks(6000) {
                    app.store
                        .final_disclosure(&stamp, &[], chunk, &mut io::stdout().lock())?;
                }
                return Ok(());
            }
            emit(&app.store, &msg)
        }
        Command::Index {
            vectors: Some(path),
            vector_profile,
            ..
        } => pipe::vectors(&mut app, &path, vector_profile.map(hash)),
        Command::Index { rebuild, .. } => {
            if shadow {
                app.index.rebuild_shadow(&app.store, || {
                    gate.unlock()?;
                    // Do not wait indefinitely behind another writer waiting for the projection lock.
                    for _ in 0..500 {
                        match gate.try_lock() {
                            Ok(()) => return Ok(()),
                            Err(std::fs::TryLockError::WouldBlock) => {
                                std::thread::sleep(std::time::Duration::from_millis(2))
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    bail!("concurrent writer, retry rebuild")
                })?;
            } else {
                app.sync(rebuild)?;
            }
            emit(
                &app.store,
                &format!("searchable_s={}\n", app.index.manifest().input_seq),
            )
        }
        Command::Locate(r) => app.read("locate", r.request("locate")?, Host::Raw),
        Command::Collect(r) => app.read("collect", r.request("collect")?, Host::Raw),
        Command::Resolve(r) => app.read("resolve", r.request("resolve")?, Host::Raw),
        Command::Open(r) => app.read("open", r.request("open")?, Host::Raw),
        Command::Remember { json } => {
            let v = app.remember(&serde_json::from_str(&json)?, false)?;
            emit(&app.store, &format!("{v}\n"))
        }
        Command::Serve { allow_write, .. } => {
            gate.unlock()?;
            app.serve(allow_write, gate, &a.db, &a.trust)
        }
    }
}

#[test]
fn write_schema_fits_maximum_id() {
    let frame = json!({"jsonrpc":"2.0","id":"x".repeat(126),"result":tool_list(true)});
    let bytes = frame.to_string().len() + 1;
    assert!(bytes <= 6000, "{bytes}");
}
