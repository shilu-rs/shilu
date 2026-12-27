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
type Names = BTreeSet<String>;
#[derive(Parser)]
#[command(version, disable_help_subcommand = true)]
struct Args {
    #[arg(long)]
    db: PathBuf,
    #[arg(long)]
    trust: PathBuf,
    /// Host grants. Tool arguments can only narrow this list.
    #[arg(long, default_value = "file,clip", value_delimiter = ',')]
    allow: Vec<String>,
    #[command(subcommand)]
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
    Init,
    /// Check an offline store and existing projections read-only. Emit a JSON health report.
    Doctor(doctor::Options),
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
        #[arg(long)]
        logical: String,
        #[arg(long)]
        expected: Option<String>,
    },
    Verify {
        #[arg(long)]
        proof: Option<PathBuf>,
    },
    Index {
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
        /// Emit MCP tool results in the legacy text-only content field.
        #[arg(long)]
        mcp_text_only: bool,
    },
}
fn files(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in fs::read_dir(root)? {
        let e = e?;
        let ty = e.file_type()?;
        let path = e.path();
        if ty.is_dir() {
            files(&path, out)?
        } else if ty.is_file()
            && path.extension().is_some_and(|ext| {
                matches!(
                    ext.to_string_lossy().to_ascii_lowercase().as_str(),
                    "md" | "markdown" | "txt" | "text"
                )
            })
        {
            out.push(path)
        }
    }
    Ok(())
}
fn clip_revision(
    store: &Store,
    ns: &str,
    source: &str,
    text: &str,
) -> Result<(SourceRevision, Hash, Hash)> {
    let version = hex::encode(hash(text));
    let rev = SourceRevision::text(ns, source.as_bytes(), &version, text);
    let tag = store.tag("logical_record", ns, source.as_bytes())?;
    let idem = Wire::default()
        .bytes(&tag)
        .bytes(version.as_bytes())
        .digest();
    Ok((rev, idem, tag))
}
fn ingest(store: &mut Store, ns: &str, source: String, text: String) -> Result<(Id, Hash)> {
    let version = hex::encode(hash(&text));
    let mut rev = SourceRevision::text(ns, source.as_bytes(), &version, &text);
    let observed_us: Id = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?;
    for unit in &mut rev.units {
        for witness in &mut unit.witnesses {
            witness.observed = observed_us;
        }
    }
    let tag = store.tag("logical_record", ns, source.as_bytes())?;
    let idem = Wire::default()
        .bytes(&tag)
        .bytes(version.as_bytes())
        .digest();
    let receipt = store.commit_revision(&rev, idem)?;
    Ok((receipt.committed_s, tag))
}
fn emit(s: &Store, b: &str) -> Result<()> {
    s.final_disclosure(&s.manifest(0)?, &[], b.as_bytes(), &mut io::stdout().lock())
}
fn verify(store: &Store, proof: Option<PathBuf>) -> Result<()> {
    let v = store.verify()?;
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
    emit(
        store,
        &format!(
            "{msg}PASS seq={} root={} revisions={} live={} erased={} quotes={} bindings={} bytes={}\n",
            v.seq,
            hex::encode(v.root),
            v.revisions,
            v.live,
            v.erased,
            v.quotes,
            v.bindings,
            v.bytes
        ),
    )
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
    })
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
        if self.store.manifest(shilu_read::VERSION)? != *self.index.manifest() {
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
    fn remember_text(&mut self, a: &Value) -> Result<Value> {
        let text = |k: &str| {
            a[k].as_str()
                .filter(|s| !s.is_empty())
                .context("required string")
        };
        let integer = |k: &str| {
            a.get(k)
                .map(|v| v.as_i64().context("expected integer"))
                .transpose()
        };
        let optional = |k: &str| a.get(k).map(|_| text(k)).transpose();
        let op = match optional("op")?.unwrap_or("ASSERT") {
            "ASSERT" => Op::Assert,
            "RETIRE" => Op::Retire,
            "CHALLENGE" => Op::Challenge,
            "REINSTATE" => Op::Reinstate,
            _ => bail!("op"),
        };
        let from = match integer("valid_at")? {
            Some(t) => t,
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_micros()
                .try_into()?,
        };
        let to = integer("valid_to")?;
        let target = integer("target")?;
        let scope = text("scope")?;
        let subject = self.store.subject(text("subject")?)?;
        let key = text("key")?;
        let actor = self.store.tag("actor", "", b"owner")?;
        let (_, root) = self.store.current()?;
        let id = self.store.next_action()?;
        let build = |w, known| AuthorityAction {
            id,
            known,
            scope: scope.into(),
            subject,
            key: key.into(),
            op,
            actor,
            authority: 1,
            policy: w,
            basis: w,
            value: (op == Op::Assert).then_some(w),
            target,
            from,
            to,
        };
        let (c, w, logical) = {
            let quote = text("text")?;
            ensure!(
                !quote.trim().is_empty() && quote.len() <= 4096,
                "expected one text witness"
            );
            let ns = optional("namespace")?.unwrap_or("clip");
            ensure!(self.grants.contains(ns), "policy");
            let default_source = hex::encode(hash(quote));
            let source = optional("source")?.unwrap_or(&default_source);
            let (rev, idem, tag) = clip_revision(&self.store, ns, source, quote)?;
            let (receipt, w) = self.store.append_text_authority(&rev, idem, root, build)?;
            (receipt, w, Some(hex::encode(tag)))
        };
        self.sync(false)?;
        let mut receipt = json!({"committed_s":c.committed_s,"searchable_s":self.index.manifest().input_seq,"action":id,"witness":w});
        if let Some(tag) = logical {
            receipt["logical"] = json!(tag);
        }
        Ok(receipt)
    }
    fn remember(&mut self, a: &Value) -> Result<Value> {
        if a.get("text").is_some() {
            ensure!(
                ["witness", "expected_head_w", "expected_sha256"]
                    .iter()
                    .all(|k| a.get(k).is_none()),
                "choose text or a witness with preconditions"
            );
            return self.remember_text(a);
        }
        let text = |k: &str| {
            a[k].as_str()
                .filter(|s| !s.is_empty())
                .context("required string")
        };
        let w = a["witness"].as_i64().context("witness")?;
        let info = self.store.info(w)?.context("unavailable")?;
        ensure!(
            self.grants.contains(&info.ns) && info.access == "local" && info.kind == 1,
            "policy"
        );
        let op_name = a["op"].as_str().unwrap_or("ASSERT");
        let op = match op_name {
            "ASSERT" => Op::Assert,
            "RETIRE" => Op::Retire,
            "CHALLENGE" => Op::Challenge,
            "REINSTATE" => Op::Reinstate,
            "SUPERSEDE" => Op::Assert,
            _ => bail!("op"),
        };
        let expected_head_w = a["expected_head_w"].as_i64();
        let expected_sha256 = a["expected_sha256"]
            .as_str()
            .map(|s| {
                let bytes = hex::decode(s).context("expected_sha256")?;
                ensure!(
                    bytes.len() == 32,
                    "expected_sha256 must be 64 hex characters"
                );
                Ok::<Hash, anyhow::Error>(bytes.try_into().expect("checked length"))
            })
            .transpose()?;
        let expectation = AuthorityExpectation {
            head_w: expected_head_w,
            sha256: expected_sha256,
        };
        let (s, root) = self.store.current()?;
        let first_id = self.store.next_action()?;
        let valid_at = a["valid_at"].as_i64().unwrap_or(0);
        let target = a["target"].as_i64();
        ensure!(
            op_name != "SUPERSEDE"
                || target.is_some()
                || expected_head_w.is_some()
                || expected_sha256.is_some(),
            "SUPERSEDE requires target, expected_head_w, or expected_sha256"
        );
        let action = AuthorityAction {
            id: first_id,
            known: s + 1,
            scope: text("scope")?.into(),
            subject: self.store.subject(text("subject")?)?,
            key: text("key")?.into(),
            op,
            actor: self.store.tag("actor", "", b"owner")?,
            authority: 1,
            policy: w,
            basis: w,
            value: Some(w),
            target: None,
            from: valid_at,
            to: a["valid_to"].as_i64(),
        };
        let (actions, result_action, retired_action) = if op_name == "SUPERSEDE" {
            let retire = AuthorityAction {
                id: first_id,
                known: s + 1,
                scope: action.scope.clone(),
                subject: action.subject,
                key: action.key.clone(),
                op: Op::Retire,
                actor: action.actor,
                authority: action.authority,
                policy: action.policy,
                basis: action.basis,
                value: None,
                target,
                from: action.from,
                to: None,
            };
            let assert = AuthorityAction {
                id: first_id + 1,
                ..action
            };
            let retire_id = retire.id;
            (vec![retire, assert.clone()], assert.id, Some(retire_id))
        } else {
            let action = AuthorityAction {
                value: (op == Op::Assert).then_some(w),
                target,
                ..action
            };
            (vec![action.clone()], action.id, None)
        };
        let c = self.store.append_authority_batch_at(
            &actions,
            root,
            expectation,
            a["valid_at"].as_i64(),
        )?;
        self.sync(false)?;
        let mut result = json!({"committed_s":c.committed_s,"searchable_s":self.index.manifest().input_seq,"action":result_action});
        if let Some(retired_action) = retired_action {
            result["retired_action"] = json!(retired_action);
        }
        Ok(result)
    }
    fn rpc(&mut self, input: Value, write: bool) -> Result<()> {
        let id = &input["id"];
        let method = input["method"].as_str().context("method")?;
        let args = &input["params"];
        let result = match method {
            "initialize" => {
                json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"shilu","version":env!("CARGO_PKG_VERSION")}})
            }
            "ping" => json!({}),
            "tools/list" => {
                let mut tools = vec![];
                for (n, description) in [
                    ("locate", "Find matching sources and witness IDs."),
                    (
                        "resolve",
                        "Check a decision by scope, subject, key and time.",
                    ),
                    ("collect", "Gather matching evidence across sources."),
                    ("open", "Read original text by witness ID or byte range."),
                    ("remember", "Record a decision or change its status."),
                ] {
                    if n == "remember" && !write {
                        continue;
                    }
                    let mut schema = json!({"type":"object","properties":{"query":{"type":"string"},"subject":{"type":"string"},"scope":{"type":"string"},"key":{"type":"string"},"witness":{"type":"integer"},"witnesses":{"type":"array","items":{"type":"integer"},"minItems":1,"maxItems":32},"namespaces":{"type":"array","items":{"type":"string"}},"valid_at":{"type":"integer"},"known_at":{"type":"integer"},"external_coverage":{"type":"string"},"budget":{"type":"integer","maximum":6000},"candidate_pool":{"type":"integer","minimum":1,"maximum":512},"limit":{"type":"integer","minimum":1,"maximum":64},"start":{"type":"integer"},"before":{"type":"integer","maximum":16},"after":{"type":"integer","maximum":16},"kind":{"type":"integer"},"offset":{"type":"integer"},"length":{"type":"integer"},"cursor":{"type":"string"},"time_from":{"type":"integer"},"time_to":{"type":"integer"},"strict_time":{"type":"boolean"},"order":{"enum":["relevance","recent","scan"]},"collapse":{"enum":["none","source","revision_chain"]},"max_per_family":{"type":"integer","minimum":1,"maximum":32},"fields":{"enum":["excerpt","index","outline"]},"perspective_in":{"type":"array","items":{"type":"string"}}}});
                    if n == "open" {
                        let props = schema["properties"].as_object_mut().unwrap();
                        for key in [
                            "subject",
                            "scope",
                            "key",
                            "candidate_pool",
                            "order",
                            "max_per_family",
                            "fields",
                        ] {
                            props.remove(key);
                        }
                        props.insert("page_token".into(), json!({"type":"string"}));
                        props.insert("ranges".into(), json!({"type":"array","minItems":1,"maxItems":32,
                            "items":{"type":"object","properties":{"w":{"type":"integer","minimum":1},
                            "offset":{"type":"integer","minimum":0},"length":{"type":"integer","minimum":1,"maximum":6000}},
                            "required":["w","offset","length"],"additionalProperties":false}}));
                    } else {
                        // Advertise open-only coordinates once to fit the 6000-byte frame.
                        for key in ["witness", "witnesses", "before", "after"] {
                            schema["properties"].as_object_mut().unwrap().remove(key);
                        }
                    }
                    if n == "remember" {
                        schema = json!({"type":"object","properties":{"scope":{"type":"string"},"subject":{"type":"string"},"key":{"type":"string"},"witness":{"type":"integer"},"op":{"enum":["ASSERT","RETIRE","CHALLENGE","REINSTATE","SUPERSEDE"]},"target":{"type":"integer"},"valid_at":{"type":"integer"},"valid_to":{"type":"integer"},"expected_head_w":{"type":"integer"},"expected_sha256":{"type":"string","pattern":"^[0-9A-Fa-f]{64}$"}},"required":["scope","subject","key"],"oneOf":[{"required":["text"]},{"required":["witness"]}]});
                        for k in ["text", "source", "namespace"] {
                            schema["properties"][k] = json!({"type":"string"});
                        }
                    }
                    let read = n != "remember";
                    tools.push(
                        json!({"name":n,"description":description,"inputSchema":schema,
                        "annotations":{"readOnlyHint":read,"idempotentHint":read,
                            "destructiveHint":false,"openWorldHint":false}}),
                    )
                }
                json!({"tools":tools})
            }
            "tools/call" => {
                let op = args["name"].as_str().context("name")?;
                if op == "remember" {
                    ensure!(write, "disabled");
                    let receipt = self.remember(&args["arguments"])?;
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
                    return self.read(
                        op,
                        serde_json::from_value(args["arguments"].clone())?,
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
            let input: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
            if input.get("id").is_none() && input.get("method").is_some() {
                continue;
            }
            let mut id = input["id"].clone();
            let valid = (id.is_number() || id.is_string()) && id.to_string().len() <= 128;
            if !valid {
                id = Value::Null;
            }
            // Invalid frames never acquire the gate. Release a successful lock
            // even if reopening the index or processing the request fails.
            let result = if valid && input["jsonrpc"] == "2.0" {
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
                    let same = cfg!(unix) && prior.as_ref() == Some(&files);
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
                    self.rpc(input, write)
                })();
                gate.unlock()?;
                result
            } else {
                Err(anyhow::anyhow!("invalid request"))
            };
            if result.is_err() {
                // No evidence on this path. Availability of the head cannot be a
                // prerequisite for reporting that it is currently unavailable.
                println!(
                    "{}",
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"invalid or unavailable"}})
                );
            }
        }
        Ok(())
    }
}
fn main() -> Result<std::process::ExitCode> {
    let a = Args::parse();
    if let Command::Doctor(options) = a.command {
        return doctor::run(&a.db, &a.trust, a.allow.into_iter().collect(), options);
    }
    run(a)?;
    Ok(std::process::ExitCode::SUCCESS)
}
fn run(a: Args) -> Result<()> {
    let dir = location(&a.db);
    if matches!(a.command, Command::Init) {
        Store::init(&a.db, &a.trust, [0; 32])?;
        return Ok(());
    }
    // Outermost lock for the entire CLI operation, including auto-parent planning,
    // projection updates and final disclosure. Never hold it across idle stdio.
    #[cfg(unix)]
    let gate = fs::File::open(&a.trust)?;
    #[cfg(not(unix))]
    let gate = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(a.trust.join("cli.lock"))?;
    if matches!(
        a.command,
        Command::Index { .. }
            | Command::Import { .. }
            | Command::Clip { .. }
            | Command::Remember { .. }
            | Command::Forget { .. }
    ) {
        gate.lock()?;
    } else {
        gate.lock_shared()?;
    }
    if matches!(a.command, Command::Index { recover: true, .. }) {
        let mut index = Index::open(&dir)?;
        Store::recover(&a.db, &a.trust, &mut Managed::new(&mut index, None)?)?;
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
    if let Command::Verify { proof } = a.command {
        return verify(&store, proof);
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
    let index = Index::open(&dir)?;
    let prior = index.manifest().builder_version;
    if prior != 0 && prior != shilu_read::VERSION {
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
        mcp_text_only: matches!(
            &a.command,
            Command::Serve {
                mcp_text_only: true,
                ..
            }
        ),
    };
    match a.command {
        Command::Init
        | Command::Doctor(_)
        | Command::Verify { .. }
        | Command::View { .. }
        | Command::Memo { .. } => unreachable!(),
        Command::Import {
            file,
            dir,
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
                let mut paths = vec![];
                files(&root, &mut paths)?;
                paths.sort();
                let mut n = 0;
                for file in paths {
                    let text = fs::read_to_string(&file)?;
                    if text.is_empty() {
                        continue;
                    }
                    ingest(
                        &mut app.store,
                        &namespace,
                        file.canonicalize()?.to_str().context("UTF-8 path")?.into(),
                        text,
                    )?;
                    n += 1;
                }
                app.sync(false)?;
                emit(
                    &app.store,
                    &format!(
                        "files={n} searchable_s={}\n",
                        app.index.manifest().input_seq
                    ),
                )
            } else {
                let file = file.context("file")?;
                let text = fs::read_to_string(&file)?;
                let source =
                    source.unwrap_or(file.canonicalize()?.to_str().context("UTF-8 path")?.into());
                let c = ingest(&mut app.store, &namespace, source, text)?;
                app.receipt(c)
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
        Command::Forget { logical, expected } => {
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
            if let Some(expected) = expected {
                ensure!(expected == hex::encode(d), "unexpected erasure plan");
                let r = app
                    .store
                    .revoke_with(p, d, &mut Managed::new(&mut app.index, None)?)?;
                app.sync(false)?;
                msg.push_str(&format!(
                    "revoked seq={} epoch={} journal={}\n",
                    r.seq,
                    r.epoch,
                    hex::encode(r.journal_hash)
                ));
            }
            emit(&app.store, &msg)
        }
        Command::Index {
            vectors: Some(path),
            vector_profile,
            ..
        } => pipe::vectors(&mut app, &path, vector_profile.map(hash)),
        Command::Index { rebuild, .. } => {
            app.sync(rebuild)?;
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
            let v = app.remember(&serde_json::from_str(&json)?)?;
            emit(&app.store, &format!("{v}\n"))
        }
        Command::Serve { allow_write, .. } => {
            gate.unlock()?;
            app.serve(allow_write, gate, &a.db, &a.trust)
        }
    }
}
