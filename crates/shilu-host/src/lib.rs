//! Offline host boundary. Only the executable can open or mutate a store.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use shilu_core::{Hash, hash};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};
pub mod codec;
mod config;
pub mod profile;
pub mod schedule;
pub mod sessions;
pub mod sync;
pub mod zip;
pub use sync::{Counts, coverage};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Keyed,
    File,
    Vault,
}
pub enum Head {
    Live(i64),
    Revoked,
    Absent,
}
pub struct Record {
    pub mode: Mode,
    pub key: Hash,
    pub revision: shilu_core::SourceRevision,
}
impl Record {
    fn parse(v: Value, mode: Mode) -> Result<Self> {
        let field = |k: &str| v[k].as_str().context("record field");
        let source = field("source")?;
        let mut revision = shilu_core::SourceRevision::text(
            field("namespace")?,
            source.as_bytes(),
            field("version")?,
            field("text")?,
        );
        let u = &mut revision.units[0];
        u.logical = v["logical"].as_str().unwrap_or(source).as_bytes().into();
        u.family = v["family"].as_str().unwrap_or(source).as_bytes().into();
        if let Some(meta) = v.get("private_meta") {
            u.private = serde_json::to_vec(meta)?;
        }
        for w in &mut u.witnesses {
            w.observed = v["observed_us"].as_i64().context("observation")?;
            w.occurred.0 = v["occurred_from"].as_i64();
        }
        let key = shilu_core::Wire::default()
            .bytes(b"jsonl/v1")
            .bytes(revision.namespace.as_bytes())
            .i(0)
            .bytes(&revision.source)
            .bytes(revision.version.as_bytes())
            .digest();
        Ok(Self { mode, key, revision })
    }
}
pub trait KernelPort {
    fn open(&mut self, db: &Path, trust: &Path, init: bool) -> Result<()>;
    fn store_id(&self) -> Result<Hash>;
    fn cursor_tag(&self, path_key: &str, mark: &Value) -> Result<String>;
    fn head(&self, ns: &str, source: &str) -> Result<Head>;
    fn legacy_head(&self, ns: &str, source: &str, mark: &Value) -> Result<bool>;
    fn submit(&mut self, rows: Vec<Record>) -> Result<usize>;
    fn finish(&mut self) -> Result<()>;
    fn health(&self, db: &Path, trust: &Path) -> Result<Value>;
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}
fn sha(s: impl AsRef<[u8]>) -> String {
    hex::encode(hash(s))
}
fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros() as i64
}
fn envpath(k: &str, fallback: PathBuf) -> PathBuf {
    std::env::var_os(k).filter(|s| !s.is_empty()).map(PathBuf::from).unwrap_or(fallback)
}
fn remove(p: &Path) -> Result<()> {
    if p.try_exists()? {
        fs::remove_file(p)?
    }
    Ok(())
}
fn mkdir(p: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.recursive(true).create(p)?;
    Ok(())
}
fn atomic(p: &Path, data: &[u8]) -> Result<()> {
    ensure!(!p.is_symlink());
    mkdir(p.parent().context("parent")?)?;
    let tmp = p.with_added_extension(format!("{}.{}.tmp", std::process::id(), now()));
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.create_new(true).write(true).open(&tmp)?;
    let r = (|| -> Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, p)?;
        Ok(())
    })();
    if r.is_err() {
        let _ = remove(&tmp);
    }
    r
}
fn load_json(p: &Path) -> Result<Value> {
    ensure!(!p.is_symlink());
    codec::unique(&fs::read_to_string(p)?)
}
pub struct Beacon(PathBuf);
impl Beacon {
    pub fn new(db: &Path, store_id: &str, client: &str, allow: &BTreeSet<String>, write: bool) -> Result<Self> {
        let db = db.canonicalize()?;
        let key = sha(serde_json::to_vec(&(client, &db, store_id, allow, write))?);
        Ok(Self(db.with_added_extension(format!("host_beacon.{key}.json"))))
    }
    pub fn record(&self, version: &str, read: bool) -> Result<()> {
        atomic(
            &self.0,
            &serde_json::to_vec(&json!({"handshake":true,"first_read":read,
            "timestamp_utc":codec::utc(now()/1000000),"protocol_version":version}))?,
        )
    }
    pub fn state(&self, config: Option<&Path>) -> Value {
        let modified = |p: &Path| p.metadata().and_then(|m| m.modified()).ok();
        let fresh = config.is_none_or(|p| modified(&self.0).zip(modified(p)).is_some_and(|(b, c)| b >= c));
        if fresh
            && let Ok(v) = load_json(&self.0)
            && v["handshake"] == true
            && v["protocol_version"].is_string()
        {
            return json!({"handshake":true,"first_read":v["first_read"]==true,"protocol_version":v["protocol_version"]});
        }
        json!({"handshake":false,"first_read":false})
    }
}
pub struct ContextPaths {
    store_id: String,
    db_given: bool,
    trust_given: bool,
    home: PathBuf,
    dir: PathBuf,
    db: PathBuf,
    trust: PathBuf,
}
#[derive(Clone, clap::Args)]
pub struct Flags {
    #[arg(long)]
    json: bool,
    #[arg(long)]
    dry_run: bool,
}
#[derive(Clone, Default, clap::Args)]
#[group(skip)]
pub struct Connect {
    #[arg(long, default_value = "all")]
    host: String,
    #[arg(long)]
    allow: Option<String>,
    #[arg(skip)]
    initial_allow: Option<String>,
    #[arg(long)]
    allow_write: bool,
    #[arg(long)]
    install_rule: bool,
    #[arg(long)]
    disable_competing_memory: bool,
    #[arg(long)]
    disconnect: bool,
}
#[derive(Clone, clap::Args)]
#[group(skip)]
pub struct Sync {
    #[arg(long)]
    dir: Vec<PathBuf>,
    /// Repeat for each local kind:path, including chatgpt:export.zip and claude:conversations.json.
    #[arg(long)]
    source: Vec<String>,
}
#[derive(clap::Subcommand)]
pub enum Command {
    /// Initialize, connect detected hosts, and sync local sources.
    Onboard {
        #[command(flatten)]
        flags: Flags,
        #[command(flatten)]
        connect: Connect,
        #[command(flatten)]
        sync: Sync,
        #[arg(long)]
        no_schedule: bool,
        #[arg(long)]
        non_interactive: bool,
    },
    /// Configure local MCP hosts.
    Connect {
        #[command(flatten)]
        flags: Flags,
        #[command(flatten)]
        connect: Connect,
    },
    /// Capture configured sources, retaining missing witnesses.
    Sync {
        #[command(flatten)]
        flags: Flags,
        #[command(flatten)]
        sync: Sync,
        #[arg(long)]
        install_schedule: bool,
    },
    /// Inspect store, host connections and coverage.
    Status(Flags),
    /// Disconnect hosts and remove schedules. Keeps the local store by default.
    Uninstall {
        #[command(flatten)]
        flags: Flags,
        #[arg(long)]
        purge_data: bool,
    },
}
impl Command {
    pub fn run(
        mut self,
        db: Option<PathBuf>,
        trust: Option<PathBuf>,
        grants: Option<Vec<String>>,
        port: &mut dyn KernelPort,
    ) -> Result<()> {
        if let Some(allow) = grants
            && let Self::Connect { connect, .. } | Self::Onboard { connect, .. } = &mut self
        {
            ensure!(connect.allow.is_none(), "duplicate --allow");
            connect.allow = Some(allow.join(","));
        }
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .context("home directory")?;
        let default = home.join(".shilu");
        let (db_given, trust_given) = (db.is_some(), trust.is_some());
        let db = std::path::absolute(db.unwrap_or_else(|| default.join("canonical.db")))?;
        let dir = db.parent().context("store directory")?.to_owned();
        let trust = std::path::absolute(trust.unwrap_or_else(|| dir.join("trust")))?;
        let mut ctx = ContextPaths { store_id: String::new(), home, dir, db, trust, db_given, trust_given };
        let flags = match &self {
            Self::Onboard { flags, .. }
            | Self::Connect { flags, .. }
            | Self::Sync { flags, .. }
            | Self::Uninstall { flags, .. }
            | Self::Status(flags) => flags,
        };
        let dry = flags.dry_run;
        let mut report = json!({});
        match &self {
            Self::Uninstall { purge_data, .. } => {
                ensure!(
                    !purge_data
                        || ctx.dir == default
                            && ctx.db == default.join("canonical.db")
                            && ctx.trust == default.join("trust")
                            && !default.is_symlink(),
                    "purge only supports the default data directory"
                );
                if !dry {
                    schedule::apply(&ctx, false)?
                }
                let o = Connect { host: "all".into(), disconnect: true, ..Default::default() };
                report = config::hosts(&ctx, Some(&o), dry)?;
                if !dry && *purge_data && default.exists() {
                    ensure!(
                        !ctx.db.is_symlink()
                            && !ctx.trust.is_symlink()
                            && port.health(&ctx.db, &ctx.trust)?["ok"] == true,
                        "unverified store"
                    );
                    fs::remove_dir_all(default)?
                }
                report["retained"] = json!(!purge_data || dry);
            }
            Self::Connect { connect, .. } => report = config::hosts(&ctx, Some(connect), dry)?,
            Self::Status(_) => {
                let health = port.health(&ctx.db, &ctx.trust).unwrap_or_else(|_| json!({"ok":false}));
                ctx.store_id = health["store_id"].as_str().unwrap_or_default().to_owned();
                report = config::hosts(&ctx, None, true)?;
                report["sync"] = sync::water(&ctx.dir).unwrap_or_else(|_| json!({"status":"failed"}));
                report["store"] = health;
            }
            Self::Sync { sync, .. } | Self::Onboard { sync, .. } => {
                let onboard = matches!(self, Self::Onboard { .. });
                let inferred = if onboard { sync::validate_explicit(&ctx, sync)? } else { None };
                let install = matches!(
                    self,
                    Self::Onboard { no_schedule: false, .. } | Self::Sync { install_schedule: true, .. }
                );
                let mut guard = None;
                if !dry {
                    mkdir(&ctx.dir)?;
                    let p = ctx.db.with_added_extension("watch.lock");
                    ensure!(!p.is_symlink());
                    let f = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(p)?;
                    f.try_lock().context("watcher busy")?;
                    guard = Some(f);
                    if install {
                        schedule::apply(&ctx, false)?
                    }
                    port.open(&ctx.db, &ctx.trust, onboard).inspect_err(|_| {
                        if ctx.db.is_file() {
                            sync::failed(&ctx)
                        }
                    })?;
                    ctx.store_id = hex::encode(port.store_id()?);
                }
                if let Self::Onboard { connect, .. } = &self {
                    ensure!(!connect.disconnect);
                    let mut scoped = connect.clone();
                    if scoped.allow.is_none() {
                        scoped.initial_allow = inferred;
                    }
                    report = config::hosts(&ctx, Some(&scoped), dry)?
                }
                report["sync"] = sync::run(&ctx, sync, port, dry, onboard).inspect_err(|_| {
                    if !dry {
                        sync::failed(&ctx)
                    }
                })?;
                if install && !dry {
                    schedule::apply(&ctx, true)?;
                    report["scheduled"] = json!(true)
                }
                drop(guard);
            }
        }
        report["dry_run"] = json!(dry);
        report["extensions"] = profile::extensions();
        report["hardware"] = profile::info(&ctx, &report);
        if report["sync"]["needs_parsers_hint"] == true && report["extensions"]["parsers"] != true {
            report["parsers_hint"] = json!("uv tool install shilu-parsers")
        }
        if flags.json {
            println!("{report}")
        } else {
            let hosts = array(&report["hosts"]);
            let labels = hosts
                .iter()
                .filter_map(|h| Some(format!("{}={}", h["host"].as_str()?, h["status"].as_str()?)))
                .collect::<Vec<_>>();
            if dry {
                println!("Preview only")
            }
            if !labels.is_empty() {
                println!("{}", labels.join(", "))
            }
            for h in hosts {
                if h["configured"] == true || h.get("snippet").is_some() {
                    println!(
                        "{} readable={} (may_leave_device: model locality unverified)",
                        h["host"], h["readable_namespaces"]
                    );
                }
                if let Some(s) = h.get("snippet") {
                    println!("{} {s}", h["host"])
                }
            }
            if let Some(w) = report["competing_memory"].as_array().filter(|a| !a.is_empty()) {
                println!("Competing memory {}", json!(w))
            }
            if let Some(s) = report.get("store") {
                println!("Store {s}")
            }
            if let Some(s) = report.get("sync") {
                if let Some(namespaces) = s["namespaces"].as_object() {
                    for (name, c) in namespaces {
                        let fixed =
                            ["status", "sources", "scanned", "imported", "unchanged", "needs_parsers_hint"];
                        let mut gaps = vec![];
                        for (k, v) in c.as_object().into_iter().flatten() {
                            if !fixed.contains(&k.as_str())
                                && (v.as_u64().unwrap_or(0) > 0 || v.as_object().is_some_and(|m| !m.is_empty()))
                            {
                                gaps.push(format!("{k}={v}"))
                            }
                        }
                        let gaps = gaps.join(" ");
                        println!(
                            "{name} {} sources, {} imported, {} unchanged, {} {gaps}",
                            c["sources"],
                            c["imported"],
                            c["unchanged"],
                            c["status"].as_str().unwrap_or("unknown")
                        );
                    }
                    if let Some(b) = s.get("chatgpt_branch_scope") {
                        println!(
                            "chatgpt branch_scope={} (current_node only; omitted_nodes={} invalid={})",
                            b["status"].as_str().unwrap_or("unknown"),
                            b["omitted_branch_nodes"],
                            b["invalid_selection_conversations"]
                        );
                    }
                } else if s["status"] == "failed" {
                    println!("Sync report unavailable")
                }
            }
            println!("Recommended {}", report["hardware"]["recommended_tier"].as_str().unwrap_or("light_text"));
            for warning in array(&report["hardware"]["warnings"]).iter().filter(|v| *v != "competing_memory") {
                println!("Warning {warning}");
            }
            if matches!(self, Self::Status(_)) {
                println!("Extensions {}", report["extensions"])
            }
            if let Some(h) = report["parsers_hint"].as_str() {
                let visual = if report["hardware"]["recommended_tier"] == "visual_multimodal" {
                    " (optional vision: wemm-omni-embed)"
                } else {
                    ""
                };
                println!("{h}{visual}")
            }
        }
        ensure!(
            !report["sync"]["namespaces"].as_object().is_some_and(|m| m.values().any(|c| c["status"] == "failed"))
                || matches!(self, Self::Status(_)),
            "sync incomplete"
        );
        Ok(())
    }
}
