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

pub trait KernelPort {
    fn open(&mut self, db: &Path, trust: &Path, init: bool) -> Result<()>;
    fn store_id(&self) -> Result<Hash>;
    fn head(&self, ns: &str, source: &str) -> Result<Option<i64>>;
    fn legacy_head(&self, ns: &str, source: &str, mark: &Value) -> Result<bool>;
    fn submit(&mut self, rows: Vec<Value>, files: bool) -> Result<usize>;
    fn finish(&mut self) -> Result<()>;
    fn health(&self, db: &Path, trust: &Path) -> Result<Value>;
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
pub fn beacon(db: &Path, version: Option<&str>) -> Result<()> {
    let version = version.filter(|s| matches!(*s, "2024-11-05" | "2025-03-26")).unwrap_or("2025-06-18");
    atomic(
        &db.parent().context("parent")?.join("host_beacon.json"),
        &serde_json::to_vec(&json!({"timestamp_utc":codec::utc(now()/1000000),"protocol_version":version}))?,
    )
}
pub struct ContextPaths {
    db_given: bool,
    trust_given: bool,
    home: PathBuf,
    dir: PathBuf,
    db: PathBuf,
    trust: PathBuf,
}
#[derive(clap::Args)]
pub struct Flags {
    #[arg(long)]
    json: bool,
    #[arg(long)]
    dry_run: bool,
}
#[derive(clap::Args)]
#[group(skip)]
pub struct Connect {
    #[arg(long, default_value = "all")]
    host: String,
    #[arg(long)]
    allow: Option<String>,
    #[arg(long)]
    allow_write: bool,
    #[arg(long)]
    install_rule: bool,
    #[arg(long)]
    disable_competing_memory: bool,
    #[arg(long)]
    disconnect: bool,
}
#[derive(clap::Args)]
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
        let ctx = ContextPaths { home, dir, db, trust, db_given, trust_given };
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
                let o = Connect {
                    host: "all".into(),
                    disconnect: true,
                    allow: None,
                    allow_write: false,
                    install_rule: false,
                    disable_competing_memory: false,
                };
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
                report = config::hosts(&ctx, None, true)?;
                report["sync"] = sync::water(&ctx.dir).unwrap_or_else(|_| json!({"status":"failed"}));
                report["store"] = port.health(&ctx.db, &ctx.trust).unwrap_or_else(|_| json!({"ok":false}));
            }
            Self::Sync { sync, .. } | Self::Onboard { sync, .. } => {
                let onboard = matches!(self, Self::Onboard { .. });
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
                }
                if let Self::Onboard { connect, .. } = &self {
                    ensure!(!connect.disconnect);
                    report = config::hosts(&ctx, Some(connect), dry)?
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
        let hosts = report["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| Some(format!("{}={}", h["host"].as_str()?, h["status"].as_str()?)))
            .collect::<Vec<_>>();
        if flags.json {
            println!("{report}")
        } else {
            if dry {
                println!("Preview only")
            }
            if !hosts.is_empty() {
                println!("{}", hosts.join(", "))
            }
            for h in report["hosts"].as_array().into_iter().flatten() {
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
                        let gaps = c
                            .as_object()
                            .into_iter()
                            .flatten()
                            .filter(|(k, v)| {
                                !matches!(
                                    k.as_str(),
                                    "status"
                                        | "sources"
                                        | "scanned"
                                        | "imported"
                                        | "unchanged"
                                        | "needs_parsers_hint"
                                ) && (v.as_u64().is_some_and(|n| n > 0)
                                    || v.as_object().is_some_and(|m| !m.is_empty()))
                            })
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        println!(
                            "{name} {} sources, {} imported, {} unchanged, {} {gaps}",
                            c["sources"],
                            c["imported"],
                            c["unchanged"],
                            c["status"].as_str().unwrap_or("unknown")
                        );
                    }
                } else if s["status"] == "failed" {
                    println!("Sync report unavailable")
                }
            }
            println!("Recommended {}", report["hardware"]["recommended_tier"].as_str().unwrap_or("light_text"));
            for warning in report["hardware"]["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|v| *v != "competing_memory")
            {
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
