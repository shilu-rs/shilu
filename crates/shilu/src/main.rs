use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use shilu_core::ProjectionManifest;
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
#[derive(clap::Args, Default)]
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
#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Host(shilu_host::Command),
    Init,
    /// Read a scoped projection request from stdin (protocol 1).
    Export,
    /// Check an action binding and its dependency digest under the read lock.
    Execute,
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
        agent: bool,
        #[arg(long)]
        json: String,
    },
    Forget {
        #[arg(long, value_enum, default_value = "line")]
        format: doctor::Format,
        #[arg(long, required_unless_present = "witness", conflicts_with = "witness")]
        logical: Option<String>,
        #[arg(long)]
        witness: Option<Id>,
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
        #[arg(long,conflicts_with_all=["drop_extra_indexes","rebuild","recover"])]
        optimize_canonical: bool,
        #[arg(long,conflicts_with_all=["rebuild","recover"])]
        drop_extra_indexes: bool,
        #[arg(long)]
        rebuild: bool,
        #[arg(long)]
        recover: bool,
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
mod app;
mod ingest;
mod mcp;
use app::*;
use ingest::*;
#[cfg(test)]
use mcp::*;
struct App {
    locate_cut: Option<Id>,
    store: Store,
    index: Index,
    grants: Names,
    mcp_text_only: bool,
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
        allow: allow
            .unwrap_or_else(|| vec!["file".into(), "clip".into()])
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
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
        Command::Execute
            | Command::Verify {
                dependencies: true,
                ..
            }
    ) {
        return Ok(receipts::run(a));
    }
    let _timing = shilu_store::timing::start(match a.command {
        Command::Index { .. } => "index",
        Command::Verify { .. } => "verify",
        Command::Forget { .. } => "forget",
        _ => "",
    });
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
fn reader_index(dir: &Path, s: &Store) -> Result<Index> {
    if let Ok(i) = Index::open_reader(dir)
        && i.current_reader(s)?
    {
        return Ok(i);
    }
    Index::open(dir)?.sync(s)?;
    Index::open_reader(dir)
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
    let parsed = match &a.command {
        Command::Import {
            jsonl: Some(path), ..
        } => Some(pipe::parse(path)?),
        _ => None,
    };
    let gate = cli_gate(&a.trust)?;
    use Command::{Clip, Forget, Import, Remember, Serve};
    // Rebuild uses a shared lock until publication. Serve locks each RPC separately.
    let (exclusive, writer, mcp_text_only) = match &a.command {
        Import { .. } | Clip { .. } | Remember { .. } | Forget { .. } => (true, true, true),
        Command::Index {
            rebuild, recover, ..
        } => (!rebuild || *recover, false, true),
        Serve {
            allow_write,
            mcp_structured,
            ..
        } => (false, *allow_write, !mcp_structured),
        _ => (false, false, true),
    };
    if exclusive {
        gate.lock()?;
    } else {
        gate.lock_shared()?;
    }
    let withdraw = |store: Hash, revisions| {
        let cache = shilu_host::sync::cache(&a.db, &store)?;
        if cache.try_exists()? {
            shilu_host::sync::purge(&cache, revisions)?;
        }
        Ok(())
    };
    if matches!(a.command, Command::Index { recover: true, .. }) {
        let mut index = Index::open(&dir)?;
        Store::recover(
            &a.db,
            &a.trust,
            &mut Managed::new(&mut index, None)?.with_withdrawal(withdraw),
        )?;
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
    let store = Store::open(&a.db, &a.trust, writer)?;
    if let Command::Verify { proof, .. } = a.command {
        return verify(&store, &dir, proof);
    }
    let grants: Names = a.allow.into_iter().collect();
    if matches!(a.command, Command::Export) {
        let q = serde_json::from_reader(io::Read::take(io::stdin(), 1024 * 1024))?;
        let head = store.manifest(LEXICAL_VERSION)?;
        let mut out = store.export(&q, &grants)?;
        ensure!(head == store.manifest(LEXICAL_VERSION)?, "head changed");
        out["searchable_s"] = json!(if dir.join("read.db").exists()
            && Index::open_reader(&dir)?.current_reader(&store)?
        {
            head.input_seq
        } else {
            0
        });
        if let shilu_store::Export::Diagnostics {
            client_name,
            allow_write,
        } = q
        {
            let b = shilu_host::Beacon::new(
                &a.db,
                &hex::encode(head.store_id),
                client_name.as_deref().unwrap_or(""),
                &grants,
                allow_write.unwrap_or(false),
            )?;
            out["beacon"] = b.state(None);
            out["muted"] = json!(a.db.with_added_extension("watch.pause").try_exists()?);
            out["binary"] = json!(std::env::current_exe()?);
            out["version"] = json!(env!("CARGO_PKG_VERSION"));
            out["database"] = json!(a.db);
            out["allow"] = json!(grants);
            out["allow_write"] = json!(allow_write.unwrap_or(false));
            out["key_location"] = json!(shilu_store::KEY_LOCATION);
            out["schema"] = json!(7);
            out["capabilities"] = json!([
                "visibility",
                "authority",
                "erasures",
                "execute",
                "forget_witness",
                "agent_notes"
            ]);
        }
        return disclose(&store, &head, out);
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
    let read = match &mut a.command {
        Command::Locate(r) => Some(("locate", r)),
        Command::Open(r) => Some(("open", r)),
        Command::Collect(r) => Some(("collect", r)),
        Command::Resolve(r) => Some(("resolve", r)),
        _ => None,
    };
    let read = read
        .map(|(op, r)| std::mem::take(r).request(op).map(|r| (op, r)))
        .transpose()?;
    if let Some((op, r)) = &read
        && r.changes_since.is_some()
    {
        let _total = shilu_store::timing::start("changes_since");
        return r
            .hot(&store, &r.plan(&store, &grants)?, op, Host::Raw)?
            .emit(&store, &mut io::stdout().lock());
    }
    let index = if matches!(a.command, Serve { .. }) {
        Index::deferred(&dir)?
    } else if read.is_some() {
        reader_index(&dir, &store)?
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
        mcp_text_only,
    };
    match a.command {
        Command::Init
        | Command::Export
        | Command::Execute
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
            if let Some(input) = parsed {
                pipe::import(&mut app, input)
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
            let source = source.unwrap_or_else(|| hex::encode(hash(&text)));
            let c = ingest(&mut app.store, &namespace, source, text)?;
            app.receipt(c)
        }
        Command::Forget {
            logical,
            witness,
            expected,
            format,
        } => {
            let p = if let Some(w) = witness {
                app.store.prepare_witness(w, &app.grants)?
            } else {
                let selector: Hash = hex::decode(logical.context("logical")?)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("expected 32-byte tag"))?;
                app.store.prepare_scoped(selector, &app.grants)?
            };
            let (ws, actions) = app.store.affected_ids(&p)?;
            let d = p.plan().digest();
            let mut msg = format!(
                "targets={} plan={}\n",
                p.plan().targets.len(),
                hex::encode(d)
            );
            if witness.is_some() && !actions.is_empty() && expected.is_none() {
                msg.insert_str(0, &format!("retired_action_ids={actions:?}\n"));
            }
            let mut report = json!({"plan":hex::encode(d),"targets":p.plan().targets.len(),"retired_action_ids":actions});
            if let Some(expected) = expected {
                ensure!(expected == hex::encode(d), "unexpected erasure plan");
                let cache = shilu_host::sync::cache(&a.db, &app.store.manifest(0)?.store_id)?;
                ensure!(
                    !cache.try_exists()? || shilu_host::profile::parser().is_some(),
                    "missing_parser"
                );
                let n = p.plan().targets.len();
                let r = app.store.revoke_with(
                    p,
                    d,
                    &mut Managed::new(&mut app.index, None)?.with_withdrawal(withdraw),
                )?;
                let _sync = shilu_store::timing::span("final_sync_ms");
                app.sync(false)?;
                drop(_sync);
                report = json!({"plan":hex::encode(d),"seq":r.seq,"epoch":r.epoch,"journal":hex::encode(r.journal_hash),
 "erased_witness_ids":ws,"erased_units":n,"retired_action_ids":actions,"keys_destroyed":n,"projections_purged":true,
 "key_location":shilu_store::KEY_LOCATION,"prior_copies":"not_addressed","plaintext_unerasable":["host logs","prior backups","external exports"]});
                msg.push_str(&format!(
                    "revoked seq={} epoch={} journal={}\n",
                    r.seq,
                    r.epoch,
                    hex::encode(r.journal_hash)
                ));
            }
            if matches!(format, doctor::Format::Json) {
                return disclose(&app.store, &app.store.manifest(0)?, report);
            }
            emit(&app.store, &msg)
        }
        Command::Index {
            rebuild, recover, ..
        } => {
            if rebuild && !recover {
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
        Command::Locate(_) | Command::Open(_) | Command::Collect(_) | Command::Resolve(_) => {
            let (op, r) = read.unwrap();
            app.read(op, r, Host::Raw)
        }
        Command::Remember { json, agent } => {
            let args: Value = serde_json::from_str(&json)?;
            ensure!(
                !agent || args["text"].is_string(),
                "agent notes require text"
            );
            let v = app.remember(&args, agent)?;
            emit(&app.store, &format!("{v}\n"))
        }
        Command::Serve { allow_write, .. } => {
            gate.unlock()?;
            app.serve(allow_write, gate, &a.db, &a.trust)
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/cli.rs"]
mod tests;
