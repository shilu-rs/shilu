//! Memo input goes through stdin. No result text is written to a view file.
use super::*;
use serde::Deserialize;
use std::io::{Read as _, Write};

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Seal a derived, non-authoritative result bound to native proof.
    Seal {
        #[arg(long)]
        json: String,
        /// Seal JSONL projection payloads on stdin without storing a memo.
        #[arg(long)]
        detached: bool,
    },
    /// Authenticate a single result and its complete current support.
    Unseal {
        #[arg(
            long,
            required_unless_present = "detached",
            conflicts_with = "detached"
        )]
        memo_id: Option<Id>,
        /// Reopen detached JSONL payloads under live grants.
        #[arg(long)]
        detached: bool,
    },
    /// Discard and rebuild the local, unsynchronized FTS cache.
    Reindex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    theta: String,
    result_kind: String,
    witnesses: Vec<Id>,
    text: String,
}

pub(crate) fn run(store: &Store, grants: &Names, action: Action) -> Result<()> {
    let cap = store.capability(&Request::default().plan(store, grants)?)?;
    match action {
        Action::Seal { json, detached } => {
            if detached {
                ensure!(json == "-", "use --json -");
                return projections(store, &cap, false);
            }
            ensure!(json == "-", "use --json -");
            let mut input = Vec::new();
            io::stdin().take(262145).read_to_end(&mut input)?;
            ensure!(input.len() <= 262144, "memo input too large");
            let v: Input = serde_json::from_slice(&input)
                .map_err(|_| anyhow::anyhow!("invalid memo request"))?;
            let theta = hex::decode(&v.theta)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("theta requires 32 bytes"))?;
            let receipt = store.seal(&cap, theta, &v.result_kind, &v.witnesses, &v.text)?;
            println!("{}", receipt.json());
        }
        Action::Unseal { detached: true, .. } => return projections(store, &cap, true),
        Action::Unseal { memo_id, .. } => {
            store.unseal(&cap, memo_id.context("missing memo ID")?, |view| {
                let mut stdout = io::stdout().lock();
                serde_json::to_writer(&mut stdout, &view.json())?;
                writeln!(stdout)?;
                stdout.flush()?;
                Ok(())
            })?
        }
        Action::Reindex => {
            println!("{}", json!({"indexed":store.rebuild_ephemeral(&cap)?}));
        }
    }
    Ok(())
}

pub(crate) fn stdin_query() -> Result<String> {
    let mut raw = Vec::new();
    io::stdin().take(32769).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 32768, "query too large");
    let v: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("invalid query"))?;
    ensure!(v.as_object().is_some_and(|o| o.len() == 1), "invalid query");
    Ok(v["query"].as_str().context("expected query")?.to_owned())
}

fn projections(store: &Store, cap: &shilu_store::memo::CapabilityToken, open: bool) -> Result<()> {
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    const MAX: usize = 8 * 1024 * 1024;
    loop {
        let mut line = Vec::new();
        if (&mut input)
            .take(MAX as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        ensure!(line.len() <= MAX, "projection record too large");
        let (digest, ids, value): (String, Vec<Id>, String) =
            serde_json::from_slice(&line).map_err(|_| anyhow::anyhow!("invalid detached memo"))?;
        ensure!(
            open || line.len() <= MAX / 2 - 64,
            "projection record too large"
        );
        let theta = hex::decode(digest)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected digest"))?;
        let data = if open {
            hex::decode(value)?
        } else {
            value.into_bytes()
        };
        store.detached_memo(cap, theta, &ids, data, open, |bytes| {
            if open {
                serde_json::to_writer(&mut out, std::str::from_utf8(bytes)?)?;
            } else {
                serde_json::to_writer(&mut out, &hex::encode(bytes))?;
            }
            writeln!(out)?;
            out.flush()?;
            Ok(())
        })?;
    }
}
