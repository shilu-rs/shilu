//! Offline only. No production code depends on this binary.
mod companion;
mod convert;
mod governance;
mod input;
mod pack;
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Parser;
use input::{Ledger, Record};
use rusqlite::Connection;
use serde_json::{Value, json};
use shilu_core::*;
use shilu_store::{Store, Writer};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Profile {
    Owner,
    Companion,
}
#[derive(Parser)]
struct Args {
    #[arg(long, value_enum, default_value = "owner")]
    profile: Profile,
    #[arg(long)]
    namespace_policy: Option<PathBuf>,
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    store_id: String,
    #[arg(long)]
    seq: i64,
    #[arg(long)]
    root: String,
    #[arg(long)]
    managed: Option<PathBuf>,
    #[arg(long)]
    asset_root: Vec<PathBuf>,
}
#[derive(Default)]
struct Stats {
    input: BTreeMap<String, usize>,
    output: BTreeMap<String, usize>,
    raw: usize,
    framing: usize,
    contexts: usize,
    media: usize,
    accessible: usize,
    agent: Vec<Value>,
    derivations: usize,
    unresolved: BTreeMap<String, usize>,
    content: Merkle,
    leaves: Option<Vec<Vec<u8>>>,
    retired: BTreeMap<String, usize>,
    erased_payloads: usize,
    audit_retracts: usize,
    hard_forgets: usize,
    audit_journals: usize,
}
impl Stats {
    fn account(&mut self, rev: &SourceRevision) {
        for u in &rev.units {
            let bytes: Vec<u8> = u
                .ranges
                .iter()
                .flat_map(|span| rev.raw[span.clone()].iter().copied())
                .collect();
            let mut leaf = Wire::default();
            leaf.i(self.content.count + 1)
                .bytes(&hash(bytes))
                .bytes(&hash(&u.private));
            self.content.push(&leaf.0);
            if let Some(leaves) = &mut self.leaves {
                leaves.push(leaf.0);
            }
        }
    }
}
fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("required field {k}"))
}
fn main() -> Result<()> {
    let args = Args::parse();
    let db = input::snapshot(&args.input.join("ledger.db"))?;
    let companion = args.profile == Profile::Companion;
    ensure!(
        companion == args.namespace_policy.is_some(),
        "companion requires a namespace policy, owner forbids one"
    );
    let cache = companion::side(&args, "asset_path_cache.db", "asset_cache_meta")?;
    let side = companion::side(&args, "case_skills_v2.db", "sidecar_meta")?;
    let mut stats = Stats {
        leaves: companion.then(Vec::new),
        ..Default::default()
    };
    for k in ["forget_rule", "forget_receipt"] {
        stats.input.insert(k.into(), 0);
        stats.output.insert(k.into(), 0);
    }
    let (mut source, mut ledger) = input::load(&db, &args, &mut stats)?;
    if let Some(path) = &args.namespace_policy {
        let bytes = fs::read(path)?;
        companion::prepare(
            &db,
            &mut ledger,
            &serde_json::from_slice(&bytes)?,
            &source,
            side.is_some(),
            cache.is_some(),
            &mut stats,
        )?;
        source["policy_sha256"] = hex::encode(hash(bytes)).into();
        source["journal_sha256"] = hex::encode(ledger.journal_hash).into();
    }
    let origin = hash(serde_json::to_vec(&source)?);
    let dest = args.output.join("canonical.db");
    let trust = args.output.join("trust");
    let mut store = Store::init(&dest, &trust, origin)?;
    let mut map = convert::Map::default();
    store.commit_revisions(origin, origin, |w| {
        map = convert::migrate(&db, cache.as_ref(), &args, &mut ledger, w, &mut stats)?;
        Ok(())
    })?;
    if let Some(side) = &side {
        governance::apply(
            side,
            &mut store,
            &mut map,
            if companion { &[] } else { &ledger.rules },
            &mut stats,
        )?;
    }
    if companion {
        companion::govern(&mut store, &mut map, &ledger, &mut stats)?;
    }
    let mut reconciled = stats.output.clone();
    for (k, n) in &stats.retired {
        *reconciled.entry(k.clone()).or_default() += n;
    }
    ensure!(stats.input == reconciled, "object reconciliation failed");
    eprintln!("checking output");
    let verified = store.verify()?;
    if verified.erased == 0 {
        ensure!(
            stats.content.root() == verified.content_root
                && stats.content.count == verified.live as i64,
            "decrypted content/provenance mismatch"
        );
    }
    let disk = input::snapshot(&dest)?;
    if let Some(leaves) = &stats.leaves {
        companion::verify_live(&disk, leaves, verified.content_root, &map.tombstones)?;
    }
    let mut object_counts = BTreeMap::new();
    for table in [
        "revision",
        "unit",
        "witness",
        "binding",
        "authority_action",
        "dependency",
        "revocation",
        "unit_key",
        "piece",
    ] {
        object_counts.insert(
            table,
            disk.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                r.get::<_, usize>(0)
            })?,
        );
    }
    for (kind, table) in [
        (1, "record_occurrence"),
        (2, "media"),
        (3, "anchor"),
        (4, "memory_item"),
        (5, "memory_edge"),
        (6, "entity_ref"),
        (7, "entity_alias"),
        (8, "observation"),
    ] {
        let n = disk.query_row("SELECT count(*) FROM witness WHERE kind=?", [kind], |r| {
            r.get::<_, usize>(0)
        })?;
        ensure!(
            n == if kind == 2 {
                stats.media
            } else {
                stats.output.get(table).copied().unwrap_or_default()
            },
            "witness count {table}"
        );
    }
    ensure!(
        disk.query_row(
            "SELECT count(*) FROM binding WHERE role IN (1,2)",
            [],
            |r| r.get::<_, usize>(0)
        )? == stats
            .output
            .get("occurrence_entity")
            .copied()
            .unwrap_or_default()
    );
    let db_bytes = dest.metadata()?.len();
    let wal = args
        .output
        .join("canonical.db-wal")
        .metadata()
        .map_or(0, |m| m.len());
    let trust_bytes = fs::read_dir(&trust)?
        .map(|f| Ok(f?.metadata()?.len()))
        .sum::<std::io::Result<u64>>()?;
    let physical = db_bytes + wal + trust_bytes;
    #[cfg(not(unix))]
    let allocated = physical;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(unix)]
    let allocated = dest.metadata()?.blocks() * 512
        + args
            .output
            .join("canonical.db-wal")
            .metadata()
            .map_or(0, |m| m.blocks() * 512)
        + fs::read_dir(&trust)?
            .map(|f| Ok(f?.metadata()?.blocks() * 512))
            .sum::<std::io::Result<u64>>()?;
    let ratio = |bytes: u64| (stats.raw > 0).then_some(bytes as f64 / stats.raw as f64);
    let mut proof = json!({
        "source":source,"origin":hex::encode(origin),
        "input":stats.input,"preserved":stats.output,"canonical":object_counts,
        "v7":{"seq":verified.seq,"root":hex::encode(verified.root),"quotes":verified.quotes,
            "live":verified.live,"public":hex::encode(store.public()),
            "live_content_root":hex::encode(verified.content_root),
            "pre_erasure_content_root":hex::encode(stats.content.root())},
        "agent_replacements":stats.agent,
        "media":{"manifests":stats.media,"open_with_expected_length":stats.accessible,
            "unresolved":stats.media-stats.accessible,"unresolved_by_reason":stats.unresolved,"content_rehashed":false},
        "bytes":{"legacy_decrypted":stats.raw,"framing":stats.framing,"unowned":0,"overlap":0,
            "db":db_bytes,"wal":wal,"trust":trust_bytes,"total":physical,"allocated":allocated,"allocated_estimate":cfg!(not(unix)),
            "ratio_to_legacy_decrypted":ratio(physical),"allocated_ratio":ratio(allocated),
            "under_3x":ratio(physical.max(allocated)).map(|v| v < 3.)},
        "context_meta":stats.contexts,"derived_inputs_from_evidence_and_observations":stats.derivations,
        "excluded_rebuildable":["projection_outbox","search","family_lookup","checkpoints","asset_path_hints"],
        "silent_loss":0
    });
    if companion {
        let retired = |key: &str| stats.retired.get(key).copied().unwrap_or_default();
        proof["companion"] = json!({"retired":stats.retired,"retired_compat_revisions":retired("revision"),"retired_compat_occurrences":retired("record_occurrence"),"retired_compat_items":retired("memory_item"),"erased_payloads":stats.erased_payloads,"erased_units":verified.erased,"audit_retracts":stats.audit_retracts,"hard_forgets":stats.hard_forgets,"audit_journals":stats.audit_journals});
        ensure!(
            object_counts["revocation"] == stats.hard_forgets
                && verified.erased >= stats.erased_payloads
        );
    }
    let signed = store.attest(&serde_json::to_vec(&proof)?)?;
    let report = json!({"proof":proof,"signed_message":hex::encode(signed),"algorithm":"Ed25519(proof/v7 || chain_root || SHA256(compact sorted proof))"});
    let path = args.output.join("MIGRATION_PROOF.json");
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.create_new(true).write(true).open(&path)?;
    f.write_all(&serde_json::to_vec_pretty(&report)?)?;
    f.sync_all()?;
    let read: Value = serde_json::from_slice(&fs::read(path)?)?;
    store.check_proof(
        &serde_json::to_vec(&read["proof"])?,
        &hex::decode(string(&read, "signed_message")?)?,
    )?;
    if !companion {
        println!("{report}");
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/fixtures/governance_cases.rs"]
mod governance_cases;

#[cfg(test)]
#[path = "../tests/fixtures/companion_cases.rs"]
mod companion_cases;
