//! Offline diagnostics. Only fixed labels and aggregate counters cross the CLI boundary.
use super::*;
use serde::{Deserialize, de::IgnoredAny};
use std::{
    io::{Read as _, Write},
    process::ExitCode,
};

#[derive(clap::Args)]
pub(crate) struct Options {
    /// Also require this memo to authenticate with the current --allow grants.
    #[arg(long)]
    memo_id: Option<String>,
    /// Require a particular physical domain (64 hex digits).
    #[arg(long)]
    expected_domain: Option<String>,
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match path.symlink_metadata() {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// SQLite can create shared memory even for a read-only connection to a WAL database.
// The store uses DELETE journaling. Refuse non-quiescent files before opening them.
fn database(path: &Path) -> Result<bool> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        ensure!(metadata(Path::new(&name))?.is_none());
    }
    let Some(stat) = metadata(path)? else {
        return Ok(false);
    };
    ensure!(stat.is_file());
    let mut header = [0; 100];
    fs::File::open(path)?.read_exact(&mut header)?;
    ensure!(&header[..16] == b"SQLite format 3\0" && header[18..20] == [1, 1]);
    let page = match u16::from_be_bytes([header[16], header[17]]) {
        1 => 65536,
        n => u64::from(n),
    };
    ensure!(page >= 512 && page.is_power_of_two() && stat.len() % page == 0);
    // The size field is current only when the SQLite change counters agree.
    let pages = u32::from_be_bytes(header[28..32].try_into()?);
    if pages != 0 && header[24..28] == header[92..96] {
        ensure!(u64::from(pages) * page == stat.len());
    }
    Ok(true)
}

fn open(db: &Path, trust: &Path) -> Result<(Store, ProjectionManifest)> {
    ensure!(database(db)? && trust.symlink_metadata()?.is_dir());
    for name in ["public", "checkpoint", "waterline", "journal"] {
        ensure!(trust.join(name).symlink_metadata()?.is_file());
    }
    let store = Store::open(db, trust, false)?;
    let head = store.manifest(LEXICAL_VERSION)?;
    Ok((store, head))
}

fn domain(store: &Store, trust: &Path, head: &ProjectionManifest, opts: &Options) -> Result<Value> {
    let id = store.domain()?;
    if let Some(encoded) = &opts.expected_domain {
        ensure!(encoded.len() == 64 && hex::decode(encoded)? == id);
    }
    // A read-only deployment can omit the blind key. Never request signing access.
    let blind = metadata(&trust.join("blind"))?;
    if let Some(stat) = &blind {
        ensure!(stat.is_file() && store.tag("domain", "", &head.store_id)? == id);
    }
    Ok(json!({"blind_checked":blind.is_some(),"pinned":opts.expected_domain.is_some()}))
}

// pending streams one JSONL record per visible, uncovered witness. Retain no coordinates.
#[derive(Default)]
struct Rows(usize);
impl Write for Rows {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.iter().filter(|&&b| b == b'\n').count();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn projection(
    dir: &Path,
    store: &Store,
    plan: &ReadPlan,
    head: &ProjectionManifest,
    quotes: usize,
) -> Result<Value> {
    if let Some(stat) = metadata(dir)? {
        ensure!(stat.is_dir());
    }
    if !database(&dir.join("read.db"))? {
        ensure!(head.input_seq == 0);
        return Ok(json!("empty_store"));
    }
    // Unlike Index::open this probe opens read.db strictly read-only, compares
    // the complete manifest, validates registered vector metadata and reads doc.
    let vector = dir.join("vector");
    if let Some(stat) = metadata(&vector)? {
        ensure!(stat.is_dir());
    }
    if let Some(stat) = metadata(&vector.join("manifest"))? {
        // A vector feed suppresses covered IDs, so this is not a doc census.
        ensure!(stat.is_file());
        vector::pending(dir, store, plan, None, Some(1), &mut io::sink())?;
        return Ok(json!("manifest_and_vector_metadata"));
    }
    let mut rows = Rows::default();
    vector::pending(dir, store, plan, None, None, &mut rows)?;
    if rows.0 != quotes {
        // Missing records may simply be outside this host's grants.
        let mut expected = 0;
        store.documents(0, head.input_seq, |doc| {
            if doc.access == plan.capability && plan.namespaces.contains(doc.ns) {
                expected += 1;
            }
            Ok(())
        })?;
        ensure!(expected == rows.0);
    }
    Ok(json!("current"))
}

fn memo(path: &Path, store: &Store, plan: &ReadPlan, opts: &Options) -> Result<Value> {
    if let Some(stat) = metadata(path.parent().context("memo directory")?)? {
        ensure!(stat.is_dir());
    }
    if !database(path)? {
        ensure!(opts.memo_id.is_none());
        return Ok(json!("absent"));
    }
    let cap = store.capability(plan)?;
    if let Some(id) = &opts.memo_id {
        store.unseal(&cap, id.parse()?, |v| {
            ensure!(!v.proof.is_empty());
            Ok(())
        })?;
    }

    // view authenticates each visible row against current witnesses before rendering.
    // Count only the bounded page. Hidden and erased dependencies are skipped by view.
    #[derive(Deserialize)]
    struct Page {
        items: Vec<IgnoredAny>,
    }
    const LIMIT: usize = 100;
    let mut frame = Vec::new();
    store.view(&cap, "", LIMIT, &mut frame)?;
    let page = serde_json::from_slice::<Page>(&frame);
    frame.fill(0);
    let count = page?.items.len();
    Ok(json!({"visible_verified":count, "page_full":count == LIMIT,
              "requested_verified":opts.memo_id.is_some()}))
}

struct Failure {
    check: &'static str,
    action: &'static str,
}

type Outcome<T> = std::result::Result<T, Failure>;

// Discard all underlying errors here. They can contain paths, SQL or untrusted data.
fn check<T>(name: &'static str, action: &'static str, result: Result<T>) -> Outcome<T> {
    result.map_err(|_| Failure {
        check: name,
        action,
    })
}

fn inspect(db: &Path, trust: &Path, grants: Names, opts: Options) -> Outcome<()> {
    if !matches!(metadata(&trust.join("append")), Ok(None)) {
        return Err(Failure {
            check: "checkpoint",
            action: "Drain writers and run index --recover before retrying",
        });
    }
    if !matches!(metadata(&trust.join("intent")), Ok(None)) {
        return Err(Failure {
            check: "erasure",
            action: "Inspect pending erasure and trust permissions before separate recovery",
        });
    }
    let (store, head) = check(
        "binding",
        "Check the offline database, schema, matching trust root, checkpoint, waterline and journal",
        open(db, trust),
    )?;
    let domain = check(
        "domain",
        "Check the expected domain and matching blind key",
        domain(&store, trust, &head, &opts),
    )?;
    let (sealed, local) = shilu_store::memo::paths(db);
    check(
        "memo",
        "Check sealed database header and journal mode",
        database(&sealed),
    )?;
    let local = check(
        "ephemeral",
        "Check the local cache and run memo reindex separately if damaged",
        database(&local),
    )?;
    let verified = store.verify().map_err(|error| match error.to_string().as_str() {
        "memo" => Failure {check:"memo",action:"Check memo storage and live dependencies before restoring sealed data"},
        "ephemeral" => Failure {check:"ephemeral",action:"Rebuild the local cache separately with memo reindex"},
        _ => Failure {check:"integrity",action:"Check canonical data, signed waterline and erasure history against a trusted backup"},
    })?;
    if (verified.seq, verified.root) != (head.input_seq, head.input_root) {
        return Err(CHANGED);
    }
    let erased = store.erasures(0, head.input_seq).and_then(|plans| {
        ensure!(plans.len() == usize::try_from(head.revocation_epoch)?);
        ensure!(plans.iter().map(|p| p.targets.len()).sum::<usize>() == verified.erased);
        Ok(verified.erased)
    });
    let erased = check(
        "erasure",
        "Reconcile signed revocations and destroyed units",
        erased,
    )?;
    let plan = check(
        "scope",
        "Check --allow grants",
        Request::default().plan(&store, &grants),
    )?;
    let projection = check(
        "projection",
        "Check read.db and vector metadata, then run index --rebuild separately if stale",
        projection(&location(db), &store, &plan, &head, verified.quotes),
    )?;
    let memo = check(
        "memo",
        "Check --allow, memo ID, store binding and proof dependencies against the sealed backup",
        memo(&sealed, &store, &plan, &opts),
    )?;
    let report = json!({
        "ok":true,"encryption_posture":{"key_location":"same_file","backup_encryption_recommended":true},"extensions":shilu_host::profile::extensions(), "binding":"ok", "integrity":"ok", "domain":domain,
        "waterline":verified.seq, "bindings":verified.bindings, "live":verified.live,
        "erasure":{"epoch":head.revocation_epoch, "erased":erased},
        "projection":projection, "memo":memo,
        "ephemeral":if local {"verified"} else {"absent"},
    });
    store
        .final_disclosure(
            &head,
            &[],
            format!("{report}\n").as_bytes(),
            &mut io::stdout().lock(),
        )
        .map_err(|_| CHANGED)
}

const CHANGED: Failure = Failure {
    check: "waterline",
    action: "Drain writers and retry with a stable offline snapshot",
};

pub(crate) fn run(db: &Path, trust: &Path, grants: Names, opts: Options) -> Result<ExitCode> {
    if let Err(f) = inspect(db, trust, grants, opts) {
        let report = json!({"ok":false,"encryption_posture":{"key_location":"same_file","backup_encryption_recommended":true},"extensions":shilu_host::profile::extensions(),"check":f.check,"action":f.action});
        writeln!(io::stdout().lock(), "{report}")?;
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Format {
    Line,
    Json,
}

pub(crate) fn waterline(db: &Path, trust: &Path, grants: Names, format: Format) -> Result<()> {
    ensure!(
        metadata(&trust.join("append"))?.is_none() && metadata(&trust.join("intent"))?.is_none()
    );
    let (store, head) = open(db, trust)?;
    domain(
        &store,
        trust,
        &head,
        &Options {
            memo_id: None,
            expected_domain: None,
        },
    )?;
    let (sealed, local) = shilu_store::memo::paths(db);
    database(&sealed)?;
    database(&local)?;
    let plan = Request::default().plan(&store, &grants)?;
    let dir = location(db);
    if let Some(stat) = metadata(&dir)? {
        ensure!(stat.is_dir());
    }
    if database(&dir.join("read.db"))? {
        let index = Index::open_reader(&dir)?;
        ensure!(index.current_reader(&store)?);
        index.check_visible_counts(&store, &plan)?;
    } else {
        ensure!(head.input_seq == 0);
    }
    let w = store.waterline(&plan)?;
    let authority = store.has_visible_authority(&plan)?;
    let line = match format {
        Format::Json => json!({
            "visible_units": w.visible_units,
            "latest_observed_us": w.latest_observed_us,
            "latest_occurred_us": w.latest_occurred_us,
            "namespaces": w.namespaces,
            "has_visible_authority": authority,
            "searchable_s": head.input_seq,
            "committed_s":head.input_seq,"verified":false,
        })
        .to_string(),
        Format::Line => format!(
            "Shilu · {} visible units · latest observed {} · {} namespaces · authority {} · committed_s={} searchable_s={} verified=false",
            w.visible_units,
            w.observed_date.as_deref().unwrap_or("unknown"),
            w.namespaces.len(),
            if authority { "present" } else { "none" },
            head.input_seq,
            head.input_seq
        ),
    };
    store.final_disclosure(
        &head,
        &[],
        format!("{line}\n").as_bytes(),
        &mut io::stdout().lock(),
    )
}
