use super::*;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    signature,
};
use rusqlite::OpenFlags;
use zeroize::Zeroizing;

pub fn snapshot(path: &Path) -> Result<Connection> {
    let path = path.canonicalize()?;
    #[cfg(windows)]
    let path = PathBuf::from(
        path.to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .map(str::to_owned)
            .unwrap_or_else(|| path.to_string_lossy().into_owned()),
    );
    ensure!(
        !path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|b| b"?#%".contains(b))
    );
    for suffix in ["-wal", "-journal"] {
        ensure!(
            !PathBuf::from(format!("{}{suffix}", path.display())).exists(),
            "use a checkpointed offline snapshot"
        )
    }
    #[cfg(windows)]
    let uri = format!(
        "file:{}?immutable=1&mode=ro",
        path.to_string_lossy().replace('\\', "/")
    );
    #[cfg(not(windows))]
    let uri = format!("file:{}?immutable=1&mode=ro", path.display());
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-262144; PRAGMA trusted_schema=OFF;")?;
    Ok(db)
}
pub struct Record {
    pub seq: Id,
    pub ordinal: Id,
    pub table: String,
    pub data: Value,
}
#[derive(Default)]
pub struct Ledger {
    pub sources: HashMap<String, Record>,
    pub revs: Vec<Record>,
    pub receipts: HashMap<String, Record>,
    pub blobs: HashMap<String, Record>,
    pub occurrences: HashMap<String, Vec<Record>>,
    pub anchors: HashMap<String, Vec<Record>>,
    pub bindings: HashMap<String, Vec<Record>>,
    pub extra: Vec<Record>,
    pub links: HashMap<String, Vec<Record>>,
    pub rules: Vec<Record>,
    pub forget_receipts: HashMap<String, Record>,
    pub erased: HashMap<String, Id>,
    pub retracted: HashSet<String>,
    pub journal_hash: Hash,
    pub audit: HashSet<String>,
}
impl Ledger {
    pub(super) fn push(&mut self, row: Record) -> Result<()> {
        let k = |field: &str| -> Result<String> { Ok(string(&row.data, field)?.to_owned()) };
        match row.table.as_str() {
            "source" => {
                ensure!(self.sources.insert(k("source_id")?, row).is_none())
            }
            "revision" => self.revs.push(row),
            "erasable_blob" => {
                ensure!(self.blobs.insert(k("sha256")?, row).is_none())
            }
            "receipt" => {
                ensure!(
                    self.receipts
                        .insert(string(&row.data["result"], "revision_id")?.to_owned(), row)
                        .is_none()
                )
            }
            "record_occurrence" => self
                .occurrences
                .entry(k("revision_id")?)
                .or_default()
                .push(row),
            "anchor" => self.anchors.entry(k("revision_id")?).or_default().push(row),
            "occurrence_entity" => self
                .bindings
                .entry(k("occurrence_id")?)
                .or_default()
                .push(row),
            "derivation_input" => self.links.entry(k("derived_id")?).or_default().push(row),
            "item_evidence" => self.links.entry(k("item_id")?).or_default().push(row),
            "entity_ref" | "entity_alias" | "memory_item" | "memory_edge" | "observation" => {
                self.extra.push(row)
            }
            "forget_receipt" => {
                ensure!(self.forget_receipts.insert(k("forget_id")?, row).is_none())
            }
            "forget_rule" => self.rules.push(row),
            _ => bail!("unmapped v6 table"),
        }
        Ok(())
    }
}
pub fn load(db: &Connection, args: &Args, stats: &mut Stats) -> Result<(Value, Ledger)> {
    let (id, version, created) = db.query_row(
        "SELECT store_id,schema_version,created_utc_us FROM store_meta WHERE singleton=1",
        [],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        },
    )?;
    ensure!(
        id == args.store_id && version == 6,
        "input identity/version mismatch"
    );
    let (seq, root) = db.query_row(
        "SELECT tx_seq,tx_root FROM transactions ORDER BY tx_seq DESC LIMIT 1",
        [],
        |r| Ok((r.get::<_, Id>(0)?, r.get::<_, String>(1)?)),
    )?;
    ensure!(seq == args.seq && root == args.root, "input head mismatch");
    ensure!(
        db.query_row(
            "SELECT tx_root FROM store_checkpoints ORDER BY tx_seq DESC LIMIT 1",
            [],
            |r| r.get::<_, String>(0)
        )? == root,
        "input checkpoint"
    );
    let journal = fs::read(args.input.join("ledger.db.revocations.json"))?;
    let wm = verify_journal(
        &journal,
        &fs::read(args.input.join("ledger.db.authority.pub"))?,
        &id,
        args.profile,
    )?;
    let mut expected = Vec::new();
    let mut ledger = Ledger {
        journal_hash: hash(journal),
        ..Default::default()
    };
    let mut prev = [0; 32];
    let mut last = 0;
    // v6 preserved v5 transaction hashing, including the version inside the hashed metadata.
    let meta = json!({"created_utc_us":created,"schema_version":5,"store_id":id});
    let mut st=db.prepare("SELECT tx_seq,wall_utc_us,recorded_utc_us,prev_root,tx_root,rows_json FROM transactions ORDER BY tx_seq")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let s: Id = r.get(0)?;
        let wall: i64 = r.get(1)?;
        let recorded: i64 = r.get(2)?;
        ensure!(
            s == last + 1 && r.get::<_, String>(3)? == hex::encode(prev),
            "v6 sequence {s}"
        );
        let bytes = r.get_ref(5)?.as_blob()?;
        let mut body = prev.to_vec();
        body.extend(
            format!("{{\"meta\":{meta},\"recorded_utc_us\":{recorded},\"rows\":").as_bytes(),
        );
        body.extend(bytes);
        body.extend(format!(",\"tx_seq\":{s},\"wall_utc_us\":{wall}}}").as_bytes());
        prev = hash(body);
        ensure!(
            r.get::<_, String>(4)? == hex::encode(prev),
            "v6 transaction root at {s}"
        );
        last = s;
        let records = serde_json::from_slice::<Vec<Value>>(bytes)?;
        if args.profile == Profile::Companion {
            let selected: Vec<_> = records
                .iter()
                .filter(|r| r["table"] == "forget_rule" || r["table"] == "forget_receipt")
                .collect();
            if !selected.is_empty() {
                expected.push(json!({"seq":s,"wall":wall,"rows":selected}));
            }
        }
        for (ordinal, mut rec) in records.into_iter().enumerate() {
            let table = string(&rec, "table")?.to_owned();
            *stats.input.entry(table.clone()).or_default() += 1;
            ledger.push(Record {
                seq: s,
                ordinal: ordinal as i64,
                table,
                data: rec["record"].take(),
            })?;
        }
    }
    ensure!(last == seq && hex::encode(prev) == root);
    for (kind, table) in [
        ("record_occurrence", "record_occurrences"),
        ("source", "sources"),
        ("revision", "source_revisions"),
        ("receipt", "ingest_receipts"),
        ("erasable_blob", "erasable_payloads"),
        ("anchor", "anchors"),
        ("occurrence_entity", "occurrence_entities"),
        ("entity_ref", "entities"),
        ("entity_alias", "entity_aliases"),
        ("memory_item", "memory_items"),
        ("memory_edge", "memory_edges"),
        ("item_evidence", "item_evidence"),
        ("observation", "observations"),
        ("forget_rule", "forget_rules"),
    ] {
        let count: usize =
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        ensure!(
            count == stats.input.get(kind).copied().unwrap_or_default(),
            "materialized count mismatch for {kind}"
        );
    }
    let inputs: usize = db.query_row("SELECT count(*) FROM derivation_inputs", [], |r| r.get(0))?;
    ensure!(inputs==db.query_row("SELECT count(*) FROM (SELECT item_id,anchor_id FROM item_evidence GROUP BY 1,2 UNION ALL SELECT item_id,occurrence_id FROM item_evidence WHERE occurrence_id IS NOT NULL GROUP BY 1,2)",[],|r|r.get::<_,usize>(0))?+stats.input.get("derivation_input").copied().unwrap_or_default(),"derivation_inputs mismatch");
    verify_rules(db, &ledger.rules)?;
    ensure!(
        wm["entries"] == Value::Array(expected),
        "revocation transaction mismatch"
    );
    ensure!(
        args.profile == Profile::Companion || ledger.forget_receipts.is_empty(),
        "unexpected owner receipt"
    );
    stats.derivations = inputs;
    eprintln!("verified v6 root {root}, {seq} transactions");
    Ok((
        json!({"store_id":id,"tx_seq":seq,"tx_root":root,"schema":version}),
        ledger,
    ))
}
pub fn plaintext(db: &Connection, row: &Record) -> Result<Vec<u8>> {
    let v = &row.data;
    let mut st=db.prepare_cached("SELECT k.key_bytes,p.nonce,p.ciphertext FROM erasable_payloads p JOIN payload_keys k USING(key_id) WHERE p.sha256=? AND p.key_id=? AND k.status='active' AND k.algorithm='chacha20poly1305' AND p.erased_seq IS NULL")?;
    let (key, nonce, mut ct) = st.query_row([string(v, "sha256")?, string(v, "key_id")?], |r| {
        Ok((
            Zeroizing::new(r.get::<_, Hash>(0)?),
            r.get::<_, [u8; 12]>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    ensure!(
        hex::encode(hash(&ct)) == v["ciphertext_sha256"],
        "v6 cipher digest"
    );
    let a = LessSafeKey::new(
        UnboundKey::new(&aead::CHACHA20_POLY1305, &*key).map_err(|_| anyhow!("v6 DEK"))?,
    );
    let b = a
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut ct)
        .map_err(|_| anyhow!("v6 AEAD"))?;
    ensure!(
        hex::encode(hash(&*b)) == v["sha256"] && b.len() == v["byte_len"],
        "v6 plaintext digest"
    );
    Ok(b.to_vec())
}

pub(super) fn verify_rules(db: &Connection, rules: &[Record]) -> Result<()> {
    let mut st=db.prepare("SELECT mode,target_kind,target_key,reason,authority,created_seq,payload_json FROM forget_rules WHERE forget_id=?")?;
    ensure!(
        db.query_row("SELECT count(*) FROM forget_rules", [], |r| r
            .get::<_, usize>(0))?
            == rules.len()
    );
    for r in rules {
        let mut cursor = st.query([string(&r.data, "forget_id")?])?;
        let row = cursor.next()?.context("missing materialized rule")?;
        for (i, k) in ["mode", "target_kind", "target_key", "reason", "authority"]
            .into_iter()
            .enumerate()
        {
            ensure!(
                row.get::<_, String>(i)? == r.data[k],
                "forget rule mismatch"
            );
        }
        ensure!(
            row.get::<_, Id>(5)? == r.seq
                && serde_json::from_slice::<Value>(row.get_ref(6)?.as_blob()?)? == r.data,
            "forget rule payload mismatch"
        );
    }
    Ok(())
}

pub(super) fn verify_journal(raw: &[u8], pk: &[u8], id: &str, profile: Profile) -> Result<Value> {
    let signed: Value = serde_json::from_slice(raw)?;
    let wm = &signed["watermark"];
    let sig: Vec<u8> = serde_json::from_value(signed["signature"].clone())?;
    signature::UnparsedPublicKey::new(&signature::ED25519, pk)
        .verify(&serde_json::to_vec(wm)?, &sig)
        .map_err(|_| anyhow!("v6 journal signature"))?;
    ensure!(
        wm["store_id"] == id
            && wm["version"] == 1
            && wm["entries"].is_array()
            && wm.get("visibility_cuts").is_none()
            && (profile == Profile::Companion || wm["entries"] == json!([])),
        "unsupported revocation journal"
    );
    if profile == Profile::Companion {
        ensure!(
            wm.as_object().is_some_and(|o| o.len() == 3),
            "unknown watermark fields"
        );
    }
    Ok(wm.clone())
}
