use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};

fn row(table: &str, data: Value) -> Record {
    Record {
        seq: 7,
        ordinal: 0,
        table: table.to_owned(),
        data,
    }
}

fn args(input: &Path) -> Args {
    Args {
        profile: Profile::Companion,
        namespace_policy: None,
        input: input.to_owned(),
        output: input.join("out"),
        store_id: "test".into(),
        seq: 7,
        root: "root".into(),
        managed: None,
        asset_root: vec![],
    }
}

#[test]
fn nonempty_journal_requires_signature_identity_version_and_known_fields() -> Result<()> {
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
    let sign = |wm: &Value| {
        serde_json::to_vec(&json!({"watermark":wm,"signature":key.sign(&serde_json::to_vec(wm).unwrap()).as_ref()})).unwrap()
    };
    let wm = json!({"store_id":"test","version":1,"entries":[{"seq":7,"wall":1,"rows":[{"table":"forget_rule","record":{"forget_id":"f"}}]}]});
    let pk = key.public_key().as_ref();
    let signed = sign(&wm);
    assert_eq!(
        input::verify_journal(&signed, pk, "test", Profile::Companion)?,
        wm
    );
    assert!(input::verify_journal(&signed, pk, "test", Profile::Owner).is_err());
    assert!(input::verify_journal(&signed, pk, "other", Profile::Companion).is_err());
    let mut tamper: Value = serde_json::from_slice(&signed)?;
    tamper["watermark"]["entries"][0]["seq"] = 8.into();
    assert!(
        input::verify_journal(
            &serde_json::to_vec(&tamper)?,
            pk,
            "test",
            Profile::Companion
        )
        .is_err()
    );
    for (field, value) in [("version", json!(2)), ("visibility_cuts", json!([{}]))] {
        let mut bad = wm.clone();
        bad[field] = value;
        assert!(input::verify_journal(&sign(&bad), pk, "test", Profile::Companion).is_err());
    }
    Ok(())
}

fn schema() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE case_skills(id TEXT);
      CREATE TABLE forget_receipts(receipt_id TEXT,forget_id TEXT,created_seq INTEGER,destroyed_key_ids_json BLOB,invalidated_derived_json BLOB);
      CREATE TABLE erasable_payloads(sha256 TEXT,key_id TEXT,erased_seq INTEGER);
      CREATE TABLE payload_keys(key_id TEXT,key_bytes BLOB,status TEXT,destroyed_seq INTEGER);
      CREATE TABLE memory_items(item_id TEXT,body_blob_sha256 TEXT,status TEXT);")?;
    Ok(db)
}
#[test]
fn optional_sides_need_empty_inputs_and_bound_identity() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("side-companion-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let mut a = args(&dir);
    for (file, meta) in [
        ("case_skills_v2.db", "sidecar_meta"),
        ("asset_path_cache.db", "asset_cache_meta"),
    ] {
        a.profile = Profile::Owner;
        assert!(companion::side(&a, file, meta).is_err());
        a.profile = Profile::Companion;
        assert!(companion::side(&a, file, meta)?.is_none());
        let path = dir.join(file);
        Connection::open(&path)?.execute_batch(&format!("CREATE TABLE {meta}(key TEXT,value TEXT); INSERT INTO {meta} VALUES('store_id','other')"))?;
        assert!(companion::side(&a, file, meta).is_err());
        Connection::open(&path)?.execute_batch(&format!("UPDATE {meta} SET value='test'"))?;
        assert!(companion::side(&a, file, meta)?.is_some());
    }
    let db = schema()?;
    let policy = json!({"source_store_id":"test","head_tx_seq":7,"head_tx_root":"root","unknown_namespaces":[],"namespaces":[]});
    let source = json!({"store_id":"test","tx_seq":7,"tx_root":"root"});
    let check = |l: &mut Ledger| {
        companion::prepare(
            &db,
            l,
            &policy,
            &source,
            false,
            false,
            &mut Stats::default(),
        )
    };
    check(&mut Ledger::default())?;
    db.execute("INSERT INTO case_skills VALUES('x')", [])?;
    assert!(check(&mut Ledger::default()).is_err());
    db.execute("DELETE FROM case_skills", [])?;
    let mut l = Ledger::default();
    l.push(row(
        "revision",
        json!({"media_type":"application/vnd.boatmem.media-witness"}),
    ))?;
    assert!(
        check(&mut l)
            .unwrap_err()
            .to_string()
            .contains("missing media cache")
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn policy_accounts_cache_journal_and_unknown_namespaces() -> Result<()> {
    let mut l = Ledger::default();
    let mut namespaces = vec![];
    for (ns, class) in [
        ("lx/compat/cache", "retire_compat_cache"),
        ("lx/system/forget-journal", "keep_audit_journal"),
    ] {
        l.push(row("source", json!({"source_id":ns,"namespace":ns})))?;
        l.push(row(
            "revision",
            json!({"revision_id":ns,"source_id":ns,"blob_sha256":ns}),
        ))?;
        l.push(row("receipt", json!({"result":{"revision_id":ns}})))?;
        l.push(row("erasable_blob", json!({"sha256":ns})))?;
        namespaces
            .push(json!({"namespace":ns,"class":class,"sources":1,"revisions":1,"occurrences":0}));
    }
    let mut stats = Stats::default();
    assert!(companion::classify(&mut l, &json!({"namespaces":[]}), &mut stats).is_err());
    companion::classify(&mut l, &json!({"namespaces":namespaces}), &mut stats)?;
    assert_eq!(stats.retired["revision"], 1);
    assert_eq!(stats.retired["erasable_blob"], 1);
    assert_eq!(l.revs.len(), 1);
    assert!(l.audit.contains("lx/system/forget-journal"));
    assert!(!l.sources.contains_key("lx/compat/cache"));
    Ok(())
}

#[test]
fn erased_revision_and_item_need_receipt_and_never_open_a_dek() -> Result<()> {
    let db = schema()?;
    let receipt = json!({"receipt_id":"receipt","forget_id":"rule","destroyed_key_ids":["a","b"],"invalidated_derived":[{"id":"i","kind":"memory_item"}]});
    db.execute(
        "INSERT INTO forget_receipts VALUES('receipt','rule',7,?,?)",
        rusqlite::params![
            serde_json::to_vec(&receipt["destroyed_key_ids"])?,
            serde_json::to_vec(&receipt["invalidated_derived"])?
        ],
    )?;
    db.execute_batch(
        "INSERT INTO erasable_payloads VALUES('d1','a',7),('d2','b',7);
        INSERT INTO payload_keys VALUES('a',NULL,'destroyed',7),('b',NULL,'destroyed',7);
        INSERT INTO memory_items VALUES('i','d2','forgotten');",
    )?;
    let ledger = || -> Result<Ledger> {
        let mut l = Ledger::default();
        for (table, data) in [
            ("source", json!({"source_id":"s","namespace":"lx/test"})),
            (
                "revision",
                json!({"source_id":"s","revision_id":"r","blob_sha256":"d1","upstream_version":"1"}),
            ),
            (
                "record_occurrence",
                json!({"revision_id":"r","record_id":"m","quote_sha256":"q","occurrence_id":"o"}),
            ),
            ("receipt", json!({"result":{"revision_id":"r"}})),
            ("erasable_blob", json!({"sha256":"d1","key_id":"a"})),
            ("erasable_blob", json!({"sha256":"d2","key_id":"b"})),
            (
                "memory_item",
                json!({"item_id":"i","body_blob_sha256":"d2"}),
            ),
            (
                "forget_rule",
                json!({"forget_id":"rule","target_kind":"source_revision","target_key":"r","mode":"hard_forget"}),
            ),
            ("forget_receipt", receipt.clone()),
        ] {
            l.push(row(table, data))?;
        }
        Ok(l)
    };
    let mut l = ledger()?;
    assert!(l.push(row("forget_receipt", receipt.clone())).is_err());
    let mut l = ledger()?;
    l.forget_receipts.clear();
    assert!(companion::reconcile(&db, &mut l, &mut Stats::default()).is_err());
    let mut stats = Stats::default();
    let mut l = ledger()?;
    companion::reconcile(&db, &mut l, &mut stats)?;
    assert_eq!(stats.erased_payloads, 2);
    let dir = std::env::temp_dir().join(format!("tombstone-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let mut store = Store::init(&dir.join("canonical.db"), &dir.join("trust"), [1; 32])?;
    let mut map = convert::Map::default();
    store.commit_revisions([1; 32], [1; 32], |w| {
        map = convert::migrate(&db, None, &args(&dir), &mut l, w, &mut stats)?;
        Ok(())
    })?;
    companion::govern(&mut store, &mut map, &l, &mut stats)?;
    assert_eq!(store.verify()?.erased, 2);
    assert_eq!(store.manifest(1)?.revocation_epoch, 1);
    assert!(store.info(1)?.is_none() && store.info(2)?.is_none());
    let mut retry = SourceRevision::text("lx/test", b"s", "2", "synthetic");
    let mut logical = Wire::default();
    logical.bytes(b"m").bytes(b"q");
    retry.units[0].logical = logical.0;
    assert!(store.commit_revision(&retry, [2; 32]).is_err());
    drop(store);
    fs::remove_dir_all(dir)?;
    db.execute(
        "UPDATE forget_receipts SET invalidated_derived_json=x'5b5d'",
        [],
    )?;
    assert!(companion::reconcile(&db, &mut ledger()?, &mut Stats::default()).is_err());
    Ok(())
}

#[test]
fn audit_journal_and_retraction_keep_keys_and_public_quote_excludes_framing() -> Result<()> {
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    let db = schema()?;
    db.execute_batch(
        "ALTER TABLE erasable_payloads ADD COLUMN nonce BLOB;
        ALTER TABLE erasable_payloads ADD COLUMN ciphertext BLOB;
        ALTER TABLE payload_keys ADD COLUMN algorithm TEXT;",
    )?;
    let mut l = Ledger::default();
    for (i, raw) in ["audit record", "quote\n\n{\"tail\":true}", "retained"]
        .into_iter()
        .enumerate()
    {
        let k = [i as u8; 32];
        let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).unwrap());
        let mut bytes = raw.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0; 12]),
            Aad::empty(),
            &mut bytes,
        )
        .unwrap();
        let id = i.to_string();
        let d = hex::encode(hash(raw));
        db.execute(
            "INSERT INTO payload_keys VALUES(?,?,'active',NULL,'chacha20poly1305')",
            rusqlite::params![id, k],
        )?;
        db.execute(
            "INSERT INTO erasable_payloads VALUES(?,?,NULL,zeroblob(12),?)",
            rusqlite::params![d, id, bytes],
        )?;
        l.push(row("erasable_blob",json!({"sha256":d,"key_id":id,"ciphertext_sha256":hex::encode(hash(&bytes)),"byte_len":raw.len()})))?;
        if i == 2 {
            l.push(row(
                "memory_item",
                json!({"item_id":"i","body_blob_sha256":d}),
            ))?;
            l.push(row("forget_rule",json!({"forget_id":"f","mode":"audit_retract","target_kind":"memory_item","target_key":"i"})))?;
            db.execute("INSERT INTO memory_items VALUES('i',?,'retracted')", [d])?;
        } else {
            let ns = if i == 0 {
                "lx/system/forget-journal"
            } else {
                "lx/public"
            };
            l.push(row("source", json!({"namespace":ns,"source_id":id})))?;
            l.push(row(
                "revision",
                json!({"source_id":id,"revision_id":id,"upstream_version":"1","blob_sha256":d}),
            ))?;
            l.push(row("receipt", json!({"result":{"revision_id":id}})))?;
        }
    }
    l.push(row("record_occurrence",json!({"revision_id":"1","record_id":"m","occurrence_id":"o","quote_sha256":hex::encode(hash("quote")),"start_byte":0,"end_byte":5})))?;
    let mut stats = Stats::default();
    companion::reconcile(&db, &mut l, &mut stats)?;
    companion::classify(
        &mut l,
        &json!({"namespaces":[
        {"namespace":"lx/system/forget-journal","class":"keep_audit_journal","sources":1,"revisions":1,"occurrences":0},
        {"namespace":"lx/public","class":"keep_public_witness","sources":1,"revisions":1,"occurrences":1}]}),
        &mut stats,
    )?;
    let dir = std::env::temp_dir().join(format!("journal-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let mut store = Store::init(&dir.join("canonical.db"), &dir.join("trust"), [1; 32])?;
    let mut map = convert::Map::default();
    store.commit_revisions([1; 32], [1; 32], |w| {
        map = convert::migrate(&db, None, &args(&dir), &mut l, w, &mut stats)?;
        Ok(())
    })?;
    companion::govern(&mut store, &mut map, &l, &mut stats)?;
    assert_eq!(store.verify()?.erased, 0);
    assert_eq!(store.info(1)?.unwrap().access, "audit");
    assert_eq!(store.info(1)?.unwrap().kind, 12);
    assert_eq!(store.open_part(1, 0, 50)?.bytes, b"audit record");
    assert_eq!(store.info(2)?.unwrap().access, "local");
    assert_eq!(store.open_part(2, 0, 50)?.bytes, b"quote");
    assert_eq!(store.info(3)?.unwrap().access, "audit");
    assert_eq!(store.open_part(3, 0, 50)?.bytes, b"retained");
    drop(store);
    fs::remove_dir_all(dir)?;
    Ok(())
}
