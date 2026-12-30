use super::*;
#[test]
fn seven_indexes_are_exact_reversible_and_used() {
    let d = wave_db("schema");
    let shape = |db: &Connection| {
        db.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let base = Connection::open_in_memory().unwrap();
    base.execute_batch(include_str!("../../../shilu-store/src/schema.sql"))
        .unwrap();
    let enhanced = shape(&d.sql());
    assert_eq!(enhanced.len(), shape(&base).len() + 7);
    for (index, query) in [
        ("units_r", "SELECT u FROM unit WHERE r=1 ORDER BY u"),
        (
            "witnesses_r",
            "SELECT w FROM witness WHERE r=1 AND kind=1 ORDER BY start_byte,w",
        ),
        (
            "destroyed",
            "SELECT u FROM unit_key WHERE status=1 AND destroyed_s>0",
        ),
        ("bindings_span", "SELECT b FROM binding WHERE span_w=1"),
        (
            "actions_slot",
            "SELECT a FROM authority_action WHERE scope='a' AND subject=x'00' AND key='x' ORDER BY s,a",
        ),
        (
            "revisions_source_r",
            "SELECT r FROM revision WHERE namespace='n' AND source=x'00' ORDER BY r DESC LIMIT 1",
        ),
        (
            "deps_src",
            "SELECT s FROM dependency WHERE src_id=1 AND relation=2 ORDER BY s",
        ),
    ] {
        let detail: String = d
            .sql()
            .query_row(&format!("EXPLAIN QUERY PLAN {query}"), [], |r| r.get(3))
            .unwrap();
        assert!(detail.contains(index), "{index}: {detail}");
    }
    let prior = d.run(&["verify"], "", true);
    d.run(&["index", "--drop-extra-indexes"], "", true);
    assert_eq!(prior, d.run(&["verify"], "", true));
    assert_eq!(shape(&d.sql()), shape(&base));
    d.run(&["index", "--drop-extra-indexes"], "", false);
    d.run(&["index", "--optimize-canonical"], "", true);
    assert_eq!(shape(&d.sql()), enhanced);
    assert_eq!(prior, d.run(&["verify"], "", true));
    assert!(!d.0.join("store.db.read").exists());
    for (i, sql) in [
        "DROP INDEX units_r",
        "CREATE INDEX extra ON unit(u)",
        "CREATE VIEW extra AS SELECT 1",
        "CREATE TRIGGER extra BEFORE DELETE ON piece BEGIN SELECT 1; END",
        "ANALYZE",
        "DROP INDEX units_r; CREATE INDEX units_r ON unit(u,r)",
    ]
    .iter()
    .enumerate()
    {
        let bad = wave_db(&format!("bad-{i}"));
        bad.sql().execute_batch(sql).unwrap();
        bad.run(&["verify"], "", false);
        bad.run(&["index", "--drop-extra-indexes"], "", false);
        bad.run(&["index", "--optimize-canonical"], "", false);
    }
}

#[test]
fn reverting_snapshots_and_duplicate_auto_parents() {
    let d = wave_db("snapshots");
    fs::create_dir(d.0.join("notes")).unwrap();
    for (text, n) in [("first", 1), ("second", 1), ("first", 1), ("first", 0)] {
        fs::write(d.0.join("notes/a.md"), text).unwrap();
        assert_eq!(d.json(&["import", "--dir", "notes"], "")["inserted"], n);
    }
    d.run(&["import", "notes/a.md"], "", true);
    let parents = || {
        d.sql()
            .prepare("SELECT coalesce(parent_r,0) FROM revision ORDER BY r")
            .unwrap()
            .query_map([], |r| r.get::<_, i64>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(parents(), [0, 1, 2]);
    let a = json!({"source":"doc","namespace":"file","text":"A","auto_parent":true});
    let mut b = a.clone();
    b["text"] = json!("B");
    for n in [2, 0] {
        let result = d.json(&["import", "--jsonl", "-"], &format!("{a}\n{a}\n{b}"));
        assert_eq!(result["inserted"], n);
        assert_eq!(result["witness_ids"], json!([4, 4, 5]));
    }
    assert_eq!(parents(), [0, 1, 2, 0, 4]);
    let old = d.row("legacy", json!({}));
    assert_eq!(old["inserted"], 1);
    d.run(&["verify"], "", true);
}

#[test]
fn directory_splits_rejected_records_and_reports_sync_error() {
    let d = wave_db("split");
    fs::create_dir_all(d.0.join("notes/memories")).unwrap();
    let write = |name: &str| fs::write(d.0.join("notes").join(name), name).unwrap();
    write("b.md");
    let tag = d.run(&["import", "notes/b.md"], "", true);
    d.forget(&json!(tag.split_once("logical=").unwrap().1.trim()));
    for name in [
        "a.md",
        "c.md",
        "MEMORY.md",
        "memories.json",
        "memories/USER.md",
    ] {
        write(name);
    }
    for (keep, unchanged) in [(false, 0), (true, 1)] {
        let mut args = vec!["import", "--dir", "notes"];
        if keep {
            args.push("--continue-on-error");
        }
        let v: Value = serde_json::from_str(&d.run(&args, "", false)).unwrap();
        assert_eq!(v["inserted"], 1);
        assert_eq!(v["unchanged"], unchanged);
        assert_eq!(v["failed"], 1);
        if keep {
            assert_eq!(v["skipped_external_memory"], 3);
        }
    }
    fs::remove_file(d.0.join("notes/b.md")).unwrap();
    let v = d.json(
        &["import", "--dir", "notes", "--include-external-memory"],
        "",
    );
    assert_eq!(v["inserted"], 3);
    assert_eq!(v["skipped_external_memory"], 0);
    d.run(
        &[
            "remember",
            "--json",
            r#"{"scope":"s","subject":"u","key":"k","witness":4}"#,
        ],
        "",
        false,
    );
    d.index()
        .execute_batch(
            "CREATE TRIGGER reject BEFORE INSERT ON doc BEGIN SELECT RAISE(ABORT,'stop'); END;",
        )
        .unwrap();
    write("d.md");
    let v: Value = serde_json::from_str(&d.run(&["import", "--dir", "notes"], "", false)).unwrap();
    assert_eq!(v["inserted"], 1);
    assert_eq!(v["searchable_s"], 7);
    d.run(&["waterline"], "", false);
}

#[test]
fn waterline_checks_only_pins_and_visible_coverage() {
    let d = wave_db("fast");
    d.row("alpha", json!({}));
    let args = ["waterline", "--format", "json"];
    d.sql()
        .execute_batch("UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=0")
        .unwrap();
    assert_eq!(d.json(&args, "")["verified"], false);
    d.run(&["verify"], "", false);
    d.run(&["doctor"], "", false);
    let pin = d.0.join("trust/waterline");
    let bytes = fs::read(&pin).unwrap();
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&pin, corrupt).unwrap();
    d.run(&args, "", false);
    fs::write(&pin, bytes).unwrap();
    fs::write(d.0.join("trust/intent"), "pending").unwrap();
    d.run(&args, "", false);
    fs::remove_file(d.0.join("trust/intent")).unwrap();
    d.index().execute_batch("DELETE FROM doc").unwrap();
    d.run(&args, "", false);
}

#[test]
fn authority_checks_private_metadata_and_agent_text_cannot_be_promoted() {
    let d = wave_db("authority");
    let address = json!({"scope":"team","subject":"self","key":"route"});
    let remember = |w: &Value, ok| {
        let mut args = address.clone();
        args["witness"] = w.clone();
        d.run(&["remember", "--json", &args.to_string()], "", ok)
    };
    for (i, meta) in [
        json!({"actor":"assistant"}),
        json!({"actor":"owner","speaker":"tool"}),
        json!({"actor":"tool"}),
        json!({"speaker":"assistant"}),
        json!({"origin_channel":"external_memory"}),
        json!({"origin_channel":"unknown"}),
        json!({"basis":"agent_asserted"}),
    ]
    .into_iter()
    .enumerate()
    {
        let v = d.row(&format!("bad{i}"), meta);
        remember(&v["witness_ids"][0], false);
    }
    let mut args = address.clone();
    args["text"] = json!("Rail");
    let rpc = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"remember","arguments":args}});
    let result = d.json(&["serve", "--stdio", "--allow-write"], &format!("{rpc}\n"));
    let agent: Value =
        serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(agent["authority_level"], "agent_asserted");
    assert_eq!(
        agent["promote_hint"],
        "Saved as non-authoritative agent note (excluded from G5 authority). Confirm via CLI `shilu remember` or anchor to a verified user witness to promote."
    );
    assert_eq!(agent["actor"], "agent");
    assert_eq!(agent["authority"], 0);
    assert_eq!(agent["basis"], "agent_asserted");
    remember(&agent["witness"], false);
    let issue =
        json!({"protocol":1,"op":"issue","conclusion":"use rail","premises":[address]}).to_string();
    d.run(&["verify", "--dependencies"], &issue, false);
    assert_eq!(
        d.json(&["resolve", "--json", &address.to_string()], "")["evidence"],
        json!([])
    );
    let owner = d.json(&["remember", "--json", &args.to_string()], "");
    assert_eq!(owner["authority"], 1);
    assert_eq!(owner["authority_level"], "owner_authoritative");
    assert!(owner.get("promote_hint").is_none());
    assert_eq!(owner["actor"], "owner");
    assert_ne!(owner["witness"], agent["witness"]);
    d.run(&["verify", "--dependencies"], &issue, true);
    let w = d.row("legacy", json!({"actor":"user"}));
    let receipt: Value = serde_json::from_str(&remember(&w["witness_ids"][0], true)).unwrap();
    assert!(receipt["effective_from"].as_i64().unwrap() > 1_000_000_000_000_000);
    d.sql().execute_batch("UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=-1 AND u=(SELECT max(u) FROM unit)").unwrap();
    remember(&w["witness_ids"][0], false);
}

#[test]
fn correction_is_atomic_and_supersede_is_not_backdated() {
    let d = wave_db("correction");
    d.row("first", json!({"actor":"user"}));
    d.row("next", json!({}));
    let mut request = json!({"scope":"s","subject":"u","key":"k","witness":1,"valid_at":0});
    let remember = |v: &Value| d.json(&["remember", "--json", &v.to_string()], "");
    let resolve = |t: i64| {
        d.json(
            &[
                "resolve",
                "--json",
                &json!({"scope":"s","subject":"u","key":"k","valid_at":t}).to_string(),
            ],
            "",
        )["evidence"]
            .clone()
    };
    let prior = remember(&request);
    request.as_object_mut().unwrap().remove("valid_at");
    request["op"] = json!("correct_effective_interval");
    request["target"] = prior["action"].clone();
    request["retire_from"] = json!(0);
    request["new_valid_from"] = json!(20);
    let corrected = remember(&request);
    assert_eq!(
        corrected["committed_s"].as_i64(),
        Some(prior["committed_s"].as_i64().unwrap() + 1)
    );
    assert_eq!(resolve(10), json!([]));
    assert_eq!(resolve(20)[0]["w"], 1);
    let replacement = remember(
        &json!({"scope":"s","subject":"u","key":"k","witness":2,"op":"SUPERSEDE","target":corrected["action"]}),
    );
    assert_eq!(resolve(100)[0]["w"], 1);
    assert_eq!(
        resolve(replacement["effective_from"].as_i64().unwrap())[0]["w"],
        2
    );
    d.run(&["verify"], "", true);
}

#[test]
fn legacy_cache_preflight_and_erasure_receipt() {
    let d = wave_db("purge");
    let row = d.row("rail", json!({"actor":"user"}));
    let tag = row["logical_tags"][0].as_str().unwrap();
    d.run(
        &[
            "remember",
            "--json",
            r#"{"scope":"s","subject":"u","key":"k","witness":1}"#,
        ],
        "",
        true,
    );
    let manifest = d.0.join("store.db.read/vector/manifest");
    fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    let bytes = json!({"version":4,"store":vec![0;32],"seq":0,"epoch":0,"files":[]}).to_string();
    fs::write(&manifest, "{}").unwrap();
    let preview = d.json(&["forget", "--logical", tag, "--format", "json"], "");
    let confirm = [
        "forget",
        "--logical",
        tag,
        "--format",
        "json",
        "--expected",
        preview["plan"].as_str().unwrap(),
    ];
    let blocked = || {
        d.run(&confirm, "", false);
        assert!(!d.0.join("trust/intent").exists());
        assert!(fs::read(d.0.join("trust/journal")).unwrap().is_empty());
        d.run(&["verify"], "", true);
    };
    blocked();
    fs::write(&manifest, bytes).unwrap();
    let original = manifest.metadata().unwrap().permissions();
    let mut denied = original.clone();
    denied.set_readonly(true);
    fs::set_permissions(&manifest, denied).unwrap();
    blocked();
    fs::set_permissions(&manifest, original).unwrap();
    let dir = d.0.join("store.db.read/media");
    fs::create_dir(&dir).unwrap();
    let media = dir.join("test.db");
    Connection::open(&media).unwrap().execute_batch("CREATE TABLE manifest(id,s,root,epoch,version); INSERT INTO manifest VALUES(zeroblob(32),1,zeroblob(32),0,99); CREATE TABLE media(u)").unwrap();
    blocked();
    fs::remove_file(media).unwrap();
    let result = d.json(&confirm, "");
    assert_eq!(result["erased_witness_ids"], json!([1]));
    assert_eq!(result["retired_action_ids"], json!([1]));
    assert_eq!(result["erased_units"], 1);
    assert_eq!(result["keys_destroyed"], 1);
    assert_eq!(result["projections_purged"], true);
    assert_eq!(result["key_location"], "same_file");
    assert_eq!(result["prior_copies"], "not_addressed");
    assert_eq!(result["plaintext_unerasable"][0], "host logs");
    d.run(&["index", "--recover"], "", true);
    assert_eq!(d.json(&["open", "1"], "")["evidence"], json!([]));
    d.run(&["verify"], "", true);
}

#[cfg(windows)]
#[test]
fn windows_init_and_handle_identity() {
    let d = wave_db("win");
    assert!(d.0.join("trust/cli.lock").is_file());
    let path = d.0.join("store.db");
    let id = shilu_store::windows_file_identity(&path).unwrap();
    assert_eq!(id, shilu_store::windows_file_identity(&path).unwrap());
    fs::copy(&path, d.0.join("copy")).unwrap();
    assert_ne!(
        id,
        shilu_store::windows_file_identity(&d.0.join("copy")).unwrap()
    );
}

#[test]
fn shadow_build_can_progress_with_shared_cli_readers() {
    use std::time::{Duration, Instant};
    let d = wave_db("shadow");
    d.row("Juniper", json!({}));
    #[cfg(unix)]
    let gate = fs::File::open(d.0.join("trust")).unwrap();
    #[cfg(not(unix))]
    let gate = fs::File::open(d.0.join("trust/cli.lock")).unwrap();
    gate.lock_shared().unwrap();
    let dir = d.0.join("store.db.read");
    let mut child = Command::new(env!("CARGO_BIN_EXE_shilu"))
        .current_dir(&d.0)
        .args(["--db", "store.db", "--trust", "trust", "index", "--rebuild"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let staged = || {
        fs::read_dir(&dir).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".read.db.rebuild-")
        })
    };
    while !staged() && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(2));
    }
    let built = staged();
    if built {
        assert_eq!(d.json(&["locate", "Juniper"], "")["total"], 1);
    }
    gate.unlock().unwrap();
    assert!(child.wait().unwrap().success());
    assert!(built && !staged());
    assert_eq!(d.json(&["locate", "Juniper"], "")["total"], 1);
    for db in [d.sql(), d.index()] {
        assert_eq!(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "delete"
        );
    }
}

#[test]
fn file_head_includes_erased_revisions_and_legacy_sha() {
    let d = wave_db("legacy");
    fs::write(d.0.join("file.txt"), "one").unwrap();
    let args = ["import", "file.txt", "--source", "shared"];
    let old = json!({"namespace":"file","source":"shared","text":"one"});
    d.json(&["import", "--jsonl", "-"], &old.to_string());
    assert!(d.run(&args, "", true).contains("committed_s=1"));
    let newer = json!({"namespace":"file","source":"shared","text":"two","logical":"separate","auto_parent":true});
    let v = d.json(&["import", "--jsonl", "-"], &newer.to_string());
    d.forget(&v["logical_tags"][0]);
    d.run(&args, "", true);
    assert_eq!(
        d.sql()
            .query_row("SELECT parent_r FROM revision WHERE r=3", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    d.run(&["verify"], "", true);
}
