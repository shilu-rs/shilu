use super::*;
#[test]
fn origin_is_bound_to_grants_and_destroyed_with_the_witness() {
    let d = wave_db("origin");
    let parent = json!({"namespace":"file","source":"parent","text":"needle original",
        "private_meta":{"origin_channel":"owner_explicit_cli","actor":"owner","forward_origin":"direct"}});
    let relay = json!({"namespace":"file","source":"relay","text":"needle copy",
        "private_meta":{"origin_channel":"transcript","actor":"owner","forward_origin":"doc-parent-owner"}});
    let hidden = json!({"namespace":"other","source":"hidden","text":"needle sentinelbody",
        "private_meta":{"origin_channel":"sentinelchannel"}});
    let receipt = d.json(
        &["--allow=file,other", "import", "--jsonl", "-"],
        &format!("{parent}\n{relay}\n{hidden}\n"),
    );
    assert_eq!(receipt["witness_ids"], json!([1, 2, 3]));
    let check = |count| {
        let frame = d.json(&["--allow=file", "locate", "needle"], "");
        assert_eq!(frame["evidence"].as_array().unwrap().len(), count);
        assert!(!frame.to_string().contains("sentinel"));
        for w in ["3", "1,3"] {
            let args = format!(r#"{{"witnesses":[{w}]}}"#);
            let denied = d.json(&["--allow=file", "open", "--json", "-"], &args);
            assert_eq!(denied["evidence"], json!([]));
            assert!(!denied.to_string().contains("sentinel"));
        }
    };
    check(2);
    let open = |w| d.json(&["--allow=file", "open", w], "")["evidence"].clone();
    assert_eq!(open("1")[0]["origin_channel"], "owner_explicit_cli");
    d.forget(&receipt["logical_tags"][0]);
    check(1);
    assert_eq!(open("1"), json!([]));
    let child = open("2");
    assert_eq!(child[0]["origin_channel"], "transcript");
    assert_eq!(child[0]["forward_origin"], "doc-parent-owner");
    assert!(d.sql().query_row(
        "SELECT status=1 AND key_bytes IS NULL AND destroyed_s>0 FROM unit_key JOIN witness USING(u) WHERE w=1",
        [], |row| row.get::<_, bool>(0)
    ).unwrap());
    assert_eq!(
        d.index()
            .query_row("SELECT count(*) FROM doc WHERE w=1", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn protocol_links_are_scoped_before_count_cut_and_disclosure() {
    let d = wave_db("anchorlinks");
    let sha = "Ab".repeat(32);
    for (ns, meta) in [
        (
            "chat",
            json!({"content_sha256":sha,"svrid":73,"thread":"<a>","family":"series","oa_workflow":"OA-7","event_thread":"ev","message_sha256":sha}),
        ),
        (
            "mail",
            json!({"context_meta":{"artifact_sha256":sha.to_lowercase(),"local_reply_to":"73","References":"<b> <a>","family":"series","source_reference":{"workflow_id":"OA-7","event_id":"ev","reply_to_sha256":sha}}}),
        ),
        (
            "hidden",
            json!({"content_sha256":sha,"parent_svrid":73,"In-Reply-To":"<a>","family":"series","oa_workflow":"OA-7","event_thread":"ev","reply_to_sha256":sha}),
        ),
    ] {
        d.json(&["--allow",ns,"import","--jsonl","-"], &json!({"namespace":ns,"source":ns,"text":format!("keyword {ns}"),"private_meta":meta,"occurred_from":10,"occurred_to":20}).to_string());
    }
    let get = |op: &str, q: &Value| {
        let bytes = d.run(
            &["--allow=chat,mail", op, "--json", "-"],
            &q.to_string(),
            true,
        );
        assert!(bytes.len() <= q["budget"].as_u64().unwrap_or(6000) as usize);
        assert!(!bytes.contains("hidden"));
        serde_json::from_str::<Value>(&bytes).unwrap()
    };
    for (kind, value) in [
        ("content_sha256", sha.as_str()),
        ("artifact_sha256", &sha),
        ("reply_to", "73"),
        ("reply_to_sha256", &sha),
        ("mail_thread", "<a>"),
        ("family", "series"),
        ("oa_workflow", "OA-7"),
        ("event_thread", "ev"),
    ] {
        let q = json!({"anchor_kind":kind,"anchor_value":value,"valid_at":15});
        for op in ["locate", "collect"] {
            for opts in [
                json!({}),
                json!({"fields":"index","order":"scan"}),
                json!({"fields":"outline"}),
                json!({"query":"keyword"}),
            ] {
                let mut r = q.clone();
                r.as_object_mut()
                    .unwrap()
                    .extend(opts.as_object().unwrap().clone());
                let page = get(op, &r);
                assert_eq!(page["total"], 2, "{r} {page}");
                assert_eq!(page["evidence"].as_array().unwrap().len(), 2);
            }
        }
    }
    let q = json!({"anchor_kind":"content_sha256","anchor_value":sha});
    let mut all = q.clone();
    all["anchor_kind"] = json!("mail_thread");
    all["anchor_value"] = json!("<a>");
    assert_eq!(
        d.json(
            &["--allow=chat,mail,hidden", "locate", "--json", "-"],
            &all.to_string()
        )["total"],
        3
    );
    let mut filtered = q.clone();
    filtered["perspective_in"] = json!(["missing"]);
    let page = get("locate", &filtered);
    assert_eq!(page["unknown_count"], 2);
    assert_eq!(page["total"], 0);
    for (key, v, n) in [
        ("known_at", json!(1), 1),
        ("valid_at", json!(9), 0),
        ("valid_at", json!(20), 0),
        ("namespaces", json!(["hidden"]), 0),
        ("namespaces", json!(["mail", "hidden"]), 1),
    ] {
        let mut r = q.clone();
        r[key] = v;
        let page = get("locate", &r);
        assert_eq!(page["evidence"].as_array().unwrap().len(), n);
    }
    let mut narrow = q.clone();
    narrow["candidate_pool"] = json!(1);
    narrow["budget"] = json!(1500);
    assert_eq!(
        get("locate", &narrow)["evidence"].as_array().unwrap().len(),
        1
    );
    let mut open = q.clone();
    for w in [1, 3] {
        open["witness"] = json!(w);
        assert_eq!(
            get("open", &open)["evidence"].as_array().unwrap().len(),
            usize::from(w == 1)
        );
    }
    open["witness"] = json!(1);
    open["anchor_value"] = json!("ce".repeat(32));
    assert_eq!(get("open", &open)["evidence"], json!([]));
    open["query"] = json!("keyword");
    assert_eq!(get("open", &open)["evidence"], json!([]));
    for bad in [
        json!({"anchor_kind":"family"}),
        json!({"anchor_value":"series"}),
        json!({"anchor_kind":"content_sha256","anchor_value":"short"}),
        json!({"anchor_kind":"free_text","anchor_value":"keyword"}),
    ] {
        d.run(&["locate", "--json", "-"], &bad.to_string(), false);
    }
    let rpc = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"locate","arguments":q}});
    let reply = d.json(
        &["--allow=chat", "serve", "--stdio", "--mcp-structured"],
        &format!("{rpc}\n"),
    );
    assert_eq!(reply["result"]["structuredContent"]["total"], 1, "{reply}");
}

#[test]
fn forget_purges_links_and_rejects_old_canonical_with_live_journal() {
    let d = wave_db("anchorforget");
    let receipt = d.row(
        "erased",
        json!({"source_reference":{"oa_workflow":"private-id"}}),
    );
    let query = [
        "locate",
        "--json",
        r#"{"anchor_kind":"oa_workflow","anchor_value":"private-id"}"#,
    ];
    let count = || {
        d.index()
            .query_row("SELECT count(*) FROM anchor_link", [], |r| {
                r.get::<_, usize>(0)
            })
            .unwrap()
    };
    assert_eq!(d.json(&query, "")["total"], 1);
    let db = d.0.join("store.db");
    let index = d.0.join("store.db.read/read.db");
    let old = fs::read(&db).unwrap();
    let stale = fs::read(&index).unwrap();
    assert!(count() > 0);
    d.index().execute("DELETE FROM anchor_link", []).unwrap();
    d.run(&["verify"], "", false);
    d.run(&["index", "--rebuild"], "", true);
    assert_eq!(d.json(&query, "")["total"], 1);
    d.forget(&receipt["logical_tags"][0]);
    assert_eq!(count(), 0);
    for restore in [false, true] {
        if restore {
            fs::write(&index, &stale).unwrap();
        }
        let page = d.json(&query, "");
        assert_eq!(page["revocation_epoch"], 1);
        assert_eq!(page["evidence"], json!([]));
        assert_eq!(count(), 0);
    }
    fs::remove_file(&index).unwrap();
    d.run(&["index", "--rebuild"], "", true);
    assert_eq!(count(), 0);
    assert_eq!(d.json(&query, "")["total"], 0);
    fs::write(db, old).unwrap();
    fs::write(index, stale).unwrap();
    assert!(d.run(&query, "", false).is_empty());
    assert!(d.run(&["index", "--rebuild"], "", false).is_empty());
}

#[test]
fn clock_filters_and_revision_anchors_survive_rebuild() {
    let d = wave_db("clocks");
    let import = |version: &str, t: i64, obs: i64, precision: &str| {
        d.json(&["import","--jsonl","-"],&json!({"namespace":"file","source":"log","version":version,"text":format!("archive {version}"),"auto_parent":true,
            "bindings":[{"subject":"history"}],"occurred_from":t,"observed_us":obs,"private_meta":{"origin_channel":" Email ","authority_tier":" Source_Reported ","date_precision":precision,"event_thread":"log"}}).to_string())
    };
    import("1", 200, 201, "second");
    import("2", 30, 90000000000000, "day");
    let query = |op: &str, q: Value| d.json(&[op, "--json", "-"], &q.to_string());
    for _ in 0..2 {
        let native = query(
            "locate",
            json!({"anchor_kind":"family","anchor_value":"log"}),
        );
        assert_eq!(native["total"], 2, "{native}");
        let recent = query("locate", json!({"query":"archive","order":"recent"}));
        assert_eq!(recent["evidence"][0]["w"], 1, "{recent}");
        assert_eq!(
            query(
                "locate",
                json!({"anchor_kind":"parent_r","anchor_value":"1"})
            )["evidence"][0]["w"],
            2
        );
        for (op, mut q) in [
            ("locate", json!({"query":"archive"})),
            (
                "collect",
                json!({"anchor_kind":"event_thread","anchor_value":"log"}),
            ),
            ("resolve", json!({"subject":"history","limit":1})),
            ("open", json!({"witness":2})),
            ("open", json!({"ranges":[{"w":2,"offset":0,"length":2}]})),
            ("locate", json!({"fields":"outline"})),
            ("locate", json!({"fields":"index","order":"scan"})),
        ] {
            let fields = json!({"authority_tier":"source_reported","origin_channel":"email","date_precision":"day","occurred_from":30,"observed_us":90000000000000i64});
            q.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let page = query(op, q.clone());
            assert_eq!(page["evidence"][0]["w"], 2, "{op} {page}");
            for (key, v) in fields.as_object().unwrap() {
                assert_eq!(page["evidence"][0][key], *v, "{op} {key}");
            }
            q["authority_tier"] = json!("other");
            assert_eq!(query(op, q)["evidence"], json!([]));
        }
        d.run(&["index", "--rebuild"], "", true);
    }
    let receipt=d.json(&["import","--jsonl","-"],r#"{"namespace":"file","source":"undated","text":"unknown occurrence","observed_us":999999,"private_meta":{"date_precision":"day"}}"#);
    let page = query("open", json!({"witness":receipt["witness_ids"][0]}));
    assert!(page["evidence"][0].get("occurred_from").is_none());
    assert_eq!(page["evidence"][0]["date_precision"], "unknown");
}

fn legacy_projection(name: &str) -> (Db, PathBuf, Value) {
    let d = wave_db(name);
    d.row("survivor", json!({"event_thread":"thread"}));
    let db = d.index();
    db.execute_batch("DROP TABLE anchor_link; UPDATE manifest SET version=7")
        .unwrap();
    let store: Vec<u8> = db
        .query_row("SELECT id FROM manifest", [], |row| row.get(0))
        .unwrap();
    let root = d.0.join("store.db.read/vector");
    let segment = format!("delta/{}.vec", "ab".repeat(32));
    fs::create_dir_all(root.join("delta")).unwrap();
    fs::write(root.join(&segment), b"old segment").unwrap();
    let manifest = json!({"version":4,"store":store,"seq":1,"epoch":0,"files":[segment]});
    fs::write(root.join("manifest"), manifest.to_string()).unwrap();
    (d, root, manifest)
}

#[test]
fn rebuild_retires_legacy_cache_on_explicit_and_automatic_upgrade() {
    for (name, cmd) in [
        ("rebuild", &["index", "--rebuild"][..]),
        ("upgrade", &["index"][..]),
    ] {
        let (d, root, _) = legacy_projection(name);
        d.run(cmd, "", true);
        assert!(!root.exists());
        assert!(!root.with_file_name(".vector.retired").exists());
        assert_eq!(
            d.index()
                .query_row("SELECT version FROM manifest", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            8
        );
        assert_eq!(
            d.json(
                &[
                    "locate",
                    "--json",
                    r#"{"anchor_kind":"event_thread","anchor_value":"thread"}"#
                ],
                ""
            )["total"],
            1
        );
        d.run(&["verify"], "", true);
    }
}

#[test]
fn rebuild_rejects_unsafe_legacy_cache_before_swap() {
    let (d, root, manifest) = legacy_projection("foreign");
    let path = root.join("manifest");
    let segment = root.join(manifest["files"][0].as_str().unwrap());
    let db = d.0.join("store.db.read/read.db");
    let before = fs::read(&db).unwrap();
    let reject = || {
        let prior = fs::read(&path).ok();
        d.run(&["index", "--rebuild"], "", false);
        assert_eq!(fs::read(&db).unwrap(), before);
        assert_eq!(fs::read(&path).ok(), prior);
        assert_eq!(fs::read(&segment).unwrap(), b"old segment");
    };
    for (k, v) in [
        ("version", json!(5)),
        ("store", json!(vec![99; 32])),
        ("seq", json!(2)),
        ("epoch", json!(1)),
    ] {
        let mut bad = manifest.clone();
        bad[k] = v;
        fs::write(&path, bad.to_string()).unwrap();
        reject();
    }
    fs::write(
        &path,
        json!({"version":4,"store":vec![0;32],"files":[],"seq":0,"epoch":0}).to_string(),
    )
    .unwrap();
    reject();
    fs::write(&path, "{").unwrap();
    reject();
    fs::remove_file(&path).unwrap();
    reject();
    fs::write(&path, manifest.to_string()).unwrap();
    for name in ["keep", "delta/unknown.vec"] {
        let other = root.join(name);
        fs::write(&other, "unrelated").unwrap();
        reject();
        assert_eq!(fs::read_to_string(&other).unwrap(), "unrelated");
        fs::remove_file(other).unwrap();
    }
    let original = segment.metadata().unwrap().permissions();
    let mut blocked = original.clone();
    blocked.set_readonly(true);
    fs::set_permissions(&segment, blocked).unwrap();
    reject();
    fs::set_permissions(&segment, original).unwrap();
}

#[test]
fn rebuild_resumes_legacy_cleanup_after_publication() {
    let (d, root, _) = legacy_projection("resume-legacy");
    let retired = root.with_file_name(".vector.retired");
    let saved = d.0.join("fixture");
    fs::rename(&root, &saved).unwrap();
    d.run(&["index", "--rebuild"], "", true);
    for (from, remaining) in [(&saved, &root), (&root, &retired)] {
        fs::rename(from, remaining).unwrap();
        let report: Value = serde_json::from_str(&d.run(&["doctor"], "", false)).unwrap();
        assert_eq!(report["check"], "projection");
        assert!(remaining.join("manifest").exists());
    }
    d.run(&["index", "--rebuild"], "", true);
    assert!(!root.exists() && !retired.exists());
    assert_eq!(d.json(&["doctor"], "")["projection"], "current");
}
