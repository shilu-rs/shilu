use super::*;
#[test]
fn recent_generic_matches_do_not_override_substantive_terms() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 0..21 {
        let id = format!("row{n}");
        let text = if n == 0 {
            "Aurora launch schedule confirmed"
        } else {
            "latest schedule"
        };
        let rev = metadata_revision(
            "ok",
            id.as_bytes(),
            "1",
            text,
            b"{}",
            n,
            Some((100 + n, 101 + n)),
        );
        s.commit_revision(&rev, hash(id))?;
    }
    i.sync(&s)?;
    let frame = read(
        &s,
        &i,
        "locate",
        json!({"query":"latest Aurora launch schedule"}),
    )?;
    assert_eq!(frame["evidence"][0]["w"], 1);
    Ok(())
}

#[test]
fn inflection_recall_keeps_the_matched_excerpt() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(
        &mut s,
        "ok",
        "long",
        &format!("{}decided to launch the rocket", "prefix ".repeat(350)),
    )?;
    i.sync(&s)?;
    let frame = read(
        &s,
        &i,
        "locate",
        json!({"query":"decisions launching","length":80}),
    )?;
    assert!(
        frame["evidence"][0]["text"]
            .as_str()
            .unwrap()
            .contains("launch")
    );
    Ok(())
}

#[test]
fn dated_update_recalls_a_recent_partial_match_but_keeps_the_lexical_head() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 1..=8 {
        let key = format!("row-{n}");
        let text = if n == 8 {
            "Aurora changed"
        } else {
            "Aurora launch milestone"
        };
        let r = metadata_revision(
            "ok",
            key.as_bytes(),
            "1",
            text,
            b"{}",
            1000 - n,
            Some((n, n + 1)),
        );
        s.commit_revision(&r, hash(&key))?;
    }
    i.sync(&s)?;
    let r = read(
        &s,
        &i,
        "collect",
        json!({"query":"latest Aurora launch milestone", "candidate_pool":2, "limit":4}),
    )?;
    let ids = r["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["w"].as_i64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, [1, 2, 8, 7]);
    Ok(())
}

#[test]
fn unrelated_forget_preserves_derived_historical_heads() -> Result<()> {
    for kind in [2, 4, 5, 6, 7, 8] {
        let (_f, mut s, mut i) = Files::create()?;
        let mut rev = SourceRevision::text("ok", b"derived", "1", "derived alpha");
        rev.units[0].kind = kind;
        rev.units[0].witnesses[0].kind = kind;
        s.commit_revision(&rev, hash("derived"))?;
        insert(&mut s, "ok", "other", "unrelated")?;
        i.sync(&s)?;
        let plan = s.prepare(s.logical_record(2)?)?;
        let digest = plan.plan().digest();
        s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
        i.sync(&s)?;
        for cut in [1, i.manifest().input_seq] {
            for (op, args) in [
                ("open", json!({"witness":1,"known_at":cut})),
                ("locate", json!({"query":"alpha","known_at":cut})),
                (
                    "locate",
                    json!({"query":"alpha","known_at":cut,"collapse":"revision_chain"}),
                ),
            ] {
                let frame = read(&s, &i, op, args)?;
                assert_eq!(
                    frame["unknown_after_erasure"], false,
                    "{op}, kind={kind}, cut={cut}"
                );
                let hit = &frame["evidence"][0];
                assert_eq!(hit["w"], 1);
                assert!(hit.get("is_latest").is_none() && hit.get("head_erased").is_none());
                assert_eq!(hit["derived"], true);
                assert_eq!(hit["instruction_authority"], "none");
            }
        }
    }
    Ok(())
}

#[test]
fn trailing_duplicates_do_not_report_false_truncation() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "same text")?;
    insert(&mut s, "ok", "b", "same text")?;
    i.sync(&s)?;
    for fields in ["index", "excerpt"] {
        let page = read(
            &s,
            &i,
            "locate",
            json!({"query":"same","limit":1,"fields":fields}),
        )?;
        assert!(page["next_start"].is_null() && page["reason"].is_null());
        assert_eq!(page["evidence"][0]["also_in"], json!([2]));
    }
    Ok(())
}

#[test]
fn revised_append_member_does_not_hide_its_sibling_on_erasure() -> Result<()> {
    let (_files, mut s, mut index) = Files::create()?;
    let mut original = chunked_revision("1", b"session", None, "survivor");
    for unit in &mut original.units {
        unit.private = br#"{"family_kind":"append_container"}"#.to_vec();
        unit.family = b"shared".to_vec();
    }
    let mut edit = SourceRevision::text("ok", b"session", "2", "revised");
    edit.parent = Some(1);
    edit.units[0].logical = original.units[0].logical.clone();
    edit.units[0].family = b"shared".to_vec();
    edit.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&original, hash("original"))?;
    s.commit_revision(&edit, hash("edit"))?;
    index.sync(&s)?;
    let open = |s: &Store, i: &Index, w: Id| read(s, i, "open", json!({"witness":w}));
    assert_eq!(open(&s, &index, 1)?["evidence"][0]["is_latest"], false);
    assert_eq!(open(&s, &index, 3)?["evidence"][0]["is_latest"], true);
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let found = read(
            &s,
            &index,
            "locate",
            json!({"query":"survivor","collapse":"source"}),
        )?;
        assert_eq!(found["evidence"][0]["w"], 2, "{found}");
        let header = read(
            &s,
            &index,
            "locate",
            json!({"query":"header","fields":"outline"}),
        )?;
        assert_eq!(header["evidence"][0]["is_latest"], false);
        assert_eq!(header["evidence"][0]["latest_revision"], 2);
        let old = read(
            &s,
            &index,
            "locate",
            json!({"query":"header","fields":"outline","known_at":1}),
        )?;
        assert_ne!(old["evidence"][0]["is_latest"], false);
        assert_eq!(old["evidence"][0]["latest_revision"], 1);
    }
    let plan = s.prepare(s.logical_record(3)?)?;
    assert_ne!(open(&s, &index, 2)?["evidence"][0]["is_latest"], false);
    assert_eq!(plan.plan().targets.len(), 2);
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut index, None)?)?;
    index.sync(&s)?;
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let v = s.verify()?;
        assert_eq!((v.live, v.erased, v.quotes), (1, 2, 1));
        index.verify_coverage(&s, &v)?;
        for w in [1, 3] {
            let gone = open(&s, &index, w)?;
            assert_eq!(gone["evidence"], json!([]));
            assert_eq!(gone["body_bytes_decrypted"], 0);
        }
        let sibling = open(&s, &index, 2)?;
        assert_eq!(sibling["evidence"][0]["text"], "survivor");
        for request in [
            json!({"order":"scan","fields":"index","collapse":"none","limit":50}),
            json!({"order":"scan","fields":"index","collapse":"revision_chain"}),
            json!({"fields":"outline"}),
            json!({"query":"survivor","collapse":"source"}),
            json!({"query":"survivor","collapse":"revision_chain"}),
            json!({"query":"survivor"}),
        ] {
            for cut in [None, Some(1), Some(2)] {
                let mut args = request.clone();
                args["known_at"] = json!(cut);
                let found = read(&s, &index, "locate", args.clone())?;
                assert_eq!(found["evidence"][0]["w"], 2, "{args} {found}");
                assert_ne!(found["evidence"][0]["is_latest"], false, "{args}");
                if args["fields"] == "outline" {
                    assert_eq!(found["evidence"][0]["latest_revision"], cut.unwrap_or(2));
                }
                assert_eq!(found["unknown_after_erasure"], false, "{args}");
            }
        }
        assert_ne!(sibling["evidence"][0]["is_latest"], false);
        assert_eq!(sibling["unknown_after_erasure"], false);
        for query in ["revised", "header"] {
            let gone = read(&s, &index, "locate", json!({"query":query}))?;
            assert_eq!(gone["body_bytes_decrypted"], 0);
            assert_eq!(gone["evidence"], json!([]));
        }
    }
    let mut next = SourceRevision::text("ok", b"session", "3", "new entry");
    next.parent = Some(2);
    next.units[0].private = original.units[0].private.clone();
    next.units[0].logical = b"independent".to_vec();
    s.commit_revision(&next, hash("append"))?;
    index.sync(&s)?;
    for rebuild in [false, true] {
        if rebuild {
            index.rebuild(&s)?;
        }
        let found = read(
            &s,
            &index,
            "locate",
            json!({"query":"survivor","collapse":"source"}),
        )?;
        assert_eq!(found["evidence"][0]["w"], 2, "{found}");
    }
    Ok(())
}

#[test]
fn verify_rejects_a_missing_live_posting_at_a_current_stamp() -> Result<()> {
    let (_files, mut s, mut index) = Files::create()?;
    insert(&mut s, "ok", "file", "needle")?;
    index.sync(&s)?;
    let v = s.verify()?;
    index.verify_coverage(&s, &v)?;
    for tamper in [
        "observed_us=901",
        "occurred_from=902",
        "occurred_to=903",
        "date_precision='day'",
    ] {
        Connection::open(index.path().join("read.db"))?
            .execute(&format!("UPDATE doc SET {tamper}"), [])?;
        assert!(index.verify_coverage(&s, &v).is_err(), "{tamper}");
        index.rebuild(&s)?;
        index.verify_coverage(&s, &v)?;
    }
    let db = Connection::open(index.path().join("read.db"))?;
    db.execute("UPDATE doc SET s=s+1", [])?;
    assert!(index.verify_coverage(&s, &v).is_err());
    db.execute("UPDATE doc SET s=s-1", [])?;
    db.execute("DELETE FROM surface WHERE rowid=1", [])?;
    assert!(index.verify_coverage(&s, &v).is_err());
    db.execute("INSERT INTO surface(rowid,tokens) VALUES(1,'needle')", [])?;
    index.verify_coverage(&s, &v)?;
    db.execute("DELETE FROM terms WHERE rowid=1", [])?;
    assert!(index.verify_coverage(&s, &v).is_err());
    drop(db);
    index.rebuild(&s)?;
    index.verify_coverage(&s, &v)
}

#[test]
fn structured_codes_survive_the_bm25_cutoff_without_widening_visibility() -> Result<()> {
    for (code, wrong) in [("v0.3.59", "v0.3.58"), ("D-00000000-01", "D-00000000-02")] {
        let (_f, mut s, mut i) = Files::create()?;
        let mut docs = Vec::new();
        for n in 0..100 {
            let name = format!("near{n}");
            docs.push((
                hash(&name),
                SourceRevision::text("ok", name.as_bytes(), "1", &format!("{wrong} 发布回滚")),
            ));
        }
        let text = format!("{} {code}", "文档".repeat(2000));
        let mut doc = SourceRevision::text("ok", b"exact", "1", &text);
        // Model an imported long primary, without automatic 4 KiB splitting.
        doc.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
        doc.units[0].witnesses[0].observed = 42;
        docs.push((hash("exact"), doc));
        for n in 0..200 {
            let name = format!("noise{n}");
            docs.push((
                hash(&name),
                SourceRevision::text("ok", name.as_bytes(), "1", "随机背景"),
            ));
        }
        s.commit_keyed_revisions(&docs)?;
        insert(&mut s, "private", "private", code)?;
        i.sync(&s)?;
        let mut req = json!({"fields":"index","limit":3});
        for query in [code.to_owned(), format!("查{code}发布回滚")] {
            req["query"] = json!(query);
            let found = read(&s, &i, "locate", req.clone())?;
            assert_eq!(found["total"], 1);
            assert_eq!(found["body_bytes_decrypted"], 0);
            assert_eq!(found["evidence"][0]["w"], 101, "{found}");
            assert!(
                found["evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|row| row["w"].as_i64().unwrap() <= 101)
            );
        }
        let page = read(
            &s,
            &i,
            "open",
            json!({"witness":101,"offset":12000,"length":64}),
        )?;
        assert_eq!(page["evidence"][0]["text"], format!(" {code}"));
        req["candidate_pool"] = json!(1);
        assert_eq!(
            read(&s, &i, "locate", req.clone())?["evidence"][0]["w"],
            101
        );
        for filter in [
            json!({"known_at":100}),
            json!({"strict_time":true,"time_from":43}),
            json!({"perspective_in":["hidden"]}),
            json!({"namespaces":["private"]}),
        ] {
            let mut r = req.clone();
            r.as_object_mut()
                .unwrap()
                .extend(filter.as_object().unwrap().clone());
            assert_ne!(read(&s, &i, "locate", r)?["evidence"][0]["w"], 101);
        }
        let plan = s.prepare(s.logical_record(101)?)?;
        let digest = plan.plan().digest();
        s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
        i.sync(&s)?;
        req["known_at"] = json!(101);
        let after = read(&s, &i, "locate", req)?;
        assert_eq!(after["total"], 0);
        assert_ne!(after["evidence"][0]["w"], 101);
    }
    Ok(())
}

#[test]
fn concurrent_cold_readers_publish_one_complete_projection() -> Result<()> {
    let (files, store, index) = Files::create()?;
    let dir = location(&files.0.join("canonical.db"));
    drop(index);
    fs::remove_file(dir.join("read.db"))?;
    let barrier = std::sync::Barrier::new(4);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                let index = Index::open(&dir).unwrap();
                assert_eq!(index.counts().unwrap(), [0; 4]);
            });
        }
    });
    let mut index = Index::open(&dir)?;
    index.sync(&store)?;
    let result = read(&store, &index, "locate", json!({"query":"absent"}))?;
    assert_eq!(result["total"], 0);
    Ok(())
}
