use super::*;
#[test]
fn natural_language_coverage_and_bounded_utf8_excerpts() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "harbor harbor harbor")?;
    insert(
        &mut s,
        "ok",
        "b",
        "The harbor group held a picnic on Friday.",
    )?;
    let body = format!(
        "{}北辰评审定在周三，Aurora 项目在东楼。{}",
        "前言".repeat(98),
        "备注".repeat(35)
    );
    insert(&mut s, "ok", "c", &body)?;
    insert(&mut s, "ok", "d", "to be or not to be")?;
    i.sync(&s)?;
    let q = read(
        &s,
        &i,
        "locate",
        json!({"query":"Where was the harbor picnic held?"}),
    )?;
    assert_eq!(q["evidence"][0]["w"], 2);
    let q = read(
        &s,
        &i,
        "collect",
        json!({"query":"Aurora 的北辰评审在哪里？","length":80}),
    )?;
    let item = &q["evidence"][0];
    assert_eq!(item["w"], 3);
    let excerpt = item["text"].as_str().unwrap();
    assert!(excerpt.contains("评审") && excerpt.contains("Aurora"));
    let offset = item["offset"].as_u64().unwrap() as usize;
    assert_eq!(&body[offset..offset + excerpt.len()], excerpt);
    assert_eq!(item["quote_sha256"], hex::encode(hash(&body)));
    assert_eq!(item["range_sha256"], hex::encode(hash(excerpt)));
    let phrase = read(&s, &i, "locate", json!({"query":"to be or not to be"}))?;
    assert_eq!(phrase["evidence"][0]["w"], 4);
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"\" OR : * () ?"}))?["evidence"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    Ok(())
}

#[test]
fn locate_deduplicates_exact_quotes_and_paginates_consumed_slots() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "same-a", "needle same")?;
    insert(&mut s, "ok", "same-b", "needle same")?;
    insert(&mut s, "ok", "different", "needle different")?;
    insert(&mut s, "ok", "final", "needle final")?;
    i.sync(&s)?;

    let page = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":8, "limit":2}),
    )?;
    let evidence = page["evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[0]["w"], 1);
    assert_eq!(evidence[1]["w"], 3);
    assert_eq!(page["reason"], "budget_truncated");
    assert_eq!(page["next_start"], 3);
    assert_ne!(evidence[0]["quote_sha256"], evidence[1]["quote_sha256"]);

    let all = read(
        &s,
        &i,
        "collect",
        json!({"query":"needle", "candidate_pool":8, "limit":4}),
    )?;
    assert_eq!(
        all["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["w"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    assert_eq!(
        all["evidence"][0]["quote_sha256"],
        all["evidence"][1]["quote_sha256"]
    );

    let next_page = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":8, "limit":1,
               "start":page["next_start"], "cursor":page["cursor"]}),
    )?;
    assert_eq!(next_page["evidence"][0]["w"], 4);
    assert!(next_page["next_start"].is_null());

    let mut rev = SourceRevision::text("ok", b"window", "1", "same");
    rev.units[0].witnesses = vec![
        Witness::new(0..4, 1),
        Witness::new(0..4, 1),
        Witness::new(0..4, 1),
    ];
    s.commit_revision(&rev, hash("window"))?;
    i.sync(&s)?;
    let opened = read(&s, &i, "open", json!({"witness":6, "before":1, "after":1}))?;
    assert_eq!(
        opened["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["w"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [6, 5, 7]
    );
    assert_eq!(
        opened["evidence"][0]["quote_sha256"],
        opened["evidence"][1]["quote_sha256"]
    );
    Ok(())
}

#[test]
fn page_before_topk_is_scoped_pinned_and_complete() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 0..20 {
        insert(
            &mut s,
            if n < 8 { "other" } else { "ok" },
            &format!("note{n}"),
            &format!("launch schedule {n}"),
        )?;
    }
    i.sync(&s)?;
    let mut args =
        json!({"query":"when is launch scheduled?","candidate_pool":12,"limit":5,"budget":2400});
    let mut ids = std::collections::BTreeSet::new();
    loop {
        let page = read(&s, &i, "locate", args.clone())?;
        assert!(serde_json::to_vec(&page)?.len() < 2400);
        for hit in page["evidence"].as_array().unwrap() {
            let id = hit["w"].as_i64().unwrap();
            assert!(id > 8 && ids.insert(id));
        }
        if page["next_start"].is_null() {
            break;
        }
        args["cursor"] = page["cursor"].clone();
        args["start"] = page["next_start"].clone();
    }
    assert_eq!(ids.len(), 12);
    insert(&mut s, "ok", "next", "launch schedule")?;
    i.sync(&s)?;
    assert_eq!(
        read(&s, &i, "locate", args)?["reason"],
        "blocked_by_policy_or_conflict"
    );
    for arg in [
        json!({"start":1}),
        json!({"limit":33}),
        json!({"candidate_pool":513}),
    ] {
        assert!(read(&s, &i, "locate", arg).is_err());
    }
    Ok(())
}

#[test]
fn window_stays_within_revision_and_excludes_nested_anchors() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "before", "other session")?;
    let mut rev = SourceRevision::text("ok", b"session", "1", "ABC");
    rev.units[0].witnesses = vec![
        Witness::new(0..1, 1),
        Witness::new(0..1, 3),
        Witness::new(1..2, 1),
        Witness::new(2..3, 1),
    ];
    s.commit_revision(&rev, hash("session"))?;
    insert(&mut s, "ok", "after", "other session")?;
    i.sync(&s)?;
    let res = read(&s, &i, "open", json!({"witness":4,"before":8,"after":8}))?;
    let ids: Vec<_> = res["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["w"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [4, 2, 5]);
    assert!(read(&s, &i, "open", json!({"witness":4,"before":17})).is_err());
    Ok(())
}

#[test]
fn porter_surface_and_cjk_recall_have_scoped_counts() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "past", "jogged")?;
    insert(&mut s, "ok", "now", "jogging")?;
    insert(&mut s, "other", "secret", "jogging")?;
    insert(&mut s, "ok", "zh", "赵")?;
    i.sync(&s)?;
    let page = read(&s, &i, "locate", json!({"query":"jogging", "limit":1}))?;
    assert_eq!(page["total"], 2);
    assert_eq!(page["evidence"][0]["w"], 2);
    assert_eq!(page["cursor"], hex::encode(i.manifest().input_root));
    let small = read(
        &s,
        &i,
        "collect",
        json!({"query":"jogged","candidate_pool":1}),
    )?;
    assert_eq!(small["total"], 2);
    assert_eq!(small["evidence"].as_array().unwrap().len(), 1);
    let zh = read(&s, &i, "locate", json!({"query":"赵"}))?;
    assert_eq!(zh["evidence"][0]["w"], 4);
    let past = read(&s, &i, "locate", json!({"query":"jogged","known_at":1}))?;
    assert_eq!(past["total"], 1);
    Ok(())
}

#[test]
fn recency_tail_uses_occurrence_not_import_time() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 1..=8 {
        let key = format!("entry-{n}");
        let rev = metadata_revision(
            "ok",
            key.as_bytes(),
            "1",
            "alpha",
            b"{}",
            1000 - n,
            Some((n, n + 1)),
        );
        s.commit_revision(&rev, hash(&key))?;
    }
    i.sync(&s)?;
    let r = read(
        &s,
        &i,
        "collect",
        json!({"query":"latest alpha","candidate_pool":2,"limit":4}),
    )?;
    assert_eq!(r["total"], 8);
    assert!(
        r["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["w"] == 8)
    );
    let strict = read(
        &s,
        &i,
        "locate",
        json!({"query":"alpha","candidate_pool":1,"time_from":6,"time_to":8,"strict_time":true}),
    )?;
    assert_eq!(strict["total"], 2);
    assert!(
        strict["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| matches!(x["w"].as_i64(), Some(6 | 7)))
    );
    Ok(())
}

#[test]
fn coordinates_are_scoped_revocable_and_do_not_copy_neighbor_text() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut pair = chunked_revision("1", b"conv", None, "reply");
    pair.units[0].private =
        br#"{"family_kind":"append_container","actor":"user","audience":["a"]}"#.to_vec();
    pair.units[1].private =
        br#"{"family_kind":"append_container","actor":"assistant","audience":["b"]}"#.to_vec();
    pair.units[0].witnesses[0].observed = 10;
    pair.units[1].witnesses[0].observed = 20;
    s.commit_revision(&pair, hash("conv"))?;
    let mut same = SourceRevision::text("ok", b"same", "1", "header");
    same.units[0].private = br#"{"speaker":"user"}"#.to_vec();
    s.commit_revision(&same, hash("same"))?;
    insert(&mut s, "other", "secret", "header")?;
    i.sync(&s)?;
    for fields in ["index", "excerpt"] {
        let page = read(
            &s,
            &i,
            "locate",
            json!({"query":"header","limit":1,"fields":fields}),
        )?;
        assert_eq!(page["total"], 2);
        let first = &page["evidence"][0];
        assert_eq!(first["also_in"], json!([3]));
        assert_eq!(first["context_ws"], json!([2]));
        assert!(!page.to_string().contains("reply"));
    }
    for req in [
        json!({"query":"header","perspective_in":["a"]}),
        json!({"query":"header","strict_time":true,"time_to":15}),
    ] {
        let page = read(&s, &i, "locate", req)?;
        assert_eq!(page["total"], 1);
        assert!(page["evidence"][0].get("context_ws").is_none());
        assert!(page["evidence"][0].get("also_in").is_none());
    }
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    let page = read(&s, &i, "locate", json!({"query":"header"}))?;
    assert!(page["evidence"][0].get("context_ws").is_none());
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"reply"}))?["total"],
        0
    );
    Ok(())
}

#[test]
fn historical_chain_does_not_drop_the_then_visible_head() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    s.commit_revision(
        &chunked_revision("v1", b"case", None, "first release"),
        hash("v1"),
    )?;
    s.commit_revision(
        &chunked_revision("v2", b"case", Some(1), "second release"),
        hash("v2"),
    )?;
    i.sync(&s)?;
    let old = read(
        &s,
        &i,
        "locate",
        json!({"query":"first","known_at":1,"collapse":"revision_chain"}),
    )?;
    assert_eq!(old["evidence"][0]["w"], 2);
    assert_eq!(old["total"], 1);
    Ok(())
}

#[test]
fn legacy_upgrade_can_forget_before_first_sync() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "a", "legacy secret")?;
    i.sync(&s)?;
    let dir = i.path().to_owned();
    drop(i);
    Connection::open(dir.join("read.db"))?
        .execute_batch("DROP TABLE surface; UPDATE manifest SET version=3")?;
    let mut i = Index::open(&dir)?;
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    drop(s);
    assert!(!f.0.join("trust/intent").exists());
    let s = Store::open(&f.0.join("canonical.db"), &f.0.join("trust"), false)?;
    i.sync(&s)?;
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"legacy"}))?["total"],
        0
    );
    Ok(())
}

#[test]
fn secure_delete_removes_both_posting_lists() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "x", "secretphoenixtokenalpha")?;
    insert(&mut s, "ok", "y", "safe surviving term")?;
    i.sync(&s)?;
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    let db = Connection::open(i.path().join("read.db"))?;
    for table in ["terms", "surface"] {
        assert_eq!(
            db.query_row(
                &format!("SELECT v FROM {table}_config WHERE k='secure-delete'"),
                [],
                |r| r.get::<_, Id>(0)
            )?,
            1
        );
        let blocks:Id=db.query_row(&format!("SELECT count(*) FROM {table}_data WHERE instr(block,cast('secretphoenix' as blob))>0"),[],|r|r.get(0))?;
        assert_eq!(blocks, 0, "residual postings in {table}");
    }
    Ok(())
}

#[test]
fn end_to_end_pagination_drops_duplicates_across_frames() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for id in 0..80 {
        insert(
            &mut s,
            "ok",
            &format!("item-{id}"),
            &format!("needle {}", id / 4),
        )?;
    }
    i.sync(&s)?;
    for limit in [1, 64] {
        let mut seen = std::collections::BTreeSet::new();
        let mut req = json!({"query":"needle","fields":"index","limit":limit});
        loop {
            let r = read(&s, &i, "locate", req.clone())?;
            assert_eq!(r["total"], 80);
            let mut disclosed = 0;
            for hit in r["evidence"].as_array().unwrap() {
                assert!(seen.insert(hit["quote_sha256"].as_str().unwrap().to_owned()));
                assert_eq!(hit["also_in"].as_array().unwrap().len(), 3);
                disclosed += 4;
            }
            assert!(disclosed <= 64);
            if r["next_start"].is_null() {
                break;
            }
            req["start"] = r["next_start"].clone();
            req["cursor"] = r["cursor"].clone();
        }
        assert_eq!(seen.len(), 20);
    }
    Ok(())
}

#[test]
fn historical_erased_middle_is_not_replaced_with_the_predecessor() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (version, text, parent) in [
        ("v1", "needle original", None),
        ("v2", "second", Some(1)),
        ("v3", "third", Some(2)),
    ] {
        let mut rev = SourceRevision::text("ok", b"history", version, text);
        rev.parent = parent;
        rev.units[0].logical = version.as_bytes().to_vec();
        s.commit_revision(&rev, hash(version))?;
    }
    i.sync(&s)?;
    let p = s.prepare(s.logical_record(2)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    for _ in 0..2 {
        let a = read(&s, &i, "locate", json!({"query":"needle","known_at":1}))?;
        assert!(a["evidence"][0].get("is_latest").is_none());
        let b = read(
            &s,
            &i,
            "locate",
            json!({"query":"needle","known_at":2,"collapse":"revision_chain"}),
        )?;
        assert_eq!(b["unknown_after_erasure"], true);
        assert_eq!(b["evidence"], json!([]));
        i.rebuild(&s)?;
    }
    Ok(())
}
