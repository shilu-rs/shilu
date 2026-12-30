use super::*;
#[test]
fn wave0_locks_before_pool() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "near", "噪音 噪音 张三 已经撤销 runs")?;
    insert(&mut s, "ok", "far", "张三 不再撤销 run")?;
    insert(&mut s, "ok", "other", "李四 不再撤销 run")?;
    i.sync(&s)?;
    for (order, fields) in [
        ("relevance", "index"),
        ("recent", "index"),
        ("scan", "index"),
        ("relevance", "outline"),
    ] {
        let b = read(
            &s,
            &i,
            "locate",
            json!({"query":format!("{}张三不再撤销","噪音".repeat(40)), "must_terms":["张三","run"], "must_phrases":["不再撤销"],"should_terms":["噪音"],"fields":fields,"order":order,"candidate_pool":1}),
        )?;
        assert_eq!(b["total"], 1, "{b}");
        if fields == "index" {
            assert_eq!(b["evidence"][0]["w"], 2);
        }
    }
    let b = read(&s, &i, "collect", json!({"must_terms":["run","张三"]}))?;
    assert_eq!(b["total"], 1);
    Ok(())
}

#[test]
fn wave0_roles_and_time() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, (actor, speaker, obs)) in [
        ("b", "user", 10),
        ("a", "assistant", 10),
        ("a", "user", 20),
        ("a", "user", 10),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rev = SourceRevision::text("ok", &[n as u8], "1", &format!("signal {n}"));
        let u = &mut rev.units[0];
        u.private = serde_json::to_vec(
            &json!({"actor":actor,"speaker":speaker,"forward_origin":"quoted","origin_channel":"chat"}),
        )?;
        u.witnesses[0].observed = obs;
        u.witnesses[0].occurred = (Some(50), None);
        s.commit_revision(&rev, hash([n as u8]))?;
    }
    i.sync(&s)?;
    for order in ["relevance", "recent", "scan"] {
        let mut r = json!({"query":"signal","order":order,"fields":"index","actor_in":["a"],"speaker_in":["user"],"time_basis":"observed","time_mode":"filter","time_from":10,"time_to":20,"candidate_pool":1});
        let b = read(&s, &i, "locate", r.clone())?;
        assert_eq!(b["total"], 1, "{b}");
        let m = &b["evidence"][0];
        assert_eq!(m["w"], 4);
        for (key, value) in [
            ("actor", "a"),
            ("speaker", "user"),
            ("origin_channel", "chat"),
            ("forward_origin", "quoted"),
        ] {
            assert_eq!(m[key], value);
        }
        r["time_basis"] = json!("occurred");
        assert_eq!(read(&s, &i, "locate", r.clone())?["total"], 0);
        r["time_mode"] = json!("boost");
        assert_eq!(read(&s, &i, "locate", r)?["total"], 2);
    }
    Ok(())
}

#[test]
fn wave0_paging() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for n in 0..90 {
        insert(&mut s, "ok", &n.to_string(), &format!("anchor {n:03}"))?;
    }
    i.sync(&s)?;
    let pages = |shrink: bool| -> Result<Vec<Id>> {
        let mut ids = vec![];
        let mut r = json!({"query":"anchor","fields":"index","order":"recent","limit":40});
        while ids.len() < 40 {
            if shrink {
                r["limit"] = json!(40 - ids.len());
            }
            let b = read(&s, &i, "locate", r.clone())?;
            assert_ne!(b["evidence"], json!([]));
            ids.extend(
                b["evidence"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["w"].as_i64().unwrap()),
            );
            r["start"] = b["next_start"].clone();
            r["cursor"] = b["cursor"].clone();
        }
        ids.truncate(40);
        Ok(ids)
    };
    let baseline = pages(false)?;
    assert_eq!(baseline, pages(true)?);
    let mut req =
        json!({"query":"anchor","fields":"index","order":"recent","limit":10,"ranking_window":80});
    let mut pages_of_ten = vec![];
    for _ in 0..4 {
        let b = read(&s, &i, "locate", req.clone())?;
        assert_eq!(b["evidence"].as_array().unwrap().len(), 10);
        pages_of_ten.extend(
            b["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["w"].as_i64().unwrap()),
        );
        req["start"] = b["next_start"].clone();
        req["cursor"] = b["cursor"].clone();
        req["page_token"] = b["next_page_token"].clone();
    }
    assert_eq!(baseline, pages_of_ten);
    req["limit"] = json!(1);
    assert_eq!(read(&s, &i, "locate", req.clone())?["evidence"][0]["w"], 40);
    req["ranking_window"] = json!(48);
    assert!(read(&s, &i, "locate", req).is_err());
    Ok(())
}

#[test]
fn wave0_seams() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, body) in [
        format!("{} alphaid8742", " ".repeat(4090)),
        format!("{} RQ-882-Z", " ".repeat(4091)),
        format!("{} TEST-9922", " ".repeat(4090)),
        format!("{}北京{}", "甲".repeat(1364), "乙".repeat(80)),
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &n.to_string(), body)?;
    }
    i.sync(&s)?;
    i.verify_coverage(&s, &s.verify()?)?;
    for q in ["alphaid8742", "RQ-882-Z", "TEST-9922", "北京"] {
        let b = read(&s, &i, "locate", json!({"query":q}))?;
        assert_ne!(b["evidence"], json!([]), "{q}");
        let w = b["evidence"][0]["w"].as_i64().unwrap();
        let span = read(&s, &i, "open", json!({"query":q,"witness":w}))?;
        let stitched = span["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["text"].as_str().unwrap())
            .collect::<String>();
        assert!(stitched.contains(q), "{span}");
        assert_eq!(
            read(&s, &i, "locate", json!({"must_phrases":[q]}))?["total"],
            1
        );
    }
    Ok(())
}

#[test]
fn wave0_open_and_mask() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let text = format!(
        "anchor {}\n<user_memories>secret</user_memories>",
        "中".repeat(2100)
    );
    let mut rev = SourceRevision::text("ok", b"long", "1", &text);
    rev.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
    s.commit_revision(&rev, hash("long"))?;
    i.sync(&s)?;
    read(&s, &i, "locate", json!({"query":"anchor"}))?;
    for r in [
        json!({"witness":1}),
        json!({"witness":1,"length":6000,"budget":1800}),
    ] {
        let b = read(&s, &i, "open", r)?;
        let row = &b["evidence"][0];
        assert_eq!(row["complete"], false);
        assert_eq!(row["next_offset"], row["length"]);
        assert!(row["length"].as_u64().unwrap() > 0);
    }
    Ok(())
}

#[test]
fn wave0_matched_head() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, body) in ["needle", "needle revised", "unrelated"].iter().enumerate() {
        let mut rev = SourceRevision::text("ok", b"item", &n.to_string(), body);
        rev.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
        rev.parent = (n > 0).then_some(n as Id);
        s.commit_revision(&rev, hash(body))?;
    }
    i.sync(&s)?;
    for cut in [2, 3] {
        for (fields, order) in [("index", "scan"), ("outline", "relevance")] {
            let b = read(
                &s,
                &i,
                "locate",
                json!({"query":"needle","collapse":"matched_with_head","order":order,"fields":fields,"known_at":cut}),
            )?;
            assert_eq!(b["total"], 1, "{b}");
            assert_eq!(b["evidence"][0]["w"], 2, "{b}");
            assert_eq!(b["evidence"][0]["head_matched"], cut == 2);
        }
    }
    for mode in [
        "revision_chain",
        "latest_matching",
        "matched_with_head",
        "all_revisions",
    ] {
        let b = read(
            &s,
            &i,
            "locate",
            json!({"query":"needle","collapse":mode,"fields":"index"}),
        )?;
        let row = &b["evidence"][0];
        match mode {
            "revision_chain" => {
                assert_eq!(row["w"], 3);
                assert_eq!(row["head_matched"], false);
                assert_eq!(row["matched_w"], 2);
            }
            "all_revisions" => assert_eq!(b["evidence"].as_array().unwrap().len(), 2),
            _ => {
                assert_eq!(row["w"], 2);
                if mode == "matched_with_head" {
                    assert_eq!(row["head_w"], 3);
                    assert_eq!(row["head_matched"], false);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn seam_phrases_require_right_body_tokens() -> Result<()> {
    for (left, right, phrase, single) in [
        ("北京", "市", "北京市", "京"),
        ("北", "AI", "北AI", "北"),
        ("alpha ", "beta", "alpha beta", "alpha"),
        ("work", "ing", "working", "work"),
    ] {
        let (_f, mut s, mut i) = Files::create()?;
        insert(
            &mut s,
            "ok",
            "split",
            &format!("{}{left}{right}", " ".repeat(4096 - left.len())),
        )?;
        i.sync(&s)?;
        i.verify_coverage(&s, &s.verify()?)?;
        for (q, w) in [(phrase, 2), (single, 1)] {
            let page = read(&s, &i, "locate", json!({"must_phrases":[q]}))?;
            assert_eq!(page["total"], 1, "{q} {page}");
            assert_eq!(page["evidence"][0]["w"], w, "{q} {page}");
        }
        let hits = read(&s, &i, "locate", json!({"query":phrase}))?;
        assert!(
            hits["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["w"] == 2),
            "{phrase} {hits}"
        );
        let page = read(&s, &i, "locate", json!({"query":single}))?;
        assert_eq!(page["total"], 1, "{single} {page}");
    }
    Ok(())
}

#[test]
fn masked_utf8_probe_clips_incomplete_scalars_before_excerpt_selection() -> Result<()> {
    for prefix in [7, 8, 9] {
        let (_f, mut s, mut i) = Files::create()?;
        let text = format!(
            "<user_memories>hidden</user_memories>\n{}{}定位{}",
            "x".repeat(prefix),
            "中".repeat(1300),
            "中".repeat(500)
        );
        let mut rev = SourceRevision::text("ok", b"probe", "1", &text);
        rev.units[0].witnesses = vec![Witness::new(0..text.len(), 1)];
        s.commit_revision(&rev, hash("probe"))?;
        i.sync(&s)?;
        let page = read(&s, &i, "locate", json!({"query":"定位"}))?;
        let row = &page["evidence"][0];
        let start = row["offset"].as_u64().unwrap() as usize;
        let excerpt = row["text"].as_str().unwrap();
        assert!(excerpt.contains("定位") && text[start..].starts_with(excerpt));
        assert_eq!(row["range_sha256"], hex::encode(hash(excerpt)));
        assert_eq!(
            read(&s, &i, "locate", json!({"query":"hidden"}))?["total"],
            0
        );
    }
    Ok(())
}
