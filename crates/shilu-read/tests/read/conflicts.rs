use super::*;
// Include both isolated characters and accidental FTS phrases such as 在的,
// 的火, 论的, 的推, 案和 and 和记. None of these notes covers the topic.
fn cjk_background() -> Result<(Files, Store, Index)> {
    let (f, mut s, mut i) = Files::create()?;
    for (n, text) in [
        "正在的士上回酒店。",
        "厨房的火锅已经煮好。",
        "上次讨论的是周末去哪儿。",
        "法务把档案和合同归档了。",
        "门票和纪念品分开结算。",
        "窗边的推车需要修理。",
        "请把发票和记录一起寄回。",
        "周末的天气不错。",
        "维修师傅在楼下等。",
        "周五不存现金。",
        "报名表里的地址不存在。",
        "今天的星空很亮。",
        "本周完成接口测试。",
        "展台绝对不能挡住出口。",
        "对不合格的商品办理退货。",
        "安保人员轮班值守。",
        "前台登记了访客的车牌号。",
        "排队等候时请保持安静。",
        "年度报表在共享盘里。",
        "东门和西门同时开放。",
        "咖啡豆的库存不足。",
        "昨晚看了场球赛。",
        "读书会改在下周三。",
        "附近的商场有新店开业。",
        "大家在群里分享了照片。",
        "词典放在书架上。",
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &format!("note-{n}"), text)?;
    }
    i.sync(&s)?;
    Ok((f, s, i))
}

fn assert_cjk_miss(s: &Store, i: &Index, query: &str) -> Result<()> {
    let frame = read(s, i, "locate", json!({"query":query}))?;
    assert_eq!(frame["total"], 0, "{query}");
    assert_eq!(frame["reason"], "no_evidence", "{query}");
    assert_eq!(frame["evidence"], json!([]), "{query}");
    Ok(())
}

#[test]
fn cjk_fabricated_query_has_no_evidence() -> Result<()> {
    let (_f, s, i) = cjk_background()?;
    // XYZ999 cannot veto a real overlap with 测试 or 存在.
    let mixed = read(
        &s,
        &i,
        "locate",
        json!({"query":"绝对不存在的火星测试词XYZ999","fields":"index"}),
    )?;
    assert!(
        mixed["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["w"] == 13)
    );
    assert_cjk_miss(&s, &i, "火星移民XYZ999")?;
    assert_cjk_miss(&s, &i, "火星移民飞船协议")?;
    assert_cjk_miss(&s, &i, "不XYZ999在")?;
    assert_cjk_miss(&s, &i, "的火星和移民")?;
    let literal = read(&s, &i, "locate", json!({"query":"不存在"}))?;
    assert_eq!(literal["total"], 2);
    assert_eq!(literal["evidence"][0]["w"], 11);
    Ok(())
}

#[test]
fn cjk_conversation_requires_topic_overlap_before_count_and_cutoff() -> Result<()> {
    let (_f, mut s, mut i) = cjk_background()?;
    let query = "上次讨论的推进方案和记忆安排";
    assert_cjk_miss(&s, &i, query)?;
    insert(&mut s, "ok", "main", "推进方案已确定，记忆安排待确认。")?;
    insert(&mut s, "ok", "plan", "新版方案已获批准。")?;
    insert(&mut s, "ok", "memory", "长期记忆需要定期整理。")?;
    i.sync(&s)?;
    for pool in [1, 96] {
        let frame = read(
            &s,
            &i,
            "locate",
            json!({"query":query,"candidate_pool":pool}),
        )?;
        assert_eq!(frame["total"], 3);
        assert_eq!(frame["evidence"][0]["w"], 27);
        let mut ids: Vec<_> = frame["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["w"].as_i64().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, &[27, 28, 29][..pool.min(3)]);
    }
    Ok(())
}

#[test]
fn cjk_short_literal_mixed_and_english_recall() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, text) in [
        "项目架构的预算已批，范围M2识别完成。",
        "瓜子和猫",
        "M2 的方案已经敲定。",
        "M3 的方案还有待评审。",
        "v0.3.2 compatibility",
        "v0.3.3 harbor picnic",
        "harbor harbor harbor",
        "我的火锅",
        "和平广场",
        "平原",
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &format!("item-{n}"), text)?;
    }
    i.sync(&s)?;
    for (query, first) in [
        ("项目", 1),
        ("架构", 1),
        ("预算", 1),
        ("项目架构的预算", 1),
        ("瓜子", 2),
        ("猫", 2),
        ("范围M2识别", 1),
        ("关于M2的方案", 3),
        ("v0.3.3", 6),
        ("harbor picnic", 6),
        ("我的火锅", 8),
    ] {
        let frame = read(&s, &i, "locate", json!({"query":query}))?;
        assert_eq!(frame["evidence"][0]["w"], first, "{query}");
    }
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"关于M9的方案"}))?["total"],
        2
    );
    for (query, total) in [
        ("的", 0),
        ("M2", 2),
        ("方案", 2),
        ("关于M2的方案", 3),
        ("和平", 1),
        ("关于猫", 1),
    ] {
        let frame = read(&s, &i, "locate", json!({"query":query}))?;
        assert_eq!(frame["total"], total, "{query}");
    }
    Ok(())
}

#[test]
fn structured_topics_gate_search_scan_and_spans() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, text) in [
        "上次讨论的那个方案。 API plan M8 D-20261228-04 2026-11-28 500MB 100ms",
        "D-20261228-03 on 2026-12-28. 500ms and 100 MB",
        "500 ms and 100MB",
        "成都就业 把手 给付",
        "M7",
    ]
    .iter()
    .enumerate()
    {
        insert(&mut s, "ok", &format!("s{n}"), text)?;
    }
    i.sync(&s)?;
    for (query, total) in [
        ("D-20261228-03", 1),
        ("2026-12-28", 1),
        ("500ms", 2),
        ("500 ms", 2),
        ("100MB", 2),
        ("100 MB", 2),
        ("What is the plan for XYZ999?", 1),
        ("关于M9 API的方案", 1),
        ("M7 vs M8", 2),
        ("那个火星项目", 0),
        ("把手", 1),
        ("给付", 1),
        ("成都", 1),
        ("就业", 1),
    ] {
        for order in ["scan", "recent", "relevance"] {
            let frame = read(
                &s,
                &i,
                "locate",
                json!({"query":query,"fields":"index","order":order}),
            )?;
            assert_eq!(frame["total"], total, "{query} {order} {frame}");
        }
    }
    for query in [
        "上次讨论的火星项目",
        "关于M9火星",
        "D-20261228-03",
        "2026-12-28",
    ] {
        assert_eq!(
            read(&s, &i, "open", json!({"query":query,"witness":1}))?["reason"],
            "no_evidence",
            "{query}"
        );
    }
    assert_eq!(
        read(&s, &i, "open", json!({"query":"500ms","witness":3}))?["evidence"][0]["text"],
        "500 ms and 100MB"
    );
    Ok(())
}

#[test]
fn strict_synthetic_times_and_plain_open_filters() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, (observed, occurred)) in [(7, None), (0, Some(6)), (7, Some(11)), (0, None)]
        .into_iter()
        .enumerate()
    {
        let mut rev = SourceRevision::text("ok", &[n as u8], "1", "searchable");
        rev.units[0].witnesses[0].observed = observed;
        rev.units[0].witnesses[0].occurred.0 = occurred;
        s.commit_revision(&rev, hash([n as u8]))?;
    }
    i.sync(&s)?;
    for order in ["scan", "relevance"] {
        let frame = read(
            &s,
            &i,
            "locate",
            json!({"query":"searchable","order":order,"fields":"index","time_from":6,"time_to":10,"strict_time":true}),
        )?;
        assert_eq!(frame["total"], 2);
    }
    assert!(
        read(&s, &i, "open", json!({"witness":1,"time_to":10}))
            .unwrap_err()
            .to_string()
            .contains("time filters")
    );
    Ok(())
}

#[test]
fn four_way_conflict_always_discloses_all_or_none() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let subject = s.subject("self")?;
    let actor = s.tag("actor", "", b"owner")?;
    for n in 1..=4 {
        insert(
            &mut s,
            "ok",
            &format!("claim{n}"),
            &format!("claim {n} {}", "x".repeat(1600)),
        )?;
        let (seq, root) = s.current()?;
        s.append_authority(
            &AuthorityAction {
                id: n,
                known: seq + 1,
                scope: "owner".into(),
                subject,
                key: "test".into(),
                op: Op::Assert,
                actor,
                authority: 1,
                policy: n,
                basis: n,
                value: Some(n),
                target: None,
                from: 0,
                to: None,
            },
            root,
        )?;
    }
    i.sync(&s)?;
    let mut req =
        json!({"subject":"self","scope":"owner","key":"test","limit":32,"valid_at":10,"length":16});
    for (len, budget, expected) in [(16, 6000, 4), (1600, 6000, 4), (1600, 800, 0)] {
        req["length"] = json!(len);
        req["budget"] = json!(budget);
        let frame = read(&s, &i, "resolve", req.clone())?;
        assert_eq!(frame["conflict"], true);
        assert_eq!(frame["has_visible_authority"], true);
        let rows = frame["evidence"].as_array().unwrap();
        assert_eq!(rows.len(), expected);
        if expected == 0 {
            assert_eq!(frame["reason"], "budget_truncated");
        }
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["action"], i + 1);
            assert_eq!(row["w"], i + 1);
            assert_eq!(
                row["quote_sha256"],
                hex::encode(hash(format!("claim {} {}", i + 1, "x".repeat(1600))))
            );
            assert_eq!(row["text"].as_str().unwrap().is_empty(), len == 1600);
        }
    }
    assert_eq!(
        read(&s, &i, "locate", json!({"known_at":1,"query":"claim"}))?["has_visible_authority"],
        false
    );
    Ok(())
}

#[test]
fn compact_conflicts_recheck_all_dependencies_before_disclosure() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let docs = (1..=66)
        .map(|n| {
            let name = format!("doc{n}");
            (
                hash(&name),
                SourceRevision::text("ok", name.as_bytes(), "1", &name),
            )
        })
        .collect::<Vec<_>>();
    s.commit_keyed_revisions(&docs)?;
    let subject = s.subject("self")?;
    let actor = s.tag("actor", "", b"owner")?;
    let (seq, root) = s.current()?;
    let claims = (1..=22)
        .map(|n| AuthorityAction {
            id: n,
            known: seq + 1,
            scope: "owner".into(),
            subject,
            key: "choice".into(),
            op: Op::Assert,
            actor,
            authority: 1,
            policy: 3 * n - 2,
            basis: 3 * n - 1,
            value: Some(3 * n),
            target: None,
            from: 0,
            to: None,
        })
        .collect::<Vec<_>>();
    s.append_authority_batch(&claims, root, AuthorityExpectation::default())?;
    i.sync(&s)?;
    let request = json!({"subject":"self","scope":"owner","key":"choice"});
    let frame = read(&s, &i, "resolve", request.clone())?;
    assert_eq!(frame["evidence"].as_array().unwrap().len(), 22);
    let r: Request = serde_json::from_value(request)?;
    let p = r.plan(&s, &["ok".into()].into())?;
    let pending = i.prepare(&s, "resolve", &r, &p, Host::Raw, None)?;
    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    let mut out = vec![];
    assert!(pending.emit(&s, &mut out).is_err());
    assert!(out.is_empty());
    Ok(())
}

#[test]
fn registered_cache_recovers_after_interrupted_denial() -> Result<()> {
    struct Interrupt<'a>(Managed<'a>);
    impl ErasureSink for Interrupt<'_> {
        fn preflight(&mut self, p: &ErasurePlan, store: Hash) -> Result<()> {
            self.0.preflight(p, store)
        }
        fn deny(&mut self, p: &ErasurePlan) -> Result<()> {
            self.0.deny(p)?;
            anyhow::bail!("interrupt")
        }
        fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
            self.0.purge(p)
        }
    }
    let (f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "one", "private")?;
    i.sync(&s)?;
    fs::create_dir_all(i.path().join("vector/delta"))?;
    media::Media::register(i.path(), "ocr", media::Ocr)?.sync(&s)?;
    let stamp = *i.manifest();
    fs::write(
        i.path().join("vector/manifest"),
        json!({
            "version":4,"store":stamp.store_id,"seq":stamp.input_seq,"epoch":stamp.revocation_epoch,
            "files":[format!("delta/{}.vec","a".repeat(64))]
        })
        .to_string(),
    )?;
    fs::write(
        i.path()
            .join(format!("vector/delta/{}.vec", "a".repeat(64))),
        "retired",
    )?;
    let p = s.prepare(s.logical_record(1)?)?;
    let digest = p.plan().digest();
    assert!(
        s.revoke_with(p, digest, &mut Interrupt(Managed::new(&mut i, None)?))
            .is_err()
    );
    drop(s);
    let db = f.0.join("canonical.db");
    let trust = f.0.join("trust");
    assert!(trust.join("intent").exists());
    let root = i.path().to_owned();
    let vector = root.join("vector/manifest");
    let saved = fs::read(&vector)?;
    for file in ["read.db", "media/ocr.db", "vector/manifest"] {
        let path = root.join(file);
        let foreign = [42u8; 32];
        if path == vector {
            let mut value: Value = serde_json::from_slice(&saved)?;
            value["store"] = json!(foreign);
            fs::write(&path, value.to_string())?;
        } else {
            Connection::open(&path)?.execute("UPDATE manifest SET id=?", [foreign])?;
        }
        let bytes = fs::read(&path)?;
        let mut sink =
            Managed::new(&mut i, None)?.with_withdrawal(|_, _| panic!("premature withdrawal"));
        assert!(Store::recover(&db, &trust, &mut sink).is_err(), "{file}");
        drop(sink);
        assert!(trust.join("intent").exists());
        assert_eq!(bytes, fs::read(&path)?);
        assert!(
            root.join(format!("vector/delta/{}.vec", "a".repeat(64)))
                .is_file()
        );
        if path == vector {
            fs::write(&path, &saved)?;
        } else {
            Connection::open(&path)?.execute("UPDATE manifest SET id=?", [stamp.store_id])?;
        }
    }
    assert!(Store::recover(
        &db,
        &trust,
        &mut Managed::new(&mut i, None)?
    )?);
    assert!(!trust.join("intent").exists());
    let s = Store::open(&db, &trust, false)?;
    i.sync(&s)?;
    assert_eq!(s.verify()?.erased, 1);
    assert!(!i.path().join("vector").exists());
    Ok(())
}
