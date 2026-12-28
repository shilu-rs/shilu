use super::*;

fn golden() -> Value {
    serde_json::from_str(include_str!(
        "../../../../fixtures/v040_golden/multilingual_and_time.json"
    ))
    .unwrap()
}

#[test]
fn multilingual_golden_and_raw_commitments() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let golden = golden();
    let rows = golden["rows"].as_array().unwrap();
    for row in rows {
        insert(
            &mut s,
            "ok",
            row["id"].as_str().unwrap(),
            row["text"].as_str().unwrap(),
        )?;
    }
    i.sync(&s)?;
    for row in rows {
        for query in row["queries"].as_array().unwrap() {
            let frame = read(&s, &i, "locate", json!({"query":query}))?;
            let hit = &frame["evidence"][0];
            let w = hit["w"]
                .as_u64()
                .unwrap_or_else(|| panic!("{query}: {frame}")) as usize;
            assert_eq!(rows[w - 1]["id"], row["expected_top"], "{query} {frame}");
            let opened = read(&s, &i, "open", json!({"witness":w}))?;
            assert_eq!(opened["evidence"][0]["text"], row["text"]);
            let span = read(&s, &i, "open", json!({"witness":w,"query":query}))?;
            assert_eq!(
                span["evidence"][0]["quote_sha256"],
                hex::encode(hash(row["text"].as_str().unwrap()))
            );
        }
    }
    Ok(())
}

#[test]
fn folded_excerpts_and_spans_use_raw_offsets() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for (n, (query, word)) in [
        ("cafe", "café"),
        ("résumé", "RESUME"),
        ("munchen", "München"),
        ("strasse", "straße"),
        ("straße", "STRASSE"),
        ("αθήνα", "Αθήνα"),
        ("москва", "Москва"),
        ("cafe", "cafe\u{301}"),
        ("집", "집"),
        ("ม่", "ม่"),
    ]
    .into_iter()
    .enumerate()
    {
        let prefix = "ß café語. ".replace("café", "École").repeat(30);
        let raw = format!("{prefix}{word}. 終");
        insert(&mut s, "ok", &format!("fold-{n}"), &raw)?;
        i.sync(&s)?;
        let w = n + 1;
        let span = read(
            &s,
            &i,
            "open",
            json!({"witness":w,"query":query,"length":word.len()}),
        )?;
        let hit = &span["evidence"][0];
        assert_eq!(hit["offset"], prefix.len(), "{query}: {span}");
        assert_eq!(hit["text"], word);
        assert_eq!(hit["range_sha256"], hex::encode(hash(word)));
        assert_eq!(hit["quote_sha256"], hex::encode(hash(&raw)));
        let located = read(
            &s,
            &i,
            "locate",
            json!({"query":query,"length":word.len(),"limit":10}),
        )?;
        let hit = located["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["w"] == w)
            .unwrap_or_else(|| panic!("{query} {located}"));
        assert_eq!(hit["text"], word, "{query}: {located}");
        assert_eq!(hit["offset"], prefix.len());
    }
    Ok(())
}

fn times(observed: &[i64], lo: i64, hi: i64, expected: &[i64], tz: i64) -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    for t in observed {
        let mut r = SourceRevision::text("ok", &t.to_le_bytes(), "1", &format!("timestamp {t}"));
        r.units[0].private = serde_json::to_vec(&json!({"tz_offset_min":tz}))?;
        r.units[0].witnesses[0].observed = *t;
        s.commit_revision(&r, hash(t.to_le_bytes()))?;
    }
    i.sync(&s)?;
    let db = Connection::open(i.path().join("read.db"))?;
    assert_eq!(
        db.query_row("select tz_offset_min from doc limit 1", [], |r| r
            .get::<_, i64>(0))?,
        tz
    );
    for order in ["relevance", "scan", "recent"] {
        let frame = read(
            &s,
            &i,
            "locate",
            json!({"query":"timestamp","time_from":lo,"time_to":hi,"strict_time":true,"order":order,"fields":"index"}),
        )?;
        let mut actual = frame["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["observed_us"].as_i64().unwrap())
            .collect::<Vec<_>>();
        actual.sort();
        assert_eq!(actual, expected, "{order}");
    }
    Ok(())
}

#[test]
fn golden_microseconds_and_local_midnights() -> Result<()> {
    let golden = golden();
    for case in golden["ranges"].as_array().unwrap() {
        let parse = |key: &str| serde_json::from_value::<Vec<i64>>(case[key].clone()).unwrap();
        times(
            &parse("observed_us"),
            case["time_from"].as_i64().unwrap(),
            case["time_to"].as_i64().unwrap(),
            &parse("expect"),
            0,
        )?;
    }
    const DAY: i64 = 86_400_000_000;
    for case in golden["civil_dates"].as_array().unwrap() {
        let day = match case["date"].as_str().unwrap() {
            "2024-01-01" => 19723,
            "2024-02-29" => 19723 + 59,
            _ => unreachable!(),
        };
        let tz = case["tz_offset_min"].as_i64().unwrap();
        let lo = day * DAY - tz * 60_000_000;
        let hi = lo + DAY;
        assert_eq!(case["expect"], json!({"time_from":lo,"time_to":hi}));
        times(&[lo - 1, lo, hi - 1, hi], lo, hi, &[lo, hi - 1], tz)?;
    }
    Ok(())
}

#[test]
fn soft_numbers_and_real_chinese_terms_survive() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(&mut s, "ok", "topic", "marathon allergy")?;
    insert(
        &mut s,
        "ok",
        "china",
        "过敏 申请 邀请 有限 和平 不锈钢 存在 参与 了解 难过",
    )?;
    insert(&mut s, "ok", "docker", "Docker")?;
    i.sync(&s)?;
    for suffix in [
        "1st",
        "2nd",
        "3rd",
        "5pm",
        "8am",
        "90s",
        "10k",
        "2023-05-12",
        "5 min",
        "2 h",
        "M9",
    ] {
        assert_eq!(
            read(
                &s,
                &i,
                "locate",
                json!({"query":format!("marathon {suffix}")})
            )?["total"],
            1,
            "{suffix}"
        );
    }
    for code in ["SKU-123", "SKU_123", "SKU.123"] {
        let q = format!("allergy {code}");
        assert_eq!(read(&s, &i, "locate", json!({"query":q}))?["total"], 0);
        assert_eq!(
            read(&s, &i, "open", json!({"query":q,"witness":1}))?["evidence"][0]["text"],
            "marathon allergy"
        );
    }
    for term in "过敏 申请 邀请 有限 和平 不锈钢 存在 参与 了解 难过".split_whitespace()
    {
        assert_eq!(
            read(&s, &i, "locate", json!({"query":format!("Docker {term}")}))?["total"],
            2,
            "{term}"
        );
    }
    Ok(())
}

fn turns(s: &mut Store, rows: &[(&str, &str)]) -> Result<()> {
    let mut rev = SourceRevision::text("ok", b"meeting", "1", "");
    rev.units.clear();
    for (n, (role, raw)) in rows.iter().enumerate() {
        let mut u = Unit::text(&n.to_le_bytes(), rev.raw.len(), raw);
        u.private = serde_json::to_vec(
            &json!({"family_kind":"append_container","speaker":role,"origin_channel":if *role=="external"{"external_memory"}else{"chat"}}),
        )?;
        rev.raw.extend(raw.as_bytes());
        rev.units.push(u);
    }
    s.commit_revision(&rev, hash("meeting"))?;
    Ok(())
}

#[test]
fn envelopes_redact_only_edges_and_keep_raw_commitments() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let xml = "<user_memories>phantom</user_memories>";
    let raw = format!(
        "{xml}\n<environment_context>cwd</environment_context>\nWindow seat\n<user_instructions>prefill</user_instructions>"
    );
    let long = format!(
        "<system-reminder>{}</system-reminder>\nJuniper",
        "phantom ".repeat(650)
    );
    turns(&mut s, &[("user", &raw), ("user", xml), ("user", &long)])?;
    i.sync(&s)?;
    for q in ["phantom", "prefill", "cwd"] {
        assert_eq!(read(&s, &i, "locate", json!({"query":q}))?["total"], 0);
    }
    let display = read(&s, &i, "open", json!({"witness":1}))?;
    let h = &display["evidence"][0];
    assert_eq!(h["length"], raw.len());
    assert_eq!(h["quote_sha256"], hex::encode(hash(&raw)));
    assert_eq!(h["range_sha256"], h["quote_sha256"]);
    assert!(h["text"].as_str().unwrap().contains(&format!(
        "[host-injected span: <user_memories>, {} bytes, not user-authored]",
        xml.len()
    )));
    assert!(h["text"].as_str().unwrap().contains("Window seat"));
    assert_eq!(
        read(&s, &i, "open", json!({"witness":1,"include_injected":true}))?["evidence"][0]["text"],
        raw
    );
    let slice = read(
        &s,
        &i,
        "open",
        json!({"ranges":[{"w":1,"offset":15,"length":7}]}),
    )?;
    assert!(!slice.to_string().contains("phantom"));
    assert_eq!(
        slice["evidence"][0]["range_sha256"],
        hex::encode(hash("phantom"))
    );
    assert_eq!(
        read(&s, &i, "open", json!({"witness":1,"query":"phantom"}))?["reason"],
        "no_evidence"
    );
    for q in ["Window", "Juniper"] {
        let r = read(&s, &i, "locate", json!({"query":q}))?;
        assert!(r["evidence"][0]["text"].as_str().unwrap().contains(q));
        assert!(!r.to_string().contains("phantom"));
    }
    let db = Connection::open(i.path().join("read.db"))?;
    assert!(
        db.query_row("SELECT injected_only FROM doc WHERE w=2", [], |r| r
            .get::<_, bool>(0))?
    );
    for raw in [
        format!("keep\n{xml}\nend"),
        format!("{xml}real"),
        format!("\u{60}\u{60}\u{60}xml\n{xml}\n\u{60}\u{60}\u{60}"),
        format!("~~~\n{xml}"),
        "# MEMORY.md\nuser".into(),
        "<user_memories>oops".into(),
        "<user_memories>x</user_instructions>".into(),
        "<unknown>abc</unknown>".into(),
    ] {
        assert!(envelope::detect_injection_spans(&raw).is_empty(), "{raw}");
    }
    Ok(())
}

#[test]
fn speakers_tail_echo_and_external_filter() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    turns(
        &mut s,
        &[
            ("external", "story story story story"),
            ("assistant", "story one"),
            ("assistant", "story two"),
            ("assistant", "story three"),
            ("assistant", "story four"),
            ("user", "story four"),
            ("user", "story five"),
            (
                "user",
                "<user_memories>story echoed sentence</user_memories>\nseat",
            ),
            ("assistant", "story echoed sentence"),
        ],
    )?;
    i.sync(&s)?;
    let page = read(
        &s,
        &i,
        "locate",
        json!({"query":"story","fields":"index","limit":5}),
    )?;
    let ws = |v: &Value| {
        v["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["w"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(page["total"], 7);
    assert_eq!(ws(&page), [2, 3, 4, 6, 7]);
    let page = read(
        &s,
        &i,
        "locate",
        json!({"query":"story","fields":"index","limit":10}),
    )?;
    assert_eq!(ws(&page).last(), Some(&9));
    assert!(ws(&page).contains(&5) && ws(&page).contains(&6));
    let echo = page["evidence"].as_array().unwrap().last().unwrap();
    assert_eq!(echo["speaker"], "assistant");
    assert_eq!(echo["prev_user_w"], 8);
    assert_eq!(echo["echo_of_injection"], true);
    assert_eq!(
        read(
            &s,
            &i,
            "locate",
            json!({"query":"story","candidate_pool":1})
        )?["evidence"][0]["w"],
        2
    );
    assert_eq!(
        read(
            &s,
            &i,
            "locate",
            json!({"query":"story","fields":"index","order":"scan"})
        )?["total"],
        7
    );
    Ok(())
}

#[test]
fn tail_cap_lifts_when_only_weak_alternatives_exist() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let weak = format!("plan {}", "unrelated ".repeat(120));
    turns(
        &mut s,
        &[
            ("assistant", "plan travel a"),
            ("assistant", "plan travel b"),
            ("assistant", "plan travel c"),
            ("assistant", "plan travel d"),
            ("assistant", "plan travel e"),
            ("user", &weak),
        ],
    )?;
    i.sync(&s)?;
    let page = read(
        &s,
        &i,
        "locate",
        json!({"query":"plan travel","limit":5,"fields":"index"}),
    )?;
    assert_eq!(page["total"], 6);
    assert_eq!(page["evidence"].as_array().unwrap().len(), 5);
    assert!(
        page["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["speaker"] == "assistant")
    );
    Ok(())
}

#[test]
fn erase_preceding_user_removes_links_and_echo_without_touching_other_indexes() -> Result<()> {
    assert_eq!((LEXICAL_VERSION, VECTOR_VERSION, MEDIA_VERSION), (5, 4, 4));
    let (_f, mut s, mut i) = Files::create()?;
    turns(
        &mut s,
        &[
            (
                "user",
                "<system-reminder>windy island route</system-reminder>\ntrip",
            ),
            ("assistant", "windy island route"),
        ],
    )?;
    i.sync(&s)?;
    for r in [json!({"witness":2}), json!({"witness":2,"query":"windy"})] {
        assert_eq!(read(&s, &i, "open", r)?["evidence"][0]["prev_user_w"], 1);
    }
    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    let hit = read(&s, &i, "locate", json!({"query":"windy"}))?;
    assert_eq!(hit["evidence"][0]["w"], 2);
    assert!(hit["evidence"][0].get("echo_of_injection").is_none());
    assert!(hit["evidence"][0].get("prev_user_w").is_none());
    Ok(())
}

#[test]
fn long_prompt_new_identifier_keeps_topic_recall() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    insert(
        &mut s,
        "ok",
        "license",
        "My earlier driver license renewal used office Oak Street.",
    )?;
    insert(
        &mut s,
        "ok",
        "code",
        "Confirmation code MAN-49382057-OK for passport.",
    )?;
    i.sync(&s)?;
    // Targeted short lookup with a brand-new separator code still gates strictly.
    assert_eq!(
        read(&s, &i, "locate", json!({"query":"license MAN-99999999-NO"}))?["total"],
        0
    );
    // Long natural-language prompt introducing a brand-new ID still recalls topic evidence.
    let long_q = "I just received my brand new driver license number MAN-99999999-NO from the renewal portal and want to confirm which office handled my earlier renewal request last year";
    let frame = read(&s, &i, "locate", json!({"query":long_q}))?;
    assert!(frame["total"].as_u64().unwrap() >= 1, "{frame}");
    assert_eq!(frame["evidence"][0]["w"], 1, "{frame}");
    // Existing ID in a long prompt still ranks the exact ID match first via phrase boost.
    let existing_q = "I am checking the passport confirmation code MAN-49382057-OK and want to double check which office handled my earlier driver license renewal request last year";
    let existing = read(&s, &i, "locate", json!({"query":existing_q}))?;
    assert_eq!(existing["evidence"][0]["w"], 2, "{existing}");
    Ok(())
}

#[test]
fn kind3_capture_continuation_chunk_is_not_derived() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut rev = SourceRevision::text("ok", b"split-doc", "1", "");
    rev.units.clear();
    let mut u1 = Unit::text(b"part-1", 0, "first chunk");
    u1.kind = 1;
    rev.raw.extend(b"first chunk");
    let mut u2 = Unit::text(b"part-2", rev.raw.len(), "second chunk");
    u2.kind = 3;
    u2.witnesses[0].kind = 3;
    rev.raw.extend(b"second chunk");
    rev.units.push(u1);
    rev.units.push(u2);
    s.commit_revision(&rev, hash("split-doc"))?;
    i.sync(&s)?;
    let frame = read(&s, &i, "open", json!({"witnesses":[1, 2],"length":1024}))?;
    assert_eq!(frame["evidence"].as_array().unwrap().len(), 2, "{frame}");
    assert_eq!(frame["evidence"][0]["kind"], 1);
    assert_eq!(frame["evidence"][0]["derived"], false);
    assert_eq!(frame["evidence"][1]["kind"], 3);
    assert_eq!(frame["evidence"][1]["derived"], false);
    Ok(())
}
