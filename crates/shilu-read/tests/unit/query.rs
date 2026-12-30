use super::*;
#[test]
fn binary_prefix_matches_linear_frames() -> Result<()> {
    fn linear(
        host: &Host,
        body: &mut Value,
        text: &str,
        max: usize,
        _: &[envelope::Injection],
    ) -> Result<bool> {
        let mut keep = text.len();
        while keep > 0 && host.planned_size(body)? > max {
            keep = text.floor_char_boundary(keep - 1);
            let item = body["evidence"].as_array_mut().unwrap().last_mut().unwrap();
            item["text"] = json!(&text[..keep]);
            progress(item, keep);
            item["length"] = json!(keep);
            item["range_sha256"] = json!(hex::encode(hash(&text.as_bytes()[..keep])));
        }
        Ok(keep > 0)
    }
    let dir = std::env::temp_dir().join(format!("shilu-differential-{}", std::process::id()));
    fs::create_dir(&dir)?;
    {
        let mut s = Store::init(&dir.join("canonical.db"), &dir.join("trust"), [0; 32])?;
        let mut i = Index::open(&dir.join("index"))?;
        let mixed = "a你😀\n\"\\\u{1}".repeat(300);
        for n in 0..6 {
            let key = format!("doc-{n}");
            let text = if n == 0 {
                mixed.clone()
            } else {
                "a".repeat(4096)
            };
            s.commit_revision(
                &SourceRevision::text("ok", key.as_bytes(), "1", &text),
                hash(key),
            )?;
        }
        i.sync(&s)?;
        for (ids, budget) in [
            (vec![1], 1850),
            (vec![2, 3], 6000),
            (vec![2, 3, 4, 5, 6, 1], 6000),
        ] {
            let r = Request {
                witnesses: Some(ids),
                budget: Some(budget),
                length: Some(4096),
                ..Default::default()
            };
            let p = r.plan(&s, &["ok".into()].into())?;
            for host in [
                || Host::Raw,
                || Host::Mcp(json!(42)),
                || Host::McpTextOnly(json!("id")),
            ] {
                let fast = i.prepare(&s, "open", &r, &p, host(), None)?;
                let reference = i.prepare_with(&s, "open", &r, &p, host(), linear)?;
                assert_eq!(fast.frame, reference.frame);
                assert_eq!(fast.deps, reference.deps);
            }
        }
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn default_excerpt_reuses_only_ranked_candidates_and_rechecks_disclosure() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("excerpt-cache-{}", std::process::id()));
    fs::create_dir(&dir)?;
    {
        let mut store = Store::init(&dir.join("canonical.db"), &dir.join("trust"), [0; 32])?;
        let mut idx = Index::open(&dir.join("index"))?;
        let source = SourceRevision::text("ok", b"src", "1", "Juniper cache probe");
        store.commit_revision(&source, hash("src"))?;
        idx.sync(&store)?;
        let r = Request {
            query: "Juniper".into(),
            ..Default::default()
        };
        let p = r.plan(&store, &["ok".into()].into())?;
        let key = PageKey::new(idx.stamp, &r, &p)?;
        let first = idx.prepare(&store, "locate", &r, &p, Host::Raw, None)?;
        assert!(
            idx.candidates
                .ranked
                .borrow()
                .as_ref()
                .is_some_and(|(k, m)| *k == key && m.hits[0].w == 1)
        );
        let mut changed = r.clone();
        changed.include_injected = Some(true);
        assert!(PageKey::new(idx.stamp, &changed, &p)? != key);
        for other in [
            ProjectionManifest {
                builder_version: 4,
                ..idx.stamp
            },
            ProjectionManifest {
                revocation_epoch: 1,
                ..idx.stamp
            },
            ProjectionManifest {
                input_seq: 99,
                ..idx.stamp
            },
        ] {
            assert!(PageKey::new(other, &r, &p)? != key);
        }
        // A disposable test projection without postings distinguishes a cache hit
        // from a second rank pass. Body and links still have to be read again.
        idx.db.execute("DELETE FROM terms", [])?;
        let second = idx.prepare(&store, "locate", &r, &p, Host::Raw, None)?;
        assert_eq!(first.frame, second.frame);
        let mut out = vec![];
        first.emit(&store, &mut out)?;
        assert!(String::from_utf8(out)?.contains("Juniper cache probe"));
        idx.rebuild(&store)?;
        assert!(idx.candidates.ranked.borrow().is_none());
        let plan = store.prepare(store.logical_record(1)?)?;
        let digest = plan.plan().digest();
        store.revoke_with(plan, digest, &mut Managed::new(&mut idx, None)?)?;
        let mut blocked = vec![];
        assert!(second.emit(&store, &mut blocked).is_err());
        assert!(blocked.is_empty());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn scan_and_outline_retry_once_with_unchanged_budget_and_epoch() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("read-retry-{}", std::process::id()));
    fs::create_dir(&dir)?;
    {
        let mut s = Store::init(&dir.join("canonical.db"), &dir.join("trust"), [0; 32])?;
        let add = |s: &mut Store, key: &str| {
            s.commit_revision(
                &SourceRevision::text("ok", key.as_bytes(), "1", "sample"),
                hash(key),
            )
        };
        add(&mut s, "one")?;
        let mut writer = Index::open(&dir.join("index"))?;
        writer.sync(&s)?;
        for (n, opts) in [
            json!({"fields":"index","order":"scan"}),
            json!({"fields":"outline"}),
        ]
        .into_iter()
        .enumerate()
        {
            let mut r: Request = serde_json::from_value(opts)?;
            r.budget = Some(1250);
            let p = r.plan(&s, &["ok".into()].into())?;
            let reader = Index::open_reader(writer.path())?;
            add(&mut s, &format!("after-{n}"))?;
            writer.sync(&s)?;
            // The old reader has a stale stamp. One clean re-open can reach
            // the new head, without splicing in the previous page.
            let mut bytes = vec![];
            reader.read_into(&s, "locate", &r, &p, Host::Raw, &mut bytes)?;
            assert!(bytes.len() <= 1250);
            let current: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(current["searchable_s"], writer.stamp.input_seq);
            assert_eq!(current["total"], 2);
            let expected = writer.prepare(&s, "locate", &r, &p, Host::Raw, None)?;
            assert_eq!(expected.frame, bytes);
            for failures in [1, 2] {
                let mut calls = 0;
                let result = writer.read_attempt(&s, "collect", &r, &p, Host::Raw, |pending| {
                    calls += 1;
                    assert!(pending.frame.len() <= 1250);
                    assert_eq!(pending.stamp, writer.stamp);
                    if calls <= failures {
                        return Err(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                            None,
                        )
                        .into());
                    }
                    Ok(pending.frame)
                });
                assert_eq!(calls, 2);
                assert_eq!(result.is_ok(), failures == 1);
            }
            let mut calls = 0;
            let result: Result<()> = writer.read_attempt(&s, "locate", &r, &p, Host::Raw, |_| {
                calls += 1;
                bail!("policy");
            });
            assert!(result.is_err());
            assert_eq!(calls, 1);
            let before = Index::open_reader(writer.path())?;
            let plan = s.prepare(s.logical_record((n + 1) as Id)?)?;
            let digest = plan.plan().digest();
            s.revoke_with(plan, digest, &mut Managed::new(&mut writer, None)?)?;
            writer.sync(&s)?;
            let mut out = vec![];
            assert!(
                before
                    .read_into(&s, "locate", &r, &p, Host::Raw, &mut out)
                    .is_err()
            );
            assert!(out.is_empty());
        }
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn explicit_request_cannot_authorize_an_unopened_coordinate() {
    let r = Request {
        witnesses: Some(vec![1, 999]),
        ..Default::default()
    };
    let row = json!({"w":1,"offset":0,"length":3,"total_bytes":3});
    let mut body = json!({"reason":null,"evidence":[row]});
    delivery::intent(&mut body, &r);
    delivery::stage(&mut body, &row);
    let frame = delivery::account(&body);
    let sigma = &frame["read_sigma"];
    assert_eq!(sigma["requested"], json!([1, 999]));
    for key in ["located", "authorized", "opened", "selected", "delivered"] {
        assert_eq!(sigma[key], json!([1]), "{key}");
    }
    assert_eq!(sigma["missing_ranges"], json!([[999, 0, null]]));
}

#[test]
fn in_place_rebuild_restores_secondary_indexes() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("shilu-in-place-{}", std::process::id()));
    fs::create_dir(&dir)?;
    {
        let s = Store::init(&dir.join("canonical.db"), &dir.join("trust"), [0; 32])?;
        let path = dir.join("read.db");
        let db = open_projection(&path)?;
        db.execute_batch("DROP INDEX anchor_lookup; DROP INDEX by_alias;")?;
        rebuild_in_place(&path, &s, s.manifest(LEXICAL_VERSION)?)?;
        assert_eq!(db.query_row("SELECT count(*) FROM sqlite_schema WHERE type='index' AND name IN ('anchor_lookup','by_alias')",[],|r| r.get::<_,Id>(0))?,2);
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn interval_difference_preserves_holes_and_separates_witnesses() {
    let body = json!({"_request":[[1,0,6],[1,2,8],[2,1,3]],
        "evidence":[{"w":1,"offset":5,"length":3,"total_bytes":10},
        {"w":1,"offset":2,"length":2,"total_bytes":10}]});
    assert_eq!(
        delivery::account(&body)["read_sigma"]["missing_ranges"],
        json!([[1, 0, 2], [1, 4, 1], [1, 8, 2], [2, 1, 3]])
    );
}
