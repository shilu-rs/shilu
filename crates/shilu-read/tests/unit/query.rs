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
                let reference = i.prepare_with(&s, "open", &r, &p, host(), None, linear)?;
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
