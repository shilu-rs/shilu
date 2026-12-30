use super::*;
#[test]
fn signer_failure_cannot_advance_the_database() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    fs::remove_file(f.trust.join("seed"))?;
    assert!(store.commit_revision(&doc("x"), hash("x")).is_err());
    assert_eq!(store.verify()?.seq, 0);
    Ok(())
}

#[test]
fn read_only_subject_uses_blind_without_signing_seed() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    let expected = store.subject("read-only")?;
    store.commit_revision(&doc("subject"), hash("subject"))?;
    drop(store);
    fs::remove_file(f.trust.join("seed"))?;
    let ro = Store::open(&f.db, &f.trust, false)?;
    assert_eq!(ro.subject("read-only")?, expected);
    assert!(ro.attest(b"must fail closed").is_err());
    Ok(())
}

#[test]
fn document_coordinates_are_tolerant_and_provenance_is_not_fabricated() -> Result<()> {
    let (_f, mut store) = Fixture::init()?;
    let mut rev = SourceRevision::text("mail", b"coordinates", "1", "coordinate body");
    rev.units[0].private = br#"{"family_kind":"revision_chain","source_order":7,"native_key":"n-7","speaker":"alice","audience":["owner","team"],"forward_origin":"forwarded"}"#.to_vec();
    rev.units[0].witnesses[0].observed = 11;
    rev.units[0].witnesses[0].occurred = (Some(5), Some(9));
    store.commit_revision(&rev, hash("coordinates"))?;
    let mut seen = None;
    store.documents(0, Id::MAX, |d| {
        seen = Some((
            d.r,
            d.source,
            d.parent_r,
            d.observed_us,
            d.occurred_from,
            d.occurred_to,
            d.family_kind,
            d.source_order,
            d.native_key,
            d.actor,
            d.audience,
            d.forward_origin,
        ));
        Ok(())
    })?;
    let item = seen.unwrap();
    assert_eq!(item.0, 1);
    assert_eq!(item.2, None);
    assert_eq!((item.3, item.4, item.5), (11, Some(5), Some(9)));
    assert_eq!(item.6, "revision_chain");
    assert_eq!(item.7, Some(7));
    assert_eq!(item.8.as_deref(), Some("n-7"));
    assert_eq!(item.9.as_deref(), Some("alice"));
    assert_eq!(item.10, ["owner", "team"]);
    assert_eq!(item.11.as_deref(), Some("forwarded"));

    let mut legacy = SourceRevision::text("mail", b"arbitrary", "1", "legacy body");
    legacy.units[0].private = br#"[1,2,3]"#.to_vec();
    store.commit_revision(&legacy, hash("arbitrary"))?;
    let mut family = None;
    store.documents(1, Id::MAX, |d| {
        family = Some((d.family_kind, d.actor, d.audience, d.forward_origin));
        Ok(())
    })?;
    assert_eq!(family.unwrap(), ("opaque".into(), None, vec![], None));
    Ok(())
}
#[test]
fn corrupted_rows_never_form_an_erasure_plan() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("x"), hash("x"))?;
    let tag = store.logical_record(1)?;
    f.edit("UPDATE witness SET kind=123")?;
    assert!(store.prepare(tag).is_err());
    Ok(())
}

#[test]
fn keyed_stream_rolls_back_and_replays_across_batches() -> Result<()> {
    let (f, mut s) = Fixture::init()?;
    let row = |key: &str, source: &str| (hash(key), doc(source));
    assert!(
        s.commit_keyed_revisions(&[row("a", "1"), row("b", "1")])
            .is_err()
    );
    assert_eq!(s.current()?.0, 0);
    f.verify()?;
    let batch = [row("a", "1"), row("b", "2"), row("a", "1")];
    let (seq, n, ids) = s.commit_keyed_revisions(&batch)?;
    assert_eq!((seq, n, ids), (2, 2, vec![vec![1], vec![2], vec![1]]));
    assert_eq!(s.commit_keyed_revisions(&batch)?.1, 0);
    assert_eq!(
        s.commit_keyed_revisions(&[row("b", "2"), row("c", "3")])?,
        (3, 1, vec![vec![2], vec![3]])
    );
    assert!(
        s.commit_keyed_revisions(&[row("d", "4"), row("a", "5")])
            .is_err()
    );
    assert_eq!(s.current()?.0, 3);
    let db = Connection::open(&f.db)?;
    assert_eq!(
        db.query_row(
            "SELECT count(DISTINCT key_bytes) FROM unit_key WHERE length(key_bytes)=32",
            [],
            |r| r.get::<_, Id>(0)
        )?,
        3
    );
    f.verify()
}

#[test]
fn erased_revision_plan_drives_from_erased_keys_and_batch_indexes() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("a"), hash("a"))?;
    store.commit_revision(&doc("b"), hash("b"))?;
    let db = Connection::open(&f.db)?;
    let sql = "SELECT DISTINCT r.r,r.namespace,r.source,r.parent_r,
            1 AS erased,
            EXISTS(
                SELECT 1 FROM witness w INDEXED BY witnesses_s
                JOIN unit_key k2 ON k2.u=w.u
                WHERE w.s=r.s AND w.r=r.r AND w.kind=1 AND k2.status=0
            ) AS has_live_primary
         FROM unit_key k
         JOIN unit u ON u.u=k.u
         JOIN revision r ON r.r=u.r
         WHERE k.status=1
         ORDER BY r.r";
    let details = db
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
        .query_map([], |row| row.get::<_, String>(3))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert!(details.iter().any(|detail| detail.contains("SCAN k")));
    assert!(
        details
            .iter()
            .any(|detail| detail.contains("SEARCH u USING INTEGER PRIMARY KEY"))
    );
    assert!(
        details
            .iter()
            .any(|detail| detail.contains("SEARCH w USING INDEX witnesses_s"))
    );
    assert!(!details.iter().any(|detail| detail.contains("SCAN u")));
    assert!(!details.iter().any(|detail| detail.contains("SCAN w")));
    Ok(())
}

#[test]
fn revision_objects_share_the_revision_batch_sequence() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revisions(hash("bulk-id"), hash("bulk-request"), |writer| {
        writer.commit_revision(&doc("a"))?;
        writer.commit_revision(&doc("b"))?;
        Ok(())
    })?;
    let db = Connection::open(&f.db)?;
    let consistent: bool = db.query_row(
        "SELECT NOT EXISTS(
             SELECT 1 FROM unit u JOIN revision r ON r.r=u.r WHERE u.s<>r.s
             UNION ALL
             SELECT 1 FROM witness w JOIN revision r ON r.r=w.r WHERE w.s<>r.s
         )",
        [],
        |row| row.get(0),
    )?;
    assert!(consistent);
    Ok(())
}

#[test]
fn window_matches_full_scan_across_layouts_and_partial_erasure() -> Result<()> {
    let (files, mut s) = Fixture::init()?;
    for seq in 0..2 {
        let key = format!("source-{seq}");
        let mut rev = SourceRevision::text("mail", key.as_bytes(), "v", "abcdefg");
        rev.units = (0..7)
            .map(|n| Unit::text(format!("{key}-{n}").as_bytes(), n, &"abcdefg"[n..n + 1]))
            .collect();
        s.commit_revision(&rev, hash(key))?;
    }
    let db = Connection::open(&files.db)?;
    let check = || -> Result<()> {
        for center in 1..=14 {
            let Some(i) = s.info(center)? else { continue };
            for (before, after) in [(3, 3), (0, 16), (16, 0), (1, 2)] {
                let mut expected = vec![center];
                for (cmp, ord, n) in [("<", "DESC", before), (">", "ASC", after)] {
                    let sql = format!(
                        "SELECT w.w FROM witness w NOT INDEXED JOIN unit_key k ON w.u=k.u
                        WHERE w.r=? AND w.kind=1 AND k.status=0 AND (w.start_byte,w.w) {cmp} (?,?)
                        ORDER BY w.start_byte {ord},w.w {ord} LIMIT ?"
                    );
                    expected.extend(
                        db.prepare(&sql)?
                            .query_map(rusqlite::params![i.r, i.start, center, n], |r| {
                                r.get::<_, Id>(0)
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()?,
                    );
                }
                assert_eq!(s.window(center, before, after)?, expected);
            }
        }
        Ok(())
    };
    check()?;
    files.edit("UPDATE unit_key SET status=1,key_bytes=NULL,destroyed_s=2 WHERE u=3")?;
    check()?;
    files.edit("UPDATE revision SET manifest_u=7 WHERE r=2")?;
    check()?;
    files.edit("UPDATE revision SET manifest_u=0 WHERE r=2")?;
    check()?;
    files.edit("UPDATE revision SET manifest_u=8 WHERE r=2; UPDATE witness SET u=8,legacy_known_s=1 WHERE w=5")?;
    check()
}

#[test]
fn concurrent_bulk_erasure_commits_once_and_preserves_independent_member() -> Result<()> {
    use std::{
        sync::{Arc, Barrier},
        thread,
    };
    let (f, mut store) = Fixture::init()?;
    const N: usize = 2304;
    let mut rev = doc("pack");
    rev.raw = vec![b'x'; N + 1];
    rev.units = (0..N)
        .map(|offset| Unit::text(b"group", offset, "x"))
        .collect();
    rev.units.push(Unit::text(b"control", N, "x"));
    store.commit_revision(&rev, hash("pack"))?;
    let selector = store.logical_record(1)?;
    let barrier = Arc::new(Barrier::new(2));
    let mut writers = Vec::new();
    for _ in 0..2 {
        let mut writer = Store::open(&f.db, &f.trust, true)?;
        let plan = writer.prepare(selector)?;
        assert_eq!(plan.plan().targets.len(), N);
        let digest = plan.plan().digest();
        let ready = barrier.clone();
        writers.push(thread::spawn(move || {
            ready.wait();
            writer.revoke(plan, digest)
        }));
    }
    let results: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .into_iter()
            .find_map(Result::err)
            .unwrap()
            .to_string()
            .contains("stale plan")
    );
    let v = store.verify()?;
    assert_eq!((v.erased, v.live, v.quotes), (N, 1, 1));
    assert!(store.prepare(selector).is_err());
    assert!(store.info(N as Id)?.is_none());
    assert!(store.info(N as Id + 1)?.is_some());
    Ok(())
}

#[test]
fn witness_recovery_reissues_only_disjoint_siblings_once() -> Result<()> {
    use shilu_store::{ErasureSink, Stage};
    struct FailOnce(bool);
    impl ErasureSink for FailOnce {
        fn stage(&mut self, stage: Stage) -> Result<()> {
            if stage == Stage::KeysDestroyed && std::mem::take(&mut self.0) {
                anyhow::bail!("simulated interruption");
            }
            Ok(())
        }
        fn purge(&mut self, p: &ErasurePlan) -> Result<Hash> {
            Ok(p.digest())
        }
    }
    let (f, mut s) = Fixture::init()?;
    let doc = SourceRevision::text(
        "file",
        b"doc",
        "v1",
        &format!("{}{}tail", "a".repeat(4096), "b".repeat(4096)),
    );
    s.commit_revision(&doc, hash("first"))?;
    let tag = s.logical_record(1)?;
    let grants = ["file".to_owned()].into_iter().collect();
    assert!(s.prepare_witness(2, &Default::default()).is_err());
    let p = s.prepare_witness(2, &grants)?;
    assert!(s.prepare_scoped(p.plan().selector, &grants).is_err());
    let digest = p.plan().digest();
    let mut fail = FailOnce(true);
    assert!(s.revoke_with(p, digest, &mut fail).is_err());
    drop(s);
    assert!(Store::recover(&f.db, &f.trust, &mut fail)?);
    assert!(!Store::recover(&f.db, &f.trust, &mut fail)?);
    let mut s = Store::open(&f.db, &f.trust, true)?;
    let report = s.verify()?;
    assert_eq!(
        (report.seq, report.erased, report.quotes, report.bytes),
        (2, 1, 2, 4100)
    );
    assert!(s.prepare_witness(2, &grants).is_err());
    assert!(s.commit_revision(&doc, hash("first")).is_err());
    let p = s.prepare_scoped(tag, &grants)?;
    assert_eq!(s.affected_ids(&p)?.0, [4, 5]);
    let digest = p.plan().digest();
    s.revoke(p, digest)?;
    assert_eq!(s.verify()?.live, 0);
    Ok(())
}

#[test]
fn legacy_request_hash_with_observed_replays_idempotently() -> Result<()> {
    fn legacy_request(r: &SourceRevision) -> Hash {
        let mut w = Wire::default();
        w.bytes(r.namespace.as_bytes())
            .bytes(&r.source)
            .bytes(r.version.as_bytes())
            .i(r.parent.unwrap_or(0))
            .i(r.format)
            .bytes(r.access.as_bytes())
            .bytes(&r.raw);
        for u in &r.units {
            w.bytes(&u.logical)
                .bytes(&u.family)
                .i(u.kind)
                .bytes(&u.private)
                .i(u.ranges.len() as i64);
            for x in &u.ranges {
                w.i(x.start as i64).i(x.end as i64);
            }
            w.i(u.witnesses.len() as i64);
            for v in &u.witnesses {
                w.i(v.kind)
                    .i(v.span.start as i64)
                    .i(v.span.end as i64)
                    .i(v.observed);
                for o in [v.occurred.0, v.occurred.1, v.legacy] {
                    w.i(o.is_some() as i64).i(o.unwrap_or_default());
                }
                w.i(v.bindings.len() as i64);
                for b in &v.bindings {
                    w.bytes(&b.subject).i(b.role).i(b.grade);
                    for o in [b.span.map(|i| i as i64), b.from, b.to] {
                        w.i(o.is_some() as i64).i(o.unwrap_or_default());
                    }
                }
            }
        }
        w.digest()
    }
    let (_f, mut s) = Fixture::init()?;
    let long_text = format!("{} {}", "a".repeat(2200), "b".repeat(2200));
    let mut rev = SourceRevision::text("lx/thread", b"turn-1", "v1", &long_text);
    rev.units[0].private = br#"{"role":"user"}"#.to_vec();
    for (idx, w) in rev.units[0].witnesses.iter_mut().enumerate() {
        w.observed = 1_798_182_940_542_000 + (idx as Id) * 1000;
    }
    let idem = hash("legacy-turn-1");
    let legacy = legacy_request(&rev);
    let mut expected_ids = vec![];
    let mut first_unit = 0;
    s.commit_revisions(idem, legacy, |writer| {
        let ins = writer.commit_revision(&rev)?;
        first_unit = ins.first_unit;
        expected_ids
            .extend(ins.first_witness..ins.first_witness + rev.units[0].witnesses.len() as Id);
        Ok(())
    })?;
    assert!(expected_ids.len() >= 2);
    // 1. Exact replay with same observed_us succeeds idempotently (both keyed and single-revision paths).
    let (seq1, inserted1, ids1) = s.commit_keyed_revisions(&[(idem, rev.clone())])?;
    assert_eq!((seq1, inserted1, ids1), (1, 0, vec![expected_ids.clone()]));
    assert_eq!(s.commit_revision(&rev, idem)?.committed_s, 1);
    // 2. Replay with a newer observed_us also succeeds idempotently.
    let mut later = rev.clone();
    for w in &mut later.units[0].witnesses {
        w.observed = 1_798_500_000_000_000;
    }
    let (seq2, inserted2, ids2) = s.commit_keyed_revisions(&[(idem, later.clone())])?;
    assert_eq!((seq2, inserted2, ids2), (1, 0, vec![expected_ids.clone()]));
    assert_eq!(s.commit_revision(&later, idem)?.committed_s, 1);
    // 3. Mutated private_meta still collides on both paths.
    let mut mutated = rev.clone();
    mutated.units[0].private = br#"{"role":"assistant"}"#.to_vec();
    let err = s
        .commit_keyed_revisions(&[(idem, mutated.clone())])
        .unwrap_err();
    assert!(err.to_string().contains("idempotency collision"), "{err}");
    let err = s.commit_revision(&mutated, idem).unwrap_err();
    assert!(err.to_string().contains("idempotency collision"), "{err}");
    // 4. Erased prior witness fails uniformly BEFORE digest comparison (no erasure oracle).
    let tag = s.logical_record(first_unit)?;
    let plan = s.prepare(tag)?;
    let pd = plan.plan().digest();
    s.revoke(plan, pd)?;
    let err_same = s
        .commit_keyed_revisions(&[(idem, rev.clone())])
        .unwrap_err();
    let err_mut = s
        .commit_keyed_revisions(&[(idem, mutated.clone())])
        .unwrap_err();
    assert!(
        err_same
            .to_string()
            .contains("prior receipt contains erased data"),
        "{err_same}"
    );
    assert_eq!(err_same.to_string(), err_mut.to_string());
    let err_rev_same = s.commit_revision(&rev, idem).unwrap_err();
    let err_rev_mut = s.commit_revision(&mutated, idem).unwrap_err();
    assert_eq!(err_rev_same.to_string(), err_rev_mut.to_string());
    assert!(
        err_rev_same
            .to_string()
            .contains("prior receipt contains erased data"),
        "{err_rev_same}"
    );
    s.verify()?;
    Ok(())
}
