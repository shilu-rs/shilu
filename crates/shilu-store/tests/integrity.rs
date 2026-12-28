use anyhow::Result;
use rusqlite::Connection;
use shilu_core::*;
use shilu_store::{AuthorityExpectation, Store};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Fixture {
    root: PathBuf,
    db: PathBuf,
    trust: PathBuf,
}
impl Fixture {
    fn init() -> Result<(Self, Store)> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "shilu-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&root)?;
        let db = root.join("canonical.db");
        let trust = root.join("trust");
        let store = Store::init(&db, &trust, [0; 32])?;
        Ok((Self { root, db, trust }, store))
    }
    fn verify(&self) -> Result<()> {
        Store::open(&self.db, &self.trust, false)?.verify()?;
        Ok(())
    }
    fn edit(&self, sql: &str) -> Result<()> {
        Connection::open(&self.db)?.execute_batch(sql)?;
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn doc(n: &str) -> SourceRevision {
    SourceRevision::text("mail", n.as_bytes(), "v1", "private 确认")
}
#[test]
fn mutations_fail_closed() -> Result<()> {
    for sql in [
        "UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=0",
        "UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE pos=-1",
        "DELETE FROM piece",
        "DELETE FROM unit_key",
        "UPDATE unit_key SET key_bytes=randomblob(32)",
        "UPDATE unit_key SET key_bytes=NULL,status=1,destroyed_s=1; DELETE FROM piece",
        "UPDATE witness SET observed_us=7",
        "UPDATE unit SET cipher_root=randomblob(32)",
        "UPDATE revision SET raw_len=1",
        "UPDATE batch SET recorded_us=100",
        "UPDATE store SET store_id=randomblob(32)",
        "UPDATE store SET domain_id=randomblob(32)",
        "CREATE TABLE extra(x TEXT) STRICT",
        "PRAGMA user_version=6",
    ] {
        let (f, mut store) = Fixture::init()?;
        store.commit_revision(&doc("a"), hash(b"a"))?;
        drop(store);
        f.verify()?;
        f.edit(sql)?;
        assert!(f.verify().is_err(), "{sql}");
    }
    Ok(())
}
#[test]
fn rollback_including_old_signed_checkpoint_is_refused() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("a"), hash("a"))?;
    let saved = fs::read(&f.db)?;
    let old = fs::read(f.trust.join("checkpoint"))?;
    let plan = store.prepare(store.logical_record(1)?)?;
    let d = plan.plan().digest();
    store.revoke(plan, d)?;
    drop(store);
    f.verify()?;
    fs::write(&f.db, saved)?;
    assert!(f.verify().is_err());
    fs::write(f.trust.join("checkpoint"), old)?;
    fs::write(f.trust.join("journal"), b"")?;
    assert!(f.verify().is_err());
    Ok(())
}
#[test]
fn forged_journal_receipt_and_resurrection_fail() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    store.commit_revision(&doc("a"), hash("a"))?;
    let plan = store.prepare(store.logical_record(1)?)?;
    let d = plan.plan().digest();
    store.revoke(plan, d)?;
    let mut next = doc("a");
    next.version = "2".into();
    assert!(store.commit_revision(&next, hash("new")).is_err());
    drop(store);
    f.verify()?;
    let path = f.trust.join("journal");
    let mut signed = fs::read(&path)?;
    signed[30] ^= 1;
    fs::write(&path, &signed)?;
    assert!(f.verify().is_err());
    signed[30] ^= 1;
    fs::write(&path, &signed)?;
    f.verify()?;
    f.edit("UPDATE unit_key SET status=0,key_bytes=randomblob(32),destroyed_s=NULL")?;
    assert!(f.verify().is_err());
    f.edit("UPDATE unit_key SET status=1,key_bytes=NULL,destroyed_s=2; INSERT INTO piece VALUES(1,0,1,1,zeroblob(16))")?;
    assert!(f.verify().is_err());
    f.edit("DELETE FROM piece;DELETE FROM erasure_effect WHERE stage=1")?;
    assert!(f.verify().is_err());
    Ok(())
}
#[test]
fn noncontiguous_ownership_and_cas() -> Result<()> {
    let (_f, mut s) = Fixture::init()?;
    let mut rev = SourceRevision::text("mail", b"a", "1", "ABCDEF");
    let a = &mut rev.units[0];
    a.ranges = vec![0..2, 4..6];
    a.witnesses[0].span = 4..6;
    a.private = vec![11; 130000];
    let mut b = doc("b").units.remove(0);
    b.ranges[0] = 2..4;
    b.witnesses[0].span = 2..4;
    rev.units.push(b);
    for x in [1..4, 3..4] {
        let mut bad = rev.clone();
        bad.units[1].ranges[0] = x;
        assert!(s.commit_revision(&bad, hash("a")).is_err())
    }
    let receipt = s.commit_revision(&rev, hash("a"))?;
    assert_eq!(s.commit_revision(&rev, hash("a"))?.root, receipt.root);
    assert!(s.commit_revision(&doc("bad"), hash("a")).is_err());
    assert_eq!(s.verify()?.private_bytes, 130000);
    let logical = s.logical_record(1)?;
    let plan = s.prepare(logical)?;
    let digest = plan.plan().digest();
    let mut next = doc("a");
    next.version = "2".into();
    next.parent = Some(1);
    s.commit_revision(&next, hash("b"))?;
    assert!(s.revoke(plan, digest).is_err());
    let plan = s.prepare(logical)?;
    assert_eq!(plan.plan().targets, [1, 3]);
    assert!(s.revoke(plan, [0; 32]).is_err());
    let plan = s.prepare(logical)?;
    let d = plan.plan().digest();
    s.revoke(plan, d)?;
    let report = s.verify()?;
    assert_eq!((report.erased, report.live, report.bytes), (2, 1, 2));
    Ok(())
}
#[test]
fn dependencies_are_directional_and_cycles_terminate() -> Result<()> {
    let (_f, mut store) = Fixture::init()?;
    store.commit_revisions(hash("bulk"), hash("request"), |w| {
        for id in ["a", "b", "c", "d"] {
            w.commit_revision(&doc(id))?;
        }
        for (src, dst) in [(2, 1), (3, 2), (2, 3), (3, 4)] {
            w.dependency(&Dependency {
                src,
                dst,
                relation: Relation::DependsOn,
            })?
        }
        Ok(())
    })?;
    let p = store.prepare(store.logical_record(1)?)?;
    assert_eq!(p.plan().targets, [1, 2, 3]);
    let d = p.plan().digest();
    store.revoke(p, d)?;
    assert_eq!(store.verify()?.live, 1);
    Ok(())
}
#[test]
fn proof_and_keys_are_domain_separated() -> Result<()> {
    let (f, mut store) = Fixture::init()?;
    let (_other, s2) = Fixture::init()?;
    let t = store.tag("actor", "", b"name")?;
    assert_ne!(t, s2.tag("actor", "", b"name")?);
    assert_ne!(t, store.tag("subject", "", b"name")?);
    let sig = store.attest(b"report")?;
    store.check_proof(b"report", &sig)?;
    assert!(store.check_proof(b"changed", &sig).is_err());
    store.commit_revision(&doc("a"), hash("a"))?;
    assert!(store.check_proof(b"report", &sig).is_err());
    fs::remove_file(f.trust.join("seed"))?;
    fs::remove_file(f.trust.join("blind"))?;
    f.verify()?;
    Ok(())
}
#[test]
fn atomic_stream_rejects_missing_dependency_and_empty_witness() -> Result<()> {
    let origin = hash("migration");
    let (f, _) = Fixture::init()?;
    let mut s = Store::init(&f.root.join("new.db"), &f.root.join("other"), origin)?;
    let bad = s.commit_revisions(origin, origin, |w| {
        w.commit_revision(&doc("a"))?;
        w.dependency(&Dependency {
            src: 1,
            dst: 3,
            relation: Relation::DependsOn,
        })
    });
    assert!(bad.is_err());
    assert_eq!(s.verify()?.seq, 0);
    let mut v = doc("a");
    v.units[0].witnesses.clear();
    assert!(s.commit_revision(&v, hash("empty")).is_err());
    Ok(())
}

fn authority(
    s: &Store,
    key: &str,
    w: Id,
    op: Op,
    target: Option<Id>,
    from: Id,
) -> Result<AuthorityAction> {
    let (seq, _) = s.current()?;
    Ok(AuthorityAction {
        id: s.next_action()?,
        known: seq + 1,
        scope: "owner".into(),
        subject: s.subject("self")?,
        key: key.into(),
        op,
        actor: s.tag("actor", "", b"owner")?,
        authority: 1,
        policy: w,
        basis: w,
        value: (op == Op::Assert).then_some(w),
        target,
        from,
        to: None,
    })
}

#[test]
fn authority_expectations_are_atomic_and_supersede_is_one_batch() -> Result<()> {
    let (_f, mut s) = Fixture::init()?;
    s.commit_revision(&doc("a"), hash("a"))?;
    let quote_a = hash("private 确认");
    let a = authority(&s, "rule", 1, Op::Assert, None, 0)?;
    s.append_authority_batch(
        std::slice::from_ref(&a),
        s.current()?.1,
        AuthorityExpectation {
            head_w: Some(0),
            sha256: None,
        },
    )?;
    let before = s.current()?;
    let conflict = authority(&s, "rule", 1, Op::Assert, None, 0)?;
    let err = s
        .append_authority_batch(
            &[conflict],
            before.1,
            AuthorityExpectation {
                head_w: Some(99),
                sha256: None,
            },
        )
        .unwrap_err();
    assert!(err.to_string().contains("optimistic_conflict"));
    assert_eq!(s.current()?, before);
    let sha_conflict = authority(&s, "rule", 1, Op::Assert, None, 0)?;
    let err = s
        .append_authority_batch(
            std::slice::from_ref(&sha_conflict),
            before.1,
            AuthorityExpectation {
                head_w: Some(1),
                sha256: Some([0; 32]),
            },
        )
        .unwrap_err();
    assert!(err.to_string().contains("optimistic_conflict"));
    assert_eq!(s.current()?, before);

    s.commit_revision(&doc("b"), hash("b"))?;
    let (seq, root) = s.current()?;
    let retire = AuthorityAction {
        id: s.next_action()?,
        known: seq + 1,
        scope: "owner".into(),
        subject: s.subject("self")?,
        key: "rule".into(),
        op: Op::Retire,
        actor: s.tag("actor", "", b"owner")?,
        authority: 1,
        policy: 2,
        basis: 2,
        value: None,
        target: Some(a.id),
        from: 0,
        to: None,
    };
    let replacement = AuthorityAction {
        id: retire.id + 1,
        op: Op::Assert,
        value: Some(2),
        target: None,
        ..retire.clone()
    };
    let receipt = s.append_authority_batch(
        &[retire, replacement.clone()],
        root,
        AuthorityExpectation {
            head_w: Some(1),
            sha256: Some(quote_a),
        },
    )?;
    assert_eq!(receipt.committed_s, seq + 1);
    let mut actions = vec![];
    s.actions(0, receipt.committed_s, |action| {
        actions.push(action);
        Ok(())
    })?;
    assert_eq!(
        actions
            .iter()
            .filter(|x| x.known == receipt.committed_s)
            .count(),
        2
    );
    assert_eq!(actions.last().unwrap().id, replacement.id);
    Ok(())
}

#[test]
fn bounded_retire_is_rejected_at_store_layer() -> Result<()> {
    let (f, mut s) = Fixture::init()?;
    s.commit_revision(&doc("a"), hash("a"))?;
    let a = authority(&s, "rule", 1, Op::Assert, None, 0)?;
    s.append_authority_batch(
        std::slice::from_ref(&a),
        s.current()?.1,
        AuthorityExpectation {
            head_w: Some(0),
            sha256: None,
        },
    )?;
    let before = s.current()?;
    let before_bytes = fs::read(&f.db)?;
    let mut bounded_retire = authority(&s, "rule", 1, Op::Retire, Some(a.id), 10)?;
    bounded_retire.to = Some(500);
    let err = s
        .append_authority_batch(&[bounded_retire], before.1, AuthorityExpectation::default())
        .unwrap_err();
    assert!(err.to_string().contains("bounded retire is forbidden"));
    assert_eq!(s.current()?, before);
    let mut actions = vec![];
    s.actions(0, Id::MAX, |action| {
        actions.push(action);
        Ok(())
    })?;
    assert_eq!(actions.len(), 1);
    assert_eq!(fs::read(&f.db)?, before_bytes);
    Ok(())
}

#[test]
fn supersede_with_expected_sha256_only_enforces_cas_and_zero_partial_write() -> Result<()> {
    let (f, mut s) = Fixture::init()?;
    s.commit_revision(&doc("a"), hash("a"))?;
    let quote_a = hash("private 确认");
    let a = authority(&s, "rule", 1, Op::Assert, None, 0)?;
    s.append_authority_batch(
        std::slice::from_ref(&a),
        s.current()?.1,
        AuthorityExpectation {
            head_w: Some(0),
            sha256: None,
        },
    )?;
    s.commit_revision(&doc("b"), hash("b"))?;
    let before = s.current()?;
    let mut before_actions = vec![];
    s.actions(0, Id::MAX, |action| {
        before_actions.push(action);
        Ok(())
    })?;
    let before_bytes = fs::read(&f.db)?;

    // Conflict: expected_sha256-only (head_w = None) with wrong digest must reject with zero partial write.
    let retire_bad = AuthorityAction {
        id: s.next_action()?,
        known: before.0 + 1,
        scope: "owner".into(),
        subject: s.subject("self")?,
        key: "rule".into(),
        op: Op::Retire,
        actor: s.tag("actor", "", b"owner")?,
        authority: 1,
        policy: 2,
        basis: 2,
        value: None,
        target: Some(a.id),
        from: 10,
        to: None,
    };
    let assert_bad = AuthorityAction {
        id: retire_bad.id + 1,
        op: Op::Assert,
        value: Some(2),
        target: None,
        ..retire_bad.clone()
    };
    let err = s
        .append_authority_batch(
            &[retire_bad, assert_bad],
            before.1,
            AuthorityExpectation {
                head_w: None,
                sha256: Some([0xAB; 32]),
            },
        )
        .unwrap_err();
    assert!(err.to_string().contains("optimistic_conflict"));
    assert_eq!(s.current()?, before);
    let mut after_conflict_actions = vec![];
    s.actions(0, Id::MAX, |action| {
        after_conflict_actions.push(action);
        Ok(())
    })?;
    assert_eq!(after_conflict_actions.len(), before_actions.len());
    assert_eq!(fs::read(&f.db)?, before_bytes);

    // Success: expected_sha256-only (head_w = None) with exact active head digest commits atomic SUPERSEDE.
    let retire_ok = AuthorityAction {
        id: s.next_action()?,
        known: before.0 + 1,
        scope: "owner".into(),
        subject: s.subject("self")?,
        key: "rule".into(),
        op: Op::Retire,
        actor: s.tag("actor", "", b"owner")?,
        authority: 1,
        policy: 2,
        basis: 2,
        value: None,
        target: Some(a.id),
        from: 10,
        to: None,
    };
    let assert_ok = AuthorityAction {
        id: retire_ok.id + 1,
        op: Op::Assert,
        value: Some(2),
        target: None,
        ..retire_ok.clone()
    };
    let receipt = s.append_authority_batch(
        &[retire_ok.clone(), assert_ok.clone()],
        before.1,
        AuthorityExpectation {
            head_w: None,
            sha256: Some(quote_a),
        },
    )?;
    assert_eq!(receipt.committed_s, before.0 + 1);
    let mut final_actions = vec![];
    s.actions(0, Id::MAX, |action| {
        final_actions.push(action);
        Ok(())
    })?;
    assert_eq!(final_actions.len(), before_actions.len() + 2);
    assert_eq!(final_actions[final_actions.len() - 2].op, Op::Retire);
    assert_eq!(final_actions[final_actions.len() - 2].to, None);
    assert_eq!(final_actions[final_actions.len() - 1].op, Op::Assert);
    assert_eq!(final_actions[final_actions.len() - 1].value, Some(2));
    Ok(())
}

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
