use super::*;
#[test]
fn erased_revision_head_stays_unknown_after_incremental_sync_and_rebuild() -> Result<()> {
    let (f, mut s, mut i) = Files::create()?;
    let mut old = SourceRevision::text("ok", b"same-source", "1", "old needle");
    old.units[0].logical = b"old-logical".to_vec();
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("old-chain"))?;
    let mut latest = SourceRevision::text("ok", b"same-source", "2", "new needle");
    latest.parent = Some(1);
    latest.units[0].logical = b"new-logical".to_vec();
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("new-chain"))?;
    i.sync(&s)?;
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;

    let incremental = read(&s, &i, "locate", json!({"query":"needle"}))?;
    assert_eq!(incremental["unknown_after_erasure"], true);
    assert_eq!(incremental["evidence"][0]["w"], 1);
    assert_eq!(incremental["evidence"][0]["is_latest"], false);
    assert_eq!(incremental["evidence"][0]["head_erased"], true);
    let collapsed = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "collapse":"revision_chain"}),
    )?;
    assert_eq!(collapsed["unknown_after_erasure"], true);
    assert!(collapsed["evidence"].as_array().unwrap().is_empty());

    let before = incremental;
    drop(i);
    fs::remove_dir_all(location(&f.0.join("canonical.db")))?;
    let ro = Store::open(&f.0.join("canonical.db"), &f.0.join("trust"), false)?;
    let mut rebuilt = Index::open(&location(&f.0.join("canonical.db")))?;
    rebuilt.rebuild(&ro)?;
    let after = read(&ro, &rebuilt, "locate", json!({"query":"needle"}))?;
    assert_eq!(after["unknown_after_erasure"], true);
    assert_eq!(after["evidence"][0]["is_latest"], false);
    assert_eq!(after["evidence"][0]["head_erased"], true);
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn packed_revision_forgetting_one_unit_preserves_the_live_neighbor() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut revision = SourceRevision::text("ok", b"packed", "1", "AB");
    let first = &mut revision.units[0];
    first.logical = b"packed-one".to_vec();
    first.ranges = std::iter::once(0..1).collect();
    first.witnesses = vec![Witness::new(0..1, 1)];
    let mut second = first.clone();
    second.logical = b"packed-two".to_vec();
    second.ranges = std::iter::once(1..2).collect();
    second.witnesses = vec![Witness::new(1..2, 1)];
    revision.units.push(second);
    s.commit_revision(&revision, hash("packed"))?;
    i.sync(&s)?;
    let scan = json!({"order":"scan","fields":"index","valid_at":1});
    let before = read(&s, &i, "locate", scan.clone())?;
    assert_eq!(before["total"], 2);
    assert_eq!(s.window(2, 3, 3)?, vec![2, 1]);

    let plan = s.prepare(s.logical_record(1)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;

    let after = read(&s, &i, "locate", scan)?;
    assert_eq!(after["total"], 1);
    assert_eq!(after["evidence"][0]["w"], 2);
    assert_eq!(s.window(2, 3, 3)?, vec![2]);
    assert!(
        read(&s, &i, "open", json!({"witness":1}))?["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let source = s.tag("source", "ok", b"packed")?;
    let db = Connection::open(i.path().join("read.db"))?;
    let (head_erased, latest_primary): (bool, Option<Id>) = db.query_row(
        "SELECT head_erased,latest_primary_w FROM chain_head WHERE ns=? AND source=?",
        rusqlite::params!["ok", source],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(!head_erased);
    assert_eq!(latest_primary, Some(2));
    drop(db);

    let found = read(&s, &i, "locate", json!({"query":"B"}))?;
    assert_eq!(found["evidence"][0]["w"], 2);
    assert!(found["evidence"][0].get("head_erased").is_none());
    Ok(())
}

#[test]
fn default_locate_preserves_bm25_order_across_revision_chains() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut old = SourceRevision::text("ok", b"chain", "1", "needle");
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("chain-old"))?;
    let mut latest = SourceRevision::text("ok", b"chain", "2", "current text");
    latest.parent = Some(1);
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("chain-latest"))?;
    insert(&mut s, "ok", "higher", "needle needle needle needle")?;
    i.sync(&s)?;

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"needle", "candidate_pool":16, "limit":3}),
    )?;
    assert_eq!(body["evidence"][0]["w"], 3);
    Ok(())
}

#[test]
fn revision_chain_collapse_promotes_at_the_original_rank() -> Result<()> {
    let (_f, mut s, mut i) = Files::create()?;
    let mut old = SourceRevision::text("ok", b"chain", "1", "unique old token");
    old.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&old, hash("chain-old"))?;
    let mut latest = SourceRevision::text("ok", b"chain", "2", "current latest");
    latest.parent = Some(1);
    latest.units[0].private = br#"{"family_kind":"revision_chain"}"#.to_vec();
    s.commit_revision(&latest, hash("chain-latest"))?;
    i.sync(&s)?;

    let body = read(
        &s,
        &i,
        "locate",
        json!({"query":"unique old", "collapse":"revision_chain", "limit":3}),
    )?;
    assert_eq!(body["evidence"][0]["w"], 2);
    assert_eq!(body["evidence"].as_array().unwrap().len(), 1);
    Ok(())
}
