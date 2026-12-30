use super::*;
#[test]
fn replay_observes_timed_slot_intervals_including_the_current_batch() -> Result<()> {
    for (from, to, op, expected) in [
        (
            0,
            Some(4_000_000_000_000_000),
            Op::Challenge,
            "premise_changed",
        ),
        (
            3_000_000_000_000_000,
            Some(4_000_000_000_000_000),
            Op::Assert,
            "premise_changed",
        ),
        (6_000_000_000_000_000, None, Op::Assert, "unchanged"),
        (0, Some(1), Op::Challenge, "unchanged"),
    ] {
        let (_f, mut s, mut i) = Files::create()?;
        insert(&mut s, "ok", "a", "anchor")?;
        insert(&mut s, "ok", "b", "risk")?;
        let (seq, root) = s.current()?;
        let a = AuthorityAction {
            id: s.next_action()?,
            known: seq + 1,
            scope: "owner".into(),
            subject: s.subject("self")?,
            key: "rule".into(),
            op: Op::Assert,
            actor: s.tag("actor", "", b"owner")?,
            authority: 1,
            policy: 1,
            basis: 1,
            value: Some(1),
            target: None,
            from: 0,
            to: None,
        };
        s.append_authority_batch(
            std::slice::from_ref(&a),
            root,
            AuthorityExpectation::default(),
        )?;
        let (issued, root) = s.current()?;
        let delta = AuthorityAction {
            id: s.next_action()?,
            known: issued + 1,
            op,
            from,
            to,
            policy: 2,
            basis: 2,
            value: (op == Op::Assert).then_some(2),
            target: (op == Op::Challenge).then_some(a.id),
            ..a
        };
        s.append_authority_batch(&[delta], root, AuthorityExpectation::default())?;
        for tail in [false, true] {
            if tail {
                insert(&mut s, "ok", "noise", "unrelated")?;
            }
            i.sync(&s)?;
            let cursor = hex::encode(s.current()?.1);
            let mut req = json!({"scope":"owner","subject":"self","key":"rule","cursor":cursor,
                "valid_at":5_000_000_000_000_000_i64,"replay_from":[issued,hex::encode(root),0]});
            let frame = read(&s, &i, "resolve", req.clone())?;
            assert_eq!(frame["replay"]["kind"], expected, "{frame}");
            if to.is_none() {
                req["valid_at"] = json!(1);
                assert_eq!(
                    read(&s, &i, "resolve", req)?["replay"]["kind"],
                    "replay_window_exceeded"
                );
            }
        }
    }
    Ok(())
}

enum Tail {
    NoiseThenRestore,
    ChallengeThenRestore,
    NoiseOnly,
}

#[test]
fn replay_checks_unrelated_batch_clocks_before_reusing_a_receipt() -> Result<()> {
    for (noise, restore) in [(107, 108), (108, 108), (107, 110)] {
        replay_clock(
            Tail::NoiseThenRestore,
            [100, 105, noise, restore],
            "unchanged",
            None,
        )?;
    }
    replay_clock(
        Tail::NoiseThenRestore,
        [100, 105, 115, 108],
        "replay_window_exceeded",
        None,
    )
}

#[test]
fn replay_finds_definite_change_after_ambiguous_issuance() -> Result<()> {
    replay_clock(
        Tail::ChallengeThenRestore,
        [95, 100, 122, 123],
        "premise_changed",
        Some(4),
    )
}

#[test]
fn replay_observes_unrelated_batch_before_same_microsecond_reinstatement() -> Result<()> {
    replay_clock(
        Tail::NoiseThenRestore,
        [100, 105, 110, 110],
        "premise_changed",
        Some(4),
    )
}

#[test]
fn replay_observes_scheduled_challenge_at_unrelated_head() -> Result<()> {
    replay_clock(
        Tail::NoiseOnly,
        [95, 100, 105, 115],
        "premise_changed",
        Some(5),
    )?;
    replay_clock(
        Tail::NoiseOnly,
        [95, 100, 105, 125],
        "premise_changed",
        Some(4),
    )?;
    replay_clock(
        Tail::NoiseOnly,
        [95, 100, 122, 123],
        "replay_window_exceeded",
        None,
    )
}

fn replay_clock(tail: Tail, clocks: [i64; 4], expected: &str, changed: Option<i64>) -> Result<()> {
    let (files, mut store, mut index) = Files::create()?;
    insert(&mut store, "ok", "anchor", "original")?;
    let template = AuthorityAction {
        id: 1,
        known: 2,
        scope: "owner".into(),
        subject: store.subject("self")?,
        key: "rule".into(),
        op: Op::Assert,
        actor: store.tag("actor", "", b"owner")?,
        authority: 1,
        policy: 1,
        basis: 1,
        value: Some(1),
        target: None,
        from: 0,
        to: None,
    };
    let append = |s: &mut Store, op, from, to| -> Result<()> {
        let (seq, root) = s.current()?;
        let action = AuthorityAction {
            id: s.next_action()?,
            known: seq + 1,
            op,
            from,
            to,
            value: (op == Op::Assert).then_some(1),
            target: (op != Op::Assert).then_some(1),
            ..template.clone()
        };
        s.append_authority_batch_at(&[action], root, AuthorityExpectation::default(), Some(from))?;
        Ok(())
    };
    append(&mut store, Op::Assert, 0, None)?;
    let mut issue = store.current()?;
    append(&mut store, Op::Challenge, 110, Some(120))?;
    let scheduled = !matches!(tail, Tail::NoiseThenRestore);
    if scheduled {
        issue = store.current()?;
    }
    if matches!(tail, Tail::ChallengeThenRestore) {
        append(&mut store, Op::Challenge, 0, None)?;
    } else {
        insert(&mut store, "ok", "noise", "unrelated")?;
    }
    if matches!(tail, Tail::NoiseOnly) {
        insert(&mut store, "ok", "other", "second")?;
    } else {
        append(&mut store, Op::Reinstate, 0, None)?;
    }
    index.sync(&store)?;
    // Inject deterministic timestamps into the disposable reader fixture
    // after indexing. Keep the issuer and head pins fixed for replay.
    let db = Connection::open(files.0.join("canonical.db"))?;
    for (seq, t) in (2..).zip(clocks) {
        db.execute("UPDATE batch SET recorded_us=? WHERE s=?", [t, seq])?;
    }
    for t in [118, 125] {
        if scheduled && t < 125 {
            continue;
        }
        let result = read(
            &store,
            &index,
            "resolve",
            json!({
                "scope":"owner","subject":"self","key":"rule","valid_at":t,
                "cursor":hex::encode(store.current()?.1),"replay_from":[issue.0,hex::encode(issue.1),0]
            }),
        )?;
        let replay = &result["replay"];
        assert_eq!(replay["kind"], expected, "at {t}: {result}");
        if let Some(seq) = changed {
            assert_eq!(replay["seq"], seq);
        }
    }
    Ok(())
}
