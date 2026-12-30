use shilu_core::{
    AuthorityAction, Op,
    dependency::{History, WireValue},
};

fn action(id: i64, known: i64) -> AuthorityAction {
    AuthorityAction {
        id,
        known,
        scope: "team".into(),
        subject: [1; 32],
        key: "approval".into(),
        op: Op::Assert,
        actor: [2; 32],
        authority: 1,
        policy: 1,
        basis: 1,
        value: Some(id),
        target: None,
        from: 1,
        to: None,
    }
}

fn history(times: &[i64]) -> History {
    History {
        actions: vec![action(1, 1)],
        denied: Default::default(),
        hidden: Default::default(),
        quarantined: Default::default(),
        clock: times
            .iter()
            .enumerate()
            .map(|(i, &t)| (i as i64 + 1, t))
            .collect(),
    }
}

#[test]
fn sparse_billing_excludes_head_and_groups_actions_by_commit() {
    let mut h = history(&(1..=1221).collect::<Vec<_>>());
    assert_eq!(h.replay(1, 1, 1221, 1222).unwrap()["kind"], "unchanged");
    for seq in 2..=513 {
        for i in 0..2 {
            h.actions.push(AuthorityAction {
                from: 2000,
                ..action(seq * 2 + i, seq)
            });
        }
    }
    h.actions.push(AuthorityAction {
        from: 2000,
        ..action(4000, 1221)
    });
    assert_eq!(h.replay(1, 1, 1221, 1222).unwrap()["kind"], "unchanged");
    h.clock.push((1222, 1222));
    assert_eq!(
        h.replay(1, 1, 1222, 1222).unwrap()["kind"],
        "replay_window_exceeded"
    );
}

#[test]
fn missing_or_decreasing_clock_and_ambiguous_issuance_are_not_proofs() {
    for times in [&[100, 101][..], &[100, 99, 102], &[100, 101, 126]] {
        assert_eq!(
            history(times).replay(1, 1, 3, 125).unwrap()["kind"],
            "replay_window_exceeded"
        );
    }
    for (t, expected) in [
        (107, "unchanged"),
        (110, "premise_changed"),
        (115, "premise_changed"),
    ] {
        let mut h = history(&[100, 105, t, t.max(110)]);
        h.actions.push(AuthorityAction {
            op: Op::Challenge,
            target: Some(1),
            from: 110,
            to: Some(120),
            ..action(2, 2)
        });
        h.actions.push(AuthorityAction {
            op: Op::Reinstate,
            target: Some(1),
            ..action(3, 4)
        });
        assert_eq!(h.replay(1, 1, 4, 125).unwrap()["kind"], expected);
    }
    let mut h = history(&[100, 123, 124]);
    h.actions.push(AuthorityAction {
        op: Op::Challenge,
        target: Some(1),
        from: 110,
        to: Some(120),
        ..action(2, 1)
    });
    assert_eq!(
        h.replay(1, 1, 3, 125).unwrap()["kind"],
        "replay_window_exceeded"
    );
    h.actions.push(action(3, 2));
    assert_eq!(h.replay(1, 1, 3, 125).unwrap()["seq"], 2);
}

#[test]
fn strict_wire_rejects_ambiguous_numeric_and_escaped_duplicate_keys() {
    for text in [
        r#"{"a":[{"w":1,"\u0077":2}]}"#,
        "1.0",
        "1e0",
        "9007199254740992",
        "-9007199254740992",
    ] {
        assert!(serde_json::from_str::<WireValue>(text).is_err());
    }
    assert!(serde_json::from_str::<WireValue>(r#"{"a":["1.0",1,true,null]}"#).is_ok());
}
