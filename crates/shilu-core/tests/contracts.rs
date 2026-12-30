use shilu_core::*;
use std::collections::BTreeSet;

#[test]
fn fixed_width_and_truncation() {
    let mut w = Wire::default();
    w.i(-1).bytes(b"XY");
    assert_eq!(&w.0[..8], &[255; 8]);
    assert_eq!(w.0.len(), 18);
    for n in 0..18 {
        let mut d = Decoder(&w.0[..n]);
        assert!(d.i().and_then(|_| d.bytes()).is_none())
    }
    let mut d = Decoder(&w.0);
    assert_eq!(d.i(), Some(-1));
    assert_eq!(d.bytes(), Some(b"XY".as_slice()));
    assert!(d.0.is_empty());
}
fn reference(leaves: &[u8]) -> Hash {
    match leaves.len() {
        0 => hash([]),
        1 => hash([0, leaves[0]]),
        n => {
            let k = n.next_power_of_two() / 2;
            hash([&[1][..], &reference(&leaves[..k]), &reference(&leaves[k..])].concat())
        }
    }
}
#[test]
fn merkle_matches_rfc_split_at_every_power_of_two() {
    let mut t = Merkle::default();
    let mut items = vec![];
    for b in 0..=255 {
        assert_eq!(t.root(), reference(&items));
        t.push(&[b]);
        items.push(b)
    }
    assert_eq!(t.root(), reference(&items));
}
fn action(id: Id, op: Op) -> AuthorityAction {
    AuthorityAction {
        id,
        known: id,
        scope: "s".into(),
        subject: hash(b"person"),
        key: "rule".into(),
        op,
        actor: hash(b"owner"),
        authority: 2,
        policy: 1,
        basis: id,
        value: (op == Op::Assert).then_some(id),
        target: (op != Op::Assert).then_some(1),
        from: 10,
        to: Some(20),
    }
}
#[test]
fn bitemporal_conflict_authority_denial() {
    let mut a = vec![
        action(1, Op::Assert),
        action(2, Op::Assert),
        action(3, Op::Challenge),
        action(4, Op::Retire),
        action(5, Op::Reinstate),
    ];
    let mut q = StateQuery {
        scope: "s",
        subject: hash(b"person"),
        key: "rule",
        valid_at: 10,
        known_at: 2,
        min_authority: 1,
        denied_witnesses: &BTreeSet::new(),
    };
    assert_eq!(resolve_state(&a, &q).active, [1, 2]);
    q.known_at = 3;
    assert_eq!(resolve_state(&a, &q).challenged, [1]);
    q.known_at = 4;
    assert_eq!(resolve_state(&a, &q).active, [2]);
    q.known_at = 5;
    a.reverse();
    assert_eq!(resolve_state(&a, &q).active, [1, 2]);
    a[0].authority = 1;
    assert_eq!(resolve_state(&a, &q).active, [2]);
    let denied = BTreeSet::from([2]);
    q.denied_witnesses = &denied;
    assert!(resolve_state(&a, &q).active.is_empty());
    q.valid_at = 20;
    q.known_at = 2;
    assert_eq!(resolve_state(&a, &q), State::default());
}
#[test]
fn text_witnesses_are_utf8_and_deterministic() {
    let text = "猫".repeat(6000);
    let rev = SourceRevision::text("doc", b"1", "v", &text);
    let pieces: Vec<_> = rev.units[0]
        .witnesses
        .iter()
        .map(|x| &text[x.span.clone()])
        .collect();
    assert!(pieces.iter().all(|x| x.len() <= 4096));
    assert_eq!(pieces.concat(), text);
}

#[test]
fn retirement_survives_erased_replacement_only_inside_valid_interval() {
    let mut retire = action(2, Op::Retire);
    retire.from = 12;
    let mut replacement = action(3, Op::Assert);
    replacement.basis = 2;
    replacement.from = 12;
    let mut actions = [action(1, Op::Assert), retire, replacement];
    let mut q = StateQuery {
        scope: "s",
        subject: hash("person"),
        key: "rule",
        valid_at: 12,
        known_at: 3,
        min_authority: 1,
        denied_witnesses: &BTreeSet::from([2, 3]),
    };
    let s = resolve_state(&actions, &q);
    assert!(s.active.is_empty() && s.unknown_after_erasure);
    q.valid_at = 11;
    assert_eq!(resolve_state(&actions, &q).active, [1]);
    q.valid_at = 12;
    actions[1].authority = 1;
    assert_eq!(resolve_state(&actions, &q).active, [1]);
}

#[test]
fn supersede_then_erase_never_resurrects_the_retired_assertion() {
    let subject = hash("person");
    let base = AuthorityAction {
        id: 1,
        known: 1,
        scope: "s".into(),
        subject,
        key: "rule".into(),
        op: Op::Assert,
        actor: hash("owner"),
        authority: 2,
        policy: 1,
        basis: 1,
        value: Some(1),
        target: None,
        from: 0,
        to: None,
    };
    let retire = AuthorityAction {
        id: 2,
        known: 2,
        op: Op::Retire,
        target: Some(1),
        value: None,
        ..base.clone()
    };
    let replacement = AuthorityAction {
        id: 3,
        known: 2,
        policy: 2,
        basis: 2,
        value: Some(2),
        ..base.clone()
    };
    let actions = [base, retire, replacement];
    let denied = BTreeSet::from([2]);
    let state = resolve_state(
        &actions,
        &StateQuery {
            scope: "s",
            subject,
            key: "rule",
            valid_at: 0,
            known_at: 3,
            min_authority: 1,
            denied_witnesses: &denied,
        },
    );
    assert!(state.active.is_empty());
    assert!(state.challenged.is_empty());
    assert!(state.unknown_after_erasure);
}

#[test]
fn decision_chain_preserves_historical_valid_at_slices() {
    let subject = hash("person");
    let base = AuthorityAction {
        id: 1,
        known: 1,
        scope: "s".into(),
        subject,
        key: "rule".into(),
        op: Op::Assert,
        actor: hash("owner"),
        authority: 2,
        policy: 1,
        basis: 1,
        value: Some(1),
        target: None,
        from: 0,
        to: None,
    };
    let retire_a = AuthorityAction {
        id: 2,
        known: 2,
        from: 10,
        op: Op::Retire,
        target: Some(1),
        value: None,
        ..base.clone()
    };
    let assert_b = AuthorityAction {
        id: 3,
        known: 3,
        from: 10,
        policy: 2,
        basis: 2,
        value: Some(2),
        ..base.clone()
    };
    let challenge = AuthorityAction {
        id: 4,
        known: 4,
        from: 12,
        op: Op::Challenge,
        target: Some(3),
        value: None,
        ..base.clone()
    };
    let reinstate = AuthorityAction {
        id: 5,
        known: 5,
        from: 14,
        op: Op::Reinstate,
        target: Some(3),
        value: None,
        ..base.clone()
    };
    let retire_b = AuthorityAction {
        id: 6,
        known: 6,
        from: 16,
        op: Op::Retire,
        target: Some(3),
        value: None,
        ..base.clone()
    };
    let actions = [base, retire_a, assert_b, challenge, reinstate, retire_b];
    for (at, expected_active, expected_challenged) in [
        (5, vec![1], vec![]),
        (11, vec![3], vec![]),
        (13, vec![], vec![3]),
        (15, vec![3], vec![]),
        (17, vec![], vec![]),
    ] {
        let state = resolve_state(
            &actions,
            &StateQuery {
                scope: "s",
                subject,
                key: "rule",
                valid_at: at,
                known_at: 6,
                min_authority: 1,
                denied_witnesses: &BTreeSet::new(),
            },
        );
        assert_eq!(state.active, expected_active, "valid_at={at}");
        assert_eq!(state.challenged, expected_challenged, "valid_at={at}");
    }
}

#[test]
fn long_shared_prompt_keeps_distinct_question_endpoints() {
    let prefix = (0..199)
        .map(|i| format!("hint{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    for tail in ["suspect", "witness"] {
        let parsed = search::Query::parse(&format!("{prefix} {tail}")).unwrap();
        assert_eq!(parsed.terms.len(), 128);
        for term in ["hint0", "hint63", "hint136", "hint198", tail] {
            assert!(
                parsed
                    .terms
                    .iter()
                    .any(|t| t.contains(&format!("\"{term}\"")))
            );
        }
        assert!(!parsed.terms.contains("\"hint64\""));
    }
    let query = format!("{}{}evidence", "the ".repeat(150), "alibi ".repeat(180));
    assert_eq!(search::Query::parse(&query).unwrap().terms.len(), 2);
}
