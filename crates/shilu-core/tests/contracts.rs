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
