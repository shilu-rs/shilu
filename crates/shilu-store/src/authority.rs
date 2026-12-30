use super::*;
impl Store {
    pub fn append_text_authority(
        &mut self,
        rev: &SourceRevision,
        idem: Hash,
        expected: Hash,
        build: impl FnOnce(Id, Id) -> AuthorityAction,
    ) -> Result<(CommitReceipt, Id)> {
        let _guard = self.trust.writer_lock()?;
        let idem = self.revision_key(rev, idem)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let mut h = head(&tx, &self.trust)?;
        ensure!(expected == h.root, "stale authority head");
        let digest = request(rev);
        let prior = tx
            .query_row(
                "SELECT s,request_hash FROM batch WHERE idem=? AND op=1",
                [idem],
                |r| Ok((r.get::<_, Id>(0)?, r.get::<_, Hash>(1)?)),
            )
            .optional()?;
        let mut pins = vec![];
        let witness = if let Some((seq, old)) = prior {
            replay_witnesses(&tx, seq, old, rev, digest)?[0]
        } else {
            let mut writer = Writer::new(&tx, &self.trust, h)?;
            let w = writer.commit_revision(rev)?.first_witness;
            h = writer.head;
            seal_batch(&tx, &mut h, 1, idem, digest)?;
            pins.push(hash(h.encode()));
            w
        };
        let action = build(witness, h.s + 1);
        insert_action(&tx, h.s + 1, &action)?;
        let digest = delta(&tx, h.s + 1)?.root();
        seal_batch(&tx, &mut h, 2, digest, digest)?;
        Ok((checkpoint(tx, &self.trust, h, 2, &pins)?, witness))
    }
    pub fn append_authority(
        &mut self,
        a: &AuthorityAction,
        expected: Hash,
    ) -> Result<CommitReceipt> {
        self.append_authority_batch(
            std::slice::from_ref(a),
            expected,
            AuthorityExpectation::default(),
        )
    }
    pub fn append_authority_batch(
        &mut self,
        actions: &[AuthorityAction],
        expected: Hash,
        expectation: AuthorityExpectation,
    ) -> Result<CommitReceipt> {
        self.append_authority_batch_at(actions, expected, expectation, None)
    }
    pub fn append_authority_batch_at(
        &mut self,
        actions: &[AuthorityAction],
        expected: Hash,
        expectation: AuthorityExpectation,
        valid_at: Option<Id>,
    ) -> Result<CommitReceipt> {
        let _guard = self.trust.writer_lock()?;
        ensure!(!actions.is_empty(), "empty authority batch");
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let h = head(&tx, &self.trust)?;
        ensure!(
            expected == h.root && actions.iter().all(|a| a.known == h.s + 1),
            "stale authority head"
        );
        ensure!(
            actions.iter().all(|a| a.scope == actions[0].scope
                && a.subject == actions[0].subject
                && a.key == actions[0].key),
            "mixed authority keys"
        );
        let first = &actions[0];
        let expected = expectation.head_w.is_some() || expectation.sha256.is_some();
        let supersede = actions.len() == 2 && first.op == Op::Retire && actions[1].op == Op::Assert;
        let mut target = first.target;
        if expected || supersede && target.is_none() {
            let active = active_action(&tx, first, valid_at)?;
            check_authority_expectation(&tx, active.as_ref().and_then(|a| a.value), expectation)?;
            if supersede {
                let current = active.map(|a| a.id);
                if target.is_none() {
                    target =
                        Some(current.context("optimistic_conflict: missing supersede target")?);
                } else {
                    ensure!(
                        target == current,
                        "optimistic_conflict: supersede target is not active"
                    );
                }
            }
        }
        let mut actions = actions.to_vec();
        actions[0].target = target;
        for action in &actions {
            insert_action(&tx, h.s + 1, action)?;
        }
        let digest = delta(&tx, h.s + 1)?.root();
        finish(tx, &self.trust, h, 2, digest, digest)
    }
}

pub(super) fn authority_actions(
    db: &Connection,
    scope: &str,
    subject: Hash,
    key: &str,
) -> Result<(Vec<AuthorityAction>, std::collections::BTreeSet<Id>)> {
    let mut denied = std::collections::BTreeSet::new();
    let mut live =
        db.prepare_cached("SELECT 1 FROM witness JOIN unit_key USING(u) WHERE w=? AND status=0")?;
    let mut st = db.prepare_cached(
        "SELECT * FROM authority_action WHERE scope=? AND subject=? AND key=? ORDER BY s,a",
    )?;
    let mut actions = vec![];
    Store::each_action(st.query(params![scope, subject, key])?, |a| {
        for w in a.witnesses() {
            if !live.exists([w])? {
                denied.insert(w);
            }
        }
        actions.push(a);
        Ok(())
    })?;
    Ok((actions, denied))
}

fn active_action(
    db: &Connection,
    first: &AuthorityAction,
    cut: Option<Id>,
) -> Result<Option<AuthorityAction>> {
    let (scope, subject, key) = (&first.scope, first.subject, &first.key);
    let (actions, denied) = authority_actions(db, scope, subject, key)?;
    let valid_at = cut.unwrap_or_else(|| actions.iter().map(|a| a.from).max().unwrap_or(0));
    let state = resolve_state(
        &actions,
        &StateQuery {
            scope,
            subject,
            key,
            valid_at,
            known_at: Id::MAX,
            min_authority: 1,
            denied_witnesses: &denied,
        },
    );
    ensure!(
        state.active.len() <= 1,
        "optimistic_conflict: multiple active assertions"
    );
    Ok(actions
        .into_iter()
        .find(|a| Some(&a.id) == state.active.first()))
}

fn check_authority_expectation(
    db: &Connection,
    value: Option<Id>,
    expectation: AuthorityExpectation,
) -> Result<()> {
    if let Some(expected) = expectation.head_w {
        let actual = value.unwrap_or(0);
        ensure!(
            actual == expected,
            "optimistic_conflict: expected_head_w={expected}, actual={actual}"
        );
    }
    if let Some(expected) = expectation.sha256 {
        let witness = value.context("optimistic_conflict: no active assertion")?;
        let id = db.query_row("SELECT store_id FROM store WHERE singleton=1", [], |r| {
            r.get(0)
        })?;
        let actual = payload::quote(db, id, witness)?;
        ensure!(
            actual == expected,
            "optimistic_conflict: expected_sha256 mismatch"
        );
    }
    Ok(())
}
pub(super) fn eligible(db: &Connection, w: Id) -> Result<bool> {
    let (u,id,packed)=db.query_row("SELECT u,store_id,namespace='legacy.owner_slots' AND legacy_known_s IS NOT NULL FROM witness JOIN unit_key USING(u) JOIN revision USING(r) CROSS JOIN store WHERE w=? AND status=0",[w],|row|Ok((row.get(0)?,row.get(1)?,row.get::<_,bool>(2)?))).context("erased basis")?;
    let opened = payload::decrypt(db, &id, u, &mut zstd::bulk::Decompressor::new()?)?;
    let meta: serde_json::Value = if opened.private.is_empty() {
        serde_json::Value::Null
    } else {
        match serde_json::from_slice(&opened.private) {
            Ok(v) => v,
            // Packed v6 slots carry the original JSON in the authenticated body.
            Err(_) if packed => serde_json::from_slice(&opened.bytes)?,
            Err(e) => return Err(e.into()),
        }
    };
    let field = |name: &str| {
        meta[name]
            .as_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    for name in ["actor", "speaker"] {
        ensure!(
            !matches!(field(name).as_str(), "assistant" | "tool"),
            "ineligible speaker"
        );
    }
    ensure!(
        !matches!(
            field("origin_channel").as_str(),
            "external_memory" | "unknown"
        ),
        "ineligible origin"
    );
    Ok(field("basis") != "agent_asserted" && field("actor") != "agent" && meta["authority"] != 0)
}
impl Store {
    pub fn owner_eligible(&self, w: Id) -> Result<bool> {
        eligible(&self.db, w)
    }
}
pub(super) fn insert_action(db: &Connection, s: Id, a: &AuthorityAction) -> Result<()> {
    ensure!(
        a.op != Op::Retire || a.to.is_none(),
        "bounded retire is forbidden"
    );
    ensure!(a.id == next(db, "authority_action", "a")? && a.known == s && a.authority >= 0);
    for w in a.witnesses().collect::<std::collections::BTreeSet<_>>() {
        ensure!(
            eligible(db, w)? == (a.authority > 0),
            "ineligible authority witness"
        );
    }
    if let Some(t) = a.target {
        ensure!(db.query_row("SELECT EXISTS(SELECT 1 FROM authority_action WHERE a=? AND scope=? AND subject=? AND key=? AND authority<=? AND op=1)",params![t,a.scope,a.subject,a.key,a.authority],|r|r.get::<_,bool>(0))?,"invalid authority target")
    }
    db.execute(
        "INSERT INTO authority_action VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![
            a.id,
            s,
            a.scope,
            a.subject,
            a.key,
            a.op as i64,
            a.actor,
            a.authority,
            a.policy,
            a.basis,
            a.value,
            a.target,
            a.from,
            a.to
        ],
    )?;
    Ok(())
}
