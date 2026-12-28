use super::*;
pub(super) const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS subject_witness(b INTEGER PRIMARY KEY,subject BLOB,w INTEGER,s INTEGER,valid_from INTEGER,valid_to INTEGER);
CREATE INDEX IF NOT EXISTS by_subject ON subject_witness(subject,w DESC);
CREATE INDEX IF NOT EXISTS by_witness ON subject_witness(w);
CREATE TABLE IF NOT EXISTS alias_lookup(b INTEGER PRIMARY KEY,alias BLOB,span INTEGER);
CREATE INDEX IF NOT EXISTS by_alias ON alias_lookup(alias);
CREATE INDEX IF NOT EXISTS by_span ON alias_lookup(span);
CREATE TABLE IF NOT EXISTS actions(a INTEGER PRIMARY KEY,s INTEGER,scope TEXT,subject BLOB,key TEXT,op INTEGER,actor BLOB,authority INTEGER,policy INTEGER,basis INTEGER,value INTEGER,target INTEGER,lo INTEGER,hi INTEGER);
CREATE INDEX IF NOT EXISTS action_lookup ON actions(scope,subject,key,s);
CREATE INDEX IF NOT EXISTS action_policy ON actions(policy);
CREATE INDEX IF NOT EXISTS action_basis ON actions(basis);
CREATE INDEX IF NOT EXISTS action_value ON actions(value);
CREATE TABLE IF NOT EXISTS state_slice(scope TEXT,subject BLOB,key TEXT,valid_from INTEGER,valid_to INTEGER,bundle_id INTEGER PRIMARY KEY,unknown_flag INTEGER,UNIQUE(scope,subject,key,valid_from));
CREATE TABLE IF NOT EXISTS state_member(bundle_id INTEGER,a INTEGER,challenged INTEGER,PRIMARY KEY(bundle_id,a)) WITHOUT ROWID;";
pub(super) const RESET: &str = "DELETE FROM subject_witness;DELETE FROM alias_lookup;DELETE FROM actions;DELETE FROM state_slice;DELETE FROM state_member;";
pub(super) type Key = (String, Hash, String);
pub(super) fn clear(db: &Connection, w: Id, dirty: &mut BTreeSet<Key>) -> Result<()> {
    db.execute(
        "DELETE FROM alias_lookup WHERE span=? OR b IN (SELECT b FROM subject_witness WHERE w=?)",
        [w, w],
    )?;
    db.execute("DELETE FROM subject_witness WHERE w=?", [w])?;
    for row in db
        .prepare("SELECT scope,subject,key FROM actions WHERE policy=? OR basis=? OR value=?")?
        .query_map([w, w, w], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
    {
        dirty.insert(row?);
    }
    Ok(())
}
pub(super) fn build(db: &Connection, src: &Store, last: Id, top: Id) -> Result<()> {
    let mut bind = db.prepare_cached(
        "INSERT INTO subject_witness SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM doc WHERE w=? AND origin_channel<>'external_memory' AND injected_only=0)",
    )?;
    let mut alias =
        db.prepare_cached("INSERT INTO alias_lookup SELECT ?,quote,w FROM doc WHERE w=? AND origin_channel<>'external_memory' AND injected_only=0")?;
    src.bindings(last, top, |b| {
        if bind.execute(params![b.id, b.subject, b.w, b.seq, b.from, b.to, b.w])? == 1
            && let Some(span) = b.alias
        {
            alias.execute([b.id, span])?;
        }
        Ok(())
    })?;
    let mut dirty = BTreeSet::new();
    src.actions(last, top, |a| {
        if db
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM doc WHERE w IN (?,?,?)
             AND (origin_channel='external_memory' OR injected_only))",
            )?
            .query_row(params![a.policy, a.basis, a.value], |r| r.get::<_, bool>(0))?
        {
            return Ok(());
        }
        db.execute(
            "INSERT INTO actions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                a.id,
                a.known,
                a.scope,
                a.subject,
                a.key,
                a.op as Id,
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
        dirty.insert((a.scope, a.subject, a.key));
        Ok(())
    })?;
    refresh(db, dirty)
}
pub(super) fn history(
    db: &Connection,
    k: &Key,
    known: Id,
) -> Result<(Vec<AuthorityAction>, BTreeSet<Id>)> {
    let mut denied = BTreeSet::new();
    let mut st =
        db.prepare_cached("SELECT * FROM actions WHERE scope=? AND subject=? AND key=? AND s<=?")?;
    let mut rows = st.query(params![k.0, k.1, k.2, known])?;
    let mut actions = vec![];
    while let Some(r) = rows.next()? {
        let op = match r.get::<_, Id>(5)? {
            1 => Op::Assert,
            2 => Op::Retire,
            3 => Op::Challenge,
            4 => Op::Reinstate,
            _ => bail!("invalid action"),
        };
        let a = AuthorityAction {
            id: r.get(0)?,
            known: r.get(1)?,
            scope: k.0.clone(),
            subject: k.1,
            key: k.2.clone(),
            op,
            actor: r.get(6)?,
            authority: r.get(7)?,
            policy: r.get(8)?,
            basis: r.get(9)?,
            value: r.get(10)?,
            target: r.get(11)?,
            from: r.get(12)?,
            to: r.get(13)?,
        };
        for w in [Some(a.policy), Some(a.basis), a.value]
            .into_iter()
            .flatten()
        {
            if !db
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM doc WHERE w=?)")?
                .query_row([w], |r| r.get::<_, bool>(0))?
            {
                denied.insert(w);
            }
        }
        actions.push(a);
    }
    Ok((actions, denied))
}
pub(super) fn refresh(db: &Connection, dirty: BTreeSet<Key>) -> Result<()> {
    for k in dirty {
        db.execute("DELETE FROM state_member WHERE bundle_id IN (SELECT bundle_id FROM state_slice WHERE scope=? AND subject=? AND key=?)",params![k.0,k.1,k.2])?;
        db.execute(
            "DELETE FROM state_slice WHERE scope=? AND subject=? AND key=?",
            params![k.0, k.1, k.2],
        )?;
        let (actions, denied) = history(db, &k, Id::MAX)?;
        let boundaries: BTreeSet<_> = actions
            .iter()
            .flat_map(|a| [Some(a.from), a.to])
            .flatten()
            .collect();
        let mut it = boundaries.into_iter().peekable();
        while let Some(lo) = it.next() {
            let s = resolve_state(
                &actions,
                &StateQuery {
                    scope: &k.0,
                    subject: k.1,
                    key: &k.2,
                    valid_at: lo,
                    known_at: Id::MAX,
                    min_authority: 1,
                    denied_witnesses: &denied,
                },
            );
            db.execute(
                "INSERT INTO state_slice VALUES(?,?,?,?,?,NULL,?)",
                params![k.0, k.1, k.2, lo, it.peek(), s.unknown_after_erasure],
            )?;
            let bundle = db.last_insert_rowid();
            for (ids, challenged) in [(s.active, false), (s.challenged, true)] {
                for a in ids {
                    db.execute(
                        "INSERT INTO state_member VALUES(?,?,?)",
                        params![bundle, a, challenged],
                    )?;
                }
            }
        }
    }
    Ok(())
}
