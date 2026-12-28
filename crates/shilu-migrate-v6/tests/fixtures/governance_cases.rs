use super::*;
use rusqlite::params;

#[test]
fn nonempty_owner_slot_feedback_and_forget_survive_offline_verification() -> Result<()> {
    let side = Connection::open_in_memory()?;
    side.execute_batch("
        CREATE TABLE owner_slots(slot_id TEXT,scope TEXT,slot_key TEXT,rule_text TEXT,
            status TEXT,created_seq INTEGER,created_utc_us INTEGER,record_json BLOB);
        INSERT INTO owner_slots VALUES('slot','local','tone','brief','active',4,777,x'7b7d');
        INSERT INTO owner_slots VALUES('old','local','format','list','retired',3,666,x'7b7d');
        CREATE TABLE feedback_ledger(feedback_id TEXT,decision_id TEXT,record_id TEXT,
            record_kind TEXT,outcome TEXT,note TEXT,created_utc_us INTEGER);
        INSERT INTO feedback_ledger VALUES('f','d','slot','owner_slot','adopted','ok',888);
        CREATE TABLE owner_proofs(slot_id TEXT,occurrence_id TEXT,start_byte INTEGER,end_byte INTEGER,sha256 TEXT);
        CREATE TABLE owner_slot_dependencies(slot_id TEXT,input_kind TEXT,input_id TEXT);
        CREATE TABLE feedback_dependencies(feedback_id TEXT,input_kind TEXT,input_id TEXT);
        INSERT INTO feedback_dependencies VALUES('f','owner_slot','slot');
        CREATE TABLE forget_rules(forget_id TEXT PRIMARY KEY,mode TEXT,target_kind TEXT,target_key TEXT,
            reason TEXT,authority TEXT,created_seq INTEGER,payload_json BLOB);")?;
    let rule = Record {
        seq: 5,
        ordinal: 0,
        table: "forget_rule".into(),
        data: json!({
        "forget_id":"rule","mode":"hard_forget","target_kind":"occurrence","target_key":"o",
        "reason":"remove","authority":"owner"}),
    };
    side.execute("INSERT INTO forget_rules VALUES('rule','hard_forget','occurrence','o','remove','owner',5,?)",
        params![serde_json::to_vec(&rule.data)?])?;
    input::verify_rules(&side, std::slice::from_ref(&rule))?;
    let dir = std::env::temp_dir().join(format!("shilu-governance-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let path = dir.join("canonical.db");
    let trust = dir.join("trust");
    let mut store = Store::init(&path, &trust, [0; 32])?;
    let mut map = convert::Map::default();
    for version in ["1", "2"] {
        let doc = SourceRevision::text("source", b"o", version, "quote");
        store.commit_revision(&doc, hash(version))?;
    }
    map.ids.insert("o".into(), 1);
    let mut stats = Stats::default();
    stats.input.insert("forget_rule".into(), 1);
    governance::apply(
        &side,
        &mut store,
        &mut map,
        std::slice::from_ref(&rule),
        &mut stats,
    )?;
    assert_eq!(stats.input, stats.output);
    assert_eq!(stats.output["owner_slots"], 2);
    assert_eq!(stats.output["feedback_ledger"], 1);
    assert_eq!(stats.output["forget_rule"], 1);
    drop(store);
    let v = Store::open(&path, &trust, false)?.verify()?;
    assert_eq!((v.live, v.erased), (4, 2));
    let check = input::snapshot(&path)?;
    assert_eq!(
        check.query_row(
            "SELECT count(*) FROM authority_action WHERE op=1",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        2
    );
    assert_eq!(
        check.query_row(
            "SELECT count(*) FROM authority_action WHERE op=2",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    assert_eq!(
        check.query_row("SELECT count(*) FROM revocation", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    side.execute("UPDATE forget_rules SET target_key='unrelated'", [])?;
    assert!(input::verify_rules(&side, &[rule]).is_err());
    drop(check);
    fs::remove_dir_all(dir)?;
    Ok(())
}
