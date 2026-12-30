use super::*;

#[test]
fn append_preserves_mirrors_ordinals_and_metadata_without_retaining_text() {
    let r = Room::new();
    let log = ".codex/sessions/test.jsonl";
    let state = ".shilu/canonical.db.watch.state.json";
    let meta = json!({"type":"session_meta","payload":{"id":"redwood-id","cwd":"redwood-project"}});
    let event =
        json!({"type":"event_msg","payload":{"type":"user_message","message":"redwood body"}});
    let mirror = json!({"type":"response_item","payload":{"type":"message","role":"user","content":"redwood body"}});
    let mut raw = format!("{meta}\n{event}\n");
    r.put(log, &raw);
    r.put("notes/init.md", "initial");
    r.onboard();
    let mark = || {
        let v: Value = serde_json::from_str(&r.text(state)).unwrap();
        v.as_object()
            .unwrap()
            .values()
            .find(|row| row["parser_v"] == 1)
            .unwrap()
            .clone()
    };
    let sync = || r.run(&["sync", "--json"])["sync"]["namespaces"]["session"]["imported"].clone();
    assert_eq!(mark()["lines"], 2);
    assert!(!r.text(state).contains("redwood"));
    assert_eq!(sync(), 0);
    raw.push_str(&format!("{mirror}\n{event}\n"));
    r.put(log, &raw);
    assert_eq!(sync(), 1);
    assert_eq!(mark()["lines"], 4);
    assert_eq!(mark()["size"], raw.len());
    assert!(!r.text(state).contains("redwood"));
    let mut changed: Value = serde_json::from_str(&r.text(state)).unwrap();
    for m in changed.as_object_mut().unwrap().values_mut() {
        if m["parser_v"] == 1 {
            m["parser_v"] = json!(0);
        }
    }
    r.put(state, changed.to_string());
    raw.push_str(&format!("{event}\n"));
    r.put(log, &raw);
    assert_eq!(sync(), 1);
    assert_eq!(mark()["lines"], 5);
    // Same-sized rewrite must not skip a changed turn before the old byte offset.
    raw = raw.replacen("redwood body", "changed body", 1);
    r.put(log, &raw);
    assert_eq!(sync(), 1);
    r.put(log, "{\"role\":\"user\",\"content\":\"short\"}\n");
    assert_eq!(sync(), 1);
    assert_eq!(mark()["lines"], 1);
    assert_eq!(sync(), 0);
}
